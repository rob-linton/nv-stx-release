//! S4.32 slice S6e (c) part 1 (DESIGN §3.7 step 4 "EC (S6e)" (c), M2, XO 13:0xZ binding fix for v8 M2): the
//! re-protect step that CONVERTS an exposed erasure-coded stripe to data copies, [`ConvertToCopies`], a
//! [`ReprotectStep`] of kind [`StepKind::ConvertToCopies`]. It applies to a stripe with no server tolerance left among
//! its LIVE members for which the rebuild ([`super::ec_rebuild`]) has no target within the caps (3-server E3 with one
//! server lost; 4 servers 2, 2, 1, 1 losing a 2-pool server). The engine that drives it (scope, owner, throttle, the
//! one transaction locking every row of the stripe under its revision) is S6r part 2. Re-encoding back to EC when a
//! third server returns is part 2 of (c), not here.
//!
//! ONE action per invocation, the next one needed, re-derived from the unit's rows on every pass (so a restart resumes
//! the stripe from its rows, whatever step a crash interrupted):
//!
//! 1. [`ConvertToCopies::applies`]: one whole raw stripe of the layout (`k + m` rows of one stripe in member order,
//!    each data row 1..=8 placements, each parity row exactly one); its parity not yet `Retiring` (else it is
//!    converted); at least `k` members with a live placement (else nothing is decodable: refused, logged, never
//!    acted on). A stripe not yet started (every row one placement) must also have a member that is not live,
//!    tolerate 0 servers over its live members (`nv_stx_topology::layout::ec_coverage`) and offer the rebuild no target
//!    for any lost member (`ec_rebuild::rebuild_target`). A started stripe (a data row with a further placement) is
//!    finished whatever the view shows now: a stripe is finished before anything else acts on it.
//! 2. Action A, COPY: the lowest-index data member without durable placements on two distinct LIVE servers (a
//!    placement on an absent or not-live node is never counted, although its row still lists it), for which
//!    [`copy_to`] finds a target: its bytes read from one of its live placements (this node's first: no fetch), or,
//!    when it has none, decoded with CP-012 from `k` live members (`FetchSource{Repair}` for a peer's), checked against
//!    its row (kind, stored length, CRC32C), all before the stage opens; staged as ONE whole copy, `StageProtected` role
//!    Replica (`PiecePlan::replica`), the member's own record id, header and bytes, so a GET reads it as that member;
//!    [`ConvertToCopies::recheck`] on the FRESH view (the target live, eligible, at its epoch, on its server, its pool
//!    Active; the member's placements live at the pass still live; the target's server still adds a distinct live
//!    server) then ONE `StageStatus` probe; [`ConvertToCopies::writes`] ONE CasWrite on that row ADDING the placement,
//!    never removing one. A lost member therefore gets two copies, one per step, each durable and confirmed before
//!    its own CAS; a member that survived on one server gets one.
//! 3. Action B, RETIRE (nothing staged): once every data member has durable placements on two distinct live servers,
//!    [`retire_ready`] re-checks exactly that on the rows as re-read against the FRESH view inside the transaction
//!    (in `recheck`, and again in `writes`), and the writes turn every parity row `Retiring`
//!    (`nv_stx_object_io::pipeline::reclaim::retiring_row`, the reclaim's own transition: the sweep reclaims those
//!    records after the delay) and set field 16 on the data rows (distinct servers of the data as written, tolerating
//!    1, `below_policy` true) at a record floor that lets a stripe row carry it (`stripe_coverage_writable`). The parity
//!    is retired last and only here; a short data member refuses it. No manifest or descriptor is rewritten.
//! 4. [`ConvertToCopies::abandon`]: `AbandonStage` on the copy's target (Action A only); a local copy's pin dropped.
//!
//! A placement counts as LIVE (in [`retire_ready`], [`copy_to`], field 16 and every re-check; S6e (c) M2) only when its
//! node is live (and not absent) AND its pool is present and `Active` in the view the decision is made in: a copy on a
//! Failed, Retired or absent pool of a live node is never counted, although its row still lists it.
//!
//! The target of a copy ([`copy_to`]) is a bound server holding no live placement of the member, chosen by the row's
//! rotation; on it, an Active pool of an eligible live PEER node the member's row does not name (staged through C4, never
//! an unknown-server or absent node, SEAM-11 INV-TOP-12), or, only when no peer node of that server qualifies and that
//! server is THIS node's own (the owner's, with one node per server: the 3-server E3 case), one of this node's own
//! Active pools by the peer rule: one holding no placement of the stripe first, else any holding no placement of this
//! member (S6e (c) part 2, XO rulings of 24 November 2026: a converted stripe is counted per server). A local copy is the
//! same record (id, header TLVs, bytes) written through the drive job the PUT path writes the coordinator's own EC
//! members with ([`super::ec_rebuild::stage_local`]: the pool's writer threads, the store's receipt after its
//! `fdatasync`), pinned against this node's reclaim sweep from before the write until its CAS or abandon (to the sweep
//! the copy is a moved copy until a row names it; the pin keeps it). Its commit-time re-check is the same as a peer
//! copy's (this node live and a member, its epoch, server binding and pool unchanged) with the pin's confirm INSTEAD of
//! the `StageStatus` probe; its write is the same ADD-placement CasWrite. Where no peer node qualifies and this node has
//! no qualifying pool (or no local write), the member has no target: the step converts what it can and never retires
//! the parity (logged).
//!
//! A crash at any point leaves every data member at or above its live placement count before the step (each write only
//! adds a placement, and the parity is retired only after every data member is on two live servers); an unconfirmed
//! copy is named by no row and is reclaimed by its target's sweep once its pin is gone (a crash drops every pin: they
//! are in memory).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::{NvStxError, err, io};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::locator::{decode_locator, encode_locator};
use nv_stx_format::record::Tlv;
use nv_stx_metadata::records::record_directory::{
    CoverageLevel, MAX_PLACEMENTS, Placement, ProtectionCoverage, ProtectionState,
    stripe_coverage_writable,
};
use nv_stx_object_io::pipeline::drive_io::DriveId;
use nv_stx_object_io::pipeline::ec::ParityCoder;
use nv_stx_object_io::pipeline::reclaim::{retirable, retiring_row};
use nv_stx_topology::layout::ec_coverage;
use nv_stx_topology::placement::{NodeLifecycle, PoolState, ProtectionPolicyId, TopologySnapshot};
use nv_stx_topology::protection::{ProtectionPolicy, ProtectionScheme};
use nv_stx_types::id::{NodeId, ServerId};

use super::ec_rebuild::{
    LocalOne, LocalStage, OneStage, RebuildIo, RebuildTarget, confirm_stage, header_tlvs, is_raw,
    read_checked, rebuild_target, refuse, regenerate, stage_local, stage_one, stripe_members,
};
use super::{CasWrite, ReprotectStep, ReprotectView, StageFuture, StepKind, Unit, row_rotation};
use crate::exec::peer_client::ec::{PROBE_CALL_MS, PeerEcStager, PiecePlan, PieceSlot};

/// The clock a retire stamps `retiring_since_ts` with (ms, this node's wall clock, as the reclaim's).
pub(crate) type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// One placement of a member as the pass read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) node: NodeId,
    pub(crate) pool: DriveId,
    /// The node's bound server in the view (`None`: unknown, never counted).
    pub(crate) server: Option<ServerId>,
    /// The placement is live in the view: its node live (and not absent) and its pool present and `Active` (M2).
    pub(crate) live: bool,
}

/// The distinct bound servers of `placements`' LIVE placements (SEAM-11 INV-TOP-04: an unknown server is never
/// counted as a distinct one).
pub(crate) fn live_servers(placements: &[Held]) -> BTreeSet<ServerId> {
    placements
        .iter()
        .filter(|h| h.live)
        .filter_map(|h| h.server)
        .collect()
}

/// One stripe as the convert step reads it.
struct Stripe {
    k: u8,
    m: u8,
    /// Every member's placements, in member order (a parity member exactly one).
    members: Vec<Vec<Held>>,
    /// Every parity row is `Retiring`: the stripe is converted.
    converted: bool,
}

/// [`Stripe`] of `unit` under the layout `policy` in `view`, if `unit` is one whole stripe of it (module doc, item 1):
/// `k + m` rows of one stripe, member `i` at position `i`, a member count of 0 or `k + m`; each data row 1..=8
/// placements and retirable (`Protected` or `UnderProtected`); each parity row one placement, and either every parity
/// row retirable or every one `Retiring`. A placement whose node, pool or locator does not decode fails the stripe.
fn stripe_of(policy: ProtectionPolicyId, unit: &Unit, view: &ReprotectView<'_>) -> Option<Stripe> {
    let ProtectionScheme::Ec { k, m } = ProtectionPolicy::catalogue(policy)?.scheme else {
        return None;
    };
    let ku = usize::from(k);
    let width = ku.checked_add(usize::from(m))?;
    if unit.rows.len() != width {
        return None;
    }
    let stripe_id = unit.rows.first()?.row.stripe.as_ref()?.stripe_id.clone();
    let mut members = Vec::with_capacity(width);
    let mut retiring = 0usize;
    for (i, u) in unit.rows.iter().enumerate() {
        let s = u.row.stripe.as_ref()?;
        if s.stripe_id != stripe_id
            || usize::try_from(s.member_index).ok()? != i
            || !(s.member_count == 0 || usize::try_from(s.member_count).ok()? == width)
        {
            return None;
        }
        let n = u.row.placements.len();
        let state = u.row.protection_state;
        if i < ku {
            if n == 0 || n > MAX_PLACEMENTS || !retirable(state) {
                return None;
            }
        } else {
            if n != 1 {
                return None;
            }
            if state == ProtectionState::Retiring as i32 {
                retiring += 1;
            } else if !retirable(state) {
                return None;
            }
        }
        let mut held = Vec::with_capacity(n);
        for p in &u.row.placements {
            let node = NodeId::from_bytes(<[u8; 16]>::try_from(p.node_id.as_slice()).ok()?).ok()?;
            let pool = <[u8; 16]>::try_from(p.pool_id.as_slice()).ok()?;
            if decode_locator(&p.locator).ok()?.pool_id != pool {
                return None;
            }
            held.push(Held {
                node,
                pool,
                server: view.server(&node),
                // S6e (c) M2: a placement on a pool that is not Active in this view holds nothing counted
                live: view.placed_live(&node, &pool),
            });
        }
        members.push(held);
    }
    // the parity is retired in ONE transaction, all of it or none
    if retiring != 0 && retiring != usize::from(m) {
        tracing::warn!(
            ec.retiring = retiring,
            ec.m = m,
            "S4.32 S6e: a stripe with part of its parity Retiring is not a stripe the convert step knows; not acted on"
        );
        return None;
    }
    Some(Stripe {
        k,
        m,
        members,
        converted: retiring != 0,
    })
}

/// Whether `me` may take a copy on its own pools in `view`: live (and not absent), a ready `Member` of the snapshot.
fn local_ok(me: NodeId, view: &ReprotectView<'_>) -> bool {
    view.is_live(&me)
        && view
            .snapshot
            .node(&me)
            .is_some_and(|n| n.lifecycle == NodeLifecycle::Member && n.instance_ready)
}

/// Where member `placements`' next copy goes in `view`, by `rotation` (the member row's, DESIGN §3.3 `H(..) mod S`, as
/// `copy_target`): the candidate servers (bound, holding no LIVE placement of the member, with an Active pool of an
/// eligible live PEER node that the member's row does not name, or, with `local`, `me`'s own server through one of its
/// own Active pools, when the row does not name `me`), sorted by server id, the one at `rotation mod S`; on it, a peer's
/// pool holding no placement of the stripe (`stripe_pools`) first, then the lowest peer `(node, pool)`, and only with no
/// peer node there, `me`'s pool by the same rule: one holding no placement of the stripe first, else its lowest Active
/// pool holding no placement of this member. `None` when there is none (module doc).
pub(crate) fn copy_to(
    placements: &[Held],
    stripe_pools: &BTreeSet<DriveId>,
    (me, local): (NodeId, bool),
    view: &ReprotectView<'_>,
    rotation: u64,
) -> Option<RebuildTarget> {
    let taken = live_servers(placements);
    let named: BTreeSet<NodeId> = placements.iter().map(|h| h.node).collect();
    let mut free: BTreeMap<ServerId, (bool, NodeId, DriveId)> = BTreeMap::new();
    // only eligible live nodes' Active pools (never an absent node: `eligible_pools`)
    for (node, pool) in view.eligible_pools() {
        let pool = *pool.as_bytes();
        // SEAM-11 INV-TOP-12: a C4 stage goes to a peer; a node the row already names holds this record
        if node == me || named.contains(&node) {
            continue;
        }
        // SEAM-11 INV-TOP-04: a node whose server is unknown is the same domain as every node, never a target
        let Some(server) = view.server(&node) else {
            continue;
        };
        // the copy must add a distinct live server
        if taken.contains(&server) {
            continue;
        }
        let cand = (stripe_pools.contains(&pool), node, pool);
        let best = free.entry(server).or_insert(cand);
        *best = (*best).min(cand);
    }
    // S6e (c) part 2 (XO, 24 November 2026): this node's own server, when no peer node of it qualifies, by the peer
    // rule: a converted stripe is counted per SERVER (each data member on two live servers), so a pool holding another
    // member's record may take this member's copy; never a second copy of this member on one pool or node
    let mine: BTreeSet<DriveId> = placements.iter().map(|h| h.pool).collect();
    if local
        && !named.contains(&me)
        && local_ok(me, view)
        && let Some(server) = view.server(&me)
        && !taken.contains(&server)
        && !free.contains_key(&server)
        && let Some(pool) = view
            .snapshot
            .pools
            .iter()
            .filter(|p| p.node == me && p.state == PoolState::Active)
            .map(|p| *p.pool.as_bytes())
            .filter(|p| !mine.contains(p))
            .map(|p| (stripe_pools.contains(&p), p))
            .min()
            .map(|(_, p)| p)
    {
        free.insert(server, (false, me, pool));
    }
    let len = u64::try_from(free.len()).ok().filter(|l| *l > 0)?;
    let start = usize::try_from(rotation % len).ok()?;
    free.into_iter()
        .nth(start)
        .map(|(server, (_, node, pool))| RebuildTarget { node, server, pool })
}

/// The field 16 a converted stripe's data rows carry, if every data member of `unit` (a stripe of the layout `policy`)
/// has durable placements on two distinct LIVE servers in `view` and its parity rows may be retired (module doc, item
/// 3): distinct servers of the data as written (at most the stripe's `k + m`), tolerating the fewest live servers of
/// one member less one, `below_policy` true (a converted stripe is not its policy's layout, SEAM-11 INV-TOP-11).
///
/// # Errors
/// `IO_ADMISSION_REJECTED` when a data member is short of two live servers, a parity row is pinned, not retirable or
/// already `Retiring`, or `unit` is not a whole stripe: nothing may be retired.
pub(crate) fn retire_ready(
    policy: ProtectionPolicyId,
    unit: &Unit,
    view: &ReprotectView<'_>,
) -> Result<ProtectionCoverage, NvStxError> {
    let Some(st) = stripe_of(policy, unit, view) else {
        tracing::warn!("S4.32 S6e: the stripe is not one the parity may be retired from; refused");
        return Err(refuse(io::IO_ADMISSION_REJECTED));
    };
    let ku = usize::from(st.k);
    if st.converted {
        return Err(refuse(io::IO_ADMISSION_REJECTED));
    }
    // SEAM-05 INV-IO-33: a parity record anything pins is never retired by this step (it reads no RecordPin row)
    if unit.rows.iter().skip(ku).any(|u| u.row.pin_count_hint > 0) {
        tracing::warn!(
            "S4.32 S6e: a parity record of the stripe is pinned; its parity is not retired"
        );
        return Err(refuse(io::IO_ADMISSION_REJECTED));
    }
    let mut union = BTreeSet::new();
    let mut fewest = usize::MAX;
    for (i, placements) in st.members.iter().take(ku).enumerate() {
        let servers = live_servers(placements);
        // SEAM-05 INV-IO-35: the parity goes only once every data member is on two distinct live servers
        if servers.len() < 2 {
            tracing::warn!(
                ec.member = i,
                ec.live_servers = servers.len(),
                "S4.32 S6e: a data member is not on two live servers; the parity is not retired"
            );
            return Err(refuse(io::IO_ADMISSION_REJECTED));
        }
        fewest = fewest.min(servers.len());
        union.extend(servers);
    }
    let width = ku.saturating_add(usize::from(st.m));
    let distinct = union.len().min(width);
    let tolerated = fewest.saturating_sub(1).min(distinct.saturating_sub(1));
    Ok(ProtectionCoverage {
        below_policy: true,
        distinct_servers: u32::try_from(distinct).unwrap_or(0),
        tolerated_servers: u32::try_from(tolerated).unwrap_or(0),
        level: CoverageLevel::Server as i32,
    })
}

/// A copy as [`ConvertToCopies::stage`] left it: the receipt of member `member`'s copy on `target`.
pub(crate) struct CopyStaged {
    pub(crate) member: usize,
    pub(crate) target: RebuildTarget,
    /// The copy's replica index (its place among the member's placements).
    pub(crate) index: u32,
    /// The target's SEAM-04 receipt, checked against the session's verified peer and the digest sent.
    pub(crate) receipt: DurabilityReceipt,
    /// The member had no live placement: its bytes were decoded from `k` live members.
    pub(crate) decoded: bool,
    /// The member's placements `(node, pool)` live at the pass (each must still be live at the commit).
    pub(crate) live_at_pass: Vec<(NodeId, DriveId)>,
    /// The snapshot the target was chosen from (its placement epoch).
    pub(crate) selected_at: TopologySnapshot,
    hold: CopyHold,
}

/// What holds a staged copy until its commit or abandon.
enum CopyHold {
    /// A peer's C4 stage (its target pins the record): the probe and `AbandonStage` go through it.
    Peer(Box<PeerEcStager<'static>>),
    /// This node's own copy and its reclaim pin (S6e (c) part 2).
    Local(LocalStage),
}

impl CopyStaged {
    /// The copy is on this node's own pool (no C4 stage).
    pub(crate) fn is_local(&self) -> bool {
        matches!(self.hold, CopyHold::Local(_))
    }

    /// (tests) A local copy's pin lapses, as if its time had passed.
    #[cfg(test)]
    pub(crate) fn expire_local_pin(&self) {
        if let CopyHold::Local(l) = &self.hold {
            l.expire();
        }
    }
}

/// What [`ConvertToCopies::stage`] leaves: one copy staged (Action A), or nothing (Action B, the parity retire).
pub(crate) enum ConvertStaged {
    Copy(Box<CopyStaged>),
    Retire,
}

impl core::fmt::Debug for ConvertStaged {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Copy(c) => f
                .debug_struct("Copy")
                .field("member", &c.member)
                .field("target", &c.target)
                .field("index", &c.index)
                .field("decoded", &c.decoded)
                .field("local", &c.is_local())
                .finish_non_exhaustive(),
            Self::Retire => f.write_str("Retire"),
        }
    }
}

/// The next action a stripe needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// Action A: one more copy of data member `member` on `target`.
    Copy {
        member: usize,
        target: RebuildTarget,
    },
    /// Action B: retire the parity.
    Retire,
}

/// S4.32 S6e (c) part 1: the convert-to-copies step (module doc).
pub(crate) struct ConvertToCopies {
    /// This node (the unit's owner): the reader of its own members, never a target.
    me: NodeId,
    /// The stripe layout's policy (its `k + m`).
    policy: ProtectionPolicyId,
    /// The namespace's target policy (the stripe's tolerance counted under it).
    target: ProtectionPolicyId,
    coder: Arc<dyn ParityCoder>,
    io: Arc<dyn RebuildIo>,
    clock: Clock,
}

impl ConvertToCopies {
    /// The step of node `me` for stripes of the layout `policy` under the namespace's `target`, its retire stamped by
    /// `clock`.
    pub(crate) fn new(
        me: NodeId,
        (policy, target): (ProtectionPolicyId, ProtectionPolicyId),
        coder: Arc<dyn ParityCoder>,
        io: Arc<dyn RebuildIo>,
        clock: Clock,
    ) -> Self {
        Self {
            me,
            policy,
            target,
            coder,
            io,
            clock,
        }
    }

    /// The next action `unit` needs in `view`, if this step applies (module doc, items 1-3).
    pub(crate) fn next(&self, unit: &Unit, view: &ReprotectView<'_>) -> Option<Next> {
        let st = stripe_of(self.policy, unit, view)?;
        if st.converted {
            return None;
        }
        let ku = usize::from(st.k);
        // (c) converts a raw stripe's data members; a sealed or transformed one is not acted on
        if unit.rows.iter().take(ku).any(|u| {
            !is_raw(u.row.representation.as_ref()) || u.row.logical_length != u.row.stored_length
        }) {
            tracing::debug!("S4.32 S6e: a data member is not a raw record; not converted here");
            return None;
        }
        let live_members = st
            .members
            .iter()
            .filter(|p| p.iter().any(|h| h.live))
            .count();
        // SEAM-16 INV-EXT-39: fewer than k members live: nothing is decodable, so nothing is acted on
        if live_members < ku {
            tracing::warn!(
                ec.live = live_members,
                ec.k = st.k,
                "S4.32 S6e: fewer than k members of the stripe are live; not converted"
            );
            return None;
        }
        let started = st.members.iter().take(ku).any(|p| p.len() > 1);
        if !started && !self.exposed(unit, view)? {
            return None;
        }
        let stripe_pools: BTreeSet<DriveId> = st.members.iter().flatten().map(|h| h.pool).collect();
        let mut short = false;
        for (i, placements) in st.members.iter().take(ku).enumerate() {
            if live_servers(placements).len() >= 2 {
                continue;
            }
            short = true;
            // a row names at most 8 placements (the 0x22 record rule R11)
            if placements.len() >= MAX_PLACEMENTS {
                tracing::warn!(
                    ec.member = i,
                    "S4.32 S6e: a data member's row already names 8 placements; no copy is added"
                );
                continue;
            }
            let rotation = unit.rows.get(i).map_or(0, |u| row_rotation(&u.row));
            let local = self.io.local_drives().is_some();
            match copy_to(placements, &stripe_pools, (self.me, local), view, rotation) {
                Some(target) => return Some(Next::Copy { member: i, target }),
                None => tracing::warn!(
                    ec.member = i,
                    ec.live_servers = live_servers(placements).len(),
                    "S4.32 S6e: no target for a data member's next copy (no eligible peer node, nor a free pool of \
                     this node, on a server without a live copy); the parity is not retired"
                ),
            }
        }
        (!short).then_some(Next::Retire)
    }

    /// Whether a stripe not yet started is exposed (module doc, item 1): a member not live, tolerance 0 over its live
    /// members, and no rebuild target for any lost member. `None` when that cannot be counted (a live member's server
    /// unknown, or not one whole stripe of single placements).
    fn exposed(&self, unit: &Unit, view: &ReprotectView<'_>) -> Option<bool> {
        let (_, _, cap, members) = stripe_members(self.policy, unit, view)?;
        if members.iter().all(|x| x.live) {
            return Some(false);
        }
        // SEAM-11 INV-TOP-04: every live member's server is known, or its tolerance cannot be counted
        let servers: Vec<ServerId> = members
            .iter()
            .filter(|x| x.live)
            .map(|x| x.server)
            .collect::<Option<_>>()?;
        let (policy, target) = (
            ProtectionPolicy::catalogue(self.policy)?,
            ProtectionPolicy::catalogue(self.target)?,
        );
        if ec_coverage(&target, &policy, &servers)?.tolerated_servers > 0 {
            return Some(false);
        }
        // the rebuild's stripe while it has a target for any lost member (it restores the EC layout)
        for (j, _) in members.iter().enumerate().filter(|(_, x)| !x.live) {
            let rotation = row_rotation(&unit.rows.get(j)?.row);
            if rebuild_target(&members, j, cap, self.me, view, rotation).is_some() {
                tracing::debug!(
                    ec.member = j,
                    "S4.32 S6e: the rebuild has a target for a lost member; not converted"
                );
                return Some(false);
            }
        }
        Some(true)
    }

    /// `unit` with row `i` naming only its placement `p` (the one a read takes: `RebuildIo::read` reads its row's one
    /// placement).
    fn at_placement(unit: &Unit, i: usize, p: usize) -> Option<Unit> {
        let mut one = unit.clone();
        let row = &mut one.rows.get_mut(i)?.row;
        let chosen = row.placements.get(p)?.clone();
        row.placements = vec![chosen];
        Some(one)
    }

    /// The index of a live placement of `placements` to read, this node's first (no fetch).
    fn live_placement(&self, placements: &[Held]) -> Option<usize> {
        placements
            .iter()
            .position(|h| h.live && h.node == self.me)
            .or_else(|| placements.iter().position(|h| h.live))
    }

    /// Member `i`'s stored bytes and header TLVs, and whether they were decoded: read from a live placement, else
    /// decoded from `k` live members (module doc, item 2), all checked against the rows.
    async fn bytes(
        &self,
        unit: &Unit,
        st: &Stripe,
        i: usize,
        view: &ReprotectView<'_>,
    ) -> Result<(Vec<u8>, Vec<Tlv>, bool), NvStxError> {
        let placements = st.members.get(i).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        if let Some(p) = self.live_placement(placements) {
            let one = Self::at_placement(unit, i, p).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            let piece = read_checked(&*self.io, &one, i, view.deadline).await?;
            return Ok((piece.payload, header_tlvs(&piece.tlvs), false));
        }
        let (k, m) = (st.k, st.m);
        let ku = usize::from(k);
        let row = &unit
            .rows
            .get(i)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?
            .row;
        // the fragment length: every parity row's stored length, never below a data row's (SEAM-04 §3.12)
        let fragment_length = unit
            .rows
            .get(ku)
            .map(|r| r.row.stored_length)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        if unit.rows.iter().enumerate().any(|(j, r)| {
            (j >= ku && r.row.stored_length != fragment_length)
                || r.row.stored_length > fragment_length
        }) {
            return Err(refuse(io::IO_INTEGRITY_FAILURE));
        }
        let fragment_length =
            usize::try_from(fragment_length).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let span = usize::try_from(row.stored_length).map_err(|_| refuse(err::ERR_INTERNAL))?;
        // the k reads and the decode come BEFORE the stage opens (its pin renews only per accepted window)
        let mut have = Vec::with_capacity(ku);
        let mut tlvs: Option<Vec<Tlv>> = None;
        for (j, held) in st.members.iter().enumerate() {
            if have.len() == ku {
                break;
            }
            let Some(p) = self.live_placement(held) else {
                continue;
            };
            let one = Self::at_placement(unit, j, p).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            let piece = read_checked(&*self.io, &one, j, view.deadline).await?;
            // one PUT framed every raw member with the same header TLVs (`put_ec`: PROFILE_CONTEXT)
            let own = header_tlvs(&piece.tlvs);
            match &tlvs {
                Some(t) if *t != own => {
                    tracing::warn!(
                        ec.member = j,
                        "S4.32 S6e: the stripe's members disagree on their header; nothing is staged"
                    );
                    return Err(refuse(io::IO_INTEGRITY_FAILURE));
                }
                Some(_) => {}
                None => tlvs = Some(own),
            }
            have.push((j, piece.payload));
        }
        let tlvs = tlvs.ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let payload = regenerate(&*self.coder, (k, m), &have, i, fragment_length, span)?;
        drop(have);
        // SEAM-16 INV-EXT-39: the decoded bytes are the member's, by the CRC32C its PUT recorded, or nothing is staged
        if row.payload_crc32c != 0 && crc32c(&payload) != row.payload_crc32c {
            tracing::error!(
                ec.member = i,
                "S4.32 S6e: the decoded member does not match its recorded CRC32C; nothing is staged"
            );
            return Err(refuse(io::IO_INTEGRITY_FAILURE));
        }
        Ok((payload, tlvs, true))
    }

    async fn stage_now(
        &self,
        unit: &Unit,
        view: &ReprotectView<'_>,
    ) -> Result<ConvertStaged, NvStxError> {
        let (member, target) = match self.next(unit, view) {
            None => return Err(refuse(io::IO_ADMISSION_REJECTED)),
            // Action B stages nothing: the retire is decided in the transaction (`recheck`, `writes`)
            Some(Next::Retire) => return Ok(ConvertStaged::Retire),
            Some(Next::Copy { member, target }) => (member, target),
        };
        let st = stripe_of(self.policy, unit, view).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let placements = st
            .members
            .get(member)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let index = u32::try_from(placements.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let live_at_pass: Vec<(NodeId, DriveId)> = placements
            .iter()
            .filter(|h| h.live)
            .map(|h| (h.node, h.pool))
            .collect();
        let staging_lease = self
            .io
            .staging_lease(unit)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        if target.node == self.me {
            // S6e (c) part 2: this node's own pool, under the kernel's WRITE scope there; refused before any read
            let scope = self
                .io
                .local_scope(unit, &target.pool)
                .ok_or_else(|| refuse(io::IO_ADMISSION_REJECTED))?;
            let (payload, tlvs, decoded) = self.bytes(unit, &st, member, view).await?;
            tracing::debug!(
                ec.member = member,
                ec.decoded = decoded,
                "S4.32 S6e: writing one more copy of a data member of an exposed stripe on this node's own pool"
            );
            let (receipt, local) = stage_local(
                &*self.io,
                unit,
                LocalOne {
                    kind: StepKind::ConvertToCopies,
                    member,
                    me: self.me,
                    pool: target.pool,
                    scope,
                    payload,
                    tlvs,
                    staging_lease,
                },
                view,
            )
            .await?;
            return Ok(ConvertStaged::Copy(Box::new(CopyStaged {
                member,
                target,
                index,
                receipt,
                decoded,
                live_at_pass,
                selected_at: view.snapshot.clone(),
                hold: CopyHold::Local(local),
            })));
        }
        let allocation = self
            .io
            .allocation(unit, &target.node, &target.pool)
            .ok_or_else(|| refuse(io::IO_ADMISSION_REJECTED))?;
        let (payload, tlvs, decoded) = self.bytes(unit, &st, member, view).await?;
        let plan = PiecePlan::replica(
            self.me,
            PieceSlot {
                node: target.node,
                server: target.server,
                pool: target.pool,
                allocation,
            },
            index,
        )
        .map_err(|e| {
            tracing::warn!(ec.member = member, error = ?e, "S4.32 S6e: the copy's plan is refused; nothing is staged");
            refuse(io::IO_ADMISSION_REJECTED)
        })?;
        tracing::debug!(
            ec.member = member,
            ec.decoded = decoded,
            ec.node = ?target.node,
            "S4.32 S6e: staging one more copy of a data member of an exposed stripe"
        );
        let (receipt, stager) = stage_one(
            &*self.io,
            unit,
            OneStage {
                kind: StepKind::ConvertToCopies,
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
        Ok(ConvertStaged::Copy(Box::new(CopyStaged {
            member,
            target,
            index,
            receipt,
            decoded,
            live_at_pass,
            selected_at: view.snapshot.clone(),
            hold: CopyHold::Peer(Box::new(stager)),
        })))
    }

    /// The commit-time re-check of a copy (module doc, item 2), before its one probe.
    fn recheck_copy(
        &self,
        unit: &Unit,
        c: &CopyStaged,
        fresh: &ReprotectView<'_>,
    ) -> Result<(), NvStxError> {
        let refused = |why: &'static str| {
            tracing::warn!(
                ec.member = c.member,
                ec.node = ?c.target.node,
                why,
                "S4.32 S6e: a data member's copy fails its commit-time re-check; refused"
            );
            refuse(io::IO_ADMISSION_REJECTED)
        };
        let t = c.target.node;
        // SEAM-11 INV-TOP-41: the target is still a live, eligible member, at the epoch it was chosen at, on its server
        // (this node, for a local copy: live and a ready member; it takes no C4 session to itself)
        let still = if c.is_local() {
            t == self.me && local_ok(t, fresh)
        } else {
            fresh.is_live(&t) && fresh.eligible.contains(&t)
        };
        if !still {
            return Err(refused("the target is no longer live and eligible"));
        }
        let (Some(was), Some(now)) = (c.selected_at.node(&t), fresh.snapshot.node(&t)) else {
            return Err(refused("the target is not in the view"));
        };
        if now.placement_epoch != was.placement_epoch {
            return Err(refused("the target's placement epoch moved"));
        }
        if now.server != Some(c.target.server) {
            return Err(refused("the target's server binding changed"));
        }
        if !fresh.pool_active(&t, &c.target.pool) {
            return Err(refused("the target's pool is no longer Active"));
        }
        let Some(st) = stripe_of(self.policy, unit, fresh) else {
            return Err(refused("the rows are no longer one stripe"));
        };
        if st.converted {
            return Err(refused("the stripe's parity is already Retiring"));
        }
        let Some(placements) = st.members.get(c.member) else {
            return Err(refused("member"));
        };
        if placements.len() >= MAX_PLACEMENTS || placements.iter().any(|h| h.node == t) {
            return Err(refused("the row is full or already names the target"));
        }
        // the copy adds a distinct live server, over the FRESH view
        if live_servers(placements).contains(&c.target.server) {
            return Err(refused("the target's server already holds a live copy"));
        }
        // the member's placements live at the pass are still live (the view the copy was chosen in still holds)
        if c.live_at_pass.iter().any(|(n, p)| !fresh.placed_live(n, p)) {
            return Err(refused("a placement live at the pass is no longer live"));
        }
        Ok(())
    }

    /// The ONE CasWrite of a copy: its row with the copy's placement ADDED (module doc, item 2).
    fn copy_writes(&self, unit: &Unit, c: &CopyStaged) -> Result<Vec<CasWrite>, NvStxError> {
        let bad = |why: &'static str| {
            tracing::error!(
                ec.member = c.member,
                why,
                "S4.32 S6e: the staged copy does not fit its unit; nothing is written"
            );
            refuse(err::ERR_INTERNAL)
        };
        let u = unit.rows.get(c.member).ok_or_else(|| bad("member"))?;
        let r = &c.receipt;
        let crc_ok = u.row.payload_crc32c == 0 || r.payload_crc32c == u.row.payload_crc32c;
        if r.record_id.as_bytes().as_slice() != u.row.record_id.as_slice()
            || r.security_domain.as_bytes().as_slice() != u.row.security_domain.as_slice()
            || r.node != c.target.node
            || r.locator.pool_id != c.target.pool
            || r.logical_length != u.row.logical_length
            || r.stored_length != u.row.stored_length
            || !crc_ok
        {
            return Err(bad("a receipt for another record, node or pool"));
        }
        let first = u.row.placements.first().ok_or_else(|| bad("placements"))?;
        if u.row.placements.len() >= MAX_PLACEMENTS
            || u.row
                .placements
                .iter()
                .any(|p| p.node_id.as_slice() == r.node.as_bytes())
        {
            return Err(bad("the row is full or already names the copy's node"));
        }
        let locator = encode_locator(&r.locator).map_err(|_| bad("locator"))?;
        // SEAM-05 INV-IO-35: the copy joins the row's placement generation; its own allocation generation
        let placement = Placement {
            node_id: r.node.as_bytes().to_vec(),
            pool_id: r.locator.pool_id.to_vec(),
            locator: locator.to_vec(),
            placement_generation: first.placement_generation,
            allocation_generation: r.allocation_generation,
            flush_profile: u32::from(r.flush_profile.code()),
            qualification: u32::from(r.qualification.code()),
            writer_epoch: r.writer_epoch,
        };
        let mut next = u.row.clone();
        // SEAM-05 INV-IO-35: a placement is only ever added here, never removed or replaced
        next.placements.push(placement);
        Ok(vec![CasWrite {
            key: u.key.clone(),
            next,
            expected: u.revision,
        }])
    }

    /// The writes of the retire (module doc, item 3), the precondition re-checked on `unit` against `view`.
    fn retire_writes(
        &self,
        unit: &Unit,
        view: &ReprotectView<'_>,
    ) -> Result<Vec<CasWrite>, NvStxError> {
        // SEAM-05 INV-IO-35: re-checked here too, so no write list retires parity while a data member is short
        let coverage = retire_ready(self.policy, unit, view)?;
        let ku = match ProtectionPolicy::catalogue(self.policy).map(|p| p.scheme) {
            Some(ProtectionScheme::Ec { k, .. }) => usize::from(k),
            _ => return Err(refuse(err::ERR_INTERNAL)),
        };
        let width = u32::try_from(unit.rows.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let now_ms = (self.clock)();
        let field16 = stripe_coverage_writable(view.protocol_floor);
        let mut out = Vec::with_capacity(unit.rows.len());
        for (i, u) in unit.rows.iter().enumerate() {
            let next = if i >= ku {
                // the reclaim's own Live -> Retiring transition; the sweep takes the record after the delay
                retiring_row(u.row.clone(), now_ms)
            } else {
                let mut next = u.row.clone();
                if field16 {
                    // SEAM-03 INV-MD-38: field 16 counted from the data as written, at a floor that lets a stripe row
                    // carry it
                    next.coverage = Some(coverage.clone());
                    if let Some(s) = next.stripe.as_mut() {
                        s.member_count = width;
                    }
                }
                next
            };
            // SEAM-05 INV-IO-35: (S6e (c) M1) EVERY row is written at its read revision, each data row the retire relies
            // on included (unchanged below the stripe floor): a writer that changed one since the read fails the CAS
            out.push(CasWrite {
                key: u.key.clone(),
                next,
                expected: u.revision,
            });
        }
        tracing::info!(
            ec.distinct = coverage.distinct_servers,
            ec.tolerated = coverage.tolerated_servers,
            ec.field16 = field16,
            "S4.32 S6e: every data member is on two live servers; the stripe's parity is retired"
        );
        Ok(out)
    }
}

impl ReprotectStep for ConvertToCopies {
    type Staged = ConvertStaged;

    fn kind(&self) -> StepKind {
        StepKind::ConvertToCopies
    }

    fn applies(&self, unit: &Unit, view: &ReprotectView<'_>) -> bool {
        self.next(unit, view).is_some()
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
        staged: &ConvertStaged,
        fresh: &ReprotectView<'_>,
    ) -> Result<(), NvStxError> {
        match staged {
            // SEAM-05 INV-IO-35: the retire precondition, on the rows as re-read, against the FRESH view; no probe
            ConvertStaged::Retire => retire_ready(self.policy, unit, fresh).map(|_| ()),
            ConvertStaged::Copy(c) => {
                self.recheck_copy(unit, c, fresh)?;
                match &c.hold {
                    // SEAM-05 INV-IO-01: then the one stage-pin probe; nothing is committed unless the copy is Durable
                    CopyHold::Peer(stager) => {
                        confirm_stage(c.member, c.target.node, stager, fresh.deadline)
                    }
                    // SEAM-05 INV-IO-01: a local copy: its reclaim pin still holds, instead of a probe
                    CopyHold::Local(l) => l.confirm(c.member, fresh.deadline),
                }
            }
        }
    }

    fn writes(
        &self,
        unit: &Unit,
        staged: &ConvertStaged,
        view: &ReprotectView<'_>,
    ) -> Result<Vec<CasWrite>, NvStxError> {
        match staged {
            ConvertStaged::Retire => self.retire_writes(unit, view),
            ConvertStaged::Copy(c) => self.copy_writes(unit, c),
        }
    }

    fn abandon(&self, staged: ConvertStaged) {
        if let ConvertStaged::Copy(c) = staged {
            let CopyStaged { member, hold, .. } = *c;
            match hold {
                CopyHold::Peer(stager) => stager.abandon_all(PROBE_CALL_MS),
                // the pin goes: the copy, named by no row, is left to this node's sweep (as an abandoned peer stage's)
                CopyHold::Local(l) => {
                    tracing::info!(
                        ec.member = member,
                        "S4.32 S6e: a local copy abandoned; its reclaim pin is released"
                    );
                    drop(l);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
