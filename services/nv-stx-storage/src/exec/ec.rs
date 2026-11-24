//! S4.12 slice 1: one PUT's EC plan over the node's pools (`ec_layout`, [`crate::ec`]), and the record sizing that cuts a
//! body of `n` stripes into exactly `n × k` records (S4.12b A1, `ec_limits`' even cut; A2: over one page too, published
//! in chunks).
//!
//! Rob q125 (14 November 2026): under an EC layout no body is acknowledged as one copy. A body the layout does not code
//! (more records than its publication holds, a multipart part of at most the inline size, a sealed
//! session of a namespace below StorageFormatVersion 2 or over one page (S4.12b C1), one that cuts into fewer than `k`
//! records, an inline-sized body PD does not keep `m + 1` replicas of, or a node where fewer than `m + 2` pools take the
//! namespace's writes) is written as `m + 1` full copies on `m + 1` distinct pools ([`EcWiring::copies`]); with fewer
//! than `m + 1` such pools it is refused `IO_ADMISSION_REJECTED` (S3 `503 SlowDown`) before any byte, never written
//! with fewer copies. An empty body writes no record, and an inline body PD keeps `m + 1` replicas of stays inline.
//! S4.12 B1, S4.12b B2: an UploadPart is coded as a whole PUT is, in one stripe or several, over one page too (its
//! leaf pages carry the stripes' rows). A sealed part does not arise: multipart into an encrypted bucket is refused
//! (`PutExec::accept_with`, WP-M0-20 4c slice 2b).
//!
//! S4.12 D1 (operator q127, XO 15 November 2026): with `n` write pools, `m + 2 <= n < k + m`, the stripe narrows to
//! `k' = n - m` data members and keeps all `m` parity ([`stripe_width`]): 3+2 on five pools, 2+2 on four. Every rule
//! that sizes the stripe takes `k'` (the plan's `k`): one stripe is `k'` records, a whole-object body of several stripes
//! (S4.12b A1, A2) or part (B2) is cut evenly into `n × k'` records, every stripe of it `k'` wide with its own
//! descriptor. Each SEAM-04 §3.12 descriptor carries `k'`, and the GET,
//! publication and reclaim read `k` from it. The runtime state that yields fewer write pools than `k + m` is a pool whose
//! placement gate refuses the namespace (`serve::write_scopes` leaves it out: past high-water, not placed, no allocation
//! of the namespace); start opens every configured pool or none (`crate::pools`, fail closed).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::StoreScope;
use nv_stx_metadata::records::record_directory::{
    CoverageLevel, ProtectionCoverage, coverage_writable, stripe_coverage_writable,
};
use nv_stx_object_io::pipeline::drive_io::{DriveId, DynDriveIo};
use nv_stx_object_io::pipeline::ec::{
    CopyPlan, EcMember, EcPlain, EcPlan, EcRows, ParityCoder, PeerPieces, ec_limits,
};
use nv_stx_object_io::pipeline::engine::EngineLimits;
use nv_stx_topology::layout::{
    BodyClass, Coverage, DefaultLayout, Layout, PutView, Refusal, Selected, select_layout,
};
use nv_stx_topology::placement::{
    NodeLifecycle, OpaquePoolRef, PoolState, ProtectionPolicyId, SlotTarget, TopologySnapshot,
};
use nv_stx_topology::protection::{
    DataVerdict, DomainLevel, Infeasibility, ProtectionPolicy, ProtectionScheme, check,
};
use nv_stx_types::id::{AllocationId, NodeId};

use super::peer_client::ec::{PiecePlan, PieceSlot};
use super::{Admitted, AdmittedTarget};

/// The stripe width `k'` a PUT is coded with when `n` pools take the namespace's writes under the layout `k + m`
/// (S4.12 D1, operator q127, XO 15 November 2026): `k` with at least `k + m` pools; a narrower `k' = n - m` that keeps
/// all `m` parity with `m + 2 ..= k + m - 1` pools (5 pools at 4+2: 3+2; 4 pools: 2+2), so the stripe still survives
/// the loss of any `m` of its pools; `None` below that (`k' = 1` is the `m + 1` copies path, Rob q125/#2413, and fewer
/// than `m + 1` pools refuse the PUT). Parity is never reduced below `m`. A layout's own `k` is kept as configured
/// whenever `k + m` pools take the writes, even `k = 1`.
pub(crate) fn stripe_width(k: u8, m: u8, n: usize) -> Option<u8> {
    let narrow = n.checked_sub(usize::from(m))?;
    if narrow >= usize::from(k) {
        return Some(k);
    }
    // a narrowed k' = 1 would be one data record and m parity: the m + 1 copies path codes nothing and takes the same
    // pools
    (narrow >= 2).then(|| u8::try_from(narrow).ok()).flatten()
}

/// The EC plan of one PUT: `k' + m` members ([`stripe_width`]), member `i` on the write scopes' pool `(h + i) mod N`,
/// the same node-wide rotation as the PUT's home pool, so every member is on its own pool; `None` (not coded: written
/// as `m + 1` copies, [`wiring`]) when [`stripe_width`] gives none (fewer write pools than `m + 2`, at 4+2 three or
/// fewer) or with no placement generation.
pub(crate) fn plan<'a>(
    setup: &crate::ec::EcSetup,
    drives: &'a dyn DynDriveIo,
    scopes: &[(DriveId, StoreScope)],
    h: usize,
    placement_generation: u64,
) -> Option<EcPlan<'a>> {
    let (layout_k, m) = (setup.layout.k, setup.layout.m);
    let n = scopes.len();
    let k = match stripe_width(layout_k, m, n) {
        Some(k) if placement_generation != 0 => k,
        _ => {
            tracing::debug!(
                pools = n,
                need = usize::from(layout_k.min(2)).saturating_add(usize::from(m)),
                placement_generation,
                "io.put: not erasure-coded under the EC layout (too few pools take this namespace's writes for a \
                 stripe with all m parity, or no placement generation)"
            );
            return None;
        }
    };
    if k < layout_k {
        // S4.12 D1: a pool's placement gate refuses the namespace (past high-water, not placed, no allocation), so
        // write_scopes left it out; the stripe narrows and keeps all m parity
        tracing::debug!(
            pools = n,
            layout.k = layout_k,
            layout.m = m,
            ec.k = k,
            "io.put: erasure-coded as a narrower stripe k' = n - m (fewer pools take this namespace's writes than \
             k + m)"
        );
    }
    let need = usize::from(k).saturating_add(usize::from(m));
    let members = (0..need)
        .map(|i| {
            let (pool, scope) = scopes.get(h.checked_add(i)? % n)?.clone();
            Some(EcMember::Local { pool, scope })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(EcPlan {
        k,
        m,
        coder: Arc::clone(&setup.coder),
        drives,
        members,
        // every member is this node's (S4.12): no peer coordinator
        peers: None,
        // SEAM-08 INV-RPC-24: the stripe descriptor records the worker's one current topology generation, the one the
        // stripe is written under, not the pinned placement generation
        topology_generation: crate::exec::topology_generation().get(),
    })
}

/// S4.32 S4e: the cross-server members of one PUT's stripe, or `None` for main's path.
///
/// THE bound ≥ 3-server rule: only an EC layout across servers counts ([`Layout::Ec`], case E3 or E6), and
/// `nv_stx_topology::layout::select_layout` returns one only for a cluster whose members have server bindings (never
/// case U), with at least 3 eligible bound servers (E3: Σ min(2, p_s) ≥ 6; E6: 6), a coded body, the EC gate open and
/// an EC value of `protection.default_layout`. There the stripe's members are placed by the cluster layout, so this
/// node's own pool count does not bound the stripe (it replaces `crate::ec::parse_layout`'s per-node pool-root rule,
/// which applies only to the node-local `ec_layout`). Every other selection (a 1-member `local-dev` cluster, case U,
/// C3, D2, a closed gate, `replica3`) answers `None` and the caller keeps today's node-local path unchanged.
///
/// The members are `selected`'s pieces in index order, each with its node's allocation of the namespace on that pool
/// (`allocation_of`, the catalog's); the spares are every other `Active` pool of an eligible, ready, bound member
/// that is not this node, in (server, pool) order.
pub(crate) fn cluster_pieces(
    selected: &Selected,
    snapshot: &TopologySnapshot,
    eligible: &[NodeId],
    me: NodeId,
    allocation_of: &dyn Fn(&NodeId, &DriveId) -> Option<AllocationId>,
) -> Option<PiecePlan> {
    // SEAM-11 INV-TOP-11: only select_layout's cross-server EC layout leaves main's path (S4.32 S4e)
    let Layout::Ec(ec) = &selected.layout else {
        return None;
    };
    let policy = ProtectionPolicy::catalogue(ec.policy.id)?;
    let ProtectionScheme::Ec { k, m } = policy.scheme else {
        return None;
    };
    let mut pieces = ec.pieces.clone();
    pieces.sort_by_key(|p| p.index);
    let members = pieces
        .iter()
        .map(|p| {
            Some(PieceSlot {
                node: p.node,
                server: p.server,
                pool: *p.pool.as_bytes(),
                allocation: allocation_of(&p.node, p.pool.as_bytes())?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let mut spares = Vec::new();
    for n in &snapshot.nodes {
        // SEAM-11 INV-TOP-04: a spare is an eligible ready member with a server binding, never this node
        let Some(server) = n.server else { continue };
        if n.node == me
            || n.lifecycle != NodeLifecycle::Member
            || !n.instance_ready
            || !eligible.contains(&n.node)
        {
            continue;
        }
        for p in snapshot
            .pools
            .iter()
            .filter(|p| p.node == n.node && p.state == PoolState::Active)
        {
            if let Some(allocation) = allocation_of(&n.node, p.pool.as_bytes()) {
                spares.push(PieceSlot {
                    node: n.node,
                    server,
                    pool: *p.pool.as_bytes(),
                    allocation,
                });
            }
        }
    }
    spares.sort_by_key(|s| (s.server, s.pool));
    PiecePlan::new(me, (k, m, policy.max_slots_per_domain), members, spares).ok()
}

/// S4.32 S4e: the EC plan of a cross-server stripe ([`cluster_pieces`]): its members, this node's on their WRITE scopes
/// in `scopes`, the others staged through `peers` (the C4 stager over a clone of `pieces`), written under
/// `topology_generation`. `None` when a local member has no scope.
pub(crate) fn cluster_plan<'a>(
    pieces: &PiecePlan,
    coder: &Arc<dyn ParityCoder>,
    drives: &'a dyn DynDriveIo,
    scopes: &[(DriveId, StoreScope)],
    peers: &'a dyn PeerPieces,
    topology_generation: u64,
) -> Option<EcPlan<'a>> {
    let (k, m) = pieces.shape();
    Some(EcPlan {
        k,
        m,
        coder: Arc::clone(coder),
        drives,
        members: pieces.ec_members(scopes)?,
        peers: Some(peers),
        topology_generation,
    })
}

/// S4.32 S5e (DESIGN §3.2 M3): the closed EC gate's report, one ERROR per EC value of `protection.default_layout` (and
/// a count of the PUTs it ran as `replica3`). [`GATE_REPORT`] is the process's; a test brings its own.
#[derive(Default)]
pub(crate) struct GateReport {
    ec4p2: AtomicBool,
    ec4p2_from6: AtomicBool,
    forced: AtomicU64,
}

impl GateReport {
    /// A report with nothing logged yet.
    pub(crate) const fn new() -> Self {
        Self {
            ec4p2: AtomicBool::new(false),
            ec4p2_from6: AtomicBool::new(false),
            forced: AtomicU64::new(0),
        }
    }

    /// How many PUTs the closed gate ran as `replica3`.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "S4.32 S5e: read by the report surfaces (`cross_server::gate_forced_count`) once a start reports it"
        )
    )]
    pub(crate) fn forced(&self) -> u64 {
        self.forced.load(Ordering::Relaxed)
    }

    fn note(&self, value: DefaultLayout) {
        self.forced.fetch_add(1, Ordering::Relaxed);
        let latch = match value {
            DefaultLayout::Ec4p2 => &self.ec4p2,
            DefaultLayout::Ec4p2From6 => &self.ec4p2_from6,
            // only an EC value is ever forced to copies
            _ => return,
        };
        if !latch.swap(true, Ordering::AcqRel) {
            tracing::error!(
                key = "protection.default_layout",
                value = value.as_str(),
                "S4.32: the EC gate is closed (protection.ec_gate_open false until S7g); PUTs under this EC value run \
                 as replica3 and are counted"
            );
        }
    }
}

/// The process's [`GateReport`].
pub(crate) static GATE_REPORT: GateReport = GateReport::new();

/// S4.32 S5e: one PUT's cluster layout (`select_layout`, the single switch point: `default_layout` and `gate_open` are
/// read there only), with the closed gate's report: an EC value the closed gate runs as `replica3` logs `report`'s one
/// ERROR for that value and is counted. Pure but for that report.
///
/// # Errors
/// The evaluator's [`Refusal`] (R1: the caller answers a retryable 503 with Retry-After, never places weaker).
pub(crate) fn select_cluster_layout(
    report: &GateReport,
    default_layout: DefaultLayout,
    gate_open: bool,
    target: ProtectionPolicyId,
    body: BodyClass,
    view: &PutView<'_>,
) -> Result<Selected, Refusal> {
    let selected = select_layout(default_layout, gate_open, target, body, view)?;
    if selected.gate_forced_copies {
        report.note(default_layout);
    }
    Ok(selected)
}

/// What one PUT's cluster layout asks of the write path (S4.32 S5e).
#[derive(Debug)]
pub(crate) enum ClusterWrite {
    /// Not an EC layout (C3, D2, U, `local-dev`, a closed gate, `replica3`): the copies or main's path, unchanged.
    NotEc,
    /// An EC layout across servers (E3 or E6): the stripe's members and spares.
    Pieces(PiecePlan),
    /// An EC layout that cannot be written: refused before any byte (503), never written as fewer copies.
    Refused(&'static str),
}

/// S4.32 S5e, must-fix 2 (nv-stx7 MED-3): the PUT's write keyed on the CLUSTER LAYOUT `selected` (case E3 or E6 only),
/// never on whether a parity coder is loaded: a `replica3` cluster whose node holds a coder (S4e-3 loads one for any
/// node with `[ec_provider]`) writes copies, and an EC layout with no coder is refused, never written as copies.
pub(crate) fn cluster_write(
    selected: &Selected,
    coder: Option<&Arc<dyn ParityCoder>>,
    snapshot: &TopologySnapshot,
    eligible: &[NodeId],
    me: NodeId,
    allocation_of: &dyn Fn(&NodeId, &DriveId) -> Option<AllocationId>,
) -> ClusterWrite {
    // SEAM-11 INV-TOP-11: the layout decides; a coder is a tool of the EC layout, never its trigger
    if !matches!(selected.layout, Layout::Ec(_)) {
        return ClusterWrite::NotEc;
    }
    if coder.is_none() {
        return ClusterWrite::Refused("an EC layout with no parity coder loaded");
    }
    match cluster_pieces(selected, snapshot, eligible, me, allocation_of) {
        Some(p) => ClusterWrite::Pieces(p),
        None => ClusterWrite::Refused("the EC layout's members are not a stripe within its caps"),
    }
}

/// S4.32 S5e (DESIGN §3.5 rule 2): the W6 re-check of an erasure-coded stripe's durable members against its layout's
/// policy `policy`: every member on a ready member node, on distinct pools, at most `max_slots_per_domain` per server,
/// losing no more than the policy tolerates (`nv_stx_topology::protection::check`). A refusal is a retryable 503 and
/// nothing is acknowledged.
///
/// (S4.32 S5e part 2, #4028 review M3) Two snapshots, never one: each member's placement epoch is the one its node had
/// in `selected_at`, the W1 snapshot the layout was chosen from (`W1View::snapshot`), and the check runs over `fresh`,
/// the view read AGAIN at W6 (`W1Source::view()` at commit, as `Copier::w6` reads it). A node whose epoch moved between
/// the two is refused (`StaleNodeEpoch`); a member whose node is in neither, or no fresh view at all (`None`: nothing to
/// re-check against), is refused outright.
///
/// # Errors
/// The check's reasons, in step order (empty for an unknown policy or no fresh view).
pub(crate) fn recheck_pieces(
    policy: ProtectionPolicyId,
    members: &[(NodeId, DriveId)],
    selected_at: &TopologySnapshot,
    fresh: Option<&TopologySnapshot>,
) -> Result<(), Vec<Infeasibility>> {
    let Some(policy) = ProtectionPolicy::catalogue(policy) else {
        return Err(Vec::new());
    };
    // SEAM-05 INV-IO-17: no fresh view, nothing acked on the selection's word alone
    let Some(fresh) = fresh else {
        return Err(Vec::new());
    };
    let mut slots = Vec::with_capacity(members.len());
    for (i, (node, pool)) in members.iter().enumerate() {
        let index = u8::try_from(i).unwrap_or(u8::MAX);
        // SEAM-11 INV-TOP-41: the member's node at the epoch the layout was SELECTED under (W1), checked against the
        // fresh W6 view below; a node the selection never saw is refused outright
        let Some(n) = selected_at.node(node) else {
            return Err(vec![Infeasibility::UnknownNode { index }]);
        };
        slots.push(SlotTarget {
            index,
            node: *node,
            pool: OpaquePoolRef::new(*pool),
            node_epoch: n.placement_epoch,
        });
    }
    // SEAM-11 INV-TOP-08: one server's loss removes at most the policy's per-server cap; INV-TOP-41: over the FRESH view
    // (a member gone, fenced, or at another placement epoch since the selection is refused)
    match check(&policy, &slots, fresh).data {
        DataVerdict::Pass => Ok(()),
        DataVerdict::Fail(why) => Err(why),
    }
}

/// S4.32 S5e part 3: the data width `k` of `selected`'s EC layout (its catalogue policy's scheme); `None` for any other
/// layout. `route_put` sizes an EC body's records by it (`ec_limits(len, k)`) and refuses a W1 resolution whose `k`
/// differs from the pre-selection's.
pub(crate) fn layout_k(selected: &Selected) -> Option<u8> {
    let Layout::Ec(ec) = &selected.layout else {
        return None;
    };
    match ProtectionPolicy::catalogue(ec.policy.id)?.scheme {
        ProtectionScheme::Ec { k, .. } => Some(k),
        _ => None,
    }
}

/// S4.32 S5e part 3: what one erasure-coded PUT's W1 pin fixed for its W6 re-check: the layout's policy, the PUT's
/// target policy, and the W1 snapshot the layout was SELECTED from (`W1View::snapshot`; [`recheck_pieces`] takes each
/// member's placement epoch from it). (The XO's M3 ruling) It keeps no coverage: field 16 is counted at W6 from the
/// members as written ([`written_coverage`]), never carried from the selection.
#[derive(Clone, Debug)]
pub(crate) struct EcW1 {
    policy: ProtectionPolicyId,
    target: ProtectionPolicyId,
    selected_at: TopologySnapshot,
}

impl EcW1 {
    /// The W1 facts of `selected` (an EC layout) chosen from `selected_at` for a PUT under target `target`; `None` for
    /// any other layout.
    pub(crate) fn of(
        selected: &Selected,
        selected_at: &TopologySnapshot,
        target: ProtectionPolicyId,
    ) -> Option<Self> {
        let Layout::Ec(ec) = &selected.layout else {
            return None;
        };
        Some(Self {
            policy: ec.policy.id,
            target,
            selected_at: selected_at.clone(),
        })
    }
}

/// S4.32 S5e part 3 (the XO's M3 ruling, 24 November 2026: a stored row that overstates server spread can hide a
/// below-policy stripe): the coverage of a PUT's stripes as WRITTEN, each stripe's members (`(node, pool)`, as its
/// receipts name them, a re-placed member at its new node) mapped to their servers in `fresh`, the view the W6
/// re-check passed, and counted under `w1`'s target by `nv_stx_topology::layout::ec_coverage`. One field 16 serves
/// every row of the PUT, so it is the worst stripe's: fewest distinct and tolerated servers, below policy if any
/// stripe is. `None` (no field 16) for no stripes, an unknown policy, or a member with no server in `fresh`.
/// (S4.32 S6e (a)) `w1` is the layout's policy and the target, `(policy, target)`: a re-protect step counts its one
/// stripe the same way ([`reprotect_coverage`]).
fn written_coverage(
    (policy, target): (ProtectionPolicyId, ProtectionPolicyId),
    stripes: &[Vec<(NodeId, DriveId)>],
    fresh: &TopologySnapshot,
) -> Option<Coverage> {
    let target = ProtectionPolicy::catalogue(target)?;
    let policy = ProtectionPolicy::catalogue(policy)?;
    let mut worst: Option<Coverage> = None;
    for members in stripes {
        // SEAM-11 INV-TOP-04: a member whose server the view does not name is never counted as a distinct one
        let servers = members
            .iter()
            .map(|(node, _)| fresh.node(node).and_then(|n| n.server))
            .collect::<Option<Vec<_>>>()?;
        let c = nv_stx_topology::layout::ec_coverage(&target, &policy, &servers)?;
        worst = Some(match worst {
            None => c,
            Some(w) => Coverage {
                below_policy: w.below_policy || c.below_policy,
                distinct_servers: w.distinct_servers.min(c.distinct_servers),
                max_per_server: w.max_per_server.max(c.max_per_server),
                tolerated_servers: w.tolerated_servers.min(c.tolerated_servers),
                level: w.level,
            },
        });
    }
    worst
}

/// S4.32 S5e part 3 (nv-stx7 condition (i)): field 16 of an erasure-coded PUT's rows, built ONLY here, by
/// [`w6_pieces`] after the W6 re-check of the stripe's durably staged pieces. Opaque: its one field is private, so no
/// other module can make one; `exec::put` hands it to the publication ([`Self::into_row`]) without naming the row type.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct StripeCoverage(ProtectionCoverage);

impl StripeCoverage {
    /// The row's field 16 (`PublishRequest::coverage`, passed through unchanged).
    pub(crate) fn into_row(self) -> ProtectionCoverage {
        self.0
    }
}

/// S4.32 S5e part 3 (the SEAM-03 owner's ruling and nv-stx7's conditions, 24 November 2026): the field 16 every row of
/// a stripe of `members` (`k + m`) members carries, from the layout's `coverage`, only where the record floor `floor`
/// lets a writer set it on a STRIPE row (`stripe_coverage_writable`, protocol >= 5; a copy row would need
/// `coverage_writable`, >= 4); below it no field 16 at all, the row byte-identical to before. `None` too for a level
/// the row cannot name, or a coverage the stripe's own bound (`distinct_servers <= k + m`, the row's `member_count`)
/// refuses.
fn stripe_coverage(coverage: &Coverage, members: usize, floor: u32) -> Option<StripeCoverage> {
    // SEAM-03 INV-MD-38: field 16 only where every member that may hold an ack decodes it, under the stripe bound
    if !coverage_writable(floor) || !stripe_coverage_writable(floor) {
        return None;
    }
    let level = match coverage.level {
        DomainLevel::Pool => CoverageLevel::Pool,
        DomainLevel::Node => CoverageLevel::Node,
        DomainLevel::Server => CoverageLevel::Server,
        DomainLevel::Rack => CoverageLevel::Rack,
        DomainLevel::Site => CoverageLevel::Site,
        _ => return None,
    };
    if usize::from(coverage.distinct_servers) > members {
        return None;
    }
    Some(StripeCoverage(ProtectionCoverage {
        below_policy: coverage.below_policy,
        distinct_servers: u32::from(coverage.distinct_servers),
        tolerated_servers: u32::from(coverage.tolerated_servers),
        level: level as i32,
    }))
}

/// S4.32 S6e (a) (the XO's M3 ruling, nv-stx7: never carry W1's): field 16 of every row of ONE stripe a re-protect
/// step rewrites, counted from `members` (`(node, pool)`) AS THEY WILL BE WRITTEN, each mapped to its server in
/// `fresh` (the view of the step's transaction) and counted under the layout's `policy` and the namespace's `target`
/// exactly as a PUT's ([`written_coverage`]), then bounded by the stripe's `width` (`k + m`) and written only at a
/// record floor `floor` that lets a stripe row carry it ([`stripe_coverage`]). `None` below that floor, and for an
/// unknown policy or a member whose server `fresh` does not name (the caller then refuses at or above the floor).
pub(crate) fn reprotect_coverage(
    (policy, target): (ProtectionPolicyId, ProtectionPolicyId),
    members: &[(NodeId, DriveId)],
    width: usize,
    fresh: &TopologySnapshot,
    floor: u32,
) -> Option<StripeCoverage> {
    // SEAM-03 INV-MD-38: counted from the members as written, never carried from an earlier selection or row
    let coverage = written_coverage((policy, target), &[members.to_vec()], fresh)?;
    stripe_coverage(&coverage, width, floor)
}

/// S4.32 S5e part 3: an erasure-coded PUT's W6 step (`exec::put` runs it after the last piece is durable and before the
/// publication opens): given the PUT's data receipts and its stripes, whether to publish, and with which field 16.
/// `Err` refuses the PUT retryable with nothing published (its staged pieces then abandoned).
pub(crate) type PiecesCheck<'s> = Box<
    dyn Fn(&[DurabilityReceipt], Option<&EcRows>) -> Result<Option<StripeCoverage>, ()>
        + Send
        + Sync
        + 's,
>;

/// S4.32 S5e part 3 (DESIGN §3.5 rule 2, nv-stx7 condition (iii)): the W6 re-check of every stripe of an erasure-coded
/// PUT and, once every stripe passes, its field 16. Each stripe's `k + m` durable members (its `k` data receipts in
/// object order, then its parity receipts) are re-checked ([`recheck_pieces`]) under the W1 layout's policy, each
/// member's epoch from the W1 snapshot, against `fresh`, the view read AGAIN at W6 (`W1Source::view()`); then the
/// stage-pin confirm `confirm` runs ONCE (the stager's `StageStatus` probe of every staged peer member,
/// `exec::peer_client::ec::PeerEcStager::confirm`), and only then is the coverage built, at the FRESH view's floor
/// ([`stripe_coverage`]). No row carries field 16 unless its stripe's pieces were durably staged, re-checked and still
/// pinned on their targets at commit time.
///
/// # Errors
/// The re-check's reasons (empty for no stripes, a receipt count that is not whole stripes, no fresh view, or a
/// refused confirm): nothing is published.
pub(crate) fn w6_pieces(
    w1: &EcW1,
    receipts: &[DurabilityReceipt],
    ec: Option<&EcRows>,
    fresh: Option<&super::cross_server::W1View>,
    confirm: &dyn Fn() -> Result<(), &'static str>,
) -> Result<Option<StripeCoverage>, Vec<Infeasibility>> {
    // SEAM-05 INV-IO-17: an EC layout publishes only its coded stripes, never a plain or copied body under it
    let Some(ec) = ec else {
        return Err(Vec::new());
    };
    let stripes = ec.stripes();
    let k = receipts
        .len()
        .checked_div(stripes.len())
        .filter(|k| *k > 0 && k.checked_mul(stripes.len()) == Some(receipts.len()))
        .ok_or_else(Vec::new)?;
    let mut width = 0;
    let mut written = Vec::with_capacity(stripes.len());
    for (data, s) in receipts.chunks_exact(k).zip(stripes) {
        let members: Vec<(NodeId, DriveId)> = data
            .iter()
            .chain(s.parity())
            .map(|r| (r.node, r.locator.pool_id))
            .collect();
        width = members.len();
        // SEAM-11 INV-TOP-41: the members at their W1 epochs, against the view read again at W6
        recheck_pieces(
            w1.policy,
            &members,
            &w1.selected_at,
            fresh.map(|v| &v.snapshot),
        )?;
        written.push(members);
    }
    // SEAM-05 INV-IO-01: (S4.32 S5e part 3 stage 2, #4068) the stage-pin confirm at commit time: every staged peer
    // member answered Durable (its pin held PROBE_HOLD from this one probe), or nothing is published
    confirm().map_err(|why| {
        tracing::warn!(
            reason = why,
            "S4.32 S5e: the stage-pin confirm refused an EC PUT's pieces"
        );
        Vec::new()
    })?;
    // SEAM-03 INV-MD-38: (the XO's M3 ruling) field 16 counts the members as written, never the W1 selection's
    Ok(fresh.and_then(|v| {
        let coverage = written_coverage((w1.policy, w1.target), &written, &v.snapshot)?;
        stripe_coverage(&coverage, width, v.protocol_floor)
    }))
}

/// Rob q125: the `m + 1` copy pools of one PUT, the home pool `h` first and then the next pools of the same rotation
/// `(h + i) mod N`; `None` with fewer than `m + 1` write pools (the PUT is then refused if it writes any record).
pub(crate) fn copy_plan<'a>(
    m: u8,
    drives: &'a dyn DynDriveIo,
    scopes: &[(DriveId, StoreScope)],
    h: usize,
) -> Option<CopyPlan<'a>> {
    let need = usize::from(m).saturating_add(1);
    let n = scopes.len();
    if n < need || need < 2 {
        return None;
    }
    let pools = (0..need)
        .map(|i| scopes.get(h.checked_add(i)? % n).cloned())
        .collect::<Option<Vec<_>>>()?;
    Some(CopyPlan { drives, pools })
}

/// What the PUT arm hands `route_put` under an EC layout (`ec_layout` set): the stripe when it can be coded, the `m +
/// 1` copy pools otherwise, and PD's replica count reader for an inline-sized body.
pub(crate) struct EcWiring<'a> {
    /// The `k' + m` stripe ([`plan`], `k'` from [`stripe_width`]); `None` when this node cannot code it.
    pub(crate) coded: Option<EcPlan<'a>>,
    /// The `m + 1` copy pools ([`copy_plan`]); `None` with fewer than `m + 1` write pools.
    pub(crate) copies: Option<CopyPlan<'a>>,
    /// The RECLAIM scope of each copy pool after the home (`copies.pools[1..]`, in order): a stream-lane PUT abandoned
    /// before its publication reclaims its stream's segments there as on its home pool.
    pub(crate) copy_reclaim: Vec<Option<StoreScope>>,
    /// The layout's `m`.
    pub(crate) m: u8,
    /// PD's `max-replicas` ([`crate::ec::PdReplicas`]), read only for an inline-sized body.
    pub(crate) replicas: Arc<dyn crate::ec::PdReplicas>,
    /// S4.12b C2b-2: the manifest-auth authenticator a sealed stripe's descriptor is tagged with; `None` refuses a
    /// sealed coded PUT at its finish (nothing published). (S4.12b C3) Borrowed from the host: a PUT clones it only
    /// when it is sealed and coded ([`super::route_put::descriptor_auth_for`]).
    pub(crate) auth: Option<&'a Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
}

/// The [`EcWiring`] of one PUT on `scopes` with home `h`: [`plan`], [`copy_plan`] and each copy pool's RECLAIM scope
/// from `reclaim`; (S4.12b C2b-2) `auth` the host's stripe-descriptor authenticator.
pub(crate) fn wiring<'a>(
    setup: &crate::ec::EcSetup,
    drives: &'a dyn DynDriveIo,
    scopes: &[(DriveId, StoreScope)],
    h: usize,
    placement_generation: u64,
    reclaim: impl Fn(&DriveId) -> Option<StoreScope>,
    auth: Option<&'a Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
) -> EcWiring<'a> {
    let copies = copy_plan(setup.layout.m, drives, scopes, h);
    let copy_reclaim = copies
        .as_ref()
        .map(|c| c.pools.iter().skip(1).map(|(p, _)| reclaim(p)).collect())
        .unwrap_or_default();
    EcWiring {
        coded: plan(setup, drives, scopes, h, placement_generation),
        copies,
        copy_reclaim,
        m: setup.layout.m,
        replicas: Arc::clone(&setup.replicas),
        auth,
    }
}

/// How a PUT under an EC layout that is not coded is protected (Rob q125).
pub(crate) enum Copies<'a> {
    /// `m + 1` copies on these pools; the copy pools' RECLAIM scopes after the home ([`EcWiring::copy_reclaim`]).
    Plan(CopyPlan<'a>, Vec<Option<StoreScope>>),
    /// Fewer than `m + 1` pools take the namespace's writes: a PUT that writes any record is refused.
    TooFewPools,
}

/// The EC layout's choice for one PUT: the stripe it is coded as, when it can be; and how it is copied otherwise.
pub(crate) struct EcChoice<'a> {
    /// Tried first (`PutExec::set_ec`); `None` when this PUT is not coded.
    pub(crate) coded: Option<EcPlan<'a>>,
    /// `None` without an EC layout; with one, the copies a PUT not coded takes (`PutExec::set_copies`).
    pub(crate) copies: Option<Copies<'a>>,
}

/// The choice and the engine limits a PUT is accepted with. A whole-object PUT or (S4.12 B1, S4.12b B2) an UploadPart of
/// `n` stripes keeps its plan and takes records of `ceil(len / (n × k))` bytes (S4.12b A1's even cut; A2 and B2: over one
/// page too, a body published in chunks and a part in leaf pages, each stripe's rows with the page of its last data
/// record). `k` is the plan's own (S4.12 D1: `k'` on a node with fewer write pools than `k + m`, so every stripe of the
/// body or part is `k'` records). Every other PUT under the layout keeps `limits` and is copied (Rob q125): any other
/// target (`NotWholeObject`), a body or part of more records than its publication holds (`MultiStripe`), one that cuts
/// into fewer than `k` records or a part of at most the inline size (`TooSmall`), or a node without the stripe's pools.
/// An inline-sized body stays inline only
/// when PD keeps at least `m + 1` replicas ([`crate::ec::PdReplicas`], read here); otherwise it is accepted with
/// `inline_max = 0` and copied. The bench start's one-sync hold is not taken under the layout (`route_put`), so a coded
/// or copied PUT is never held.
pub(crate) fn limits<'a>(
    ec: Option<EcWiring<'a>>,
    admitted: &Admitted,
    limits: EngineLimits,
) -> (EcChoice<'a>, EngineLimits) {
    let Some(w) = ec else {
        return (
            EcChoice {
                coded: None,
                copies: None,
            },
            limits,
        );
    };
    let copies = Some(match w.copies {
        Some(p) => Copies::Plan(p, w.copy_reclaim),
        None => Copies::TooFewPools,
    });
    let not_coded = |copies, limits, reason: EcPlain| {
        tracing::debug!(ec.copies = ?reason, "io.put: not erasure-coded under the EC layout; written as m + 1 copies");
        (
            EcChoice {
                coded: None,
                copies,
            },
            limits,
        )
    };
    // S4.12 B1 (plan row (b)), S4.12b B2: an UploadPart is coded as a whole PUT is, in one stripe or several (over one
    // page too), its stripe rows committed with its part or its leaf pages (`multipart::commit_part`)
    let (len, part) = match &admitted.target {
        AdmittedTarget::Put { declared_len, .. } => (*declared_len, false),
        AdmittedTarget::Part { declared_len, .. } => (*declared_len, true),
        _ => return not_coded(copies, limits, EcPlain::NotWholeObject),
    };
    // an empty body writes no record (`PutExec::set_copies` leaves it as it is)
    if len == 0 {
        return (
            EcChoice {
                coded: None,
                copies,
            },
            limits,
        );
    }
    // a part is never inline (`PutExec::accept_with`): one at most the inline size is a tiny part, copied as the plan's
    // `TooSmall` (S4.12 plan (b)), its record size unchanged
    if part && len <= limits.inline_max {
        return not_coded(copies, limits, EcPlain::TooSmall);
    }
    if len <= limits.inline_max {
        let need = u64::from(w.m).saturating_add(1);
        let replicas = w.replicas.max_replicas();
        if replicas.is_some_and(|r| r >= need) {
            // XO ruling of 14 November 2026: TiKV keeps m + 1 replicas of the version row the body is inline in
            return (
                EcChoice {
                    coded: None,
                    copies,
                },
                limits,
            );
        }
        tracing::debug!(
            pd.max_replicas = ?replicas,
            need,
            "io.put: an inline-sized body under the EC layout is not inlined (PD keeps fewer than m + 1 replicas, \
             or its count is unknown); written as m + 1 copies"
        );
        return not_coded(
            copies,
            EngineLimits {
                inline_max: 0,
                ..limits
            },
            EcPlain::Inline,
        );
    }
    let Some(plan) = w.coded else {
        return not_coded(copies, limits, EcPlain::Pools);
    };
    match ec_limits(len, plan.k, &limits) {
        Ok(l) => (
            EcChoice {
                coded: Some(plan),
                copies,
            },
            l,
        ),
        Err(reason) => not_coded(copies, limits, reason),
    }
}

#[cfg(test)]
mod tests {
    use super::stripe_width;

    /// S4.12 D1 (operator q127, XO 15 November 2026): the policy table at 4+2, 6 -> 4+2, 5 -> 3+2, 4 -> 2+2, 3 -> not a
    /// stripe (m + 1 copies), 2 and fewer -> not a stripe (refused by the copies path); more pools than k + m never widen
    /// the stripe. DENY over every layout and pool count: a narrowed stripe is at least 2 data members, no stripe is
    /// wider than the layout's k, every one keeps the layout's m and fits the pools (k' + m <= n), so no two members
    /// share a pool. PRESERVE: with k + m pools the layout's own k is kept, even k = 1.
    #[test]
    fn d1_stripe_width_narrows_k_keeps_m_and_never_fits_fewer_than_m_plus_2_pools() {
        let at_4_2: Vec<Option<u8>> = (0..=8).map(|n| stripe_width(4, 2, n)).collect();
        assert_eq!(
            at_4_2,
            vec![
                None,
                None,
                None,
                None,
                Some(2),
                Some(3),
                Some(4),
                Some(4),
                Some(4)
            ]
        );
        assert_eq!(stripe_width(8, 3, 11), Some(8));
        assert_eq!(stripe_width(8, 3, 6), Some(3));
        assert_eq!(stripe_width(8, 3, 4), None);
        // a 1+m layout keeps its own stripe on k + m pools and has no narrower one; a 2+m one narrows to copies
        assert_eq!(stripe_width(1, 2, 3), Some(1));
        assert_eq!(stripe_width(1, 2, 2), None);
        assert_eq!(stripe_width(2, 2, 4), Some(2));
        assert_eq!(stripe_width(2, 2, 3), None);
        for k in 1..=15u8 {
            for m in 1..=(16 - k) {
                let full = usize::from(k) + usize::from(m);
                for n in 0..=20usize {
                    match stripe_width(k, m, n) {
                        Some(w) => {
                            assert!(w <= k, "{k}+{m} on {n}: k' {w}");
                            assert!(
                                usize::from(w) + usize::from(m) <= n,
                                "{k}+{m} on {n}: k' {w}"
                            );
                            if n >= full {
                                assert_eq!(w, k, "{k}+{m} on {n}: the layout's own k");
                            } else {
                                assert!(w >= 2, "{k}+{m} on {n}: a narrowed k' {w}");
                                assert_eq!(usize::from(w) + usize::from(m), n, "{k}+{m} on {n}");
                            }
                        }
                        None => assert!(
                            n < full && n < usize::from(m) + 2,
                            "{k}+{m} on {n}: a stripe fits"
                        ),
                    }
                }
            }
        }
    }
}
