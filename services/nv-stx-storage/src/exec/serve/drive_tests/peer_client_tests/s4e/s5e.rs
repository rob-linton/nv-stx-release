//! S4.32 slice S5e: the EC write path's parts over S4e's in-process cross-server PUT (`put_across`, which now selects
//! its layout through `exec::ec::select_cluster_layout` and takes its stripe from `exec::ec::cluster_write`). The EC gate
//! is passed open as a test input; the product constant stays closed, and every product PUT is unchanged.

use nv_stx_topology::layout::{Case, Refusal};
use nv_stx_topology::protection::DomainLevel;

use super::*;
use crate::exec::ec::recheck_pieces;

/// The W4 view of `c` from its coordinator: every peer eligible, rotation 0, no voters.
fn view<'a>(snapshot: &'a TopologySnapshot, eligible: &'a [NodeId]) -> PutView<'a> {
    PutView {
        snapshot,
        eligible,
        coordinator: node(COORD),
        rotation: 0,
        voters: &[],
    }
}

fn eligible_of(c: &Cluster) -> Vec<NodeId> {
    c.peers.iter().map(|p| node(p.node)).collect()
}

/// One selection on `c` under `report`.
fn select(
    c: &Cluster,
    report: &GateReport,
    key: DefaultLayout,
    gate_open: bool,
    target: ProtectionPolicyId,
    body: BodyClass,
) -> Result<Selected, Refusal> {
    let snapshot = c.snapshot();
    let eligible = eligible_of(c);
    select_cluster_layout(
        report,
        key,
        gate_open,
        target,
        body,
        &view(&snapshot, &eligible),
    )
}

/// The write `selected` asks of `c`'s coordinator, with or without a parity coder loaded.
fn write_of(c: &Cluster, selected: &Selected, coder: bool) -> ClusterWrite {
    let snapshot = c.snapshot();
    let eligible = eligible_of(c);
    let coder = coder.then(crate::ec::tests::test_coder);
    let alloc_of = |n: &NodeId, p: &DriveId| c.allocation_of(n, p);
    cluster_write(
        selected,
        coder.as_ref(),
        &snapshot,
        &eligible,
        node(COORD),
        &alloc_of,
    )
}

/// Each receipt's (node, pool), in member order.
fn members_of(receipts: &[DurabilityReceipt]) -> Vec<(NodeId, DriveId)> {
    receipts
        .iter()
        .map(|r| (r.node, r.locator.pool_id))
        .collect()
}

/// PRESERVE (DESIGN §3.2 M3, row S5e): with the EC gate closed every value of `protection.default_layout` writes copies
/// (never an EC layout, so the write path is not EC), and the closed gate logs exactly ONE ERROR per EC key value
/// however many PUTs run under it, naming the value; `replica3` logs none. Every forced PUT is counted.
#[test]
fn s432_s5e_gate_closed_writes_copies_one_error_per_ec_key_value() {
    let c = cluster("gate", 2, 2);
    let report = GateReport::new();
    let (outcomes, log) = logged_debug(|| {
        let mut out = Vec::new();
        for key in [
            DefaultLayout::Ec4p2,
            DefaultLayout::Ec4p2From6,
            DefaultLayout::Replica3,
        ] {
            for _ in 0..3 {
                let s = select(
                    &c,
                    &report,
                    key,
                    false,
                    ProtectionPolicyId::Ec4p2Server1,
                    BodyClass::Coded,
                )
                .unwrap();
                out.push((key, s));
            }
        }
        out
    });
    for (key, s) in &outcomes {
        assert!(!matches!(s.layout, Layout::Ec(_)), "{key:?}: {:?}", s.case);
        assert_eq!(s.case, Case::C3, "{key:?}");
        assert!(matches!(write_of(&c, s, true), ClusterWrite::NotEc));
    }
    let errors: Vec<&str> = log.lines().filter(|l| l.contains("ERROR")).collect();
    assert_eq!(errors.len(), 2, "{log}");
    assert_eq!(
        errors
            .iter()
            .filter(|l| l.contains("ec4p2") && !l.contains("ec4p2-from6"))
            .count(),
        1,
        "{errors:?}"
    );
    assert_eq!(
        errors.iter().filter(|l| l.contains("ec4p2-from6")).count(),
        1,
        "{errors:?}"
    );
    // two ERRORs for nine PUTs over three values: replica3 logged none
    assert_eq!(
        report.forced(),
        6,
        "every PUT the closed gate forced is counted"
    );
}

/// S4.32 S5e, must-fix 2 (nv-stx7 MED-3): the write is keyed on the cluster layout, never on a loaded coder. A
/// `replica3` cluster whose node holds a parity coder writes copies (NotEc), with the gate open and with it closed;
/// DENY: an EC layout with no coder is refused, never written as copies; ALLOW: the same EC layout with the coder gives
/// its stripe.
#[test]
fn s432_s5e_m2_a_replica3_cluster_whose_node_holds_a_coder_writes_copies() {
    let c = cluster("m2", 2, 2);
    let report = GateReport::new();
    for gate_open in [true, false] {
        let s = select(
            &c,
            &report,
            DefaultLayout::Replica3,
            gate_open,
            ProtectionPolicyId::Ec4p2Server1,
            BodyClass::Coded,
        )
        .unwrap();
        assert_eq!(s.case, Case::C3);
        assert!(
            matches!(write_of(&c, &s, true), ClusterWrite::NotEc),
            "replica3 with a coder, gate open {gate_open}"
        );
    }
    let e3 = select(
        &c,
        &report,
        DefaultLayout::Ec4p2,
        true,
        ProtectionPolicyId::Ec4p2Server1,
        BodyClass::Coded,
    )
    .unwrap();
    assert_eq!(e3.case, Case::E3);
    assert!(matches!(write_of(&c, &e3, false), ClusterWrite::Refused(_)));
    assert!(matches!(write_of(&c, &e3, true), ClusterWrite::Pieces(_)));
}

/// ALLOW (row S5e): E3 at 3 servers × 2 pools through the EC write path: case E3 (`ec4p2-server1`), six receipts at 2
/// per server, the W6 re-check of the durable members passes, and the stripe's field-16 coverage at the protocol-4
/// floor is Server level, 3 distinct servers, tolerating 1, not below policy under T = `ec4p2-server1`. The ack waited
/// for all six pieces (a PUT with a missing piece is refused: `s432_s4e_a_lost_peer_with_no_spare_is_503_never_acked`).
#[test]
fn s432_s5e_e3_at_three_servers_by_two_pools() {
    let c = cluster("e3", 2, 2);
    let run = put_across(
        &c,
        ProtectionPolicyId::Ec4p2Server1,
        Fault::None,
        &body_of(LEN),
    );
    assert_eq!(run.selected.case, Case::E3);
    let ready = run.ready.expect("E3 is durable on 3 servers");
    let receipts = stripe_receipts(&ready);
    assert_eq!(receipts.len(), 6, "all k + m pieces");
    assert!(per_server(&c, &receipts).values().all(|n| *n == 2));
    recheck_pieces(
        ProtectionPolicyId::Ec4p2Server1,
        &members_of(&receipts),
        &c.snapshot(),
        Some(&c.snapshot()),
    )
    .expect("W6 passes");
    // the layout's coverage (field 16's source; S5e part 2 writes it, behind `coverage_writable`, inside S5's W1)
    let cov = &run.selected.coverage;
    assert!(!cov.below_policy);
    assert_eq!(
        (cov.distinct_servers, cov.tolerated_servers, cov.level),
        (3, 1, DomainLevel::Server)
    );
}

/// ALLOW (row S5e): E6 at 6 servers through the EC write path: case E6 (`ec4p2-server2`), one piece on each of six
/// nodes on six servers, the W6 re-check passes, the coverage tolerates 2 servers and is not below policy, and every
/// data member reads back from its holder SHA-256-equal to the body.
#[test]
fn s432_s5e_e6_at_six_servers() {
    let c = cluster("e6", 5, 1);
    let body = body_of(LEN);
    let run = put_across(&c, ProtectionPolicyId::Ec4p2Server2, Fault::None, &body);
    assert_eq!(run.selected.case, Case::E6);
    let ready = run.ready.expect("E6 is durable on 6 servers");
    let receipts = stripe_receipts(&ready);
    assert_eq!(receipts.len(), 6);
    let shape = per_server(&c, &receipts);
    assert_eq!(shape.len(), 6, "one piece per server: {shape:?}");
    recheck_pieces(
        ProtectionPolicyId::Ec4p2Server2,
        &members_of(&receipts),
        &c.snapshot(),
        Some(&c.snapshot()),
    )
    .expect("W6 passes");
    let cov = &run.selected.coverage;
    assert!(!cov.below_policy);
    assert_eq!((cov.distinct_servers, cov.tolerated_servers), (6, 2));
    let rt = rt();
    let mut data = Vec::new();
    for r in receipts.iter().take(4) {
        let holder = c
            .nodes()
            .into_iter()
            .find(|n| node(n.node) == r.node)
            .unwrap();
        data.extend(read_member(&rt, holder, r));
    }
    assert_eq!(sha(&data), sha(&body), "sha256-equal");
}

/// Row S5e: a body EC does not code (an inline body, q125's list) takes C3 (3 copies on 3 servers) on the same 3 × 2
/// cluster that codes a large body as E3, and the write path is not EC for it.
#[test]
fn s432_s5e_c3_for_an_inline_body() {
    let c = cluster("c3", 2, 2);
    let report = GateReport::new();
    let s = select(
        &c,
        &report,
        DefaultLayout::Ec4p2,
        true,
        ProtectionPolicyId::Ec4p2Server1,
        BodyClass::Uncoded,
    )
    .unwrap();
    assert_eq!(s.case, Case::C3);
    assert!(!s.coverage.below_policy, "C3 is never below");
    assert!(matches!(write_of(&c, &s, true), ClusterWrite::NotEc));
}

/// Row S5e: E3 under the target T = `ec4p2-server2` (the cluster's membership reached 6 servers while only 3 are
/// eligible now) is below policy: the layout is still E3 (tolerating 1 server) and its field-16 row says
/// `below_policy`, which renders UNDER_PROTECTED (DESIGN §3.6 R2); `protection_state` keeps main's meaning.
#[test]
fn s432_s5e_e3_under_target_e6_is_below_policy() {
    let c = cluster("below", 2, 2);
    let report = GateReport::new();
    let s = select(
        &c,
        &report,
        DefaultLayout::Ec4p2,
        true,
        ProtectionPolicyId::Ec4p2Server2,
        BodyClass::Coded,
    )
    .unwrap();
    assert_eq!(s.case, Case::E3);
    assert!(s.coverage.below_policy);
    assert_eq!(s.coverage.tolerated_servers, 1);
    assert!(matches!(write_of(&c, &s, true), ClusterWrite::Pieces(_)));
}

/// DENY (row S5e, DESIGN §3.5 rule 2): the W6 re-check refuses a stripe with 3 pieces on one server under
/// `ec4p2-server1` (whose cap is 2), even on 3 distinct pools; PRESERVE: the 2, 2, 2 stripe on the same nodes passes.
#[test]
fn s432_s5e_w6_refuses_three_pieces_on_one_server() {
    let c = cluster("w6", 2, 3);
    let snapshot = c.snapshot();
    let at = |n: &Node, j: usize| (node(n.node), n.pools[j].0);
    let (c0, p1, p2) = (&c.coord, &c.peers[0], &c.peers[1]);
    let three_on_one = [
        at(c0, 0),
        at(c0, 1),
        at(c0, 2),
        at(p1, 0),
        at(p2, 0),
        at(p2, 1),
    ];
    let why = recheck_pieces(
        ProtectionPolicyId::Ec4p2Server1,
        &three_on_one,
        &snapshot,
        Some(&snapshot),
    )
    .expect_err("3 pieces on one server");
    assert!(!why.is_empty());
    let two_each = [
        at(c0, 0),
        at(c0, 1),
        at(p1, 0),
        at(p1, 1),
        at(p2, 0),
        at(p2, 1),
    ];
    recheck_pieces(
        ProtectionPolicyId::Ec4p2Server1,
        &two_each,
        &snapshot,
        Some(&snapshot),
    )
    .expect("2, 2, 2");
}

/// S4.32 S5e part 2 (#4028 review M3, DESIGN §3.5 rule 2): the W6 re-check takes each member's placement epoch from the
/// W1 snapshot the layout was SELECTED from and checks it against the view read AGAIN at W6, never one snapshot against
/// itself.
/// - DENY: a member's node whose placement epoch moved between the selection and the re-check is refused
///   (`StaleNodeEpoch`, that member's index); no fresh view at all is refused.
/// - ALLOW: the same stripe with nothing moved passes.
#[test]
fn s432_s5e2_w6_refuses_a_member_whose_epoch_moved_since_selection() {
    use nv_stx_topology::protection::Infeasibility;

    let c = cluster("w6-epoch", 2, 3);
    let selected_at = c.snapshot();
    let at = |n: &Node, j: usize| (node(n.node), n.pools[j].0);
    let (c0, p1, p2) = (&c.coord, &c.peers[0], &c.peers[1]);
    let stripe = [
        at(c0, 0),
        at(c0, 1),
        at(p1, 0),
        at(p1, 1),
        at(p2, 0),
        at(p2, 1),
    ];
    let policy = ProtectionPolicyId::Ec4p2Server1;
    // ALLOW: the fresh W6 view, nothing moved
    let fresh = c.snapshot();
    recheck_pieces(policy, &stripe, &selected_at, Some(&fresh)).expect("unchanged: passes");
    // DENY: the first peer's placement epoch moved after the selection (members 2 and 3 are on it)
    let mut moved = c.snapshot();
    let v = moved
        .nodes
        .iter_mut()
        .find(|v| v.node == node(p1.node))
        .unwrap();
    v.placement_epoch = v.placement_epoch.next().unwrap();
    let why = recheck_pieces(policy, &stripe, &selected_at, Some(&moved))
        .expect_err("a member's epoch moved since the selection");
    let stale: Vec<u8> = why
        .iter()
        .filter_map(|w| match w {
            Infeasibility::StaleNodeEpoch { index } => Some(*index),
            _ => None,
        })
        .collect();
    assert_eq!(stale, vec![2, 3], "the moved node's members: {why:?}");
    // the pre-fix reading (epochs and check from ONE snapshot) could not see it: the moved view against itself passes
    recheck_pieces(policy, &stripe, &moved, Some(&moved)).expect("one snapshot sees no move");
    // DENY: no fresh view, nothing to re-check against
    assert!(recheck_pieces(policy, &stripe, &selected_at, None).is_err());
}
