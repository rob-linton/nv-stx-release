//! S4.32 S4e: the cross-server stripe plan, its one re-place within the layout's caps (design §3.5), and the bound
//! ≥ 3-server rule (`exec::ec::cluster_pieces` answers a plan only for `select_layout`'s E3 or E6).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use nv_stx_topology::layout::{BodyClass, Case, DefaultLayout, PutView, select_layout};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{AllocationId, NodeId, ServerId};

use super::ec::{PiecePlan, PiecePlanError, PieceReplace, PieceSlot};
use crate::exec::ec::cluster_pieces;

fn n(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn server(b: u8) -> ServerId {
    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// Pool `p` of node `b`.
fn pool(b: u8, p: u8) -> [u8; 16] {
    let mut id = [b; 16];
    id[15] = p;
    id
}

/// Node `b`'s allocation on its pool `p`.
fn alloc(b: u8, p: u8) -> AllocationId {
    let mut id = [b ^ 0xA0; 16];
    id[15] = p;
    AllocationId::from_bytes(id).unwrap()
}

fn slot(b: u8, srv: u8, p: u8) -> PieceSlot {
    PieceSlot {
        node: n(b),
        server: server(srv),
        pool: pool(b, p),
        allocation: alloc(b, p),
    }
}

/// E3 on 3 servers: 0,1 on node 1 (the coordinator), 2,3 on node 2, 4,5 on node 3.
fn e3_members() -> Vec<PieceSlot> {
    vec![
        slot(1, 1, 0),
        slot(1, 1, 1),
        slot(2, 2, 0),
        slot(2, 2, 1),
        slot(3, 3, 0),
        slot(3, 3, 1),
    ]
}

/// A whole stripe within the caps is a plan; a short one, two members on one pool, or a third member on one server
/// (over `ec4p2-server1`'s cap of 2) is refused; spares on the coordinator or on a member's pool are dropped.
#[test]
fn s432_s4e_piece_plan_is_a_whole_stripe_within_the_caps() {
    let p = PiecePlan::new(n(1), (4, 2, 2), e3_members(), vec![]).unwrap();
    assert_eq!(p.shape(), (4, 2));
    assert_eq!(p.members().len(), 6);
    assert_eq!(
        PiecePlan::new(n(1), (4, 2, 2), e3_members()[..5].to_vec(), vec![]),
        Err(PiecePlanError::Width)
    );
    let mut dup = e3_members();
    dup[5] = slot(3, 3, 0);
    assert_eq!(
        PiecePlan::new(n(1), (4, 2, 2), dup, vec![]),
        Err(PiecePlanError::Duplicate)
    );
    let mut three = e3_members();
    three[4] = slot(2, 2, 2);
    assert_eq!(
        PiecePlan::new(n(1), (4, 2, 2), three, vec![]),
        Err(PiecePlanError::OverCap)
    );
    // E6's cap is 1: two members on one server are over it
    assert_eq!(
        PiecePlan::new(n(1), (4, 2, 1), e3_members(), vec![]),
        Err(PiecePlanError::OverCap)
    );
}

/// A failed peer member is re-placed ONCE, on a live spare of a server that stays within the cap, never on the
/// coordinator, an excluded peer or a member's pool; a coordinator member is never re-placed over C4.
#[test]
fn s432_s4e_a_failed_member_is_re_placed_once_within_the_caps() {
    // 4 servers (E3 at S = 4: 2, 2, 1, 1): node 4 on server 4 has a spare pool, node 3's second pool is spare too
    let members = vec![
        slot(1, 1, 0),
        slot(1, 1, 1),
        slot(2, 2, 0),
        slot(2, 2, 1),
        slot(3, 3, 0),
        slot(4, 4, 0),
    ];
    let spares = vec![
        slot(1, 1, 2), // the coordinator's: dropped
        slot(2, 2, 2), // server 2 is at its cap
        slot(3, 3, 1),
        slot(4, 4, 1),
    ];
    let mut p = PiecePlan::new(n(1), (4, 2, 2), members, spares).unwrap();
    let live = |_: &NodeId| true;
    assert_eq!(p.replace(0, &live), PieceReplace::NotPeer);
    // member 2 (node 2) fails: server 2 is excluded with its node, server 3 takes it (3 then holds 2)
    assert_eq!(p.replace(2, &live), PieceReplace::Replaced(slot(3, 3, 1)));
    assert_eq!(p.excluded(), &[n(2)]);
    // member 3 (node 2 too) fails: server 3 is now at its cap, server 4 takes it
    assert_eq!(p.replace(3, &live), PieceReplace::Replaced(slot(4, 4, 1)));
    // member 2 fails again on its re-placed target: once only
    assert_eq!(p.replace(2, &live), PieceReplace::AlreadyReplaced);
    let per_server = p.members().iter().fold(BTreeMap::new(), |mut m, s| {
        *m.entry(s.server).or_insert(0) += 1;
        m
    });
    assert!(per_server.values().all(|c| *c <= 2), "{per_server:?}");
    // with no live spare left within the caps the member stays failed (the caller answers 503)
    let mut q = PiecePlan::new(n(1), (4, 2, 2), e3_members(), vec![slot(2, 2, 2)]).unwrap();
    assert_eq!(q.replace(4, &live), PieceReplace::NoneLeft);
    let mut r = PiecePlan::new(n(1), (4, 2, 2), e3_members(), vec![]).unwrap();
    assert_eq!(r.replace(2, &|_| false), PieceReplace::NoneLeft);
}

fn view(b: u8, srv: Option<u8>) -> NodeView {
    NodeView {
        node: n(b),
        lifecycle: NodeLifecycle::Member,
        instance_ready: true,
        placement_epoch: NodePlacementEpoch::FIRST,
        server: srv.map(server),
    }
}

/// Nodes `1..=count`, node `b` on server `b` (`None`: unbound), each with `pools` Active pools.
fn snap(count: u8, pools: u8, bound: bool) -> TopologySnapshot {
    TopologySnapshot {
        generation: TopologyGeneration::new(9).unwrap(),
        cluster_epoch: ClusterEpoch::FIRST,
        nodes: (1..=count).map(|b| view(b, bound.then_some(b))).collect(),
        pools: (1..=count)
            .flat_map(|b| {
                (0..pools).map(move |p| PoolCapacityView {
                    pool: OpaquePoolRef::new(pool(b, p)),
                    node: n(b),
                    state: PoolState::Active,
                    usable_bytes: 1 << 40,
                    free_bytes: 1 << 40,
                })
            })
            .collect(),
    }
}

/// The layout node 1 coordinates on `s` under the key `key` and the gate `gate`, for the target T `target`; and
/// whether `cluster_pieces` gives it a cross-server plan.
fn decide(
    s: &TopologySnapshot,
    key: DefaultLayout,
    gate: bool,
    target: ProtectionPolicyId,
    body: BodyClass,
) -> (Case, bool) {
    let eligible: Vec<NodeId> = s
        .nodes
        .iter()
        .map(|v| v.node)
        .filter(|x| *x != n(1))
        .collect();
    let sel = select_layout(
        key,
        gate,
        target,
        body,
        &PutView {
            snapshot: s,
            eligible: &eligible,
            coordinator: n(1),
            rotation: 0,
            voters: &[],
        },
    )
    .unwrap();
    let alloc_of = |node: &NodeId, p: &[u8; 16]| Some(alloc(node.as_bytes()[0], p[15]));
    let plan = cluster_pieces(&sel, s, &eligible, n(1), &alloc_of);
    (sel.case, plan.is_some())
}

/// THE bound ≥ 3-server rule. ALLOW: a bound cluster of 3 servers × 2 pools (E3) and of 6 servers (E6) under an EC key
/// with the gate open get a cross-server plan, at most 2 (E3) or 1 (E6) members per server, member 0 on the
/// coordinator. PRESERVE (main's path, no plan, so no peer stager is ever built): the gate closed (today's constant),
/// the gate open with `replica3` (no EC key value), an uncoded body, 3 servers with 1 pool each (C3), 2 servers (D2),
/// an unbound cluster (U) and a 1-member `local-dev` cluster.
#[test]
fn s432_s4e_only_a_bound_cluster_of_three_servers_with_the_gate_open_leaves_main_path() {
    use DefaultLayout::{Ec4p2, Replica3};
    use ProtectionPolicyId::{Ec4p2Server1, Ec4p2Server2, LocalDev, Replica3Server1};
    let coded = BodyClass::Coded;
    let three = snap(3, 2, true);
    assert_eq!(
        decide(&three, Ec4p2, true, Ec4p2Server1, coded),
        (Case::E3, true)
    );
    assert_eq!(
        decide(&snap(6, 1, true), Ec4p2, true, Ec4p2Server2, coded),
        (Case::E6, true)
    );
    // the gate closed: EC key values run as replica3 (C3), no plan
    assert!(
        !std::hint::black_box(crate::ec::EC_GATE_OPEN),
        "the EC gate is closed on main"
    );
    assert_eq!(
        decide(
            &three,
            Ec4p2,
            crate::ec::EC_GATE_OPEN,
            Replica3Server1,
            coded
        ),
        (Case::C3, false)
    );
    // the gate open without an EC key value
    assert_eq!(
        decide(&three, Replica3, true, Replica3Server1, coded),
        (Case::C3, false)
    );
    assert_eq!(
        decide(&three, Ec4p2, true, Ec4p2Server1, BodyClass::Uncoded),
        (Case::C3, false)
    );
    assert_eq!(
        decide(&snap(3, 1, true), Ec4p2, true, Replica3Server1, coded),
        (Case::C3, false)
    );
    assert_eq!(
        decide(&snap(2, 2, true), Ec4p2, true, Replica3Server1, coded),
        (Case::D2, false)
    );
    assert_eq!(
        decide(&snap(3, 2, false), Ec4p2, true, Replica3Server1, coded),
        (Case::U, false)
    );
    assert_eq!(
        decide(&snap(1, 6, true), Ec4p2, true, LocalDev, coded),
        (Case::LocalDev, false)
    );
}

/// The E3 plan's members are `select_layout`'s pieces in index order (§3.3 fill at S = 3: r0 gets 0,1, r1 2,3, r2
/// 4,5), with each node's own allocation; node 1's members are local, every other a peer.
#[test]
fn s432_s4e_the_e3_plan_follows_the_fill_order() {
    let s = snap(3, 2, true);
    let eligible = vec![n(2), n(3)];
    let sel = select_layout(
        DefaultLayout::Ec4p2,
        true,
        ProtectionPolicyId::Ec4p2Server1,
        BodyClass::Coded,
        &PutView {
            snapshot: &s,
            eligible: &eligible,
            coordinator: n(1),
            rotation: 0,
            voters: &[],
        },
    )
    .unwrap();
    let alloc_of = |node: &NodeId, p: &[u8; 16]| Some(alloc(node.as_bytes()[0], p[15]));
    let plan = cluster_pieces(&sel, &s, &eligible, n(1), &alloc_of).unwrap();
    let nodes: Vec<u8> = plan
        .members()
        .iter()
        .map(|m| m.node.as_bytes()[0])
        .collect();
    assert_eq!(nodes[..2], [1, 1], "member 0 and 1 on the coordinator");
    let mut per: BTreeMap<u8, usize> = BTreeMap::new();
    for b in &nodes {
        *per.entry(*b).or_default() += 1;
    }
    assert_eq!(per.values().copied().collect::<Vec<_>>(), vec![2, 2, 2]);
    for m in plan.members() {
        assert_eq!(m.allocation, alloc(m.node.as_bytes()[0], m.pool[15]));
    }
    // no allocation for a member's pool: no plan (never a guessed allocation)
    let none = |_: &NodeId, _: &[u8; 16]| None;
    assert!(cluster_pieces(&sel, &s, &eligible, n(1), &none).is_none());
}

mod s5e3_confirm {
    //! S4.32 S5e part 3 stage 2: the stage-pin confirm's one `StageStatus` per target node (`confirm_held`) against a
    //! scripted target: what it sends, how often, and which answers let a PUT publish.

    use std::collections::BTreeMap;

    use nv_stx_auth::capability::SessionCapKey;
    use nv_stx_rpc::features::{Feature, FeatureSet};
    use nv_stx_rpc::peer::{method, state};
    use nv_stx_rpc::proto;
    use nv_stx_rpc::proto::peer as pp;
    use nv_stx_rpc::proto::response_envelope::Body as Resp;
    use nv_stx_rpc::status::RpcStatus;
    use nv_stx_types::id::NodeId;

    use super::n;
    use crate::exec::peer_client::breaker::{PeerHealth, Tuning};
    use crate::exec::peer_client::ec::{PROBE_CALL_MS, SharedLane, confirm_held};
    use crate::exec::peer_client::{CallError, PeerCall, PeerConnector, PeerScope};

    /// What one scripted node answers a `StageStatus`.
    #[derive(Clone)]
    enum Answer {
        States(Vec<([u8; 16], u32)>),
        Refused,
        Unanswered,
    }

    struct Node {
        node: NodeId,
        answer: Answer,
        key: SessionCapKey,
        /// Every call: (method, envelope commit_id, deadline_ms).
        calls: Vec<(u32, Vec<u8>, u64)>,
    }

    impl PeerCall for Node {
        fn peer_node(&self) -> NodeId {
            self.node
        }
        fn cap_key(&self) -> &SessionCapKey {
            &self.key
        }
        fn negotiated(&self) -> FeatureSet {
            FeatureSet::EMPTY
                .with(Feature::CORE_V1)
                .with(Feature::PEER_PROTECT_V1)
        }
        fn call(
            &mut self,
            env: &proto::Envelope,
            deadline_ms: u64,
        ) -> Result<proto::ResponseEnvelope, CallError> {
            let commit = env
                .ids
                .as_ref()
                .map(|i| i.commit_id.clone())
                .unwrap_or_default();
            self.calls.push((env.method, commit, deadline_ms));
            let body = |b| proto::ResponseEnvelope {
                status: RpcStatus::Ok.to_wire(),
                body: Some(b),
                ..Default::default()
            };
            match &self.answer {
                Answer::States(s) => Ok(body(Resp::StageStatusAnswer(pp::StageStatusAnswer {
                    stages: s
                        .iter()
                        .map(|(id, st)| pp::StageState {
                            stage_id: id.to_vec(),
                            state: *st,
                        })
                        .collect(),
                }))),
                Answer::Refused => Ok(proto::ResponseEnvelope {
                    status: RpcStatus::Failed.to_wire(),
                    ..Default::default()
                }),
                Answer::Unanswered => Err(CallError::Deadline),
            }
        }
    }

    struct Script(BTreeMap<[u8; 16], Node>);

    impl Script {
        fn new(nodes: &[(u8, Answer)]) -> Self {
            Self(
                nodes
                    .iter()
                    .map(|(b, a)| {
                        (
                            [*b; 16],
                            Node {
                                node: n(*b),
                                answer: a.clone(),
                                key: SessionCapKey::new(7, [0x11; 32]),
                                calls: Vec::new(),
                            },
                        )
                    })
                    .collect(),
            )
        }
        fn calls(&self, b: u8) -> &[(u32, Vec<u8>, u64)] {
            &self.0[&[b; 16]].calls
        }
    }

    impl PeerConnector for Script {
        fn session(
            &mut self,
            node: NodeId,
            _within_ms: u64,
        ) -> Result<&mut dyn PeerCall, CallError> {
            self.0
                .get_mut(node.as_bytes())
                .map(|x| x as &mut dyn PeerCall)
                .ok_or(CallError::Unreachable)
        }
        fn drop_session(&mut self, _node: &NodeId) {}
    }

    fn scope() -> PeerScope {
        PeerScope {
            tenant: [1; 16],
            namespace: [2; 16],
            profile_id: [3; 16],
            profile_version: 1,
            policy_generation: 1,
            namespace_epoch: 1,
            storage_format_version: 1,
            request_id: [4; 16],
            commit_id: [0xC0; 16],
            trace: Vec::new(),
            config_generation: 1,
        }
    }

    fn run(
        script: &mut Script,
        held: &[(NodeId, [u8; 16])],
        within_ms: u64,
    ) -> Result<(), &'static str> {
        let mut health = PeerHealth::new(Tuning::default());
        let mut lane = SharedLane {
            connector: script,
            health: &mut health,
        };
        confirm_held(held, &mut lane, &scope(), within_ms)
    }

    const S1: [u8; 16] = [0x51; 16];
    const S2: [u8; 16] = [0x52; 16];
    const S3: [u8; 16] = [0x53; 16];

    /// ALLOW: two stages on node 2 and one on node 3, all Durable: ONE `StageStatus` per node (method 4, the PUT's
    /// commit_id), each within min(5 s, the time left), and the PUT may publish.
    #[test]
    fn s432_s5e3_confirm_allow_one_probe_per_node_all_durable() {
        let mut s = Script::new(&[
            (
                2,
                Answer::States(vec![(S1, state::DURABLE), (S2, state::DURABLE)]),
            ),
            (3, Answer::States(vec![(S3, state::DURABLE)])),
        ]);
        let held = [(n(2), S1), (n(3), S3), (n(2), S2)];
        assert_eq!(run(&mut s, &held, 60_000), Ok(()));
        for b in [2, 3] {
            let c = s.calls(b);
            assert_eq!(c.len(), 1, "one probe of node {b}, never one per stage");
            assert_eq!(c[0].0, method::STAGE_STATUS);
            assert_eq!(c[0].1, vec![0xC0; 16], "named by the PUT's commit_id");
            assert!(c[0].2 > 0 && c[0].2 <= PROBE_CALL_MS, "{}", c[0].2);
        }
        // the time left bounds the call below the 5 s cap
        let mut s = Script::new(&[(2, Answer::States(vec![(S1, state::DURABLE)]))]);
        assert_eq!(run(&mut s, &[(n(2), S1)], 1_200), Ok(()));
        assert!(s.calls(2)[0].2 <= 1_200);
        // nothing staged: nothing probed
        let mut s = Script::new(&[(2, Answer::Refused)]);
        assert_eq!(run(&mut s, &[], 60_000), Ok(()));
        assert!(s.calls(2).is_empty());
    }

    /// DENY: a held stage answered Abandoned or Reserved, or not named at all; a refused or unanswered probe; no
    /// session; no time left: each refuses, the failing node probed exactly once, and no node after it probed.
    #[test]
    fn s432_s5e3_confirm_deny_not_durable_refused_unanswered_or_late() {
        let durable3 = || Answer::States(vec![(S3, state::DURABLE)]);
        let cases: Vec<(Answer, &str)> = vec![
            (
                Answer::States(vec![(S1, state::DURABLE), (S2, state::ABANDONED)]),
                "stage-not-durable",
            ),
            (
                Answer::States(vec![(S1, state::DURABLE), (S2, state::RESERVED)]),
                "stage-not-durable",
            ),
            (
                Answer::States(vec![(S1, state::DURABLE)]),
                "stage-not-durable",
            ),
            (Answer::Refused, "probe-refused"),
            (Answer::Unanswered, "probe-unanswered"),
        ];
        for (a, why) in cases {
            let mut s = Script::new(&[(2, a), (3, durable3())]);
            let held = [(n(2), S1), (n(2), S2), (n(3), S3)];
            assert_eq!(run(&mut s, &held, 60_000), Err(why));
            assert_eq!(s.calls(2).len(), 1, "{why}: probed once, never retried");
            assert!(
                s.calls(3).is_empty(),
                "{why}: the confirm ends at the first refusal"
            );
        }
        // no session to a held node
        let mut s = Script::new(&[(3, durable3())]);
        assert_eq!(run(&mut s, &[(n(2), S1)], 60_000), Err("probe-no-session"));
        // no time left: nothing sent
        let mut s = Script::new(&[(2, durable3())]);
        assert_eq!(run(&mut s, &[(n(2), S3)], 0), Err("probe-deadline"));
        assert!(s.calls(2).is_empty());
    }
}
