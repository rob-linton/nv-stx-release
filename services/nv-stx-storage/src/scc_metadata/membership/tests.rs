//! S6.23 M9-2: storage's membership operations ahead of CP-019, and their answers. Security-relevant (who may change
//! the cluster's membership): each refusal is paired with its allowed case.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::records::cluster_membership::{Member, MemberState};
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::{ClusterId, NodeId};

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const CLUSTER: [u8; 16] = [0x0c; 16];
const NODE: [u8; 16] = [0x4e; 16];

fn cluster() -> ClusterId {
    ClusterId::from_bytes(CLUSTER).unwrap()
}

fn node() -> NodeId {
    NodeId::from_bytes(NODE).unwrap()
}

/// A declare as CP-023 forwards it: `[Cluster(c)]`, If-Match 0, the agent's body, fields 4 (a system principal), 9 and
/// 14 filled.
fn declare_request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_MEMBERSHIP_DECLARE.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::Cluster as i32,
            id: CLUSTER.to_vec(),
        }],
        if_match: Some(0),
        body: serde_json::json!({ "node_id": node().to_text() })
            .to_string()
            .into_bytes(),
        deadline_unix_ms: 1,
        principal: Some(dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: Vec::new(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: CLUSTER.to_vec(),
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 3,
        ..Default::default()
    }
}

/// DENY by default: only cp-023 under host method 0x0101 reaches the two membership operations; another provider and
/// the agent's own dispatch reach neither. ALLOW: cp-023's two rows.
#[test]
fn s623_m9_2_the_allowlist_names_the_membership_operations_for_cp023_only() {
    let provider = |name: &str| Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: name.into(),
        release_digest: [0xc2; 32],
    };
    for op in [
        OP_MEMBERSHIP_GET,
        OP_MEMBERSHIP_DECLARE,
        OP_MEMBERSHIP_DRAIN,
        OP_MEMBERSHIP_REMOVE,
    ] {
        assert!(allowed(&provider("cp-023"), op), "{op}");
        assert!(!allowed(&provider("cp-005"), op), "{op}");
        assert!(!allowed(&Origin::Host, op), "{op}");
        let other_method = Origin::Provider {
            code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH.wrapping_add(1),
            provider: "cp-023".into(),
            release_digest: [0xc2; 32],
        };
        assert!(!allowed(&other_method, op), "{op}");
    }
    // no other membership operation is reachable (the release is CP-019's own, never dispatched)
    assert!(!allowed(
        &provider("cp-023"),
        "metadata.cluster_membership.release"
    ));
}

/// S6.23 M9-2b: a drain's and a remove's 200 carry the same infrastructure `AuditRef` and a `MembershipMemberChanged`
/// body whose state the operation fixes (`draining`, `removed`), the same bytes on a replay. A refusal CP-019 gave a
/// detail (R28 (e)) renders it as the problem's `detail` with its registered code and status (409
/// `DM_ILLEGAL_TRANSITION`); without one the registered message stays.
#[test]
fn s623_m9_2b_the_drain_and_remove_answers_name_their_state_and_detail() {
    let commit = nv_stx_types::id::CommitId::from_bytes([0x13; 16]).unwrap();
    let d = |replayed| MemberDeclared {
        revision: 8,
        audit_event_id: [0xae; 16],
        audit_seq: 9,
        replayed,
        changed: !replayed,
    };
    for (op, state) in [(AdminOp::Drain, "draining"), (AdminOp::Remove, "removed")] {
        let fresh = declare_answer(op, Ok(d(false)), &node(), &RID, commit);
        assert_eq!((fresh.status, fresh.etag_revision), (200, Some(8)));
        assert_eq!(dispatch::check_system_audit(&fresh), Ok(()));
        let body: serde_json::Value = serde_json::from_slice(&fresh.body).unwrap();
        assert_eq!(body["state"], state);
        assert_eq!(body["etag"], "\"r8\"");
        assert_eq!(
            declare_answer(op, Ok(d(true)), &node(), &RID, commit),
            fresh
        );
    }
    let last = nv_stx_errors::NvStxError::builder(nv_stx_errors::dm::DM_ILLEGAL_TRANSITION)
        .source(
            nv_stx_cp_019_tikv_metadata::authority::membership_declare::MembershipDetail(
                "the last Active member".into(),
            ),
        )
        .build();
    let refused = declare_answer(AdminOp::Drain, Err(last), &node(), &RID, commit);
    assert_eq!(refused.status, 409);
    let p: serde_json::Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(p["detail_code"], "DM_ILLEGAL_TRANSITION");
    assert_eq!(p["detail"], "the last Active member");
    let plain = declare_answer(
        AdminOp::Drain,
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::dm::DM_ILLEGAL_TRANSITION).build()),
        &node(),
        &RID,
        commit,
    );
    let p: serde_json::Value = serde_json::from_slice(&plain.body).unwrap();
    assert_ne!(p["detail"], "the last Active member");
}

/// ALLOW: the declare's request as CP-023 forwards it. DENY: another cluster, a tenant chain, two scopes, no If-Match,
/// no field 9 or 14, a body other than `{"node_id": …}`, or no verified cluster at all.
#[test]
fn s623_m9_2_a_declare_names_this_cluster_one_node_and_its_tag() {
    let ok = declare_input(&declare_request(), Some(cluster())).unwrap();
    assert_eq!(ok.if_match, 0);
    assert_eq!(ok.node, node());
    assert_eq!(ok.caller.principal_state_generation, 3);

    let refused = |r: DispatchRequest, c: Option<ClusterId>| declare_input(&r, c).err();
    assert_eq!(
        refused(declare_request(), None),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    assert_eq!(
        refused(
            declare_request(),
            Some(ClusterId::from_bytes([0x0d; 16]).unwrap())
        ),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    let mut r = declare_request();
    r.target_chain[0].kind = ScopeKind::Tenant as i32;
    assert_eq!(
        refused(r, Some(cluster())),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    let mut r = declare_request();
    r.target_chain.push(r.target_chain[0].clone());
    assert_eq!(
        refused(r, Some(cluster())),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    let mut r = declare_request();
    r.if_match = None;
    assert_eq!(
        refused(r, Some(cluster())),
        Some(err::ERR_PRECONDITION_REQUIRED)
    );
    let mut r = declare_request();
    r.idempotency = None;
    assert_eq!(
        refused(r, Some(cluster())),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    let mut r = declare_request();
    r.principal_state_generation = 0;
    assert_eq!(
        refused(r, Some(cluster())),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    for body in [
        b"{}".to_vec(),
        b"".to_vec(),
        br#"{"node_id":"nd_x"}"#.to_vec(),
        serde_json::json!({ "node_id": node().to_text(), "state": "active" })
            .to_string()
            .into_bytes(),
    ] {
        let mut r = declare_request();
        r.body = body;
        assert_eq!(
            refused(r, Some(cluster())),
            Some(err::ERR_MALFORMED_MESSAGE)
        );
    }
}

/// The 200 carries the infrastructure row's `AuditRef` CP-023 demands (`check_system_audit`), the record revision as
/// the ETag and the body built from the node and the revision only (a replay answers the same bytes); an ambiguous
/// commit names the commit to reconcile by; any other refusal is CP-019's code.
#[test]
fn s623_m9_2_the_declare_answer_carries_its_infrastructure_audit_ref() {
    let commit = nv_stx_types::id::CommitId::from_bytes([0x13; 16]).unwrap();
    let d = |replayed| MemberDeclared {
        revision: 4,
        audit_event_id: [0xae; 16],
        audit_seq: 9,
        replayed,
        changed: !replayed,
    };
    let fresh = declare_answer(AdminOp::Declare, Ok(d(false)), &node(), &RID, commit);
    assert_eq!(fresh.status, 200);
    assert_eq!(fresh.etag_revision, Some(4));
    assert_eq!(dispatch::check_system_audit(&fresh), Ok(()));
    let body: serde_json::Value = serde_json::from_slice(&fresh.body).unwrap();
    assert_eq!(body["node_id"], node().to_text());
    assert_eq!(body["state"], "declared_api");
    assert_eq!(body["etag"], "\"r4\"");
    let replay = declare_answer(AdminOp::Declare, Ok(d(true)), &node(), &RID, commit);
    assert_eq!(replay, fresh);

    let ambiguous = declare_answer(
        AdminOp::Declare,
        Err(
            nv_stx_errors::NvStxError::builder(nv_stx_errors::md::MD_AMBIGUOUS_COMMIT)
                .reconcile(nv_stx_errors::ReconcileRef::Commit {
                    commit_id: u128::from_be_bytes(*commit.as_bytes()),
                })
                .build(),
        ),
        &node(),
        &RID,
        commit,
    );
    let p: serde_json::Value = serde_json::from_slice(&ambiguous.body).unwrap();
    assert_eq!(p["reconcile"]["id"], commit.to_text());
    assert!(ambiguous.audit_ref.is_empty());
    let stale = declare_answer(
        AdminOp::Declare,
        Err(nv_stx_errors::NvStxError::builder(err::ERR_REVISION_CONFLICT).build()),
        &node(),
        &RID,
        commit,
    );
    assert_eq!(stale.status, 412);
    assert!(stale.audit_ref.is_empty() && stale.etag_revision.is_none());
}

/// The view: no record is `"r0"` with no members; a record renders every member by its snake-case state.
#[test]
fn s623_m9_2_the_membership_view_renders_each_member() {
    let empty: serde_json::Value = serde_json::from_slice(&view_body(None).unwrap()).unwrap();
    assert_eq!(empty["etag"], "\"r0\"");
    assert_eq!(empty["members"].as_array().unwrap().len(), 0);

    let mut seeded = Member::declared_api(NODE);
    seeded.state = MemberState::Active as i32;
    seeded.instance_generation = 7;
    let r = ClusterMembership {
        cluster_epoch: 2,
        protocol_floor: 1,
        members: vec![seeded, Member::declared_api([0x4f; 16])],
        ..Default::default()
    };
    let v: serde_json::Value = serde_json::from_slice(&view_body(Some(&(r, 5))).unwrap()).unwrap();
    assert_eq!(v["cluster_epoch"], "2");
    assert_eq!(v["etag"], "\"r5\"");
    assert_eq!(v["members"][0]["state"], "active");
    assert_eq!(v["members"][0]["instance_generation"], "7");
    assert_eq!(v["members"][1]["state"], "declared_api");
    assert_eq!(v["members"][0]["node_id"], node().to_text());
    // S6.23 M9-2b (R28 (d)): the node's own Drained, and an administrator's Draining and Removed, show by name
    for (s, name) in [
        (MemberState::Draining, "draining"),
        (MemberState::Drained, "drained"),
        (MemberState::Removed, "removed"),
    ] {
        let mut m = Member::declared_api(NODE);
        m.state = s as i32;
        m.instance_generation = 7;
        m.protocol = 1;
        let r = ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: 1,
            members: vec![m],
            ..Default::default()
        };
        let v: serde_json::Value =
            serde_json::from_slice(&view_body(Some(&(r, 6))).unwrap()).unwrap();
        assert_eq!(v["members"][0]["state"], name);
    }

    let mut bad = Member::declared_api(NODE);
    bad.state = 0;
    let r = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        members: vec![bad],
        ..Default::default()
    };
    assert!(view_body(Some(&(r, 1))).is_none());
}
