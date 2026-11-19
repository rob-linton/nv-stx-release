//! S5.8 slice 2 part E: storage's ingress-group write, before CP-019 (whose `write_ingress_group` has its own tests:
//! compare-and-put, the guards, the one T2 event, the race). Security-relevant (who writes infrastructure records):
//! each refusal is paired with its allowed case.
//!
//! - ALLOW: CP-023 under 0x0101 names the write; a well-formed request is admitted with its group, caller, If-Match and
//!   decoded body; the event the write commits encodes under the SEAM-18 codec with the group's ID and the revisions.
//! - DENY (before any grant, so nothing is read): another provider and the host, refused by the allowlist; the host
//!   reaching the handler anyway, refused by the kernel's evaluate read grant (concealed); no field 4, 9 or 14; no
//!   If-Match (428's code); a body that does not decode or names another group; another cluster (concealed).
//! - The event names no address, hostname or SNI (nv-stx3's ruling).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_mgmt_api::dispatch::{PathParam, ScopeKind, ScopeRef};

use super::super::tests::{CLUSTER, Deps, clock, cp023, fresh, group, ig_text};
use super::*;
use crate::scc_metadata::allowed;

const GROUP: [u8; 16] = [0x26; 16];
const PRINCIPAL: [u8; 16] = [0x50; 16];
const T0: u64 = 1_800_000_000_000;

/// The write as CP-023 sends it: `[System(cluster)]`, `ingress_group_id`, If-Match `0`, the group's canonical body,
/// fields 4, 9 and 14 filled, the deadline 2 s after the clock.
fn put_request(rid: [u8; 16]) -> DispatchRequest {
    DispatchRequest {
        request_id: rid.to_vec(),
        operation: OP_INGRESS_GROUP_PUT.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: CLUSTER.to_vec(),
        }],
        path_params: vec![PathParam {
            name: super::super::PARAM_INGRESS_GROUP_ID.into(),
            value: ig_text(GROUP),
        }],
        if_match: Some(0),
        body: nv_stx_metadata::records::publication::encode_body(&group(GROUP)).unwrap(),
        deadline_unix_ms: T0 + 2_000,
        principal: Some(dispatch::PrincipalContext {
            principal_id: PRINCIPAL.to_vec(),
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
            key_fingerprint: vec![0xf1; 8],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 3,
        ..Default::default()
    }
}

fn cluster() -> Option<nv_stx_types::id::ClusterId> {
    Some(nv_stx_types::id::ClusterId::from_bytes(CLUSTER).unwrap())
}

/// DENY by default: CP-023 under 0x0101 names the write; another provider (CP-023's look-alikes, CP-018, CP-019),
/// another host method and the agent's own dispatch name none. ALLOW: CP-023's row, beside the slice-1 read.
#[test]
fn s58w_e_the_allowlist_names_the_ingress_group_write_for_cp023_only() {
    assert!(allowed(&cp023(), OP_INGRESS_GROUP_PUT));
    assert!(allowed(&cp023(), super::super::OP_INGRESS_GROUP_GET));
    for provider in ["cp-018", "cp-019", "cp-0230", "cp-02"] {
        let o = Origin::Provider {
            code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            provider: provider.into(),
            release_digest: [0xc2; 32],
        };
        assert!(!allowed(&o, OP_INGRESS_GROUP_PUT), "{provider}");
    }
    let other_code = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH + 1,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    assert!(!allowed(&other_code, OP_INGRESS_GROUP_PUT));
    assert!(!allowed(&Origin::Host, OP_INGRESS_GROUP_PUT));
}

/// ALLOW: a well-formed write is admitted with its group, caller, If-Match and body. DENY before any grant: no field 4,
/// 9 or 14 and a body that does not decode or names another group are `ERR_MALFORMED_MESSAGE`; no If-Match is
/// `ERR_PRECONDITION_REQUIRED`; another cluster's system scope is concealed.
#[test]
fn s58w_e_a_write_is_checked_before_any_grant() {
    let i = put_input(&put_request(fresh()), cluster()).unwrap();
    assert_eq!(i.group.as_bytes(), &GROUP);
    assert_eq!(i.caller.principal.as_bytes(), &PRINCIPAL);
    assert_eq!(
        (i.expected_revision, i.caller.principal_state_generation),
        (0, 3)
    );
    assert_eq!(i.body, group(GROUP));
    let mut r = put_request(fresh());
    r.if_match = Some(7);
    assert_eq!(put_input(&r, cluster()).unwrap().expected_revision, 7);
    type Mutation = fn(&mut DispatchRequest);
    let malformed: [(&str, Mutation); 5] = [
        ("no principal", |r| r.principal = None),
        ("no idempotency", |r| r.idempotency = None),
        ("no principal state generation", |r| {
            r.principal_state_generation = 0;
        }),
        ("undecodable body", |r| r.body = vec![0xff; 3]),
        ("another group's body", |r| {
            r.body =
                nv_stx_metadata::records::publication::encode_body(&group([0x27; 16])).unwrap();
        }),
    ];
    for (why, f) in malformed {
        let mut r = put_request(fresh());
        f(&mut r);
        assert_eq!(
            put_input(&r, cluster()).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    let mut r = put_request(fresh());
    r.if_match = None;
    assert_eq!(
        put_input(&r, cluster()).err(),
        Some(err::ERR_PRECONDITION_REQUIRED)
    );
    let mut r = put_request(fresh());
    r.target_chain[0].id = vec![0x0a; 16];
    assert_eq!(
        put_input(&r, cluster()).err(),
        Some(err::ERR_CONCEALED_NOT_FOUND)
    );
}

/// DENY: the host's dispatch reaching the handler anyway is refused by the kernel's evaluate read grant (concealed),
/// after one admission view and before any transaction or read; another provider likewise. ALLOW beside it: CP-023's
/// dispatch passes the grant and reaches CP-019's read (this double refuses the System scan, so the write answers the
/// dependency's code with nothing written).
#[test]
fn s58w_e_only_cp023_reaches_the_evaluate_and_nothing_is_written_without_it() {
    let d = Deps::new();
    let rid = fresh();
    let host = answer(&d, &Origin::Host, &rid, &put_request(rid), clock(), Some(2));
    assert_eq!(
        host,
        dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &rid).unwrap()
    );
    assert_eq!(d.counts(), (1, 0, 0), "one admission view, nothing read");
    let cp018 = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-018".into(),
        release_digest: [0xc2; 32],
    };
    let r = answer(&d, &cp018, &rid, &put_request(rid), clock(), Some(2));
    assert_eq!(
        r,
        dispatch::problem_response(err::ERR_CONCEALED_NOT_FOUND, &rid).unwrap()
    );
    assert_eq!(d.counts(), (2, 0, 0));
    // ALLOW: CP-023 reaches the evaluate's one transaction
    let r = answer(&d, &cp023(), &rid, &put_request(rid), clock(), Some(2));
    assert_eq!(
        r,
        dispatch::problem_response(nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE, &rid).unwrap()
    );
    assert_eq!(d.counts().1, 1, "the evaluate's read began");
    // no boot epoch (the S1 spool did not open): nothing is granted or read
    let d = Deps::new();
    let r = answer(&d, &cp023(), &rid, &put_request(rid), clock(), None);
    assert_eq!(
        r,
        dispatch::problem_response(err::ERR_DEPENDENCY_UNAVAILABLE, &rid).unwrap()
    );
    assert_eq!(d.counts(), (0, 0, 0));
}

/// The committed event: kind `mgt.system.ingress_group_updated` on the system's T2 stream, action 136, the record
/// revisions in field 16 and in the details with the group's ID and `created`; the SEAM-18 codec accepts it (a create
/// and a replace) and refuses nothing. No member address, VIP or alias of the body appears in its bytes.
#[test]
fn s58w_e_the_event_names_the_group_and_its_revisions_only() {
    use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
    let ev = || IngressGroupEvent {
        event_id: [0xe7; 16],
        node: [0x1e; 16],
        boot_epoch: 2,
        group: IngressGroupId::from_bytes(GROUP).unwrap(),
        actor: PRINCIPAL,
        request_id: [0x52; 16],
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    };
    for (prior, next, created) in [(0, 1, true), (4, 5, false)] {
        let e = ev().event(prior, next, created);
        assert_eq!(
            e.kind_code,
            nv_stx_telemetry::audit::kinds::MGT_SYSTEM_INGRESS_GROUP_UPDATED
        );
        assert_eq!(e.action, ACTION);
        let stream = e.stream.clone().unwrap();
        assert_eq!(stream.stream_kind, proto::StreamKind::T2 as i32);
        assert_eq!(stream.scope.unwrap().kind, proto::ScopeKind::System as i32);
        assert_eq!(
            e.revisions,
            Some(proto::Revisions {
                old_revision: prior,
                new_revision: next
            })
        );
        let Some(Details::MgtSystemIngressGroupUpdated(d)) =
            e.details.clone().and_then(|d| d.details)
        else {
            panic!("no details")
        };
        assert_eq!(
            (
                d.ingress_group_id.as_slice(),
                d.prior_revision,
                d.new_revision,
                d.created
            ),
            (&GROUP[..], prior, next, created)
        );
        let bytes = nv_stx_telemetry::audit::encode(&e).unwrap();
        for leak in ["192.0.2.10", "203.0.113.10", "s3.example.com"] {
            assert!(
                !bytes.windows(leak.len()).any(|w| w == leak.as_bytes()),
                "{leak}"
            );
        }
        let (_draft, id) = ev().draft(prior, next, created).unwrap();
        assert_eq!(id, [0xe7; 16]);
    }
}
