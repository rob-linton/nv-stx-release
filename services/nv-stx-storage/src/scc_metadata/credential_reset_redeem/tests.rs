//! S4.10 P2 (c): the redeem's allowlist, its answers (one body for every refusal) and the T2 event it commits (never the
//! token, its hash or the verifier). The redeem's transaction over the gated store, its deny and allow cases and the
//! end-to-end chain are CP-019's tests (`credential_reset_tests`, `p2c_*`); the route is the agent's.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x7a; 16];
const USER: [u8; 16] = [0x62; 16];
const CRED: [u8; 16] = [0x72; 16];

/// DENY: no provider names the redeem, and no other operation passes as it; ALLOW: the agent's host origin.
#[test]
fn p2c_the_redeem_is_the_agents_host_dispatch_only() {
    let cp = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    assert!(crate::scc_session::allowed(
        &Origin::Host,
        OP_CREDENTIAL_RESET_REDEEM
    ));
    assert!(!crate::scc_session::allowed(
        &cp,
        OP_CREDENTIAL_RESET_REDEEM
    ));
    assert!(!allowed(&cp, OP_CREDENTIAL_RESET_REDEEM));
    assert!(!crate::scc_session::allowed(
        &Origin::Host,
        "internal.auz.credential_reset_issue"
    ));
}

/// DENY: a refusal and a lost race answer the one body, and a store failure is the 503 with no body naming the row;
/// ALLOW: a redeem answers the new generation.
#[test]
fn p2c_every_refusal_is_one_body_and_a_redeem_answers_its_generation() {
    let refused = redeem_answer(Ok(Redeem::Refused), &RID);
    let conflict = redeem_answer(Ok(Redeem::Conflict), &RID);
    assert_eq!(
        (refused.status, refused.body.as_slice()),
        (200, [0u8].as_slice())
    );
    assert_eq!(conflict.body, refused.body);
    let ok = redeem_answer(
        Ok(Redeem::Redeemed {
            credential: CredentialId::from_bytes(CRED).unwrap(),
            generation: 2,
        }),
        &RID,
    );
    assert_eq!(issue_wire::decode_redeem_result(&ok.body).unwrap(), Some(2));
    let failed = redeem_answer(
        Err(nv_stx_errors::NvStxError::builder(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE).build()),
        &RID,
    );
    assert_eq!(failed.status, 503);
    assert!(String::from_utf8_lossy(&failed.body).contains("AUZ_DEPENDENCY_UNAVAILABLE"));
}

/// The event names the target, its tenant and the credential (action 176, the System T2 stream) and carries no
/// details: never the token's hash or the verifier.
#[test]
fn p2c_the_audit_event_names_the_ids_and_never_the_secret() {
    let hash = nv_stx_auth::token::TokenHash::from_bytes([0x77; 32]);
    let a = RedeemAudit {
        credential: CredentialId::from_bytes(CRED).unwrap(),
        target: PrincipalId::from_bytes(USER).unwrap(),
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        generation: 1,
        first_credential: true,
    };
    let ev = RedeemEvent {
        event_id: [0xae; 16],
        node: [0x1e; 16],
        boot_epoch: 2,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
    };
    let bytes = nv_stx_telemetry::audit::encode(&ev.event(&a)).unwrap();
    let (draft, id) = ev.draft(&a).unwrap();
    assert_eq!((id, draft.len()), ([0xae; 16], bytes.len()));
    let decoded = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    let e = decoded.event();
    assert_eq!(
        (e.kind_code, e.action),
        (
            nv_stx_telemetry::audit::kinds::AUZ_CREDENTIAL_RESET_REDEEMED,
            ACTION
        )
    );
    let target = e.target.as_ref().unwrap();
    assert_eq!(
        (
            target.scope.as_ref().unwrap().tenant_id.as_slice(),
            target.resource_kind.as_str(),
            target.resource_id.as_slice()
        ),
        (TENANT.as_slice(), "credential", CRED.as_slice())
    );
    assert!(
        e.details
            .as_ref()
            .and_then(|d| d.details.as_ref())
            .is_none()
    );
    assert!(!bytes.windows(32).any(|w| w == hash.as_bytes()));
}
