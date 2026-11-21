//! S4.14 the agent's key route over a scripted storage and a recording CP-023: ALLOW carries `kms_op` (op, the digest
//! of the exact `op_body`, the session) and yields the hop with storage's assertion byte for byte; a principal storage
//! does not allow (an operator or read-only binding: CONCEALED) gets the concealed 404 and CP-023 is never asked; an
//! ALLOW without its assertion is never acted on; the KMS's list answer maps to the `KeyList` JSON.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::sync::Mutex;

use nv_stx_auth::authz_evaluate::{Answer, EvaluateRequest, decode_request, encode_result_minted};
use nv_stx_auth::session::{Assurance, Restriction};
use nv_stx_kms_proto::admin::{KeySummary, KeyVersionInfo};
use nv_stx_mgmt_api::discovery::ProviderRole;
use nv_stx_mgmt_api::dispatch::DispatchResponse;
use nv_stx_mgmt_api::scc::{HandlerRole, ProviderOrigin};
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId, TenantId};
use nv_stx_types::principal::PrincipalKind;

use super::super::cluster_session::SccFailure;
use super::*;

const PATH: &str = "/v1/namespaces/ns_01h00000000000000000000035/keys";
/// The item route's path: the list's, then a lineage's `ky_` text.
fn get_path() -> String {
    format!("{PATH}/{}", key().to_text())
}
fn key() -> KeyId {
    KeyId::from_bytes([0x4B; 16]).unwrap()
}
const MINTED: &[u8] = b"\x84cose-sign1-as-storage-minted";

/// Storage: answers `answer` with `assertion` and records each decoded request.
struct Storage {
    answer: Answer,
    assertion: Option<&'static [u8]>,
    seen: Mutex<Vec<EvaluateRequest>>,
}

impl StorageScc for Storage {
    fn dispatch(
        &self,
        handler: HandlerRole,
        request: &DispatchRequest,
    ) -> Result<DispatchResponse, SccFailure> {
        assert_eq!(handler, HandlerRole::Authorization);
        let rq = decode_request(&request.body).unwrap();
        self.seen.lock().unwrap().push(rq.clone());
        let assertion = matches!(self.answer, Answer::Allow { .. })
            .then_some(self.assertion)
            .flatten();
        Ok(DispatchResponse {
            status: 200,
            body: encode_result_minted(&rq, self.answer, assertion),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }
    fn forward(
        &self,
        _: HandlerRole,
        _: &[u8; 16],
        _: &[u8],
        _: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure> {
        panic!("the key route never forwards")
    }
}

/// CP-023: records the routed request and answers `answer` (a `KmsAdminResult`).
struct Cp023 {
    answer: Vec<u8>,
    seen: Mutex<Vec<(ProviderRole, DispatchRequest)>>,
}

impl RouteHandler for Cp023 {
    fn dispatch(
        &self,
        role: ProviderRole,
        request: &DispatchRequest,
        _: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<nv_stx_mgmt_api::dispatch::DispatchResponse, RouteFailure> {
        self.seen.lock().unwrap().push((role, request.clone()));
        Ok(DispatchResponse {
            status: 200,
            body: self.answer.clone(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }
}

fn session() -> VerifiedClusterSession {
    VerifiedClusterSession {
        session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
        principal_id: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
        principal_kind: PrincipalKind::LocalUser,
        principal_home: PrincipalHome::Tenant(TenantId::from_bytes([0x0E; 16]).unwrap()),
        audience: Audience::ClusterMgmt(ClusterId::from_bytes([0x09; 16]).unwrap()),
        assurance: Assurance::new(2, 3).unwrap(),
        principal_state_generation: PrincipalStateGeneration::new(4).unwrap(),
        access_expires_at_ms: 2,
        restriction: Restriction::None,
        auth_time_ms: 1,
        absolute_expires_at_ms: 3,
    }
}

fn list_result() -> Vec<u8> {
    KmsAdminResult {
        status: STATUS_OK,
        body: ListKeysAnswer {
            keys: vec![KeySummary {
                key_id: vec![0x4B; 16],
                current_active: 2,
                next_version: 3,
            }],
            more: false,
        }
        .encode_body()
        .unwrap()
        .to_vec(),
        approval_id: Vec::new(),
        audit_index: 9,
        detail: String::new(),
    }
    .encode_body()
    .unwrap()
    .to_vec()
}

/// A `KmsAdminResult` with status OK carrying `body`.
fn ok_result(body: Vec<u8>) -> Vec<u8> {
    KmsAdminResult {
        status: STATUS_OK,
        body,
        approval_id: Vec::new(),
        audit_index: 9,
        detail: String::new(),
    }
    .encode_body()
    .unwrap()
    .to_vec()
}

/// The KMS's `GetKey` answer for [`key`]: version 1 `DecryptOnly`, version 2 `Active`, next 3.
fn get_result() -> Vec<u8> {
    ok_result(
        GetKeyAnswer {
            key_id: key().as_bytes().to_vec(),
            current_active: 2,
            next_version: 3,
            versions: vec![
                KeyVersionInfo {
                    version: 1,
                    state: 2,
                    decrypt_only_since_ms: 0,
                },
                KeyVersionInfo {
                    version: 2,
                    state: 1,
                    decrypt_only_since_ms: 0,
                },
            ],
            more: false,
        }
        .encode_body()
        .unwrap()
        .to_vec(),
    )
}

/// A `KmsAdminResult` refusing with the KMS's code `detail`.
fn refused(detail: &str) -> Vec<u8> {
    KmsAdminResult {
        status: STATUS_REFUSED,
        body: Vec::new(),
        approval_id: Vec::new(),
        audit_index: 0,
        detail: detail.into(),
    }
    .encode_body()
    .unwrap()
    .to_vec()
}

fn run(
    answer: Answer,
    assertion: Option<&'static [u8]>,
) -> (Result<Routed, Refused>, Arc<Storage>, Arc<Cp023>) {
    run_at(PATH, &session(), list_result(), answer, assertion)
}

/// The route at `path` for `session`, storage answering `answer` with `assertion` and CP-023 answering `kms`.
fn run_at(
    path: &str,
    session: &VerifiedClusterSession,
    kms: Vec<u8>,
    answer: Answer,
    assertion: Option<&'static [u8]>,
) -> (Result<Routed, Refused>, Arc<Storage>, Arc<Cp023>) {
    run_with("GET", path, Ok(None), &[], session, kms, answer, assertion)
}

/// The route `method path` with `idempotency_key` and `body`, otherwise as [`run_at`].
#[allow(clippy::too_many_arguments)]
fn run_with(
    method: &str,
    path: &str,
    idempotency_key: Result<Option<&str>, ()>,
    body: &[u8],
    session: &VerifiedClusterSession,
    kms: Vec<u8>,
    answer: Answer,
    assertion: Option<&'static [u8]>,
) -> (Result<Routed, Refused>, Arc<Storage>, Arc<Cp023>) {
    let storage = Arc::new(Storage {
        answer,
        assertion,
        seen: Mutex::new(Vec::new()),
    });
    let cp023 = Arc::new(Cp023 {
        answer: kms,
        seen: Mutex::new(Vec::new()),
    });
    let d = KeysDispatch::new(
        Arc::clone(&cp023) as Arc<dyn RouteHandler>,
        Arc::clone(&storage) as Arc<dyn StorageScc>,
    );
    let (row, params) = nv_stx_mgmt_api::route::resolve(method, path).unwrap();
    let input = RouteInput {
        row,
        path,
        params: &params,
        if_match: Ok(None),
        idempotency_key,
        body,
        query: None,
    };
    let rid = RequestId::from_bytes([0x16; 16]).unwrap();
    let out = d.run(session, || panic!("no STALE in these cases"), &input, &rid);
    (out, storage, cp023)
}

/// The management HTTP status of `code`.
fn status_of(code: ErrorCode) -> u16 {
    nv_stx_errors::map::problem::http_status_for(nv_stx_errors::registry::lookup(code).unwrap())
}

const ALLOW: Answer = Answer::Allow {
    policy_generation: 5,
};

/// ALLOW: the evaluate carried `kms_op` for exactly the body sent; the hop is (op, that body, storage's assertion)
/// byte for byte, to `ProductAdmin`, at field 14 = the session's generation; the answer is the `KeyList` JSON.
#[test]
fn s414_allow_sends_the_hop_storage_minted_and_maps_the_list() {
    let (out, storage, cp023) = run(
        Answer::Allow {
            policy_generation: 5,
        },
        Some(MINTED),
    );
    let Ok(Routed::Ok(200, body, None)) = out else {
        panic!("not a 200: {out:?}")
    };
    let rq = storage.seen.lock().unwrap()[0].clone();
    assert_eq!(rq.action.as_str(), "mgmt:namespaces.keys.list");
    let kms = rq.kms_op.expect("kms_op asked");
    let body_sent = list_op_body().unwrap();
    assert_eq!(u32::from(kms.op), kms::OP_GET_KEY);
    assert_eq!(kms.op_digest, nv_stx_package::sha256(&body_sent));
    assert_eq!(kms.session_id, session().session_id);
    let seen = cp023.seen.lock().unwrap();
    let (role, outer) = &seen[0];
    assert_eq!(*role, ProviderRole::ProductAdmin);
    let hop = outer.kms_admin.as_ref().expect("the hop");
    assert_eq!(hop.kms_op, kms::OP_GET_KEY);
    assert_eq!(hop.op_body, body_sent);
    assert_eq!(hop.authorization_assertion, MINTED);
    assert_eq!(outer.principal_state_generation, 4);
    assert_eq!(outer.operation, OPERATION);
    // the decoded op body is the list query
    let q = GetKeyBody::decode_body(&hop.op_body).unwrap();
    assert_eq!(q.sub_op, kms::KEY_QUERY_LIST);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["more"], false);
    assert_eq!(json["keys"][0]["current_active"], "2");
    assert_eq!(json["keys"][0]["next_version"], "3");
    assert!(
        json["keys"][0]["key_id"]
            .as_str()
            .unwrap()
            .starts_with("ky_")
    );
    // the hop never leaks into a dispatch request's Debug
    assert!(!format!("{outer:?}").contains("cose-sign1"));
}

/// DENY: a principal storage does not allow (an operator or read-only binding answers CONCEALED) gets the concealed
/// 404 and CP-023 is never asked; nothing carries a hop.
#[test]
fn s414_a_non_admin_principal_is_refused_and_cp023_never_asked() {
    let (out, _, cp023) = run(Answer::Concealed, None);
    assert_eq!(out, Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND)));
    assert!(cp023.seen.lock().unwrap().is_empty());
    let (out, _, cp023) = run(
        Answer::Unavailable(nv_stx_auth::authz_evaluate::Unavailable::Dependency),
        None,
    );
    assert_eq!(out, Err(Refused::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE)));
    assert!(cp023.seen.lock().unwrap().is_empty());
}

/// DENY: an ALLOW without the assertion is not this request's answer (`ERR_INTERNAL`); no hop is sent.
#[test]
fn s414_an_allow_without_its_assertion_sends_nothing() {
    let (out, _, cp023) = run(
        Answer::Allow {
            policy_generation: 5,
        },
        None,
    );
    assert_eq!(out, Err(Refused::Code(err::ERR_INTERNAL)));
    assert!(cp023.seen.lock().unwrap().is_empty());
}

/// The answer mapping: a KMS refusal is 403 `AUZ_DENIED`; a body that is not a list is 503.
#[test]
fn s414_the_kms_answer_maps_to_json_or_a_refusal() {
    // (pilot review H1) only the KMS's own authorization decision is final
    assert_eq!(
        key_list(&refused("AUZ_DENIED")),
        Err(Refused::Code(auz::AUZ_DENIED))
    );
    assert_eq!(
        key_list(&refused("AUZ_NOT_FOUND")),
        Err(Refused::Code(auz::AUZ_NOT_FOUND))
    );
    // a KMS that cannot answer is a retryable 503, never a denial of an authorized caller
    for detail in [
        "KMS_SEALED",
        "KMS_NOT_LEADER",
        "AUZ_TIME_UNTRUSTED",
        "AUZ_DEPENDENCY_UNAVAILABLE",
        "ID_REVOCATION_FEED_STALE",
        "KMS_ASSERTION_INVALID",
        "ERR_INTERNAL",
        "SOMETHING_NEW",
    ] {
        assert_eq!(
            key_list(&refused(detail)),
            Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE)),
            "{detail}"
        );
    }
    assert_eq!(
        key_list(b"\x00junk"),
        Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
    );
}

/// ALLOW (`namespaces.keys.get`): the path's `{key_id}` routes to the item row; the evaluate is asked for
/// `mgmt:namespaces.keys.get` with `kms_op` over exactly the body sent, `GetKeyBody { key_id: the path's, sub_op: GET,
/// after_version: 0 }`; the hop carries storage's assertion; the KMS's `GetKeyAnswer` is the 200 `KeyDetail` JSON.
#[test]
fn s414_get_allow_sends_the_get_body_and_maps_the_key_detail() {
    let path = get_path();
    let (row, params) = nv_stx_mgmt_api::route::resolve("GET", &path).unwrap();
    assert_eq!(row.operation.0, GET_OPERATION);
    assert_eq!(params[1], ("key_id", key().to_text().as_str()));
    let (out, storage, cp023) = run_at(&path, &session(), get_result(), ALLOW, Some(MINTED));
    let Ok(Routed::Ok(200, body, None)) = out else {
        panic!("not a 200: {out:?}")
    };
    let rq = storage.seen.lock().unwrap()[0].clone();
    assert_eq!(rq.action.as_str(), "mgmt:namespaces.keys.get");
    let body_sent = get_op_body(key()).unwrap();
    let kms_op = rq.kms_op.expect("kms_op asked");
    assert_eq!(u32::from(kms_op.op), kms::OP_GET_KEY);
    assert_eq!(kms_op.op_digest, nv_stx_package::sha256(&body_sent));
    let seen = cp023.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (role, outer) = &seen[0];
    assert_eq!(*role, ProviderRole::ProductAdmin);
    assert_eq!(outer.operation, GET_OPERATION);
    let hop = outer.kms_admin.as_ref().expect("the hop");
    assert_eq!(hop.kms_op, kms::OP_GET_KEY);
    assert_eq!(hop.op_body, body_sent);
    assert_eq!(hop.authorization_assertion, MINTED);
    assert_eq!(
        GetKeyBody::decode_body(&hop.op_body).unwrap(),
        GetKeyBody {
            key_id: key().as_bytes().to_vec(),
            after_version: 0,
            sub_op: kms::KEY_QUERY_GET,
        }
    );
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "key_id": key().to_text(),
            "current_active": "2",
            "next_version": "3",
            "versions": [
                { "version": "1", "state": "decrypt_only" },
                { "version": "2", "state": "active" },
            ],
            "more": false,
        })
    );
}

/// DENY (`namespaces.keys.get`): a tenant principal storage does not allow (no `namespace.key-admin` on the namespace:
/// CONCEALED) gets the concealed 404 and nothing reaches CP-023; a system principal is 403 `AUZ_DENIED` before storage
/// is even asked.
#[test]
fn s414_get_deny_without_key_admin_nothing_reaches_the_kms_hop() {
    let (out, storage, cp023) = run_at(
        &get_path(),
        &session(),
        get_result(),
        Answer::Concealed,
        None,
    );
    assert_eq!(out, Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND)));
    assert_eq!(storage.seen.lock().unwrap().len(), 1);
    assert!(cp023.seen.lock().unwrap().is_empty());
    let system = VerifiedClusterSession {
        principal_home: PrincipalHome::System,
        ..session()
    };
    let (out, storage, cp023) = run_at(&get_path(), &system, get_result(), ALLOW, Some(MINTED));
    assert_eq!(out, Err(Refused::Code(auz::AUZ_DENIED)));
    assert_eq!(status_of(auz::AUZ_DENIED), 403);
    assert!(storage.seen.lock().unwrap().is_empty());
    assert!(cp023.seen.lock().unwrap().is_empty());
}

/// A `{key_id}` that is not `ky_` text (another kind's prefix, garbage, the all-zero ID) is 400 `DM_INVALID_ID`, and
/// neither storage nor CP-023 is asked.
#[test]
fn s414_get_a_malformed_key_id_is_400_and_nothing_is_dispatched() {
    let zero = format!("ky_{}", "0".repeat(26));
    let other_kind = NamespaceId::from_bytes([0x4B; 16]).unwrap().to_text();
    for bad in ["not-a-key", zero.as_str(), other_kind.as_str()] {
        let (out, storage, cp023) = run_at(
            &format!("{PATH}/{bad}"),
            &session(),
            get_result(),
            ALLOW,
            Some(MINTED),
        );
        assert_eq!(out, Err(Refused::Code(dm::DM_INVALID_ID)), "{bad}");
        assert!(storage.seen.lock().unwrap().is_empty(), "{bad}");
        assert!(cp023.seen.lock().unwrap().is_empty(), "{bad}");
    }
    assert_eq!(status_of(dm::DM_INVALID_ID), 400);
}

/// The KMS's answer to the item: its `AUZ_NOT_FOUND` (no such lineage in the namespace) is a 404, its `AUZ_DENIED` a
/// 403; an answer for another lineage, a list answer or an unknown version state is 503, never rendered.
#[test]
fn s414_get_kms_refusals_and_foreign_answers_map() {
    let (out, _, cp023) = run_at(
        &get_path(),
        &session(),
        refused("AUZ_NOT_FOUND"),
        ALLOW,
        Some(MINTED),
    );
    assert_eq!(out, Err(Refused::Code(auz::AUZ_NOT_FOUND)));
    assert_eq!(status_of(auz::AUZ_NOT_FOUND), 404);
    assert_eq!(cp023.seen.lock().unwrap().len(), 1);
    assert_eq!(
        key_detail(&refused("AUZ_DENIED"), key()),
        Err(Refused::Code(auz::AUZ_DENIED))
    );
    assert_eq!(
        key_detail(&refused("KMS_SEALED"), key()),
        Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE))
    );
    let other = KeyId::from_bytes([0x4C; 16]).unwrap();
    assert_eq!(
        key_detail(&get_result(), other),
        Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
    );
    assert_eq!(
        key_detail(&list_result(), key()),
        Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
    );
}

/// The rotate route's path for [`key`].
fn rotate_path() -> String {
    format!("{}/rotate", get_path())
}
/// The revoke route's path for [`key`].
fn revoke_path() -> String {
    format!("{}/revoke", get_path())
}
const IDEM: &str = "s414-rotate-key-0001";
const REVOKE_BODY: &[u8] = br#"{"version":"2","reason":"key_compromised"}"#;

/// The rotate or revoke route at `path` with `key` and `body`, the KMS answering `kms` and storage `answer`.
fn post(
    path: &str,
    key: Result<Option<&str>, ()>,
    body: &[u8],
    kms: Vec<u8>,
    answer: Answer,
) -> (Result<Routed, Refused>, Arc<Storage>, Arc<Cp023>) {
    run_with(
        "POST",
        path,
        key,
        body,
        &session(),
        kms,
        answer,
        Some(MINTED),
    )
}

/// ALLOW (`namespaces.keys.rotate`): the evaluate is asked for `mgmt:namespaces.keys.rotate` with op `0x0220` over
/// exactly `RotateKeyBody { key_id: the path's, sub_op: ROTATE }`; the hop carries that op and body and the request's
/// SEAM-20 binding (its key's fingerprint, never the key); the KMS's empty OK is the 200 `KeyChanged`.
#[test]
fn s414_rotate_allow_sends_op_0220_with_its_binding_and_maps_key_changed() {
    let (out, storage, cp023) = post(
        &rotate_path(),
        Ok(Some(IDEM)),
        &[],
        ok_result(Vec::new()),
        ALLOW,
    );
    let Ok(Routed::Ok(200, body, None)) = out else {
        panic!("not a 200: {out:?}")
    };
    let rq = storage.seen.lock().unwrap()[0].clone();
    assert_eq!(rq.action.as_str(), "mgmt:namespaces.keys.rotate");
    let body_sent = rotate_op_body(key()).unwrap();
    let kms_op = rq.kms_op.expect("kms_op asked");
    assert_eq!(u32::from(kms_op.op), kms::OP_ROTATE_KEY);
    assert_eq!(kms_op.op_digest, nv_stx_package::sha256(&body_sent));
    let seen = cp023.seen.lock().unwrap();
    let (_, outer) = &seen[0];
    assert_eq!(outer.operation, ROTATE_OPERATION);
    let hop = outer.kms_admin.as_ref().expect("the hop");
    assert_eq!(hop.kms_op, kms::OP_ROTATE_KEY);
    assert_eq!(hop.op_body, body_sent);
    assert_eq!(
        RotateKeyBody::decode_body(&hop.op_body).unwrap(),
        RotateKeyBody {
            key_id: key().as_bytes().to_vec(),
            sub_op: kms::ROTATE_SUB_OP_ROTATE,
        }
    );
    let binding = outer.idempotency.as_ref().expect("the binding");
    let fp = nv_stx_errors::idempotency::key_fingerprint(&nv_stx_package::sha256(
        &nv_stx_errors::idempotency::key_fingerprint_input(IDEM.as_bytes()).unwrap(),
    ));
    assert_eq!(binding.key_fingerprint, fp.to_vec());
    assert_eq!(binding.binding_digest.len(), 32);
    assert_eq!(
        binding.actor_key_digest,
        actor_key_digest(session().principal_id.as_bytes(), IDEM).to_vec()
    );
    assert!(!format!("{outer:?}").contains(IDEM));
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "key_id": key().to_text(), "change": "rotated", "audit_index": "9" })
    );
}

/// ALLOW (`namespaces.keys.revoke`): the strict body names the version and the reason; the op is `0x0222` over
/// `RevokeKeyBody { key_id, version, reason }`; the KMS's empty OK is `KeyChanged` with `change: revoked`. The same key
/// with another body keeps its fingerprint but not its binding, so the KMS answers it as a reuse.
#[test]
fn s414_revoke_allow_sends_op_0222_from_its_body() {
    let (out, storage, cp023) = post(
        &revoke_path(),
        Ok(Some(IDEM)),
        REVOKE_BODY,
        ok_result(Vec::new()),
        ALLOW,
    );
    let Ok(Routed::Ok(200, body, None)) = out else {
        panic!("not a 200: {out:?}")
    };
    let rq = storage.seen.lock().unwrap()[0].clone();
    assert_eq!(rq.action.as_str(), "mgmt:namespaces.keys.revoke");
    assert_eq!(u32::from(rq.kms_op.unwrap().op), kms::OP_REVOKE_KEY);
    let seen = cp023.seen.lock().unwrap();
    let hop = seen[0].1.kms_admin.as_ref().unwrap();
    assert_eq!(hop.kms_op, kms::OP_REVOKE_KEY);
    assert_eq!(
        RevokeKeyBody::decode_body(&hop.op_body).unwrap(),
        RevokeKeyBody {
            key_id: key().as_bytes().to_vec(),
            version: 2,
            reason: 2,
        }
    );
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["change"], "revoked");
    let first = seen[0].1.idempotency.clone().unwrap();
    drop(seen);
    let (_, _, cp023) = post(
        &revoke_path(),
        Ok(Some(IDEM)),
        br#"{"version":"2","reason":"policy_change"}"#,
        ok_result(Vec::new()),
        ALLOW,
    );
    let second = cp023.seen.lock().unwrap()[0].1.idempotency.clone().unwrap();
    assert_eq!(first.key_fingerprint, second.key_fingerprint);
    assert_ne!(first.binding_digest, second.binding_digest);
}

/// DENY: a rotate or revoke without one Idempotency-Key, or a revoke whose body is not exactly `{version, reason}`
/// (another member, a zero or non-decimal version, a billing reason, not JSON) or is over its bound, is refused before
/// storage or CP-023 is asked.
#[test]
fn s414_rotate_and_revoke_refuse_before_anything_is_asked() {
    for (path, key, body, want) in [
        (
            rotate_path(),
            Ok(None),
            &b""[..],
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            rotate_path(),
            Err(()),
            &b""[..],
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_INVALID),
        ),
        // 16-128 bytes of [A-Za-z0-9._~-] (SEAM-20 §3.16)
        (
            rotate_path(),
            Ok(Some("too-short")),
            &b""[..],
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_INVALID),
        ),
        (
            revoke_path(),
            Ok(None),
            REVOKE_BODY,
            Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        ),
        (
            revoke_path(),
            Ok(Some(IDEM)),
            &br#"{"version":"2","reason":"key_compromised","x":1}"#[..],
            Refused::Code(mgt::MGT_FIELD_INVALID),
        ),
        (
            revoke_path(),
            Ok(Some(IDEM)),
            &br#"{"version":"0","reason":"key_compromised"}"#[..],
            Refused::Code(mgt::MGT_FIELD_INVALID),
        ),
        (
            revoke_path(),
            Ok(Some(IDEM)),
            &br#"{"version":2,"reason":"key_compromised"}"#[..],
            Refused::Code(mgt::MGT_FIELD_INVALID),
        ),
        (
            revoke_path(),
            Ok(Some(IDEM)),
            &br#"{"version":"2","reason":"billing"}"#[..],
            Refused::Code(mgt::MGT_FIELD_INVALID),
        ),
        (
            revoke_path(),
            Ok(Some(IDEM)),
            &b"not json"[..],
            Refused::Code(mgt::MGT_FIELD_INVALID),
        ),
        (
            revoke_path(),
            Ok(Some(IDEM)),
            &[b' '; 257][..],
            Refused::Status(err::ERR_LIMIT_EXCEEDED, 413),
        ),
    ] {
        let (out, storage, cp023) = post(&path, key, body, ok_result(Vec::new()), ALLOW);
        assert_eq!(
            out,
            Err(want),
            "{path} {key:?} {}",
            String::from_utf8_lossy(body)
        );
        assert!(storage.seen.lock().unwrap().is_empty());
        assert!(cp023.seen.lock().unwrap().is_empty());
    }
    assert_eq!(status_of(err::ERR_IDEMPOTENCY_KEY_REQUIRED), 400);
    assert_eq!(status_of(mgt::MGT_FIELD_INVALID), 422);
}

/// DENY: a principal storage does not allow to rotate (CONCEALED) gets the concealed 404 and nothing reaches the KMS
/// hop; the KMS's own refusals of a transition (`KMS_STATE_CONFLICT`) or of a reused key are 409.
#[test]
fn s414_rotate_deny_and_kms_conflicts() {
    let (out, _, cp023) = post(
        &rotate_path(),
        Ok(Some(IDEM)),
        &[],
        ok_result(Vec::new()),
        Answer::Concealed,
    );
    assert_eq!(out, Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND)));
    assert!(cp023.seen.lock().unwrap().is_empty());
    for (detail, code) in [
        ("KMS_STATE_CONFLICT", nv_stx_errors::kms::KMS_STATE_CONFLICT),
        (
            "ERR_IDEMPOTENCY_KEY_REUSED",
            err::ERR_IDEMPOTENCY_KEY_REUSED,
        ),
    ] {
        let (out, _, _) = post(
            &revoke_path(),
            Ok(Some(IDEM)),
            REVOKE_BODY,
            refused(detail),
            ALLOW,
        );
        assert_eq!(out, Err(Refused::Code(code)), "{detail}");
        assert_eq!(status_of(code), 409, "{detail}");
    }
    // a KMS answer with a body is not a rotation's answer
    assert_eq!(
        key_changed(&get_result(), key(), "rotated"),
        Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
    );
}
