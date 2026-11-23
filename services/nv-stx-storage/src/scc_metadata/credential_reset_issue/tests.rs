//! S4.10 P2 (b): the credential reset issue's checks ahead of any mint, read or write, the 201 that carries the token
//! once, every refusal (none naming the token), the T2 event it commits and the log it writes. Security-relevant: each
//! DENY is paired with its ALLOW. The issue's decision and writes over the gated store, and the redeem of the token this
//! answer carries, are CP-019's tests (`credential_reset_tests`, P2 (b)).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};

use nv_stx_auth::token::parse_reset;
use nv_stx_mgmt_api::dispatch::ScopeRef;

use super::*;
use crate::scc_metadata::allowed;

const RID: [u8; 16] = [0x41; 16];
const ME: [u8; 16] = [0x5a; 16];
const TENANT: [u8; 16] = [0x7a; 16];
const USER: [u8; 16] = [0x62; 16];
const CRED: [u8; 16] = [0x72; 16];
const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];

fn tenant() -> TenantId {
    TenantId::from_bytes(TENANT).unwrap()
}
fn user() -> PrincipalId {
    PrincipalId::from_bytes(USER).unwrap()
}
fn commit() -> CommitId {
    CommitId::from_bytes([0xc1; 16]).unwrap()
}
fn body(user: [u8; 16], ttl: u32, login: &[u8]) -> Vec<u8> {
    [user.as_slice(), &ttl.to_be_bytes(), login].concat()
}
/// The issue CP-023 sends: `[Tenant(t)]`, the user, 600 s and a login name, fields 4, 9 and 14 filled.
fn request() -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_CREDENTIAL_RESET_ISSUE.into(),
        target_chain: vec![ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: TENANT.to_vec(),
        }],
        body: body(USER, 600, b"acme.root"),
        deadline_unix_ms: 1,
        principal: Some(dispatch::PrincipalContext {
            principal_id: ME.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: Vec::new(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: FP.to_vec(),
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        principal_state_generation: 3,
        ..Default::default()
    }
}
fn detail_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    p["detail_code"].as_str().unwrap_or_default().to_owned()
}

/// ALLOW: CP-023 under host method 0x0101 reaches the issue. DENY: the agent's own dispatch, another provider, and
/// names near it (no redeem or other reset operation is admitted on this path).
#[test]
fn p2b_the_allowlist_names_the_issue_for_cp023_only() {
    let cp = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    let other = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-005".into(),
        release_digest: [0xc2; 32],
    };
    assert!(allowed(&cp, OP_CREDENTIAL_RESET_ISSUE));
    assert!(!allowed(&other, OP_CREDENTIAL_RESET_ISSUE));
    assert!(!allowed(&Origin::Host, OP_CREDENTIAL_RESET_ISSUE));
    for op in [
        "metadata.tenant_user.credential_reset.redeem",
        "metadata.tenant_user.credential_reset.create.x",
        "metadata.tenant_user.credential_reset",
    ] {
        assert!(!allowed(&cp, op), "{op}");
    }
}

/// A named change to a well-formed request.
type Mutation = (&'static str, fn(&mut DispatchRequest));

/// ALLOW: the request parses with its caller, tenant, user, lifetime and login (or none: a reset). DENY before any mint:
/// another chain, If-Match, a path parameter, a query, a zero tenant or user, a short body, a lifetime of 0 or over 24 h,
/// no field 4 or 14 (`ERR_MALFORMED_MESSAGE`); a login name outside the grammar (`MGT_FIELD_INVALID`).
#[test]
fn p2b_an_issue_request_is_checked_before_any_mint() {
    let i = issue_input(&request()).unwrap();
    assert_eq!(
        (i.caller.principal.as_bytes(), i.tenant, i.user, i.ttl_ms),
        (&ME, tenant(), user(), 600_000)
    );
    assert_eq!(i.login.as_ref().map(LoginName::as_str), Some("acme.root"));
    let mut reset = request();
    reset.body = body(USER, 86_400, b"");
    let i = issue_input(&reset).unwrap();
    assert_eq!((i.ttl_ms, i.login.is_none()), (86_400_000, true));
    let malformed: [Mutation; 13] = [
        ("system chain", |r| {
            r.target_chain[0].kind = ScopeKind::System as i32;
        }),
        ("two scopes", |r| {
            r.target_chain.push(r.target_chain[0].clone());
        }),
        ("if-match", |r| r.if_match = Some(0)),
        ("path parameter", |r| {
            r.path_params.push(dispatch::PathParam {
                name: "user_id".into(),
                value: "x".into(),
            });
        }),
        ("query", |r| {
            r.query.push(dispatch::PathParam {
                name: "x".into(),
                value: "y".into(),
            });
        }),
        ("zero tenant", |r| r.target_chain[0].id = vec![0; 16]),
        ("zero user", |r| r.body = body([0; 16], 600, b"")),
        ("short body", |r| r.body.truncate(19)),
        ("ttl 0", |r| r.body = body(USER, 0, b"")),
        ("ttl over 24 h", |r| r.body = body(USER, 86_401, b"")),
        ("no principal", |r| r.principal = None),
        ("no generation", |r| r.principal_state_generation = 0),
        ("no idempotency", |r| r.idempotency = None),
    ];
    for (why, f) in malformed {
        let mut r = request();
        f(&mut r);
        assert_eq!(
            issue_input(&r).err(),
            Some(err::ERR_MALFORMED_MESSAGE),
            "{why}"
        );
    }
    for login in [b"Bad Name".as_slice(), b"\xff\xfe", b" acme"] {
        let mut r = request();
        r.body = body(USER, 600, login);
        assert_eq!(
            issue_input(&r).err(),
            Some(nv_stx_errors::mgt::MGT_FIELD_INVALID)
        );
    }
}

/// Runs `f` with an INFO-level subscriber and answers its output beside the result.
fn captured_log<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let out = tracing::subscriber::with_default(sub, || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// CP-019's unknown commit outcome, carrying the commit it reconciles by (SEAM-20 INV-ERR-13).
fn ambiguous_error() -> nv_stx_errors::NvStxError {
    nv_stx_errors::NvStxError::builder(nv_stx_errors::md::MD_AMBIGUOUS_COMMIT)
        .reconcile(nv_stx_errors::ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit().as_bytes()),
        })
        .build()
}

fn issued() -> Issue {
    Issue::Issued {
        credential: CredentialId::from_bytes(CRED).unwrap(),
        expires_at_ms: 1_800_000_600_000,
        audit_seq: 3,
        audit_event_id: [0xae; 16],
    }
}

/// ALLOW: a committed issue answers 201 with the token once: it parses (`parse_reset`, the redeem's own parser) to the
/// user's tenant, the user and the credential, and to the hash CP-019 stored; the System T2 `AuditRef` at the head seq.
/// A replay answers the credential with `token: null` and `already_delivered`. The log of both names no token, secret
/// characters or hash.
#[test]
fn p2b_the_answer_delivers_the_token_once_and_the_log_never_names_it() {
    let secret = ResetSecret::draw().unwrap();
    let (r, log) =
        captured_log(|| issue_answer(Ok(issued()), &secret, tenant(), user(), &RID, commit()));
    assert_eq!(r.status, 201);
    let b: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let token = b["token"].as_str().unwrap();
    assert_eq!(token.len(), 113);
    let (at, hash) = parse_reset(token).unwrap();
    assert_eq!(
        (at.tenant, at.principal, at.credential),
        (TENANT, USER, CRED)
    );
    assert!(hash.ct_eq(&secret.hash()), "the hash CP-019 stored");
    assert_eq!(
        (
            b["credential_id"].as_str(),
            b["expires_at_ms"].as_u64(),
            b.get("token_status")
        ),
        (
            Some(CredentialId::from_bytes(CRED).unwrap().to_text().as_str()),
            Some(1_800_000_600_000),
            None
        )
    );
    let a = nv_stx_telemetry::audit::decode_audit_ref(&r.audit_ref).unwrap();
    let stream = a.stream.unwrap();
    assert_eq!(
        (
            stream.stream_kind,
            stream.scope.unwrap().kind,
            a.event_id.as_slice()
        ),
        (
            nv_stx_telemetry::audit::proto::StreamKind::T2 as i32,
            nv_stx_telemetry::audit::proto::ScopeKind::System as i32,
            [0xae; 16].as_slice()
        )
    );
    // SEAM-14 INV-AUZ-42: the log names neither the token nor its secret half nor its hash
    let hex: String = secret
        .hash()
        .as_bytes()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    assert!(log.contains("credential reset issue"), "{log}");
    for needle in [token, &token[70..], "nvx1p_", hex.as_str()] {
        assert!(!log.contains(needle), "{log}");
    }
    // the replay: the credential, no token
    let replayed = Issue::Replayed {
        credential: CredentialId::from_bytes(CRED).unwrap(),
        audit_seq: 3,
        audit_event_id: [0xae; 16],
    };
    let again = issue_answer(Ok(replayed), &secret, tenant(), user(), &RID, commit());
    assert_eq!((again.status, &again.audit_ref), (201, &r.audit_ref));
    let b: serde_json::Value = serde_json::from_slice(&again.body).unwrap();
    assert!(b["token"].is_null());
    assert_eq!(b["token_status"], "already_delivered");
    assert!(!String::from_utf8_lossy(&again.body).contains("nvx1p_"));
}

/// DENY: every refusal answers its registered problem with nothing of the token: an absent, foreign, system-home or
/// inactive user is the concealed 404; a login for a user with a credential, none for one without, a taken login is
/// 409 `DM_ILLEGAL_TRANSITION`; a conflict is `MD_CONFLICT`; an unknown outcome carries the commit to reconcile by.
#[test]
fn p2b_every_refusal_is_its_problem_and_never_names_the_token() {
    let secret = ResetSecret::draw().unwrap();
    let cases = [
        (
            Ok(Issue::Refused(IssueRefusal::Principal)),
            "ERR_CONCEALED_NOT_FOUND",
        ),
        (
            Ok(Issue::Refused(IssueRefusal::HasCredential)),
            "DM_ILLEGAL_TRANSITION",
        ),
        (
            Ok(Issue::Refused(IssueRefusal::NoCredential)),
            "DM_ILLEGAL_TRANSITION",
        ),
        (
            Ok(Issue::Refused(IssueRefusal::LoginTaken)),
            "DM_ILLEGAL_TRANSITION",
        ),
        (
            Ok(Issue::Refused(IssueRefusal::Lifetime)),
            "MGT_FIELD_INVALID",
        ),
        (Ok(Issue::Conflict), "MD_CONFLICT"),
        (
            Err(nv_stx_errors::NvStxError::builder(auz::AUZ_DENIED).build()),
            "AUZ_DENIED",
        ),
        (Err(ambiguous_error()), "MD_AMBIGUOUS_COMMIT"),
    ];
    for (result, code) in cases {
        let (r, log) =
            captured_log(|| issue_answer(result, &secret, tenant(), user(), &RID, commit()));
        // a concealed code renders no detail code (its 404 names nothing); every other one is named
        let want = if code == "ERR_CONCEALED_NOT_FOUND" {
            assert_eq!(r, problem(err::ERR_CONCEALED_NOT_FOUND, &RID));
            ""
        } else {
            code
        };
        assert_eq!(detail_code(&r), want);
        assert!(r.status >= 400 && r.audit_ref.is_empty(), "{code}");
        let text = String::from_utf8_lossy(&r.body);
        assert!(!text.contains("nvx1p_"), "{text}");
        assert!(!log.contains("nvx1p_"), "{log}");
    }
    let ambiguous = issue_answer(
        Err(ambiguous_error()),
        &secret,
        tenant(),
        user(),
        &RID,
        commit(),
    );
    assert!(String::from_utf8_lossy(&ambiguous.body).contains(&commit().to_text()));
}

/// The T2 event the issue commits: kind `auz.credential_reset.issued`, the System T2 stream, action 173, actor the
/// issuer, target the user in its tenant, details the IDs, expiry and kind; it passes the SEAM-18 codec and holds no
/// byte of the token's hash.
#[test]
fn p2b_the_audit_event_names_the_ids_and_never_the_token() {
    use nv_stx_telemetry::audit::proto::{ScopeKind as Tel, audit_details::Details};
    let secret = ResetSecret::draw().unwrap();
    let a = IssueAudit {
        credential: CredentialId::from_bytes(CRED).unwrap(),
        target: user(),
        issued_by: PrincipalId::from_bytes(ME).unwrap(),
        expires_at_ms: 1_800_000_600_000,
        first_credential: true,
    };
    let ev = ResetEvent {
        event_id: [0xae; 16],
        node: [0x1e; 16],
        boot_epoch: 2,
        tenant: tenant(),
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    };
    let bytes = nv_stx_telemetry::audit::encode(&ev.event(&a)).unwrap();
    let (draft, id) = ev.draft(&a).unwrap();
    assert_eq!((id, draft.len()), ([0xae; 16], bytes.len()));
    let decoded = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    let e = decoded.event();
    assert_eq!(
        (e.kind_code, e.action),
        (
            nv_stx_telemetry::audit::kinds::AUZ_CREDENTIAL_RESET_ISSUED,
            ACTION
        )
    );
    let target = e.target.as_ref().unwrap();
    assert_eq!(
        (
            target.scope.as_ref().unwrap().kind,
            target.resource_kind.as_str(),
            target.resource_id.as_slice()
        ),
        (Tel::Tenant as i32, "principal", USER.as_slice())
    );
    let Some(Details::AuzCredentialResetIssued(d)) =
        e.details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("details");
    };
    assert_eq!(
        (
            d.principal_id.as_slice(),
            d.credential_id.as_slice(),
            d.expires_at_ms,
            d.first_credential
        ),
        (USER.as_slice(), CRED.as_slice(), 1_800_000_600_000, true)
    );
    assert_eq!(d.common.as_ref().unwrap().operation_name, OPERATION);
    let h = secret.hash();
    assert!(!bytes.windows(32).any(|w| w == h.as_bytes()));
}
