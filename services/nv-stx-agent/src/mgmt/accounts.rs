//! Node-local accounts (S0.7 WP-M0-07 task 7; SEAM-14 §3.19 node roles): `GET /v1/system/accounts`,
//! `POST /v1/system/accounts` and `POST /v1/system/accounts/{principal_id}/disable`, each node.admin's alone (the
//! claim's restricted host-maintenance session is refused, as every other node.admin route). A node administrator
//! grants only `node.operator` and `node.read-only` (`nv_stx_auth::node::accounts`); each change is one batch of its
//! `0x8060` record and its J1 audit record (`mgt.account.created`, `mgt.account.disabled`).

use std::sync::{Arc, Mutex};

use nv_stx_auth::local::{CredentialState, LoginName, SecretBytes, StoreError};
use nv_stx_auth::node::accounts::{NewAccountError, new_account};
use nv_stx_auth::node::journal::AccountRecord;
use nv_stx_errors::{auz, err};
use nv_stx_mgmt_api::accounts::{AccountCreateRequest, AccountList, AccountView};
use nv_stx_types::id::{CredentialId, PrincipalId, RequestId};
use tokio::io::AsyncRead;

use nv_stx_auth::session::VerifiedSession;

use super::listener::OsEntropy;
use super::local::{ClaimHost, Refusal, request_reconcile};
use super::session::{Answer, Head, read_body};
use crate::bootstrap_store::{AccountWrite, Disable};

/// `action` of `mgt.account.created`: SEAM-17's MGT audit_code 39, `system.accounts.create`.
pub(crate) const ACTION_CREATE: u32 = 39;
/// `action` of `mgt.account.disabled`: SEAM-17's MGT audit_code 40, `system.accounts.disable`.
pub(crate) const ACTION_DISABLE: u32 = 40;
/// The bodies a create route reads (the registry row's bound).
const MAX_BODY_BYTES: usize = 16_384;
/// The replays a host keeps, oldest dropped first.
const MAX_REPLAYS: usize = 64;

/// The first answer of an account create, for its key (SEAM-17 INV-MGT-10). The body's digest is salted with the
/// host's [`Replays::salt`], since the body holds a password.
struct Replay {
    key: (String, String),
    digest: [u8; 32],
    body: Vec<u8>,
}

/// The account creates' replays (in memory, as the trust update's: a restart forgets them, and a second create of the
/// same login then answers 422 `login`, never a second account).
pub(crate) struct Replays {
    salt: [u8; 32],
    seen: Mutex<Vec<Replay>>,
}

impl Replays {
    /// An empty set under a fresh salt; `None` when the CSPRNG fails.
    pub(crate) fn new() -> Option<Self> {
        use aws_lc_rs::rand::SecureRandom;
        let mut salt = [0u8; 32];
        aws_lc_rs::rand::SystemRandom::new().fill(&mut salt).ok()?;
        Some(Self {
            salt,
            seen: Mutex::new(Vec::new()),
        })
    }

    fn digest(&self, body: &[u8]) -> [u8; 32] {
        let mut b = Vec::with_capacity(self.salt.len() + body.len());
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(body);
        nv_stx_package::sha256(&b)
    }
}

/// The wire view of `a`; never its verifier.
pub(crate) fn view(a: &AccountRecord) -> AccountView {
    AccountView {
        principal_id: a.record.principal_id.to_text(),
        login: a.login.as_str().to_owned(),
        roles: a.roles.clone(),
        state: match a.record.state {
            CredentialState::Active => "active",
            CredentialState::Disabled => "disabled",
            CredentialState::Revoked => "revoked",
        }
        .to_owned(),
        credential_generation: a.record.generation.get().to_string(),
    }
}

/// `role_set` of [`AccountRecord::roles`]: bit 0 `node.operator`, bit 1 `node.read-only`.
fn role_set(roles: &[String]) -> u32 {
    roles.iter().fold(0, |s, r| match r.as_str() {
        "node.operator" => s | 1,
        "node.read-only" => s | 2,
        _ => s,
    })
}

/// The J1 record of `kind` (created or disabled) for `account`, by `actor`, on `node` at `occurred_unix_ns`.
///
/// # Errors
/// [`StoreError::Unavailable`]: no event ID from the CSPRNG, or an event the codec refuses.
fn audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    actor: PrincipalId,
    account: &AccountRecord,
    created: bool,
) -> Result<(u16, u16, Vec<u8>), StoreError> {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    use nv_stx_telemetry::audit::{SCHEMA_VERSION, encode, kinds};
    let id = nv_stx_types::id::AuditEventId::generate(&mut OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| StoreError::Unavailable)?;
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (kind_code, action, operation) = if created {
        (
            kinds::MGT_ACCOUNT_CREATED,
            ACTION_CREATE,
            "system.accounts.create",
        )
    } else {
        (
            kinds::MGT_ACCOUNT_DISABLED,
            ACTION_DISABLE,
            "system.accounts.disable",
        )
    };
    let changed = proto::MgtAccountChanged {
        common: Some(proto::MgtCommon {
            origin: proto::MgtOrigin::HttpNode as i32,
            operation_name: operation.into(),
            route_registry_version: 1,
            accepted_async: false,
        }),
        principal_id: account.record.principal_id.as_bytes().to_vec(),
        role_set: role_set(&account.roles),
    };
    let mut ev = proto::AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: id.as_bytes().to_vec(),
        kind_code,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: actor.as_bytes().to_vec(),
                realm: "local".into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "node_account".into(),
            resource_id: vec![],
        }),
        action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(if created {
                Details::MgtAccountCreated(changed)
            } else {
                Details::MgtAccountDisabled(changed)
            }),
        }),
        ..Default::default()
    };
    super::claim_audit::stamp_request(&mut ev);
    let bytes = encode(&ev).map_err(|e| {
        tracing::warn!(error = %e, "node accounts: the audit record could not be encoded");
        StoreError::Unavailable
    })?;
    let version = u16::try_from(SCHEMA_VERSION).map_err(|_| StoreError::Unavailable)?;
    Ok((crate::journal::store::AUDIT_RECORD, version, bytes))
}

/// A store error's answer: a write that may be durable is `ERR_OUTCOME_UNKNOWN` with the request to reconcile by
/// (SEAM-20 INV-ERR-13; the batch's audit record carries it), anything else the dependency's 503 (nothing written).
fn store_refusal(e: StoreError, request: &RequestId) -> Answer {
    match e {
        StoreError::OutcomeUnknown => {
            Answer::Refused(Refusal::outcome_unknown(request_reconcile(request)))
        }
        _ => Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    }
}

fn json(status: u16, body: &impl serde::Serialize) -> Answer {
    serde_json::to_vec(body).map_or_else(
        |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Answer::Json(status, b),
    )
}

/// `GET /v1/system/accounts` (`system.accounts.list`).
pub(crate) fn list(v: &VerifiedSession, host: &ClaimHost) -> Answer {
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    match host.store.accounts() {
        Ok(all) => json(
            200,
            &AccountList {
                accounts: all.iter().map(view).collect(),
            },
        ),
        Err(_) => Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    }
}

/// `POST /v1/system/accounts` (`system.accounts.create`), in this order: node.admin (the claim's restricted session
/// and every other role refused, before the body is read), Idempotency-Key, the body within its bound, the replay,
/// then the request's rules ([`new_account`]: password, then roles, before the hash) and the write.
pub(crate) async fn create_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    v: &VerifiedSession,
    host: &Arc<ClaimHost>,
    request: &RequestId,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    if let Err(r) = host.require_node_admin(v) {
        return refuse(r);
    }
    let key = match super::package::idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return refuse(r),
    };
    let body = match read_body(s, &head, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(r) => return refuse(r),
    };
    let idem = (v.principal_id.to_text(), key);
    let digest = host.account_replays.digest(&body);
    {
        let seen = host
            .account_replays
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SEAM-17 INV-MGT-10: the same key and body replay the first answer; another body is a conflict
        if let Some(r) = seen.iter().find(|r| r.key == idem) {
            if r.digest != digest {
                return refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REUSED));
            }
            return Answer::Replayed(201, r.body.clone());
        }
    }
    let malformed = || Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return malformed();
    };
    if !value.is_object() {
        return malformed();
    }
    let Ok(req) = serde_json::from_value::<AccountCreateRequest>(value) else {
        return malformed();
    };
    let Ok(login) = LoginName::new(&req.login) else {
        return refuse(Refusal::field("login"));
    };
    let password = SecretBytes::submitted(req.password.expose().as_bytes());
    let mut e = OsEntropy(aws_lc_rs::rand::SystemRandom::new());
    let (Ok(principal), Ok(credential)) = (
        PrincipalId::generate(&mut e),
        CredentialId::generate(&mut e),
    ) else {
        return refuse(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    let h = Arc::clone(host);
    let roles = req.roles;
    let made = tokio::task::spawn_blocking(move || {
        new_account(
            login,
            &password,
            &roles,
            principal,
            credential,
            h.realm,
            h.password_policy(),
        )
    })
    .await
    .unwrap_or(Err(NewAccountError::Hash));
    let account = match made {
        Ok(a) => a,
        Err(NewAccountError::Password) => return refuse(Refusal::field("password")),
        Err(NewAccountError::Roles) => return refuse(Refusal::field("roles")),
        Err(NewAccountError::Hash) => {
            return refuse(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
        }
    };
    let h = Arc::clone(host);
    let actor = v.principal_id;
    let written = super::claim_audit::in_request(request, || {
        let at = h.store.now_unix_ns().ok_or(StoreError::Unavailable)?;
        let audit = audit_record(*h.node.as_bytes(), at, actor, &account, true)?;
        let out = h.store.create_account(account.clone(), audit)?;
        Ok::<_, StoreError>((out, account))
    });
    match written {
        Ok((AccountWrite::Written, account)) => {
            tracing::info!(
                f.principal_id = %account.record.principal_id.to_text(),
                f.roles = ?account.roles,
                "node accounts: account created"
            );
            let Ok(b) = serde_json::to_vec(&view(&account)) else {
                return refuse(Refusal::problem(err::ERR_INTERNAL));
            };
            let mut seen = host
                .account_replays
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if seen.len() >= MAX_REPLAYS {
                seen.remove(0);
            }
            seen.push(Replay {
                key: idem,
                digest,
                body: b.clone(),
            });
            Answer::Json(201, b)
        }
        Ok((AccountWrite::LoginTaken, _)) => refuse(Refusal::field("login")),
        Err(e) => store_refusal(e, request),
    }
}

/// The two `POST`s under `/v1/system/accounts`, resolved through the compiled registry: the create, and the disable
/// (whose registry body is none: any body byte is refused). Any other target is the concealed 404.
pub(crate) async fn post_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    v: &VerifiedSession,
    host: &Arc<ClaimHost>,
    request: &RequestId,
) -> Answer {
    let Some((row, params)) = nv_stx_mgmt_api::route::resolve(&head.method, &head.target) else {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    match row.operation.0 {
        "system.accounts.create" => create_route(s, head, v, host, request).await,
        "system.accounts.disable" => {
            // the gates first, so a refused caller never gets a body-shaped answer
            if let Err(r) = host.require_node_admin(v) {
                return Answer::Refused(r);
            }
            if let Err(r) = read_body(s, &head, 0).await {
                return Answer::Refused(r);
            }
            disable(&params, &head, v, host, request)
        }
        _ => Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

/// `POST /v1/system/accounts/{principal_id}/disable` (`system.accounts.disable`): node.admin, Idempotency-Key, then the
/// target. A malformed or unknown principal is the concealed 404; an administrator's account is 403 `AUZ_DENIED` (no
/// route disables a node.admin, so the node never loses its last one); an account already disabled answers its view
/// and writes nothing.
pub(crate) fn disable(
    params: &[(&str, &str)],
    head: &Head,
    v: &VerifiedSession,
    host: &ClaimHost,
    request: &RequestId,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    if let Err(r) = host.require_node_admin(v) {
        return refuse(r);
    }
    if let Err(r) = super::package::idempotency_key(head) {
        return refuse(r);
    }
    let concealed = || refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    let Some(target) = (match params {
        [("principal_id", t)] => PrincipalId::parse_text(t).ok(),
        _ => None,
    }) else {
        return concealed();
    };
    let actor = v.principal_id;
    let node = *host.node.as_bytes();
    let at = host.store.now_unix_ns();
    let done = super::claim_audit::in_request(request, || {
        host.store.disable_account(target, |next| {
            audit_record(node, at.ok_or(StoreError::Unavailable)?, actor, next, false)
        })
    });
    match done {
        Ok(Disable::Disabled(a)) => {
            tracing::info!(f.principal_id = %a.record.principal_id.to_text(), "node accounts: account disabled");
            json(200, &view(&a))
        }
        Ok(Disable::Unchanged(a)) => json(200, &view(&a)),
        Ok(Disable::Admin) => refuse(Refusal::problem(auz::AUZ_DENIED)),
        Ok(Disable::NotFound) => concealed(),
        Err(e) => store_refusal(e, request),
    }
}
