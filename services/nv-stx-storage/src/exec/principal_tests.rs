//! S1.14 task 3: admission of a `Principal` (CreateTenantPrincipal) `Dispatch`, both halves, and the KEYS deny at the
//! storage boundary. A child of `exec::tests`, so it shares that file's fixture (the d91 oracle's values) and its
//! `captured` log subscriber; the tokens come from the same independent reference
//! (`tools/fixture-ref/d91_dispatch_admission_ref.py`, `token-principal-*`).

use super::*;
use crate::exec::bucket::{BucketAdmitted, admit_principal};
#[cfg(feature = "bed-config-source")]
use crate::exec::serve::create_principal_with;
use nv_stx_auth::capability::BucketAdminTarget;
#[cfg(feature = "bed-config-source")]
use nv_stx_cp_019_tikv_metadata::principal_admin::CreatedPrincipal;
use nv_stx_kernel::authority::op;
use nv_stx_metadata::authority::MetadataScope;

/// The lb's CreateTenantPrincipal claim in namespace `n`: no bucket, no object.
fn principal_claim(n: u8) -> ContextClaim {
    let parts = RequestParts {
        request_id: tid(REQUEST),
        target_scope: ns(n),
        operation: op::CREATE_PRINCIPAL,
        access: AccessClass::Admin,
        bucket: None,
        object: None,
        authorized_range: None,
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    };
    let ctx = mint_request_context(&lb_authority(n), &lb_service(), parts).unwrap();
    ContextClaim::from_cbe_slice(&ctx.to_claim().to_cbe_vec()).unwrap()
}

fn principal_env(n: u8, claim: &ContextClaim, token: &str, grant: u64) -> proto::Envelope {
    let mut d = dispatch(claim, v(token), grant, true);
    d.transport = Some(plan(false));
    // a Principal Dispatch's op is CreateTenantPrincipal's S3OperationId (55)
    d.op = nv_stx_rpc::exec::PRINCIPAL_OPERATION_CREATE
        .to_be_bytes()
        .to_vec();
    d.target = Some(px::TargetIdentity {
        kind: Some(px::target_identity::Kind::Principal(px::PrincipalTarget {
            op: px::PRINCIPAL_OP_CREATE,
        })),
    });
    wrap(n, 1, Body::Dispatch(d), nv_stx_rpc::exec::method::DISPATCH)
}

impl Fx {
    fn admit_principal(
        &mut self,
        env: &proto::Envelope,
        carried: Option<[u8; 16]>,
        at: Instant,
    ) -> Result<BucketAdmitted, Refused> {
        let req = validate_envelope(env, negotiated()).expect("structurally valid");
        let ExecRequest::Dispatch(d, kind) = req else {
            panic!("a Dispatch");
        };
        assert_eq!(kind, TargetKind::Principal);
        let Some(px::target_identity::Kind::Principal(t)) =
            d.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            panic!("a Principal target");
        };
        let live = self.live.clone();
        let source: AuthoritySource<'_> = live.as_deref().map(|l| l as &dyn ExecAuthority);
        admit_principal(&mut self.s, source, carried, env, d, t, at)
    }
}

const CARRIED: Option<[u8; 16]> = Some([0x11; 16]);

#[track_caller]
fn principal_deny(
    r: Result<BucketAdmitted, Refused>,
    check: AdmitCheck,
    status: RpcStatus,
    code: ErrorCode,
) {
    let e = match r {
        Err(e) => e,
        Ok(a) => panic!("admitted: {a:?}"),
    };
    assert_eq!(e.check, check, "{e:?}");
    assert_eq!(e.status, status, "{e:?}");
    assert_eq!(e.error.code(), code, "{e:?}");
}

/// PRESERVE: the namespace owner's CreateTenantPrincipal token admits in its own namespace, with a context naming no
/// bucket, and it opens a `PrincipalAdmin` metadata scope (SEAM-03 `for_principal_admin`).
#[test]
fn principal_create_preserve_the_owner_token_admits_in_its_namespace() {
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = principal_env(A, &principal_claim(A), "token-principal-create-a", g);
    let a = fx.admit_principal(&env, CARRIED, fx.t0).expect("admitted");
    assert_eq!(a.ctx.operation(), op::CREATE_PRINCIPAL);
    assert!(a.ctx.bucket().is_none() && a.ctx.object().is_none());
    assert_eq!(*a.ctx.scope(), ns(A));
    assert_eq!(
        a.capability.body().binding.target,
        BucketAdminTarget::CreatePrincipal
    );
    assert_eq!(a.grant.id(), g);
    assert!(MetadataScope::for_principal_admin(&a.ctx).is_ok());
}

/// DENY (paired with the preserve above, same fixture): another namespace's token, in either direction; a token for
/// another principal than the context's; a CreateBucket token presented as a principal create; no carried guard set;
/// a namespace the peer is not authorized for. Nothing is admitted, so nothing is minted or written.
#[test]
fn principal_create_deny_another_namespaces_token_or_principal() {
    // SEAM-14 INV-AUZ-31: namespace B's token in an envelope (and claim) for A
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = principal_env(A, &principal_claim(A), "token-principal-create-b", g);
    principal_deny(
        fx.admit_principal(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // and A's token in an envelope for B (the peer is authorized for both)
    let mut fx = Fx::std();
    let g = fx.reserve_class(B, 1, 2, fx.t0).unwrap().grant_id;
    let env = principal_env(B, &principal_claim(B), "token-principal-create-a", g);
    principal_deny(
        fx.admit_principal(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // a token minted for another principal than the context's
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = principal_env(
        A,
        &principal_claim(A),
        "token-principal-create-a-principal-other",
        g,
    );
    principal_deny(
        fx.admit_principal(&env, CARRIED, fx.t0),
        AdmitCheck::TokenBinding,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // a CreateBucket token is never a principal create (step 5 compares the target and the operation)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = principal_env(A, &principal_claim(A), "token-bucket-create-a", g);
    principal_deny(
        fx.admit_principal(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // no carried guard set: step 6 cannot read currency and refuses (fail closed)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = principal_env(A, &principal_claim(A), "token-principal-create-a", g);
    principal_deny(
        fx.admit_principal(&env, None, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::AuthorityUnavailable,
        auz::AUZ_DEPENDENCY_UNAVAILABLE,
    );
    // a namespace the peer is not authorized for is concealed before anything is read
    let mut fx = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let env = principal_env(A, &principal_claim(A), "token-principal-create-a", 1);
    principal_deny(
        fx.admit_principal(&env, CARRIED, fx.t0),
        AdmitCheck::Namespace,
        RpcStatus::NamespaceMismatch,
        dm::DM_OWNERSHIP,
    );
}

/// The `PrincipalDone` of a response, if it is one.
#[cfg(feature = "bed-config-source")]
fn principal_done(r: &proto::ResponseEnvelope) -> Option<&px::PrincipalDone> {
    match r.body.as_ref()? {
        proto::response_envelope::Body::Completed(c) => match c.outcome.as_ref()?.kind.as_ref()? {
            px::outcome::Kind::Principal(p) => Some(p),
            _ => None,
        },
        _ => None,
    }
}

/// S1.14 task 3, the KEYS test at the storage boundary (SEAM-07 INV-S3-39, XO ruling (a); L4). Under the TRACE-level
/// capture (every event at every level), an admitted create runs the handler's post-admission half with a recording
/// stand-in for CP-019's transaction.
///
/// ALLOW: the response's `PrincipalDone` carries the minted 30-byte secret and an `NX` access key ID, and the IDs the
/// stand-in received are the ones answered: storage minted them (the request names none). DENY: no captured line carries
/// the secret (raw bytes, hex or its text form) or the access key ID, the `PrincipalDone` `Debug` shows neither, the
/// audit evidence persists no row (none is drafted), and a refused create answers its code with no outcome.
/// The handler lives in `serve`, compiled in a bed build only, so this half runs with `--features bed-config-source`.
#[cfg(feature = "bed-config-source")]
#[test]
fn principal_create_answers_the_secret_once_and_logs_none_of_it() {
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = principal_env(A, &principal_claim(A), "token-principal-create-a", g);
    let mut seen = None;
    let ((ok, refused), log) = captured(|| {
        let a = fx.admit_principal(&env, CARRIED, fx.t0).expect("admitted");
        let md = MetadataScope::for_principal_admin(&a.ctx).expect("a principal scope");
        let ok = create_principal_with(&md, crate::stamp::StampClock::Bed, |req| {
            seen = Some((
                req.principal,
                req.credential,
                req.access_key_id.to_owned(),
                *req.secret,
            ));
            Ok(CreatedPrincipal {
                principal: req.principal,
                credential: req.credential,
                mirror_generation: 1,
                commit_ts: 1,
            })
        });
        let refused = create_principal_with(&md, crate::stamp::StampClock::Bed, |_| {
            Err(NvStxError::builder(auz::AUZ_DEPENDENCY_UNAVAILABLE).build())
        });
        (ok, refused)
    });
    let (principal, credential, akid, secret) = seen.expect("the create ran");
    // ALLOW
    let done = principal_done(&ok).expect("a PrincipalDone");
    assert_eq!(done.secret.as_slice(), secret.as_slice());
    assert_eq!(done.secret.len(), 30);
    assert_eq!(done.access_key_id.as_slice(), akid.as_bytes());
    assert!(
        nv_stx_auth::s3cred::is_record_access_key_id(&akid),
        "{}",
        akid.len()
    );
    assert_eq!(
        done.principal_id.as_slice(),
        principal.as_bytes().as_slice()
    );
    assert_ne!(credential.as_bytes(), principal.as_bytes());
    assert!(
        nv_stx_rpc::exec::validate_completed(
            match ok.body.as_ref() {
                Some(proto::response_envelope::Body::Completed(c)) => c,
                _ => panic!("completed"),
            },
            TargetKind::Principal,
            &[],
        )
        .is_ok()
    );
    let Some(proto::response_envelope::Body::Completed(c)) = ok.body.as_ref() else {
        panic!("completed");
    };
    let audit = c.audit.as_ref().expect("audit evidence");
    assert!(!audit.required && audit.persisted.is_empty());
    // DENY: the refusal carries its code and no outcome
    assert!(principal_done(&refused).is_none() && refused.body.is_none());
    assert_ne!(refused.status, RpcStatus::Ok.to_wire());
    assert!(refused.error.is_some());
    // DENY: no captured line (TRACE included) and no Debug carries any spelling of the secret or the access key ID
    let text = nv_stx_auth::s3cred::secret_text(&secret);
    let text = core::str::from_utf8(&*text).unwrap().to_owned();
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let raw = format!("{:?}", &secret[..]);
    let raw = raw.trim_start_matches('[').trim_end_matches(']').to_owned();
    let shown = format!("{done:?}");
    for leak in [text.as_str(), hex.as_str(), raw.as_str(), akid.as_str()] {
        assert!(
            !log.contains(leak),
            "a captured line carries a secret spelling"
        );
        assert!(
            !shown.contains(leak),
            "Debug carries a secret spelling: {shown}"
        );
    }
    assert!(
        log.contains("CreateTenantPrincipal committed"),
        "the capture saw the handler: {log}"
    );
}

/// P3b-2 S2 (XO ruling, 10 November 2026: informational stamps only from the synced kernel clock). ALLOW: with the
/// product's clock (`StampClock::Synced`, an injected synchronised reading) an admitted create stamps the principal
/// record's `created_at_ms` with that reading's realtime and answers `PrincipalDone`. DENY: an unsynchronised reading
/// refuses the create `AuthorityUnavailable` + `AUZ_TIME_UNTRUSTED` (retryable) before CP-019's transaction runs, never
/// stamping it from another clock. (End to end over a product `ExecHost`: P3b-2 S4/S5.)
#[cfg(feature = "bed-config-source")]
#[test]
fn product_informational_stamps_come_from_the_synced_kernel_clock() {
    use crate::stamp::{StampClock, tests as clock};
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = principal_env(A, &principal_claim(A), "token-principal-create-a", g);
    let a = fx.admit_principal(&env, CARRIED, fx.t0).expect("admitted");
    let md = MetadataScope::for_principal_admin(&a.ctx).expect("a principal scope");
    let mut stamped = None;
    let ok = create_principal_with(
        &md,
        StampClock::Synced {
            read: clock::synced,
        },
        |req| {
            stamped = Some(req.created_at_ms);
            Ok(CreatedPrincipal {
                principal: req.principal,
                credential: req.credential,
                mirror_generation: 1,
                commit_ts: 1,
            })
        },
    );
    assert!(principal_done(&ok).is_some(), "answered PrincipalDone");
    assert_eq!(
        stamped,
        Some(u64::try_from(clock::AT_NS / 1_000_000).unwrap()),
        "the reading's realtime, not the upper bound"
    );
    let mut ran = false;
    let refused = create_principal_with(
        &md,
        StampClock::Synced {
            read: clock::unsync_status,
        },
        |_| {
            ran = true;
            Err(NvStxError::builder(err::ERR_INTERNAL).build())
        },
    );
    assert!(!ran, "nothing reaches CP-019 without a stamp");
    assert_eq!(refused.status, RpcStatus::AuthorityUnavailable.to_wire());
    assert_eq!(
        refused.error.as_ref().map(|e| e.code),
        Some(auz::AUZ_TIME_UNTRUSTED.get())
    );
    assert!(refused.body.is_none());
}
