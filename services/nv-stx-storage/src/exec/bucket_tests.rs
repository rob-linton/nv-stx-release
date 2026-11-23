//! Bucket ops PR2b and PR2c: admission of a `Bucket` (CreateBucket, DeleteBucket) `Dispatch`, both halves. A child of `exec::tests`, so it
//! shares that file's fixture (the d91 oracle's values); the tokens come from the same independent reference
//! (`tools/fixture-ref/d91_dispatch_admission_ref.py`, `token-bucket-*`).

use super::*;
use crate::exec::bucket::{BucketAdmitted, admit_bucket};
use nv_stx_auth::capability::BucketAdminTarget;
use nv_stx_kernel::authority::op;

const NAME: &[u8] = b"new-bucket";

/// The lb's CreateBucket claim in namespace `n`: no bucket, no object (the bucket does not exist yet).
fn create_claim(n: u8) -> ContextClaim {
    let parts = RequestParts {
        request_id: tid(REQUEST),
        target_scope: ns(n),
        operation: op::CREATE_BUCKET,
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

fn create_env(n: u8, claim: &ContextClaim, token: &str, grant: u64, op: u32) -> proto::Envelope {
    let mut d = dispatch(claim, v(token), grant, true);
    d.transport = Some(plan(false));
    // a Bucket Dispatch's op is the target's S3OperationId (SEAM-08 0.15)
    d.op = if op == px::BUCKET_OP_DELETE {
        nv_stx_rpc::exec::BUCKET_OPERATION_DELETE
            .to_be_bytes()
            .to_vec()
    } else {
        nv_stx_rpc::exec::BUCKET_OPERATION_CREATE
            .to_be_bytes()
            .to_vec()
    };
    d.target = Some(px::TargetIdentity {
        kind: Some(px::target_identity::Kind::Bucket(px::BucketTarget {
            op,
            name: if op == px::BUCKET_OP_CREATE {
                NAME.to_vec()
            } else {
                vec![]
            },
            bucket: if op == px::BUCKET_OP_CREATE {
                vec![]
            } else {
                raw(BUCKET).to_vec()
            },
            document: vec![],
            release_digest: vec![],
            grant_id: vec![],
            expected_generation: 0,
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: vec![],
            grant_grantee: vec![],
        })),
    });
    wrap(n, 1, Body::Dispatch(d), nv_stx_rpc::exec::method::DISPATCH)
}

impl Fx {
    fn admit_bucket(
        &mut self,
        env: &proto::Envelope,
        carried: Option<[u8; 16]>,
        at: Instant,
    ) -> Result<BucketAdmitted, Refused> {
        let req = validate_envelope(env, negotiated()).expect("structurally valid");
        let ExecRequest::Dispatch(d, kind) = req else {
            panic!("a Dispatch");
        };
        assert_eq!(kind, TargetKind::Bucket);
        let Some(px::target_identity::Kind::Bucket(t)) =
            d.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            panic!("a Bucket target");
        };
        let live = self.live.clone();
        let source: AuthoritySource<'_> = live.as_deref().map(|l| l as &dyn ExecAuthority);
        admit_bucket(&mut self.s, source, carried, env, d, t, at)
    }
}

const CARRIED: Option<[u8; 16]> = Some([0x11; 16]);

#[track_caller]
fn bucket_deny(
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

#[test]
fn bucket_create_preserve_the_owner_token_admits_in_its_namespace() {
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &create_claim(A),
        "token-bucket-create-a",
        g,
        px::BUCKET_OP_CREATE,
    );
    let a = fx.admit_bucket(&env, CARRIED, fx.t0).expect("admitted");
    assert_eq!(a.ctx.operation(), op::CREATE_BUCKET);
    assert!(a.ctx.bucket().is_none());
    assert_eq!(*a.ctx.scope(), ns(A));
    assert_eq!(
        a.capability.body().binding.target,
        BucketAdminTarget::Create {
            name: NAME.to_vec()
        }
    );
    assert_eq!(a.grant.id(), g);
}

#[test]
fn bucket_create_deny_another_namespaces_token_or_principal() {
    // the paired PRESERVE is bucket_create_preserve_the_owner_token_admits_in_its_namespace (same fixture)
    let mut fx = Fx::std();
    // SEAM-14 INV-AUZ-31: namespace B's token presented in an envelope (and claim) for A
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &create_claim(A),
        "token-bucket-create-b",
        g,
        px::BUCKET_OP_CREATE,
    );
    bucket_deny(
        fx.admit_bucket(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // and A's token in an envelope for B (the peer is authorized for both)
    let mut fx = Fx::std();
    let g = fx.reserve_class(B, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        B,
        &create_claim(B),
        "token-bucket-create-a",
        g,
        px::BUCKET_OP_CREATE,
    );
    bucket_deny(
        fx.admit_bucket(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // a token minted for another principal than the context's
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &create_claim(A),
        "token-bucket-create-a-principal-other",
        g,
        px::BUCKET_OP_CREATE,
    );
    bucket_deny(
        fx.admit_bucket(&env, CARRIED, fx.t0),
        AdmitCheck::TokenBinding,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
}

#[test]
fn bucket_create_deny_an_unauthorized_namespace_a_missing_guard_set_or_an_object_token() {
    // a namespace the peer is not authorized for is concealed before anything is read
    let mut fx = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let env = create_env(
        A,
        &create_claim(A),
        "token-bucket-create-a",
        1,
        px::BUCKET_OP_CREATE,
    );
    bucket_deny(
        fx.admit_bucket(&env, CARRIED, fx.t0),
        AdmitCheck::Namespace,
        RpcStatus::NamespaceMismatch,
        dm::DM_OWNERSHIP,
    );
    // no carried guard set: step 6 cannot read currency and refuses (fail closed)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &create_claim(A),
        "token-bucket-create-a",
        g,
        px::BUCKET_OP_CREATE,
    );
    bucket_deny(
        fx.admit_bucket(&env, None, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::AuthorityUnavailable,
        auz::AUZ_DEPENDENCY_UNAVAILABLE,
    );
    // an object token is never a bucket token
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &create_claim(A),
        "token-put-stage-a",
        g,
        px::BUCKET_OP_CREATE,
    );
    bucket_deny(
        fx.admit_bucket(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // a create token for another name than the target's (SEAM-14 INV-AUZ-31: step 5 compares the envelope's target)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &create_claim(A),
        "token-bucket-create-a-other-name",
        g,
        px::BUCKET_OP_CREATE,
    );
    bucket_deny(
        fx.admit_bucket(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
}

// ---- bucket ops PR2c: DeleteBucket ----------------------------------------------------------------------------------

/// The lb's DeleteBucket claim in namespace `n`: the fixture's bucket, no object.
fn delete_claim(n: u8) -> ContextClaim {
    let parts = RequestParts {
        request_id: tid(REQUEST),
        target_scope: ns(n),
        operation: op::DELETE_BUCKET,
        access: AccessClass::Admin,
        bucket: Some(OwnedBucket {
            scope: BucketScope {
                ns: ns(n),
                bucket: tid(BUCKET),
            },
            context: bucket_ctx(BUCKET),
        }),
        object: None,
        authorized_range: None,
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    };
    let ctx = mint_request_context(&lb_authority(n), &lb_service(), parts).unwrap();
    ContextClaim::from_cbe_slice(&ctx.to_claim().to_cbe_vec()).unwrap()
}

#[test]
fn bucket_delete_preserve_the_owner_token_admits_for_its_bucket() {
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &delete_claim(A),
        "token-bucket-delete-a",
        g,
        px::BUCKET_OP_DELETE,
    );
    let a = fx.admit_bucket(&env, CARRIED, fx.t0).expect("admitted");
    assert_eq!(a.ctx.operation(), op::DELETE_BUCKET);
    assert_eq!(a.ctx.bucket().map(|b| b.bucket), Some(tid(BUCKET)));
    assert_eq!(
        a.capability.body().binding.target,
        BucketAdminTarget::Delete {
            bucket: tid(BUCKET)
        }
    );
    assert_eq!(a.grant.id(), g);
}

#[test]
fn bucket_delete_deny_another_namespace_another_bucket_or_another_operation() {
    // the paired PRESERVE is bucket_delete_preserve_the_owner_token_admits_for_its_bucket (same fixture)
    let deny_cap = |fx: &mut Fx, env: &proto::Envelope| {
        bucket_deny(
            fx.admit_bucket(env, CARRIED, fx.t0),
            AdmitCheck::Capability,
            RpcStatus::CapabilityInvalid,
            auz::AUZ_CAPABILITY_INVALID,
        );
    };
    // SEAM-14 INV-AUZ-31: namespace B's delete token presented for A's bucket
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &delete_claim(A),
        "token-bucket-delete-b",
        g,
        px::BUCKET_OP_DELETE,
    );
    deny_cap(&mut fx, &env);
    // a token for bucket 0x15 presented against a target naming 0x14 (step 5: the target is the envelope's)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &delete_claim(A),
        "token-bucket-delete-a-other-bucket",
        g,
        px::BUCKET_OP_DELETE,
    );
    deny_cap(&mut fx, &env);
    // a create token on a delete target
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &delete_claim(A),
        "token-bucket-create-a",
        g,
        px::BUCKET_OP_DELETE,
    );
    deny_cap(&mut fx, &env);
    // b1: a CreateBucket claim carried with a delete target and token
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = create_env(
        A,
        &create_claim(A),
        "token-bucket-delete-a",
        g,
        px::BUCKET_OP_DELETE,
    );
    bucket_deny(
        fx.admit_bucket(&env, CARRIED, fx.t0),
        AdmitCheck::TokenBinding,
        RpcStatus::CapabilityInvalid,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // a namespace the peer is not authorized for is concealed before anything is read
    let mut fx = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let env = create_env(
        A,
        &delete_claim(A),
        "token-bucket-delete-a",
        1,
        px::BUCKET_OP_DELETE,
    );
    bucket_deny(
        fx.admit_bucket(&env, CARRIED, fx.t0),
        AdmitCheck::Namespace,
        RpcStatus::NamespaceMismatch,
        dm::DM_OWNERSHIP,
    );
    assert_eq!(fx.reads(), 0);
}

/// S4.6 Object Lock slice 2, ALLOW: the lock configuration's write and read name their bucket, as the token's
/// `Delete { bucket }` target, under operations 40 and 41 (the kernel's, which the token binds). DENY: without a 16-byte
/// bucket either is a structure fault, never a create or another bucket.
#[test]
fn lock_configuration_targets_name_their_bucket_and_operation() {
    for (wire, want) in [
        (
            px::BUCKET_OP_PUT_LOCK_CONFIG,
            op::PUT_OBJECT_LOCK_CONFIGURATION,
        ),
        (
            px::BUCKET_OP_GET_LOCK_CONFIG,
            op::GET_OBJECT_LOCK_CONFIGURATION,
        ),
    ] {
        let mut t = px::BucketTarget {
            expected_generation: 0,
            op: wire,
            name: vec![],
            bucket: raw(BUCKET).to_vec(),
            document: vec![],
            release_digest: vec![],
            grant_id: vec![],
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: vec![],
            grant_grantee: vec![],
        };
        let Ok(BucketAdminTarget::Delete { bucket }) = crate::exec::bucket::target_of(&t) else {
            panic!("a bucket target");
        };
        assert_eq!(bucket.as_bytes(), &raw(BUCKET));
        assert_eq!(
            crate::exec::bucket::operation_of(&t).ok().map(|o| o.0),
            Some(want.0)
        );
        t.bucket = vec![0x66; 15];
        assert!(crate::exec::bucket::target_of(&t).is_err());
    }
}
