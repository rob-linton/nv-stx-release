//! SEAM-14 CT-AUZ-62, kind 13 `BucketAdmin` (bucket ops PR2b): the CreateBucket token, minted through
//! `nv_stx_auth::capability::mint_bucket_admin` and verified with `verify_bucket_admin`, both halves. The expected bytes
//! are the independent reference's (`tools/fixture-ref/capability_token_ref.py`), never this crate's own output. Lives
//! in nv-stx-kernel because only the kernel enables `nv-stx-auth/mint` (SEAM-01 [mint] "*/mint").
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_auth::capability::{
    BucketAdminBinding, BucketAdminTarget, BucketBodyClaim, BucketCurrencyCheck, BucketMintRequest,
    BucketRequestFacts, CapBodyClaim, CapHeader, CapOps, CurrencyCheck, HolderBinding,
    HolderContext, Refusal, RequestFacts, SeenTable, SessionCapKey, device_context_digest,
    mint_bucket_admin, verify, verify_bucket_admin,
};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{AdmissionRef, OperationCode};
use nv_stx_types::generation::{AdmissionGeneration, InstanceGeneration, PolicyGeneration};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{IdKind, ScopedCapabilityId, TypedId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::ObjectIdentity;

const CREATE_BUCKET: u16 = 2;
const VECTORS: &str = include_str!("vectors/capability-token-v1.txt");

fn vector(name: &str) -> Vec<u8> {
    let hex = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no vector {name}"));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

fn scope(ns: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tid::<_>(1),
        namespace: tid::<_>(ns),
    }
}

fn storage() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: tid::<_>(5),
        role: ServiceRole::Storage,
    }
}

fn create(name: &[u8]) -> BucketAdminTarget {
    BucketAdminTarget::Create {
        name: name.to_vec(),
    }
}

fn binding(ns: u8, name: &[u8]) -> BucketAdminBinding {
    BucketAdminBinding {
        scope: scope(ns),
        target: create(name),
        operation: OperationCode(CREATE_BUCKET),
        worker: storage(),
        policy: PolicyGeneration::new(9).unwrap(),
    }
}

fn device() -> [u8; 16] {
    device_context_digest(&tid::<_>(5), &tid::<_>(6), &[7u8; 32])
}

fn instance(generation: u64) -> InstanceRef {
    InstanceRef {
        id: tid::<_>(40),
        generation: InstanceGeneration::new(generation).unwrap(),
    }
}

fn key() -> SessionCapKey {
    SessionCapKey::new(77, [0x5A; 32])
}

fn mint_with(b: &BucketAdminBinding, device: [u8; 16], ttl_ms: u32) -> Result<Vec<u8>, AuthError> {
    mint_bucket_admin(
        &BucketMintRequest {
            capability_id: tid::<_>(99),
            issuer: InstanceRef {
                id: tid::<_>(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            holder: HolderBinding {
                instance: instance(3),
                device_context_digest: device,
            },
            issued_at_ms: 0,
            ttl_ms,
            binding: b,
            principal: tid::<_>(8),
            guard_digest: [0x11; 16],
            admission: AdmissionRef {
                admission: tid::<_>(10),
                generation: AdmissionGeneration::new(2).unwrap(),
                service: storage(),
            },
        },
        &key(),
    )
}

struct Authority {
    current: Result<bool, AuthError>,
    revoked: Result<bool, AuthError>,
}

impl BucketCurrencyCheck for Authority {
    fn is_current(&self, _: &CapHeader, _: &BucketBodyClaim) -> Result<bool, AuthError> {
        self.current
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        self.revoked
    }
}

impl CurrencyCheck for Authority {
    fn is_current(&self, _: &CapHeader, _: &CapBodyClaim) -> Result<bool, AuthError> {
        self.current
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        self.revoked
    }
}

const OK: Authority = Authority {
    current: Ok(true),
    revoked: Ok(false),
};

fn check_with(
    t: &[u8],
    generation: u64,
    device: [u8; 16],
    ns: u8,
    target: &BucketAdminTarget,
    op: u16,
    auth: &Authority,
) -> Result<BucketBodyClaim, Refusal> {
    let key = key();
    let mut seen = SeenTable::new(8);
    verify_bucket_admin(
        t,
        &HolderContext {
            key: &key,
            instance: instance(generation),
            device_context_digest: device,
            now_ns: 1_000,
            trusted_now_ms: None,
        },
        &BucketRequestFacts {
            scope: &scope(ns),
            target,
            operation: OperationCode(op),
        },
        auth,
        &mut seen,
    )
    .map(|v| v.body().clone())
}

fn check(
    t: &[u8],
    ns: u8,
    target: &BucketAdminTarget,
    op: u16,
) -> Result<BucketBodyClaim, Refusal> {
    check_with(t, 3, device(), ns, target, op, &OK)
}

fn code<T>(r: Result<T, Refusal>) -> AuthError {
    match r {
        Ok(_) => panic!("expected a refusal"),
        Err(e) => e.error,
    }
}

#[test]
fn ct_auz_62_bucket_admin_mint_is_the_reference_bytes() {
    // independent oracle: the Python reference, written from the token layout, not from this code
    assert_eq!(
        mint_with(&binding(2, b"new-bucket"), device(), 30_000).unwrap(),
        vector("token-bucket-create")
    );
}

#[test]
fn ct_auz_62_bucket_admin_preserve_the_create_token_verifies_for_its_request() {
    let body = check(
        &vector("token-bucket-create"),
        2,
        &create(b"new-bucket"),
        CREATE_BUCKET,
    )
    .expect("the token verifies for exactly its request");
    assert_eq!(body.binding, binding(2, b"new-bucket"));
    assert_eq!(body.ops, CapOps::BUCKET_ADMIN);
    assert_eq!(body.principal, tid::<_>(8));
}

#[test]
fn ct_auz_62_bucket_admin_deny_another_namespace_name_or_operation_at_step_5() {
    let t = vector("token-bucket-create");
    // the paired PRESERVE: the same token and holder pass for the request the token names
    assert!(check(&t, 2, &create(b"new-bucket"), CREATE_BUCKET).is_ok());
    // SEAM-14 INV-AUZ-31: another namespace (a tenant B endpoint presenting tenant A's token, or the reverse)
    assert_eq!(
        code(check(&t, 12, &create(b"new-bucket"), CREATE_BUCKET)),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        code(check(&t, 2, &create(b"other-bucket"), CREATE_BUCKET)),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        code(check(&t, 2, &create(b"new-bucket"), 3)),
        AuthError::CapabilityInvalid
    );
    let delete = BucketAdminTarget::Delete {
        bucket: tid::<_>(3),
    };
    assert_eq!(
        code(check(&t, 2, &delete, CREATE_BUCKET)),
        AuthError::CapabilityInvalid
    );
    // a token minted for namespace 12 does not create in namespace 2
    let other = vector("token-bucket-create-ns-other");
    assert!(check(&other, 12, &create(b"new-bucket"), CREATE_BUCKET).is_ok());
    assert_eq!(
        code(check(&other, 2, &create(b"new-bucket"), CREATE_BUCKET)),
        AuthError::CapabilityInvalid
    );
}

/// S4.7: the PutIdentityMapping token (target `IdentityAdmin`, wire tag 4, operation 65; the reference's
/// `token-kcap-identity-put`). PRESERVE: it verifies for exactly its request. DENY at step 5: another namespace, another
/// identity-mapping operation, CreateTenantPrincipal's target or operation; and the principal create's token never
/// verifies as an identity-mapping one.
#[test]
fn ct_auz_62_identity_mapping_token_verifies_only_for_its_namespace_and_operation() {
    const PUT_IDENTITY_MAPPING: u16 = 65;
    const GET_IDENTITY_MAPPING: u16 = 66;
    const CREATE_PRINCIPAL: u16 = 55;
    let t = vector("token-kcap-identity-put");
    let i = BucketAdminTarget::IdentityAdmin;
    let body = check(&t, 2, &i, PUT_IDENTITY_MAPPING).expect("verifies for its request");
    assert_eq!(body.binding.target, BucketAdminTarget::IdentityAdmin);
    assert_eq!(body.binding.operation, OperationCode(PUT_IDENTITY_MAPPING));
    assert_eq!(body.ops, CapOps::BUCKET_ADMIN);
    for (ns, target, op, why) in [
        (12, i.clone(), PUT_IDENTITY_MAPPING, "another namespace"),
        (
            2,
            i.clone(),
            GET_IDENTITY_MAPPING,
            "another identity operation",
        ),
        (
            2,
            BucketAdminTarget::CreatePrincipal,
            PUT_IDENTITY_MAPPING,
            "the principal create's target",
        ),
        (
            2,
            i.clone(),
            CREATE_PRINCIPAL,
            "the principal create's operation",
        ),
    ] {
        assert_eq!(
            code(check(&t, ns, &target, op)),
            AuthError::CapabilityInvalid,
            "{why}"
        );
    }
    assert_eq!(
        code(check(
            &vector("token-kcap-principal-create"),
            2,
            &i,
            PUT_IDENTITY_MAPPING
        )),
        AuthError::CapabilityInvalid
    );
}

/// S4.7 (WP-D3-07): the PutFolderSecurity token (target `FolderSecurity`, wire tag 5, operation 69; the reference's
/// `token-kcap-folder-put`). PRESERVE: it verifies for exactly its request. DENY at step 5: another namespace, another
/// folder-security operation, the identity-mapping target or operation; and the identity-mapping token never verifies
/// as a folder-security one.
#[test]
fn ct_auz_62_folder_security_token_verifies_only_for_its_namespace_and_operation() {
    const PUT_FOLDER_SECURITY: u16 = 69;
    const DELETE_FOLDER_SECURITY: u16 = 71;
    const PUT_IDENTITY_MAPPING: u16 = 65;
    let t = vector("token-kcap-folder-put");
    let f = BucketAdminTarget::FolderSecurity;
    let body = check(&t, 2, &f, PUT_FOLDER_SECURITY).expect("verifies for its request");
    assert_eq!(body.binding.target, BucketAdminTarget::FolderSecurity);
    assert_eq!(body.binding.operation, OperationCode(PUT_FOLDER_SECURITY));
    assert_eq!(body.ops, CapOps::BUCKET_ADMIN);
    for (ns, target, op, why) in [
        (12, f.clone(), PUT_FOLDER_SECURITY, "another namespace"),
        (
            2,
            f.clone(),
            DELETE_FOLDER_SECURITY,
            "another folder operation",
        ),
        (
            2,
            BucketAdminTarget::IdentityAdmin,
            PUT_FOLDER_SECURITY,
            "the identity-mapping target",
        ),
        (
            2,
            f.clone(),
            PUT_IDENTITY_MAPPING,
            "the identity-mapping operation",
        ),
    ] {
        assert_eq!(
            code(check(&t, ns, &target, op)),
            AuthError::CapabilityInvalid,
            "{why}"
        );
    }
    assert_eq!(
        code(check(
            &vector("token-kcap-identity-put"),
            2,
            &f,
            PUT_FOLDER_SECURITY
        )),
        AuthError::CapabilityInvalid
    );
}

/// S1.14 task 3: the CreateTenantPrincipal token (target `CreatePrincipal`, wire tag 3, operation 55; the reference's
/// `token-kcap-principal-create`). PRESERVE: it verifies for exactly its request, and its binding names the namespace
/// and nothing else. DENY at step 5: the same token for another namespace, for CreateBucket's operation or target, or
/// for a CreateBucket of a name.
#[test]
fn ct_auz_62_create_principal_token_verifies_only_for_its_namespace_and_operation() {
    const CREATE_PRINCIPAL: u16 = 55;
    let t = vector("token-kcap-principal-create");
    let p = BucketAdminTarget::CreatePrincipal;
    let body = check(&t, 2, &p, CREATE_PRINCIPAL).expect("verifies for its request");
    assert_eq!(body.binding.target, BucketAdminTarget::CreatePrincipal);
    assert_eq!(body.binding.scope, scope(2));
    assert_eq!(body.binding.operation, OperationCode(CREATE_PRINCIPAL));
    assert_eq!(body.ops, CapOps::BUCKET_ADMIN);
    for (ns, target, op, why) in [
        (12, p.clone(), CREATE_PRINCIPAL, "another namespace"),
        (2, p.clone(), CREATE_BUCKET, "CreateBucket's operation"),
        (
            2,
            create(b"new-bucket"),
            CREATE_PRINCIPAL,
            "a bucket create target",
        ),
        (
            2,
            create(b"new-bucket"),
            CREATE_BUCKET,
            "a CreateBucket request",
        ),
    ] {
        assert_eq!(
            code(check(&t, ns, &target, op)),
            AuthError::CapabilityInvalid,
            "{why}"
        );
    }
    // and a CreateBucket token never creates a principal
    assert_eq!(
        code(check(
            &vector("token-bucket-create"),
            2,
            &p,
            CREATE_PRINCIPAL
        )),
        AuthError::CapabilityInvalid
    );
}

#[test]
fn ct_auz_62_bucket_admin_deny_a_malformed_or_mis_kinded_token_at_step_1() {
    for name in [
        "token-bucket-create-ops-read",
        "token-bucket-create-io",
        "token-bucket-create-as-kind1",
    ] {
        assert_eq!(
            code(check(
                &vector(name),
                2,
                &create(b"new-bucket"),
                CREATE_BUCKET
            )),
            AuthError::CapabilityInvalid,
            "{name}"
        );
    }
    // an object token is never a bucket token
    assert_eq!(
        code(check(
            &vector("token-get-read"),
            2,
            &create(b"new-bucket"),
            CREATE_BUCKET
        )),
        AuthError::CapabilityInvalid
    );
    // a bucket token is never an object token: `verify` refuses kind 13 at step 1
    let key = key();
    let obj = ObjectIdentity {
        bucket: BucketScope {
            ns: scope(2),
            bucket: tid::<_>(3),
        },
        key: ObjectKey::from_wire_bytes(b"photos/cat.jpg").unwrap(),
    };
    let r = verify(
        &vector("token-bucket-create"),
        &HolderContext {
            key: &key,
            instance: instance(3),
            device_context_digest: device(),
            now_ns: 1_000,
            trusted_now_ms: None,
        },
        &RequestFacts {
            object: &obj,
            generation: nv_stx_types::context::BoundGeneration::Resolved(tid(4)),
            range: ByteRange::new(0, 0).unwrap(),
            operation: OperationCode(CREATE_BUCKET),
            ops: CapOps::BUCKET_ADMIN,
        },
        &OK,
        &mut SeenTable::new(8),
    );
    assert_eq!(code(r), AuthError::CapabilityInvalid);
}

#[test]
fn ct_auz_62_bucket_admin_deny_another_holder_a_stale_generation_or_a_moved_authority() {
    let t = vector("token-bucket-create");
    let target = create(b"new-bucket");
    // step 3a: another device is a security event
    let r = check_with(&t, 3, [0x42; 16], 2, &target, CREATE_BUCKET, &OK);
    let e = r.expect_err("refused");
    assert_eq!(e.error, AuthError::CapabilityInvalid);
    assert!(e.security_event);
    // step 3b
    assert_eq!(
        code(check_with(&t, 4, device(), 2, &target, CREATE_BUCKET, &OK)),
        AuthError::StaleGeneration
    );
    // step 6: not current, and a failed read
    let stale = Authority {
        current: Ok(false),
        revoked: Ok(false),
    };
    assert_eq!(
        code(check_with(
            &t,
            3,
            device(),
            2,
            &target,
            CREATE_BUCKET,
            &stale
        )),
        AuthError::StaleGeneration
    );
    let down = Authority {
        current: Err(AuthError::DependencyUnavailable),
        revoked: Ok(false),
    };
    assert_eq!(
        code(check_with(
            &t,
            3,
            device(),
            2,
            &target,
            CREATE_BUCKET,
            &down
        )),
        AuthError::DependencyUnavailable
    );
    // step 7
    let revoked = Authority {
        current: Ok(true),
        revoked: Ok(true),
    };
    assert_eq!(
        code(check_with(
            &t,
            3,
            device(),
            2,
            &target,
            CREATE_BUCKET,
            &revoked
        )),
        AuthError::CapabilityInvalid
    );
}

#[test]
fn ct_auz_62_bucket_admin_mint_refuses_what_the_holder_refuses() {
    // the paired PRESERVE is ct_auz_62_bucket_admin_mint_is_the_reference_bytes
    assert_eq!(
        mint_with(&binding(2, b""), device(), 30_000),
        Err(AuthError::CapabilityInvalid)
    );
    assert_eq!(
        mint_with(&binding(2, &[b'a'; 64]), device(), 30_000),
        Err(AuthError::CapabilityInvalid)
    );
    assert_eq!(
        mint_with(&binding(2, b"new-bucket"), [0; 16], 30_000),
        Err(AuthError::CapabilityInvalid)
    );
    assert_eq!(
        mint_with(&binding(2, b"new-bucket"), device(), 0),
        Err(AuthError::CapabilityInvalid)
    );
}
