//! SEAM-14 CT-AUZ-62, kind 15 `WriterLock` (S4.6 writer locks, pilot): the token minted through
//! `nv_stx_auth::capability::mint_writer_lock` and verified with `verify_writer_lock`, both halves. The SEAM-14 owner's
//! conditions on the token fingerprint binding: (b) acquire binds no fingerprint and heartbeat and release bind one,
//! refused at mint otherwise; (c) step 5 compares the fingerprint the holder computed over the presented token with the
//! bound one, so a capability for token A never serves token B. Lives in nv-stx-kernel because only the kernel enables
//! `nv-stx-auth/mint` (SEAM-01 [mint] "*/mint").
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_auth::capability::{
    BucketAdminBinding, BucketAdminTarget, BucketBodyClaim, BucketCurrencyCheck, BucketMintRequest,
    BucketRequestFacts, CapHeader, CapOps, HolderBinding, HolderContext, OP_WRITER_LOCK_ACQUIRE,
    OP_WRITER_LOCK_BREAK, OP_WRITER_LOCK_HEARTBEAT, OP_WRITER_LOCK_RECONCILE,
    OP_WRITER_LOCK_RELEASE, Refusal, SeenTable, SessionCapKey, WriterLockBinding,
    WriterLockBodyClaim, WriterLockCurrencyCheck, WriterLockMintRequest, WriterLockRequestFacts,
    device_context_digest, mint_bucket_admin, mint_writer_lock, verify_bucket_admin,
    verify_writer_lock,
};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{AdmissionRef, OperationCode};
use nv_stx_types::generation::{AdmissionGeneration, InstanceGeneration, PolicyGeneration};
use nv_stx_types::id::{BucketId, IdKind, ScopedCapabilityId, TypedId};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

const FP_A: [u8; 32] = [0xA1; 32];
const FP_B: [u8; 32] = [0xB2; 32];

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

fn bucket(n: u8) -> BucketId {
    tid::<_>(n)
}

fn storage() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: tid::<_>(5),
        role: ServiceRole::Storage,
    }
}

fn binding(op: u16, fp: Option<[u8; 32]>) -> WriterLockBinding {
    WriterLockBinding {
        scope: scope(2),
        bucket: bucket(3),
        key: b"logs/a.bin".to_vec(),
        operation: OperationCode(op),
        token_fp: fp,
        expected_fencing_counter: None,
        worker: storage(),
        policy: PolicyGeneration::new(9).unwrap(),
    }
}

/// A break's binding (op 62): no fingerprint, the expected fencing counter `c`.
fn break_binding(c: Option<u64>) -> WriterLockBinding {
    WriterLockBinding {
        expected_fencing_counter: c,
        ..binding(OP_WRITER_LOCK_BREAK, None)
    }
}

fn device() -> [u8; 16] {
    device_context_digest(&tid::<_>(5), &tid::<_>(6), &[7u8; 32])
}

fn instance() -> InstanceRef {
    InstanceRef {
        id: tid::<_>(40),
        generation: InstanceGeneration::new(3).unwrap(),
    }
}

fn key() -> SessionCapKey {
    SessionCapKey::new(77, [0x5A; 32])
}

fn holder() -> HolderBinding {
    HolderBinding {
        instance: instance(),
        device_context_digest: device(),
    }
}

fn admission() -> AdmissionRef {
    AdmissionRef {
        admission: tid::<_>(10),
        generation: AdmissionGeneration::new(2).unwrap(),
        service: storage(),
    }
}

fn issuer() -> InstanceRef {
    InstanceRef {
        id: tid::<_>(41),
        generation: InstanceGeneration::new(1).unwrap(),
    }
}

fn mint(b: &WriterLockBinding) -> Result<Vec<u8>, AuthError> {
    mint_writer_lock(
        &WriterLockMintRequest {
            capability_id: tid::<_>(99),
            issuer: issuer(),
            holder: holder(),
            issued_at_ms: 0,
            ttl_ms: 30_000,
            binding: b,
            principal: tid::<_>(8),
            guard_digest: [0x11; 16],
            admission: admission(),
        },
        &key(),
    )
}

struct Authority;

impl WriterLockCurrencyCheck for Authority {
    fn is_current(&self, _: &CapHeader, _: &WriterLockBodyClaim) -> Result<bool, AuthError> {
        Ok(true)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

impl BucketCurrencyCheck for Authority {
    fn is_current(&self, _: &CapHeader, _: &BucketBodyClaim) -> Result<bool, AuthError> {
        Ok(true)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

fn holder_ctx(key: &SessionCapKey) -> HolderContext<'_> {
    HolderContext {
        key,
        instance: instance(),
        device_context_digest: device(),
        now_ns: 1_000,
        trusted_now_ms: None,
    }
}

/// The request the holder presents: namespace `ns`, bucket `b`, key `k`, operation `op`, fingerprint `fp`.
fn check(
    t: &[u8],
    ns: u8,
    b: u8,
    k: &[u8],
    op: u16,
    fp: Option<&[u8; 32]>,
) -> Result<WriterLockBodyClaim, Refusal> {
    check_counter(t, ns, b, k, op, fp, None)
}

/// As [`check`], with the request's expected fencing counter (a break's).
fn check_counter(
    t: &[u8],
    ns: u8,
    b: u8,
    k: &[u8],
    op: u16,
    fp: Option<&[u8; 32]>,
    expected: Option<u64>,
) -> Result<WriterLockBodyClaim, Refusal> {
    let key = key();
    let mut seen = SeenTable::new(8);
    verify_writer_lock(
        t,
        &holder_ctx(&key),
        &WriterLockRequestFacts {
            scope: &scope(ns),
            bucket: &bucket(b),
            key: k,
            operation: OperationCode(op),
            token_fp: fp,
            expected_fencing_counter: expected,
        },
        &Authority,
        &mut seen,
    )
    .map(|v| v.body().clone())
}

fn code<T>(r: Result<T, Refusal>) -> AuthError {
    match r {
        Ok(_) => panic!("expected a refusal"),
        Err(e) => e.error,
    }
}

const K: &[u8] = b"logs/a.bin";

#[test]
fn ct_auz_62_writer_lock_preserve_each_operation_verifies_for_exactly_its_request() {
    let acquire = mint(&binding(OP_WRITER_LOCK_ACQUIRE, None)).unwrap();
    let body = check(&acquire, 2, 3, K, OP_WRITER_LOCK_ACQUIRE, None).expect("acquire verifies");
    assert_eq!(body.binding, binding(OP_WRITER_LOCK_ACQUIRE, None));
    assert_eq!(body.ops, CapOps::LOCK);
    assert_eq!(body.principal, tid::<_>(8));
    for op in [OP_WRITER_LOCK_HEARTBEAT, OP_WRITER_LOCK_RELEASE] {
        let t = mint(&binding(op, Some(FP_A))).unwrap();
        let body = check(&t, 2, 3, K, op, Some(&FP_A)).expect("verifies for its token");
        assert_eq!(body.binding.token_fp, Some(FP_A));
        assert_eq!(body.ops, CapOps::LOCK);
    }
}

/// The SEAM-14 owner's condition (c): a capability bound to token A's fingerprint never serves token B, and an
/// acquire capability never serves a request that presents a token.
#[test]
fn ct_auz_62_writer_lock_deny_another_token_fingerprint_at_step_5() {
    let t = mint(&binding(OP_WRITER_LOCK_HEARTBEAT, Some(FP_A))).unwrap();
    // the paired PRESERVE
    assert!(check(&t, 2, 3, K, OP_WRITER_LOCK_HEARTBEAT, Some(&FP_A)).is_ok());
    assert_eq!(
        code(check(&t, 2, 3, K, OP_WRITER_LOCK_HEARTBEAT, Some(&FP_B))),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        code(check(&t, 2, 3, K, OP_WRITER_LOCK_HEARTBEAT, None)),
        AuthError::CapabilityInvalid
    );
    let acquire = mint(&binding(OP_WRITER_LOCK_ACQUIRE, None)).unwrap();
    assert_eq!(
        code(check(
            &acquire,
            2,
            3,
            K,
            OP_WRITER_LOCK_ACQUIRE,
            Some(&FP_A)
        )),
        AuthError::CapabilityInvalid
    );
}

/// SEAM-14 INV-AUZ-31 and SEAM-06 INV-LK-01: the token names one namespace, bucket, exact key and operation.
#[test]
fn ct_auz_62_writer_lock_deny_another_namespace_bucket_key_or_operation_at_step_5() {
    let t = mint(&binding(OP_WRITER_LOCK_RELEASE, Some(FP_A))).unwrap();
    assert!(check(&t, 2, 3, K, OP_WRITER_LOCK_RELEASE, Some(&FP_A)).is_ok());
    for (ns, b, k, op, why) in [
        (12, 3, K, OP_WRITER_LOCK_RELEASE, "another namespace"),
        (2, 4, K, OP_WRITER_LOCK_RELEASE, "another bucket"),
        (
            2,
            3,
            &b"logs/a.bin "[..],
            OP_WRITER_LOCK_RELEASE,
            "another key",
        ),
        (
            2,
            3,
            &b"logs/a.bi"[..],
            OP_WRITER_LOCK_RELEASE,
            "a key prefix",
        ),
        (2, 3, K, OP_WRITER_LOCK_HEARTBEAT, "another operation"),
    ] {
        assert_eq!(
            code(check(&t, ns, b, k, op, Some(&FP_A))),
            AuthError::CapabilityInvalid,
            "{why}"
        );
    }
}

/// The SEAM-14 owner's condition (b): the fingerprint's presence follows the operation, and an operation outside
/// 58-62 is refused, at mint.
#[test]
fn ct_auz_62_writer_lock_mint_refuses_a_fingerprint_that_does_not_fit_the_operation() {
    // PRESERVE
    assert!(mint(&binding(OP_WRITER_LOCK_ACQUIRE, None)).is_ok());
    assert!(mint(&binding(OP_WRITER_LOCK_HEARTBEAT, Some(FP_A))).is_ok());
    for (op, fp, why) in [
        (
            OP_WRITER_LOCK_ACQUIRE,
            Some(FP_A),
            "acquire with a fingerprint",
        ),
        (OP_WRITER_LOCK_HEARTBEAT, None, "heartbeat without one"),
        (OP_WRITER_LOCK_RELEASE, None, "release without one"),
        (57, None, "an operation outside 58-62"),
        (63, Some(FP_A), "an operation outside 58-62"),
        (OP_WRITER_LOCK_RECONCILE, None, "reconcile without one"),
        (OP_WRITER_LOCK_BREAK, Some(FP_A), "break with one"),
    ] {
        assert_eq!(
            mint(&binding(op, fp)).unwrap_err(),
            AuthError::CapabilityInvalid,
            "{why}"
        );
    }
    let mut empty = binding(OP_WRITER_LOCK_ACQUIRE, None);
    empty.key.clear();
    assert_eq!(mint(&empty).unwrap_err(), AuthError::CapabilityInvalid);
}

/// S4.6 slice 3, the fingerprint rule of ops 61 and 62: ALLOW a reconcile token binding the old token's fingerprint
/// verifies for exactly that token, and a break token (no fingerprint) for exactly its expected counter. DENY: a
/// reconcile token with another token, or none; a break token presented with a token; a reconcile token as a heartbeat
/// (another operation).
#[test]
fn ct_auz_62_writer_lock_reconcile_binds_its_token_and_break_binds_none() {
    let rec = mint(&binding(OP_WRITER_LOCK_RECONCILE, Some(FP_A))).unwrap();
    let body =
        check(&rec, 2, 3, K, OP_WRITER_LOCK_RECONCILE, Some(&FP_A)).expect("reconcile verifies");
    assert_eq!(body.binding.token_fp, Some(FP_A));
    assert_eq!(body.binding.expected_fencing_counter, None);
    for (op, fp, why) in [
        (
            OP_WRITER_LOCK_RECONCILE,
            Some(&FP_B),
            "another token's fingerprint",
        ),
        (OP_WRITER_LOCK_RECONCILE, None, "no token"),
        (OP_WRITER_LOCK_HEARTBEAT, Some(&FP_A), "another operation"),
    ] {
        assert_eq!(
            code(check(&rec, 2, 3, K, op, fp)),
            AuthError::CapabilityInvalid,
            "{why}"
        );
    }
    let brk = mint(&break_binding(Some(4))).unwrap();
    let body =
        check_counter(&brk, 2, 3, K, OP_WRITER_LOCK_BREAK, None, Some(4)).expect("break verifies");
    assert_eq!(body.binding.token_fp, None);
    assert_eq!(body.binding.expected_fencing_counter, Some(4));
    assert_eq!(
        code(check_counter(
            &brk,
            2,
            3,
            K,
            OP_WRITER_LOCK_BREAK,
            Some(&FP_A),
            Some(4)
        )),
        AuthError::CapabilityInvalid,
        "a break presented with a token"
    );
}

/// The SEAM-14 owner's ruling of 9 November 2026: a break capability binds its expected fencing counter, so it never
/// acts on another incarnation of the lock. DENY at step 5: a request with another (stale) counter or none; at mint: a
/// break without a counter or with 0, and a counter on any other operation. PRESERVE: the matching counter verifies.
#[test]
fn ct_auz_62_writer_lock_deny_a_break_with_a_stale_expected_counter() {
    let brk = mint(&break_binding(Some(7))).unwrap();
    assert!(check_counter(&brk, 2, 3, K, OP_WRITER_LOCK_BREAK, None, Some(7)).is_ok());
    for (expected, why) in [
        (Some(6), "a stale counter"),
        (Some(8), "a later counter"),
        (None, "none"),
    ] {
        assert_eq!(
            code(check_counter(
                &brk,
                2,
                3,
                K,
                OP_WRITER_LOCK_BREAK,
                None,
                expected
            )),
            AuthError::CapabilityInvalid,
            "{why}"
        );
    }
    for (b, why) in [
        (break_binding(None), "a break without a counter"),
        (break_binding(Some(0)), "a break with counter 0"),
        (
            WriterLockBinding {
                expected_fencing_counter: Some(7),
                ..binding(OP_WRITER_LOCK_RECONCILE, Some(FP_A))
            },
            "a reconcile with a counter",
        ),
        (
            WriterLockBinding {
                expected_fencing_counter: Some(7),
                ..binding(OP_WRITER_LOCK_ACQUIRE, None)
            },
            "an acquire with a counter",
        ),
    ] {
        assert_eq!(mint(&b).unwrap_err(), AuthError::CapabilityInvalid, "{why}");
    }
    // a heartbeat token never serves a request that carries a counter
    let hb = mint(&binding(OP_WRITER_LOCK_HEARTBEAT, Some(FP_A))).unwrap();
    assert_eq!(
        code(check_counter(
            &hb,
            2,
            3,
            K,
            OP_WRITER_LOCK_HEARTBEAT,
            Some(&FP_A),
            Some(7)
        )),
        AuthError::CapabilityInvalid
    );
}

/// Kind confusion: a `BucketAdmin` token never verifies as a `WriterLock` and the reverse.
#[test]
fn ct_auz_62_writer_lock_deny_another_kind_at_step_1() {
    let lock = mint(&binding(OP_WRITER_LOCK_ACQUIRE, None)).unwrap();
    let admin = mint_bucket_admin(
        &BucketMintRequest {
            capability_id: tid::<_>(99),
            issuer: issuer(),
            holder: holder(),
            issued_at_ms: 0,
            ttl_ms: 30_000,
            binding: &BucketAdminBinding {
                scope: scope(2),
                target: BucketAdminTarget::Create {
                    name: b"b".to_vec(),
                },
                operation: OperationCode(2),
                worker: storage(),
                policy: PolicyGeneration::new(9).unwrap(),
            },
            principal: tid::<_>(8),
            guard_digest: [0x11; 16],
            admission: admission(),
        },
        &key(),
    )
    .unwrap();
    assert_eq!(
        code(check(&admin, 2, 3, K, OP_WRITER_LOCK_ACQUIRE, None)),
        AuthError::CapabilityInvalid
    );
    let key = key();
    let mut seen = SeenTable::new(8);
    let r = verify_bucket_admin(
        &lock,
        &holder_ctx(&key),
        &BucketRequestFacts {
            scope: &scope(2),
            target: &BucketAdminTarget::Create {
                name: b"b".to_vec(),
            },
            operation: OperationCode(2),
        },
        &Authority,
        &mut seen,
    );
    assert_eq!(code(r), AuthError::CapabilityInvalid);
}
