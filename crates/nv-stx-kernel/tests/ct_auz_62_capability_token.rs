//! SEAM-14 CT-AUZ-62 (0.12): the scoped-capability token, minted by the kernel and verified at the holder, steps 1-7
//! in order, both halves. Lives in nv-stx-kernel because only the kernel can build the SEAM-02 `CapabilityBinding` a
//! token binds and enable `nv-stx-auth/mint` (SEAM-01 [mint] "*/mint"; SEAM-02 INV-DM-32).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_arguments,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroU64;

use nv_stx_auth::capability::{
    CapBodyClaim, CapHeader, CapKind, CapOps, CurrencyCheck, HolderBinding, HolderContext,
    MAX_TOKEN_LEN, MintRequest, Refusal, RequestFacts, SeenTable, SessionCapKey,
    device_context_digest, guard_digest, mint, verify,
};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{AdmissionRef, CapabilityBinding, OperationCode};
use nv_stx_types::generation::{
    AdmissionGeneration, InstanceGeneration, PolicyGeneration, ProviderProfileGeneration,
};
use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{IdKind, InternalGenerationId, ScopedCapabilityId, TypedId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::{ObjectIdentity, ObjectVersionIdentity};

fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

fn object(ns: u8) -> ObjectIdentity {
    ObjectIdentity {
        bucket: BucketScope {
            ns: NamespaceScope {
                tenant: tid::<_>(1),
                namespace: tid::<_>(ns),
            },
            bucket: tid::<_>(3),
        },
        key: ObjectKey::from_wire_bytes(b"photos/cat.jpg").unwrap(),
    }
}

fn instance(generation: u64) -> InstanceRef {
    InstanceRef {
        id: tid::<_>(40),
        generation: InstanceGeneration::new(generation).unwrap(),
    }
}

fn device() -> [u8; 16] {
    device_context_digest(&tid::<_>(5), &tid::<_>(6), &[7u8; 32])
}

struct Fixture {
    key: SessionCapKey,
    binding: CapabilityBinding,
    obj: ObjectIdentity,
}

fn fixture() -> Fixture {
    fixture_with_op(20)
}

fn fixture_with_op(op: u16) -> Fixture {
    let obj = object(2);
    // SEAM-02 INV-DM-32: this crate's own test takes the token (0.27; nv-stx-kernel is a confined dependent of the seal)
    let seal = nv_stx_mint_seal::token();
    let binding = CapabilityBinding::new(
        &seal,
        ObjectVersionIdentity::new(&seal, obj.clone(), tid::<_>(4)),
        ByteRange::new(0, 1024).unwrap(),
        OperationCode(op),
        ServiceInstanceRef {
            node: tid::<_>(5),
            role: ServiceRole::Storage,
        },
        None,
        ProviderProfileGeneration::new(3).unwrap(),
        None,
        PolicyGeneration::new(9).unwrap(),
    );
    Fixture {
        key: SessionCapKey::new(77, [0x5A; 32]),
        binding,
        obj,
    }
}

fn token(
    f: &Fixture,
    kind: CapKind,
    ops: CapOps,
    holder_device: [u8; 16],
) -> Result<Vec<u8>, AuthError> {
    mint(
        &MintRequest {
            kind,
            renewable: false,
            capability_id: tid::<_>(99),
            issuer: InstanceRef {
                id: tid::<_>(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            holder: HolderBinding {
                instance: instance(3),
                device_context_digest: holder_device,
            },
            issued_at_ms: 0,
            ttl_ms: 30_000,
            binding: &f.binding,
            principal: tid::<_>(8),
            guard_digest: [0x11; 16],
            admission: AdmissionRef {
                admission: tid::<_>(10),
                generation: AdmissionGeneration::new(2).unwrap(),
                service: ServiceInstanceRef {
                    node: tid::<_>(5),
                    role: ServiceRole::Storage,
                },
            },
            ops,
            io: None,
        },
        &f.key,
    )
}

fn put_token(f: &Fixture) -> Vec<u8> {
    token(
        f,
        CapKind::ObjectStage,
        CapOps::STAGE.with(CapOps::PUBLISH),
        device(),
    )
    .unwrap()
}

struct Authority {
    current: Result<bool, AuthError>,
    revoked: Result<bool, AuthError>,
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

struct Holder {
    key: SessionCapKey,
    generation: u64,
    device: [u8; 16],
    now_ns: u64,
}

fn holder() -> Holder {
    Holder {
        key: SessionCapKey::new(77, [0x5A; 32]),
        generation: 3,
        device: device(),
        now_ns: 1_000,
    }
}

fn check(
    t: &[u8],
    h: &Holder,
    obj: &ObjectIdentity,
    range: ByteRange,
    op: u16,
    ops: CapOps,
    auth: &Authority,
    seen: &mut SeenTable,
) -> Result<(), Refusal> {
    // the fixture token binds generation 4 (`fixture_with_op`)
    check_generation(t, h, obj, tid::<_>(4), range, op, ops, auth, seen)
}

/// `check` for a request naming `generation`: for a PUT, the SEAM-08 `PutTarget.generation` the `Dispatch` carries
/// (SEAM-14 0.16 step 5, INV-AUZ-64), never the token's own value.
fn check_generation(
    t: &[u8],
    h: &Holder,
    obj: &ObjectIdentity,
    generation: InternalGenerationId,
    range: ByteRange,
    op: u16,
    ops: CapOps,
    auth: &Authority,
    seen: &mut SeenTable,
) -> Result<(), Refusal> {
    verify(
        t,
        &HolderContext {
            key: &h.key,
            instance: instance(h.generation),
            device_context_digest: h.device,
            now_ns: h.now_ns,
            trusted_now_ms: None,
        },
        &RequestFacts {
            object: obj,
            generation,
            range,
            operation: OperationCode(op),
            ops,
        },
        auth,
        seen,
    )
    .map(|_| ())
}

fn ok_check(t: &[u8], h: &Holder, f: &Fixture, seen: &mut SeenTable) -> Result<(), Refusal> {
    check(
        t,
        h,
        &f.obj,
        ByteRange::new(0, 512).unwrap(),
        20,
        CapOps::STAGE,
        &OK,
        seen,
    )
}

fn code(r: Result<(), Refusal>) -> AuthError {
    r.expect_err("refused").error
}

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

/// PRESERVE against the independent reference (`tools/fixture-ref/capability_token_ref.py`): the kernel-minted PUT
/// and GET tokens, the device context digest and the guard digests are byte-identical to the reference, and the
/// reference token verifies at its holder.
#[test]
fn ct_auz_62_tokens_and_digests_equal_the_independent_reference() {
    assert_eq!(device().to_vec(), vector("device-context-digest"));
    let empty = PolicyGuardSet::new(vec![]).unwrap();
    assert_eq!(guard_digest(&empty).to_vec(), vector("guard-digest-empty"));
    let two = PolicyGuardSet::new(vec![
        (
            PolicyGuardKey::NsPolicy { stripe: 7 },
            NonZeroU64::new(5).unwrap(),
        ),
        (
            PolicyGuardKey::BucketPolicy {
                bucket: tid::<_>(3),
            },
            NonZeroU64::new(2).unwrap(),
        ),
    ])
    .unwrap();
    assert_eq!(guard_digest(&two).to_vec(), vector("guard-digest-two"));
    let f = fixture();
    assert_eq!(put_token(&f), vector("token-put-stage"));
    let g = fixture_with_op(21);
    assert_eq!(
        token(&g, CapKind::ObjectRead, CapOps::READ, device()).unwrap(),
        vector("token-get-read")
    );
    assert!(
        ok_check(
            &vector("token-put-stage"),
            &holder(),
            &f,
            &mut SeenTable::new(16)
        )
        .is_ok()
    );
}

/// PRESERVE: a kernel-minted PUT token verifies at its holder for a request inside it.
#[test]
fn ct_auz_62_a_minted_token_verifies_at_its_holder() {
    let f = fixture();
    let t = put_token(&f);
    assert!(t.len() <= MAX_TOKEN_LEN);
    assert!(ok_check(&t, &holder(), &f, &mut SeenTable::new(16)).is_ok());
}

/// Steps 1-2 DENY: a flipped tag bit, another session's key, another key id, a truncation, an oversize token.
#[test]
fn ct_auz_62_steps_1_and_2_refuse_tampering_and_other_sessions() {
    let f = fixture();
    let t = put_token(&f);
    let mut bad = t.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        code(ok_check(&bad, &holder(), &f, &mut SeenTable::new(16))),
        AuthError::CapabilityInvalid
    );
    let mut h = holder();
    h.key = SessionCapKey::new(77, [0x5B; 32]);
    assert_eq!(
        code(ok_check(&t, &h, &f, &mut SeenTable::new(16))),
        AuthError::CapabilityInvalid
    );
    let mut h = holder();
    h.key = SessionCapKey::new(78, [0x5A; 32]);
    assert_eq!(
        code(ok_check(&t, &h, &f, &mut SeenTable::new(16))),
        AuthError::CapabilityInvalid
    );
    for n in 0..t.len() {
        assert!(
            ok_check(&t[..n], &holder(), &f, &mut SeenTable::new(16)).is_err(),
            "prefix {n}"
        );
    }
    assert!(
        ok_check(
            &vec![0u8; MAX_TOKEN_LEN + 1],
            &holder(),
            &f,
            &mut SeenTable::new(16)
        )
        .is_err()
    );
}

/// Step 3a DENY (security event) and 3b DENY (stale generation); the PRESERVE is the first test.
#[test]
fn ct_auz_62_step_3_refuses_another_holder_and_a_restarted_one() {
    let f = fixture();
    let t = put_token(&f);
    let mut h = holder();
    h.device = [0x33; 16];
    let r = ok_check(&t, &h, &f, &mut SeenTable::new(16)).unwrap_err();
    assert_eq!(
        (r.error, r.security_event),
        (AuthError::CapabilityInvalid, true)
    );
    let mut h = holder();
    h.generation = 4;
    let r = ok_check(&t, &h, &f, &mut SeenTable::new(16)).unwrap_err();
    assert_eq!(
        (r.error, r.security_event),
        (AuthError::StaleGeneration, false)
    );
}

/// Step 4: past its lifetime from first sight the token is refused, re-presentation never restarts it, and a full
/// first-seen table refuses a newcomer instead of evicting a live entry.
#[test]
fn ct_auz_62_step_4_lifetime_runs_from_first_sight_and_the_table_fails_closed() {
    let f = fixture();
    let t = put_token(&f);
    let mut seen = SeenTable::new(16);
    let mut h = holder();
    assert!(ok_check(&t, &h, &f, &mut seen).is_ok());
    h.now_ns += 30_000 * 1_000_000;
    assert!(
        ok_check(&t, &h, &f, &mut seen).is_ok(),
        "exactly at the ttl"
    );
    h.now_ns += 1;
    assert_eq!(
        code(ok_check(&t, &h, &f, &mut seen)),
        AuthError::CapabilityInvalid
    );
    let mut full = SeenTable::new(0);
    assert_eq!(
        code(ok_check(&t, &holder(), &f, &mut full)),
        AuthError::CapabilityInvalid
    );
}

/// Step 5 DENY: another namespace, a wider range, another operation, an op the token lacks.
#[test]
fn ct_auz_62_step_5_refuses_requests_outside_the_token() {
    let f = fixture();
    let t = put_token(&f);
    let r = |obj: &ObjectIdentity, range: (u64, u64), op: u16, ops: CapOps| {
        code(check(
            &t,
            &holder(),
            obj,
            ByteRange::new(range.0, range.1).unwrap(),
            op,
            ops,
            &OK,
            &mut SeenTable::new(16),
        ))
    };
    assert_eq!(
        r(&object(9), (0, 512), 20, CapOps::STAGE),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        r(&f.obj, (0, 2048), 20, CapOps::STAGE),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        r(&f.obj, (0, 512), 21, CapOps::STAGE),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        r(&f.obj, (0, 512), 20, CapOps::READ),
        AuthError::CapabilityInvalid
    );
}

/// Step 5, the PUT generation (SEAM-14 0.16, INV-AUZ-64; SEAM-08 CT-RPC-53 (b)'s token half). The lb kernel mints a
/// PUT's generation with its token, the binding holds it, and the holder checks the request's generation (SEAM-08
/// `PutTarget.generation`) against it. DENY: the token for generation 4 under a request naming generation 8 (another
/// generation in the same object, operation, range and ops) refuses; a request naming generation 4 with a single other
/// byte refuses too. PRESERVE: the same token for generation 4 verifies, both with `STAGE` and with `PUBLISH` (the
/// step-5 re-run at publication compares the same adopted value).
#[test]
fn ct_auz_62_step_5_refuses_another_generation() {
    let f = fixture();
    let t = put_token(&f);
    let at = |generation: InternalGenerationId, ops: CapOps| {
        check_generation(
            &t,
            &holder(),
            &f.obj,
            generation,
            ByteRange::new(0, 512).unwrap(),
            20,
            ops,
            &OK,
            &mut SeenTable::new(16),
        )
    };
    // DENY
    assert_eq!(
        code(at(tid::<_>(8), CapOps::STAGE)),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        code(at(tid::<_>(8), CapOps::PUBLISH)),
        AuthError::CapabilityInvalid
    );
    let mut near = [0u8; 16];
    near[0] = 1;
    near[15] = 4;
    assert_eq!(
        code(at(TypedId::from_bytes(near).unwrap(), CapOps::STAGE)),
        AuthError::CapabilityInvalid
    );
    // PRESERVE
    assert!(at(tid::<_>(4), CapOps::STAGE).is_ok());
    assert!(at(tid::<_>(4), CapOps::PUBLISH).is_ok());
}

/// Steps 6-7: stale authority and revocation refuse, and a failed read refuses (fail closed, never counts as current).
#[test]
fn ct_auz_62_steps_6_and_7_fail_closed() {
    let f = fixture();
    let t = put_token(&f);
    let run = |a: Authority| {
        code(check(
            &t,
            &holder(),
            &f.obj,
            ByteRange::new(0, 512).unwrap(),
            20,
            CapOps::STAGE,
            &a,
            &mut SeenTable::new(16),
        ))
    };
    assert_eq!(
        run(Authority {
            current: Ok(false),
            revoked: Ok(false)
        }),
        AuthError::StaleGeneration
    );
    assert_eq!(
        run(Authority {
            current: Err(AuthError::DependencyUnavailable),
            revoked: Ok(false)
        }),
        AuthError::DependencyUnavailable
    );
    assert_eq!(
        run(Authority {
            current: Ok(true),
            revoked: Ok(true)
        }),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        run(Authority {
            current: Ok(true),
            revoked: Err(AuthError::DependencyUnavailable)
        }),
        AuthError::DependencyUnavailable
    );
}

/// The issuer never sends what the holder refuses: ops outside the kind and an all-zero device digest are refused at
/// mint; the same kind with its own ops mints.
#[test]
fn ct_auz_62_mint_refuses_what_verify_refuses() {
    let f = fixture();
    assert_eq!(
        token(&f, CapKind::ObjectRead, CapOps::STAGE, device()).unwrap_err(),
        AuthError::CapabilityInvalid
    );
    assert_eq!(
        token(&f, CapKind::ObjectStage, CapOps::STAGE, [0u8; 16]).unwrap_err(),
        AuthError::CapabilityInvalid
    );
    assert!(token(&f, CapKind::ObjectRead, CapOps::READ, device()).is_ok());
}
