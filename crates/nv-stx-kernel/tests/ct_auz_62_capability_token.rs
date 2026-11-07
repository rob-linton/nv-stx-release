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

use std::cell::{Cell, RefCell};
use std::num::NonZeroU64;

use nv_stx_auth::capability::{
    CapBodyClaim, CapHeader, CapKind, CapOps, CurrencyCheck, HolderBinding, HolderContext,
    MAX_TOKEN_LEN, MintRequest, Refusal, RequestFacts, SeenTable, SessionCapKey, StagePass,
    VerifiedCapability, device_context_digest, guard_digest, mint, reverify_publish, verify,
};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{AdmissionRef, CapabilityBinding, OperationCode};
use nv_stx_types::generation::{
    AdmissionGeneration, ExecutionGeneration, InstanceGeneration, PolicyGeneration,
    ProviderProfileGeneration,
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
            generation: generation.into(),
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

// =====================================================================================================================
// CT-AUZ-62, the 0.25 clause: the PUBLISH re-run (SEAM-14 0.25 §3.15; the names `reverify_publish` and `StagePass` are
// those of SEAM-14 0.29, nv-stx7, pending; D36 D9-3 plan §21.2-§21.3). Each DENY has its PRESERVE on the same
// fixture: a head verify of the STAGE request, the pass taken for execution 1, the re-run of the same token in
// execution 1.
// =====================================================================================================================

const TTL_NS: u64 = 30_000 * 1_000_000;

fn exec(n: u64) -> ExecutionGeneration {
    ExecutionGeneration::new(n).unwrap()
}

/// The guard set the re-run fixture's tokens bind: a bucket policy and the S3 credential `c` (SEAM-14 §3.12), at
/// `credential` generation.
fn guards(credential: u64) -> [u8; 16] {
    guard_digest(
        &PolicyGuardSet::new(vec![
            (
                PolicyGuardKey::BucketPolicy {
                    bucket: tid::<_>(3),
                },
                NonZeroU64::new(2).unwrap(),
            ),
            (
                PolicyGuardKey::Credential {
                    credential: tid::<_>(7),
                },
                NonZeroU64::new(credential).unwrap(),
            ),
        ])
        .unwrap(),
    )
}

/// A PUT token with capability id `cap`, issued at `issued_at_ms` (0: untrusted), bound to [`guards`] at generation 1.
fn rerun_token(f: &Fixture, cap: u8, issued_at_ms: u64) -> Vec<u8> {
    mint(
        &MintRequest {
            kind: CapKind::ObjectStage,
            renewable: false,
            capability_id: tid::<_>(cap),
            issuer: InstanceRef {
                id: tid::<_>(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            holder: HolderBinding {
                instance: instance(3),
                device_context_digest: device(),
            },
            issued_at_ms,
            ttl_ms: 30_000,
            binding: &f.binding,
            principal: tid::<_>(8),
            guard_digest: guards(1),
            admission: holder_admission(2),
            ops: CapOps::STAGE.with(CapOps::PUBLISH),
            io: None,
        },
        &f.key,
    )
    .unwrap()
}

fn holder_admission(generation: u64) -> AdmissionRef {
    AdmissionRef {
        admission: tid::<_>(10),
        generation: AdmissionGeneration::new(generation).unwrap(),
        service: ServiceInstanceRef {
            node: tid::<_>(5),
            role: ServiceRole::Storage,
        },
    }
}

/// Live authority for the re-run: the current guard digest and holder admission, and the session's revocation list,
/// each read at the call (a double of storage's `Currency`, which caches no view).
struct Live {
    guard: Cell<[u8; 16]>,
    admission: Cell<AdmissionRef>,
    revoked: RefCell<Vec<ScopedCapabilityId>>,
}

fn live() -> Live {
    Live {
        guard: Cell::new(guards(1)),
        admission: Cell::new(holder_admission(2)),
        revoked: RefCell::new(Vec::new()),
    }
}

impl CurrencyCheck for Live {
    fn is_current(&self, _: &CapHeader, body: &CapBodyClaim) -> Result<bool, AuthError> {
        Ok(body.guard_digest == self.guard.get() && body.admission == self.admission.get())
    }
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(self.revoked.borrow().contains(id))
    }
}

fn ctx<'a>(h: &'a Holder, trusted_now_ms: Option<u64>) -> HolderContext<'a> {
    HolderContext {
        key: &h.key,
        instance: instance(h.generation),
        device_context_digest: h.device,
        now_ns: h.now_ns,
        trusted_now_ms,
    }
}

/// The head: the STAGE request of the fixture PUT (generation 4, [0, 512), operation 20).
fn head(
    t: &[u8],
    h: &Holder,
    f: &Fixture,
    a: &Live,
    seen: &mut SeenTable,
) -> Result<VerifiedCapability, Refusal> {
    verify(
        t,
        &ctx(h, None),
        &RequestFacts {
            object: &f.obj,
            generation: nv_stx_types::context::BoundGeneration::Resolved(tid(4)),
            range: ByteRange::new(0, 512).unwrap(),
            operation: OperationCode(20),
            ops: CapOps::STAGE,
        },
        a,
        seen,
    )
}

/// The head's pass for execution `execution`.
fn pass_for(t: &[u8], f: &Fixture, a: &Live, seen: &mut SeenTable, execution: u64) -> StagePass {
    head(t, &holder(), f, a, seen)
        .unwrap()
        .take_stage_pass(exec(execution))
        .expect("a STAGE head records its pass")
}

/// The re-run of `t` with `pass`, presented by execution `presenting`, for request ops `ops`.
fn rerun_ops(
    t: &[u8],
    pass: StagePass,
    presenting: u64,
    h: &Holder,
    trusted_now_ms: Option<u64>,
    f: &Fixture,
    ops: CapOps,
    a: &Live,
) -> Result<(), Refusal> {
    reverify_publish(
        t,
        pass,
        exec(presenting),
        &ctx(h, trusted_now_ms),
        &RequestFacts {
            object: &f.obj,
            generation: nv_stx_types::context::BoundGeneration::Resolved(tid(4)),
            range: ByteRange::new(0, 512).unwrap(),
            operation: OperationCode(20),
            ops,
        },
        a,
    )
    .map(|mut v| {
        // a re-run proves nothing further: it records no pass
        assert!(v.take_stage_pass(exec(presenting)).is_none());
    })
}

fn rerun(t: &[u8], pass: StagePass, h: &Holder, f: &Fixture, a: &Live) -> Result<(), Refusal> {
    rerun_ops(t, pass, 1, h, None, f, CapOps::PUBLISH, a)
}

/// A holder `ns` later on the monotonic clock than the head's.
fn later(ns: u64) -> Holder {
    let mut h = holder();
    h.now_ns += ns;
    h
}

#[track_caller]
fn refused(r: Result<(), Refusal>, error: AuthError, security_event: bool) {
    let e = r.expect_err("refused");
    assert_eq!((e.error, e.security_event), (error, security_event));
}

/// PRESERVE (i): a body that streams longer than `ttl_ms` publishes while the token's first-seen entry is still held:
/// the re-run never repeats step 4.
#[test]
fn ct_auz_62_rerun_preserve_i_past_ttl_entry_held() {
    let f = fixture();
    let t = rerun_token(&f, 99, 0);
    let (a, mut seen) = (live(), SeenTable::new(16));
    let pass = pass_for(&t, &f, &a, &mut seen, 1);
    assert_eq!(seen.len(), 1, "the entry is held");
    assert!(rerun(&t, pass, &later(TTL_NS + 1), &f, &a).is_ok());
}

/// PRESERVE (ii): past `ttl_ms`, the token's entry reclaimed and the table refilled to its maximum with live entries
/// (two other tokens seen after the expiry fill a two-entry table, so the first token's entry is gone), the re-run
/// still publishes: it reads no first-seen table. The head (`verify`) would refuse here (M22).
#[test]
fn ct_auz_62_rerun_preserve_ii_entry_reclaimed_table_full() {
    let f = fixture();
    let t = rerun_token(&f, 99, 0);
    let (a, mut seen) = (live(), SeenTable::new(2));
    let pass = pass_for(&t, &f, &a, &mut seen, 1);
    let after = later(TTL_NS + 1);
    for other in [100, 101] {
        assert!(head(&rerun_token(&f, other, 0), &after, &f, &a, &mut seen).is_ok());
    }
    // two live entries, both seen after the first token expired: the table is full and the first entry is gone
    assert_eq!(seen.len(), 2, "full of live entries");
    assert_eq!(
        code(ok_check(&t, &after, &f, &mut seen)),
        AuthError::CapabilityInvalid,
        "a head verify of the token is refused now"
    );
    assert!(rerun(&t, pass, &after, &f, &a).is_ok());
}

/// PRESERVE (iii): trusted time past the token's expiry (`issued_at_ms + ttl_ms`), the re-run still publishes: neither
/// half of step 4 runs at the re-run.
#[test]
fn ct_auz_62_rerun_preserve_iii_trusted_time_past_expiry() {
    let f = fixture();
    let t = rerun_token(&f, 99, 1_000);
    let (a, mut seen) = (live(), SeenTable::new(16));
    let pass = pass_for(&t, &f, &a, &mut seen, 1);
    assert!(
        rerun_ops(
            &t,
            pass,
            1,
            &holder(),
            Some(1_000 + 30_000 + 1),
            &f,
            CapOps::PUBLISH,
            &a
        )
        .is_ok()
    );
}

/// The fixture under session key 78 (other key bytes), and a holder on that session: a token minted here carries the
/// same capability id as the key-77 one, so only the pass's session key tells them apart.
fn session_78() -> (Fixture, Holder) {
    let mut f = fixture();
    f.key = SessionCapKey::new(78, [0x5B; 32]);
    let mut h = holder();
    h.key = SessionCapKey::new(78, [0x5B; 32]);
    (f, h)
}

/// DENY (the pass, nv-stx7; M21): a pass taken for execution A presented by execution B is `AUZ_CAPABILITY_INVALID`
/// with `security_event`. PRESERVE: `ct_auz_62_rerun_preserve_the_matching_triple`.
#[test]
fn ct_auz_62_rerun_deny_a_pass_for_another_execution() {
    let f = fixture();
    let x = rerun_token(&f, 99, 0);
    let (a, mut seen) = (live(), SeenTable::new(16));
    let pass = pass_for(&x, &f, &a, &mut seen, 1);
    refused(
        rerun_ops(&x, pass, 2, &holder(), None, &f, CapOps::PUBLISH, &a),
        AuthError::CapabilityInvalid,
        true,
    );
}

/// DENY (the pass, nv-stx7; M28, CT-AUZ-62-local): a pass for token X presented with token Y (another capability id,
/// both heads admitted on this session) is `AUZ_CAPABILITY_INVALID` with `security_event`. PRESERVE:
/// `ct_auz_62_rerun_preserve_the_matching_triple`.
#[test]
fn ct_auz_62_rerun_deny_a_pass_for_another_token() {
    let f = fixture();
    let (x, y) = (rerun_token(&f, 99, 0), rerun_token(&f, 100, 0));
    let (a, mut seen) = (live(), SeenTable::new(16));
    let pass = pass_for(&x, &f, &a, &mut seen, 1);
    head(&y, &holder(), &f, &a, &mut seen).unwrap();
    refused(
        rerun(&y, pass, &holder(), &f, &a),
        AuthError::CapabilityInvalid,
        true,
    );
}

/// DENY (the pass, nv-stx7; M27, CT-AUZ-62-local): a pass minted under session key 77 presented on session key 78 with
/// a token of the same capability id minted under key 78 (steps 1-7 all hold for that token on that session; only the
/// pass is foreign) is `AUZ_CAPABILITY_INVALID` with `security_event`; so is the key-77 token itself on session 78.
/// PRESERVE: `ct_auz_62_rerun_preserve_the_matching_triple` (both sessions).
#[test]
fn ct_auz_62_rerun_deny_a_pass_minted_under_another_session_key() {
    let f = fixture();
    let x = rerun_token(&f, 99, 0);
    let a = live();
    let pass = pass_for(&x, &f, &a, &mut SeenTable::new(16), 1);
    let (f78, h78) = session_78();
    let x78 = rerun_token(&f78, 99, 0);
    head(&x78, &h78, &f78, &a, &mut SeenTable::new(16)).unwrap();
    refused(
        rerun(&x78, pass, &h78, &f78, &a),
        AuthError::CapabilityInvalid,
        true,
    );
    let pass = pass_for(&x, &f, &a, &mut SeenTable::new(16), 1);
    refused(
        rerun(&x, pass, &h78, &f, &a),
        AuthError::CapabilityInvalid,
        true,
    );
}

/// PRESERVE (the pass, nv-stx7): the matching triple (token, session key, execution) publishes, on session key 77 and
/// on session key 78 (each session's own head, token and execution).
#[test]
fn ct_auz_62_rerun_preserve_the_matching_triple() {
    let f = fixture();
    let x = rerun_token(&f, 99, 0);
    let a = live();
    let pass = pass_for(&x, &f, &a, &mut SeenTable::new(16), 1);
    assert!(rerun(&x, pass, &holder(), &f, &a).is_ok());
    let (f78, h78) = session_78();
    let x78 = rerun_token(&f78, 99, 0);
    let pass = head(&x78, &h78, &f78, &a, &mut SeenTable::new(16))
        .unwrap()
        .take_stage_pass(exec(1))
        .expect("a STAGE head records its pass");
    assert!(rerun(&x78, pass, &h78, &f78, &a).is_ok());
}

/// DENY: a re-run whose request ops are `STAGE` (or `STAGE | PUBLISH`) rather than exactly `PUBLISH` is refused (not a
/// security event: the pass is its own). PRESERVE: exactly `PUBLISH`.
#[test]
fn ct_auz_62_rerun_deny_ops_other_than_publish() {
    let f = fixture();
    let t = rerun_token(&f, 99, 0);
    let (a, mut seen) = (live(), SeenTable::new(16));
    for ops in [CapOps::STAGE, CapOps::STAGE.with(CapOps::PUBLISH)] {
        let pass = pass_for(&t, &f, &a, &mut seen, 1);
        refused(
            rerun_ops(&t, pass, 1, &holder(), None, &f, ops, &a),
            AuthError::CapabilityInvalid,
            false,
        );
    }
    let pass = pass_for(&t, &f, &a, &mut seen, 1);
    assert!(rerun_ops(&t, pass, 1, &holder(), None, &f, CapOps::PUBLISH, &a).is_ok());
}

/// DENY (step 6): the re-run is refused after a policy change (the guard digest moves), a credential revocation (the
/// guard set's `Credential(c)` moves to generation 2) and a holder-admission revocation. Each refusal is final: the pass
/// was moved into the refused call (a second re-run cannot be written, see `reverify_publish`'s `compile_fail`
/// example), and the head records no second pass. PRESERVE: the unchanged authority publishes.
#[test]
fn ct_auz_62_rerun_deny_step_6_policy_credential_admission() {
    let f = fixture();
    let t = rerun_token(&f, 99, 0);
    let mut seen = SeenTable::new(16);
    let policy = live();
    let pass = pass_for(&t, &f, &policy, &mut seen, 1);
    policy.guard.set([0x22; 16]);
    refused(
        rerun(&t, pass, &holder(), &f, &policy),
        AuthError::StaleGeneration,
        false,
    );
    let credential = live();
    let pass = pass_for(&t, &f, &credential, &mut seen, 1);
    credential.guard.set(guards(2));
    refused(
        rerun(&t, pass, &holder(), &f, &credential),
        AuthError::StaleGeneration,
        false,
    );
    let admission = live();
    let pass = pass_for(&t, &f, &admission, &mut seen, 1);
    admission.admission.set(holder_admission(3));
    refused(
        rerun(&t, pass, &holder(), &f, &admission),
        AuthError::StaleGeneration,
        false,
    );
    let same = live();
    let pass = pass_for(&t, &f, &same, &mut seen, 1);
    assert!(rerun(&t, pass, &holder(), &f, &same).is_ok());
}

/// DENY (step 7, live): a `revoke` between the head and the re-run refuses the re-run, inside `ttl_ms` and after it
/// (M24, nv-stx7's M23: dropping step 7 turns both red). PRESERVE: a revoke of another id does not.
#[test]
fn ct_auz_62_rerun_deny_step_7_revoked_inside_and_after_ttl() {
    let f = fixture();
    let t = rerun_token(&f, 99, 0);
    let mut seen = SeenTable::new(16);
    for h in [holder(), later(TTL_NS + 1)] {
        let a = live();
        let pass = pass_for(&t, &f, &a, &mut seen, 1);
        a.revoked.borrow_mut().push(tid::<_>(99));
        refused(
            rerun(&t, pass, &h, &f, &a),
            AuthError::CapabilityInvalid,
            false,
        );
        let other = live();
        let pass = pass_for(&t, &f, &other, &mut seen, 1);
        other.revoked.borrow_mut().push(tid::<_>(100));
        assert!(rerun(&t, pass, &h, &f, &other).is_ok());
    }
}

/// DENY (step 2): after a teardown the session's key is gone; a holder with another key under the same `cap_key_id`
/// fails the MAC. DENY (step 3b): a restarted holder (instance generation + 1). PRESERVE: the first test's triple.
#[test]
fn ct_auz_62_rerun_deny_teardown_and_restart() {
    let f = fixture();
    let t = rerun_token(&f, 99, 0);
    let (a, mut seen) = (live(), SeenTable::new(16));
    let pass = pass_for(&t, &f, &a, &mut seen, 1);
    let mut new_key = holder();
    new_key.key = SessionCapKey::new(77, [0x5B; 32]);
    refused(
        rerun(&t, pass, &new_key, &f, &a),
        AuthError::CapabilityInvalid,
        false,
    );
    let pass = pass_for(&t, &f, &a, &mut seen, 1);
    let mut restarted = holder();
    restarted.generation = 4;
    refused(
        rerun(&t, pass, &restarted, &f, &a),
        AuthError::StaleGeneration,
        false,
    );
    let pass = pass_for(&t, &f, &a, &mut seen, 1);
    assert!(rerun(&t, pass, &holder(), &f, &a).is_ok());
}

/// DENY: a `PUBLISH` replayed on a new execution after `ttl_ms` has no pass, so it goes through the head (`verify`) and
/// is refused by step 4 against the recorded first sight, while the entry is held (asserted: the table holds exactly
/// this token's entry). The residual (D9-3 plan §21.7 MED-B4): storage runs step 4 on its monotonic clock only, so once
/// the entry is reclaimed a replay gets a fresh first sight. PRESERVE: the same request inside `ttl_ms`.
#[test]
fn ct_auz_62_rerun_deny_replay_on_a_new_execution_after_ttl() {
    let f = fixture();
    let t = rerun_token(&f, 99, 0);
    let (a, mut seen) = (live(), SeenTable::new(16));
    let _first = pass_for(&t, &f, &a, &mut seen, 1);
    let publish_head = |h: &Holder, seen: &mut SeenTable| {
        verify(
            &t,
            &ctx(h, None),
            &RequestFacts {
                object: &f.obj,
                generation: nv_stx_types::context::BoundGeneration::Resolved(tid(4)),
                range: ByteRange::new(0, 512).unwrap(),
                operation: OperationCode(20),
                ops: CapOps::PUBLISH,
            },
            &a,
            seen,
        )
        .map(|_| ())
    };
    assert!(
        publish_head(&later(TTL_NS), &mut seen).is_ok(),
        "inside ttl_ms"
    );
    assert_eq!(seen.len(), 1, "the token's entry is held");
    refused(
        publish_head(&later(TTL_NS + 1), &mut seen),
        AuthError::CapabilityInvalid,
        false,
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
