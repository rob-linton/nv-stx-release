//! S4.19 T3: `transfer_bucket_ownership` over the in-memory double, on the profile tests' fixtures (this module is
//! their child). Tenancy and authz, so one deny and one allow per rule (nv-stx7's SEAM-14 conditions 1-5, nv-stx5's
//! SEAM-03 C1-C6); every DENY leaves the store byte for byte unchanged.
// SEAM-21 INV-ADM-15: (S4.19 PR-B) capacity, level move and attribution: the s419_prb_* tests at the end

use super::*;
use crate::bucket_admin::create_bucket;
use crate::bucket_ownership::{OwnershipTransferred, TransferRequest, transfer_bucket_ownership};
use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_NAMESPACE_KEY_ADMIN};
use nv_stx_errors::auz;
use nv_stx_metadata::authority::{
    BucketNameKey, BucketRecordKey, PolicyStripeKey, PrincipalMirrorKey, STRIPES, StripeScope,
};
use nv_stx_metadata::records::policy_state::{BucketNameEntry, BucketRecord, assemble_bucket};
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::role_binding::binding_subject::Subject;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};

/// The bucket's creator and first owner: the profile tests' [`actor`] (the tenant root of [`owned`]).
const ROOT: [u8; 16] = [0x5A; 16];
/// The new owner: an Active member of namespace [`A`].
const NEW: [u8; 16] = [0x5B; 16];
/// A `namespace.admin` of namespace [`A`] who does not own the bucket.
const NS_ADMIN: [u8; 16] = [0x5D; 16];
/// An Active member of [`A`] with no grant.
const MEMBER: [u8; 16] = [0x5E; 16];
const BKT: u8 = 0x30;
const OP: &str = "namespaces.buckets.ownership.transfer";

fn pid(p: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(p).unwrap()
}

/// Stores a namespace-domain `record` at `key` in namespace `ns` as CP-019 stores one.
fn plant_ns<R: Record>(mem: &Mem, ns: u8, key: Vec<u8>, record: &R) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: TENANT,
        owner_namespace: [ns; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = nv_stx_metadata::families::validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

/// `p`'s principal mirror in namespace `ns`, homed in `home`, with membership `active`.
fn mirror(mem: &Mem, ns: u8, p: [u8; 16], home: [u8; 16], active: bool) {
    let key = PrincipalMirrorKey { principal: pid(p) }
        .encode(&grant_scope(ns))
        .unwrap();
    let row = PrincipalMirror::new(
        &pid(p),
        1,
        PrincipalKind::LocalUser,
        PrincipalHome::Tenant(TenantId::from_bytes(home).unwrap()),
        active,
    );
    plant_ns(mem, ns, key, &row);
}

/// [`owned`], with a bucket of [`ROOT`]'s in [`A`], [`NEW`], [`NS_ADMIN`] and [`MEMBER`] Active members of [`A`] (and
/// [`ROOT`] one too), and [`NS_ADMIN`] holding `namespace.admin` on [`A`].
fn fixture() -> Mem {
    let mem = owned();
    let s = scope(A, 0x5A, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s, BKT, b"photos", 0x50))).unwrap();
    for p in [NEW, NS_ADMIN, MEMBER] {
        principal_row(&mem, Some(TENANT), p, PRINCIPAL_ACTIVE, GEN);
    }
    for p in [ROOT, NEW, NS_ADMIN, MEMBER] {
        mirror(&mem, A, p, TENANT, true);
    }
    plant_binding(
        &mem,
        A,
        &binding(
            0xB1,
            Subject::PrincipalId(NS_ADMIN.to_vec()),
            ROLE_NAMESPACE_ADMIN,
            A,
        ),
    );
    mem
}

fn bo_audit(
    from: PrincipalId,
    f: u64,
    t: u64,
) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), MdError> {
    let (mut d, id) = audit_of(f, t)?;
    d.data = format!("transfer from {:?} {f}->{t}", from.as_bytes()).into_bytes();
    Ok((d, id))
}

/// One transfer of bucket `b` by `who` to `to` at revision `expected`, under key fingerprint `fp` and digest byte `d`.
fn transfer_with(
    mem: &Mem,
    who: [u8; 16],
    to: [u8; 16],
    b: u8,
    expected: u64,
    fp: u64,
    d: u8,
) -> Result<OwnershipTransferred, MdError> {
    transfer_full(mem, who, to, b, expected, (fp, d), None, None)
}

/// (S4.19 PR-B) [`transfer_with`] under key `(fp, d)` with the host's metering side `metering` (`None`: off) and the
/// new owner's finite allowance `allowance`.
#[allow(clippy::too_many_arguments)]
fn transfer_full(
    mem: &Mem,
    who: [u8; 16],
    to: [u8; 16],
    b: u8,
    expected: u64,
    (fp, d): (u64, u8),
    metering: Option<crate::owner_transfer::MeteredTransfer>,
    allowance: Option<u64>,
) -> Result<OwnershipTransferred, MdError> {
    let scope = MetadataScope::for_test_bucket_ownership_admin(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        pid(who),
        pid(to),
        bucket(b),
    );
    let id = ProfileIdempotency {
        actor: pid(who),
        operation: OP.into(),
        ..idem(fp, d)
    };
    let req = TransferRequest {
        bucket: bucket(b),
        target: pid(to),
        expected_generation: expected,
        metering,
        target_allowance: allowance,
    };
    block_on(transfer_bucket_ownership(mem, &scope, &req, &id, bo_audit))
}

fn transfer(
    mem: &Mem,
    who: [u8; 16],
    to: [u8; 16],
    expected: u64,
) -> Result<OwnershipTransferred, MdError> {
    transfer_with(
        mem,
        who,
        to,
        BKT,
        expected,
        NEXT_FP.fetch_add(1, Ordering::SeqCst),
        0xC1,
    )
}

fn read_scope() -> MetadataScope {
    scope(A, 0x5A, None)
}

fn stored(mem: &Mem) -> (BucketRecord, BucketNameEntry) {
    let s = read_scope();
    let r = mem
        .get::<BucketRecord>(
            &s,
            &BucketRecordKey {
                bucket: bucket(BKT),
            },
        )
        .unwrap()
        .record;
    let e = mem
        .get::<BucketNameEntry>(
            &s,
            &BucketNameKey {
                name: b"photos".to_vec(),
            },
        )
        .unwrap()
        .record;
    (r, e)
}

fn bucket_stripes(mem: &Mem) -> Vec<u64> {
    (0..STRIPES)
        .map(|stripe| {
            mem.get::<PolicyStripe>(
                &read_scope(),
                &PolicyStripeKey {
                    scope: StripeScope::Bucket(bucket(BKT)),
                    stripe,
                },
            )
            .map_or(0, |v| v.record.policy_generation)
        })
        .collect()
}

/// Asserts `r` failed with `want` and the store is unchanged.
fn assert_refused<T: core::fmt::Debug>(
    mem: &Mem,
    before: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    r: Result<T, MdError>,
    want: nv_stx_errors::ErrorCode,
    what: &str,
) {
    assert_eq!(code(r), want, "{what}");
    assert!(mem.snapshot() == *before, "{what}: nothing is written");
}

/// ALLOW (nv-stx5's C1, nv-stx7's conditions 4 and 5): the owner transfers. Both records name the new owner, the
/// bucket's policy generation and every one of its stripes advance by one, one T1 audit row and one idempotency record
/// are written, and nothing else moves: no role binding, no policy document, no other field of either record. A fresh
/// read of the pair, as `ReadPolicyState` assembles it, answers the new owner at the new generation.
#[test]
fn s419_t3_allow_the_owner_transfers_and_owner_policy_audit_move_in_one_transaction() {
    let mem = fixture();
    let (r0, e0) = stored(&mem);
    assert_eq!(
        (r0.owner_principal.clone(), r0.bucket_policy_generation),
        (ROOT.to_vec(), 1)
    );
    let counts = |m: &Mem| {
        (
            rows_of(m, 0x70),
            rows_of(m, 0x0B),
            rows_of(m, 0x43),
            rows_of(m, 0x06),
        )
    };
    let before = counts(&mem);
    let w = transfer(&mem, ROOT, NEW, 1).unwrap();
    assert!(!w.replayed);
    assert_eq!(w.generation, 2);
    let (r1, e1) = stored(&mem);
    assert_eq!(r1.owner_principal, NEW.to_vec());
    assert_eq!(e1.owner_principal, NEW.to_vec());
    // nothing else of either record changed (C6: the bucket generation the context binds stays)
    let mut want_r = r0.clone();
    want_r.owner_principal = NEW.to_vec();
    want_r.bucket_policy_generation = 2;
    assert_eq!(r1, want_r);
    let mut want_e = e0.clone();
    want_e.owner_principal = NEW.to_vec();
    assert_eq!(e1, want_e);
    assert_eq!(bucket_stripes(&mem), vec![2; usize::from(STRIPES)]);
    let (audit, idem_rows, bindings, policies) = counts(&mem);
    assert_eq!(audit, before.0 + 1, "one T1 audit row");
    assert_eq!(idem_rows, before.1 + 1, "one idempotency record");
    // condition 4: no binding created for the new owner or removed from the old; no policy document written
    assert_eq!((bindings, policies), (before.2, before.3));
    // condition 5: the snapshot ReadPolicyState assembles names the new owner at the new generation
    let a = assemble_bucket(b"photos", &e1, &r1).unwrap();
    assert_eq!(a.owner, pid(NEW));
    assert_eq!(bucket_stripes(&mem)[0], r1.bucket_policy_generation);
}

/// nv-stx5's C2: right after the commit the old owner (here the tenant root with no namespace.admin binding, so also
/// nv-stx7's "tenant.admin alone is refused") is `AUZ_DENIED` on the owner-only action, and the new owner succeeds on it.
#[test]
fn s419_t3_the_old_owner_is_refused_and_the_new_owner_acts_right_after_the_commit() {
    let mem = fixture();
    transfer(&mem, ROOT, NEW, 1).unwrap();
    let before = mem.snapshot();
    assert_refused(
        &mem,
        &before,
        transfer(&mem, ROOT, ROOT, 2),
        auz::AUZ_DENIED,
        "the old owner",
    );
    let w = transfer(&mem, NEW, ROOT, 2).unwrap();
    assert_eq!(w.generation, 3);
    assert_eq!(stored(&mem).0.owner_principal, ROOT.to_vec());
}

/// nv-stx7's condition 1. ALLOW: a `namespace.admin` of the bucket's namespace transfers a bucket it does not own.
/// DENY (`AUZ_DENIED`, nothing written): a member with no grant; `namespace.key-admin`; a `bucket.admin`-shaped binding
/// (bucket scope: owner actions except ownership transfer); a `namespace.admin` binding of another namespace; the
/// tenant root that does not own the bucket.
#[test]
fn s419_t3_namespace_admin_transfers_and_no_other_grant_does() {
    let mem = fixture();
    let before = mem.snapshot();
    assert_refused(
        &mem,
        &before,
        transfer(&mem, MEMBER, NEW, 1),
        auz::AUZ_DENIED,
        "a member",
    );
    // the bucket.admin shape: a binding at bucket scope (§3.9: never the ownership transfer)
    let mut bucket_scoped = binding(
        0xB2,
        Subject::PrincipalId(MEMBER.to_vec()),
        ROLE_NAMESPACE_ADMIN,
        A,
    );
    if let Some(s) = bucket_scoped.scope.as_mut() {
        s.kind = nv_stx_metadata::records::role_binding::BindingScopeKind::Bucket as i32;
        s.bucket_id = vec![BKT; 16];
    }
    plant_binding(&mem, A, &bucket_scoped);
    plant_binding(
        &mem,
        A,
        &binding(
            0xB3,
            Subject::PrincipalId(MEMBER.to_vec()),
            ROLE_NAMESPACE_KEY_ADMIN,
            A,
        ),
    );
    plant_binding(
        &mem,
        A,
        &binding(
            0xB4,
            Subject::PrincipalId(MEMBER.to_vec()),
            ROLE_NAMESPACE_ADMIN,
            0x2B,
        ),
    );
    let before = mem.snapshot();
    assert_refused(
        &mem,
        &before,
        transfer(&mem, MEMBER, NEW, 1),
        auz::AUZ_DENIED,
        "bucket.admin, key-admin, another namespace",
    );
    // ALLOW: the namespace.admin
    transfer(&mem, NS_ADMIN, NEW, 1).unwrap();
    assert_eq!(stored(&mem).0.owner_principal, NEW.to_vec());
    // the tenant root no longer owns it and holds no namespace.admin binding
    let before = mem.snapshot();
    assert_refused(
        &mem,
        &before,
        transfer(&mem, ROOT, MEMBER, 2),
        auz::AUZ_DENIED,
        "the tenant root alone",
    );
}

/// nv-stx7's conditions 2 and 3, nv-stx5's C3: every ineligible target is the one concealed `AUZ_NOT_FOUND`, so an
/// absent target and another tenant's answer alike; an inactive principal and a non-member too. Nothing is written.
#[test]
fn s419_t3_every_ineligible_target_is_one_concealed_refusal() {
    const ABSENT: [u8; 16] = [0x61; 16];
    const FOREIGN: [u8; 16] = [0x62; 16];
    const SUSPENDED: [u8; 16] = [0x63; 16];
    const NON_MEMBER: [u8; 16] = [0x64; 16];
    const LAPSED: [u8; 16] = [0x65; 16];
    let mem = fixture();
    tenant_row(&mem, TENANT_2, FOREIGN, TENANT_ACTIVE);
    principal_row(&mem, Some(TENANT_2), FOREIGN, PRINCIPAL_ACTIVE, GEN);
    mirror(&mem, A, FOREIGN, TENANT_2, true);
    principal_row(&mem, Some(TENANT), SUSPENDED, PRINCIPAL_SUSPENDED, GEN);
    mirror(&mem, A, SUSPENDED, TENANT, true);
    principal_row(&mem, Some(TENANT), NON_MEMBER, PRINCIPAL_ACTIVE, GEN);
    principal_row(&mem, Some(TENANT), LAPSED, PRINCIPAL_ACTIVE, GEN);
    mirror(&mem, A, LAPSED, TENANT, false);
    let before = mem.snapshot();
    let absent = code(transfer(&mem, ROOT, ABSENT, 1));
    let foreign = code(transfer(&mem, ROOT, FOREIGN, 1));
    assert_eq!(absent, auz::AUZ_NOT_FOUND);
    assert_eq!(
        foreign, absent,
        "another tenant's target answers as an absent one"
    );
    for (t, what) in [
        (SUSPENDED, "suspended"),
        (NON_MEMBER, "no membership"),
        (LAPSED, "inactive membership"),
    ] {
        assert_refused(
            &mem,
            &before,
            transfer(&mem, ROOT, t, 1),
            auz::AUZ_NOT_FOUND,
            what,
        );
    }
    assert!(mem.snapshot() == before);
}

/// nv-stx7's condition 2: a caller of another tenant (its own Active principal, the bucket's namespace ID under its
/// tenant) gets exactly the missing-bucket answer, as a caller of this tenant naming an absent bucket does.
#[test]
fn s419_t3_a_caller_of_another_tenant_gets_the_missing_bucket_answer() {
    const STRANGER: [u8; 16] = [0x66; 16];
    let mem = fixture();
    let before = mem.snapshot();
    let missing = code(transfer_with(
        &mem,
        ROOT,
        NEW,
        0x31,
        1,
        NEXT_FP.fetch_add(1, Ordering::SeqCst),
        0xC2,
    ));
    assert_eq!(missing, err::ERR_CONCEALED_NOT_FOUND);
    assert!(mem.snapshot() == before, "a missing bucket writes nothing");
    tenant_row(&mem, TENANT_2, STRANGER, TENANT_ACTIVE);
    principal_row(&mem, Some(TENANT_2), STRANGER, PRINCIPAL_ACTIVE, GEN);
    let before_foreign = mem.snapshot();
    let scope = MetadataScope::for_test_bucket_ownership_admin(
        TenantId::from_bytes(TENANT_2).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        pid(STRANGER),
        pid(NEW),
        bucket(BKT),
    );
    let id = ProfileIdempotency {
        actor: pid(STRANGER),
        operation: OP.into(),
        ..idem(NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xC3)
    };
    let req = TransferRequest {
        bucket: bucket(BKT),
        target: pid(NEW),
        expected_generation: 1,
        metering: None,
        target_allowance: None,
    };
    let foreign = code(block_on(transfer_bucket_ownership(
        &mem, &scope, &req, &id, bo_audit,
    )));
    assert_eq!(
        foreign, missing,
        "another tenant's caller: the missing-bucket answer"
    );
    assert!(mem.snapshot() == before_foreign);
    assert_eq!(stored(&mem).0.owner_principal, ROOT.to_vec());
}

/// A stale `If-Match` is `ERR_REVISION_CONFLICT` (412) and writes nothing; the current one then succeeds.
#[test]
fn s419_t3_a_stale_if_match_writes_nothing() {
    let mem = fixture();
    let before = mem.snapshot();
    assert_refused(
        &mem,
        &before,
        transfer(&mem, ROOT, NEW, 2),
        err::ERR_REVISION_CONFLICT,
        "If-Match 2 of 1",
    );
    transfer(&mem, ROOT, NEW, 1).unwrap();
}

/// nv-stx5's C1 replay: the same key and body twice give the same answer, write once (one audit row, one record, the
/// generation advanced once); the same key with another body is `ERR_IDEMPOTENCY_KEY_REUSED` and writes nothing.
#[test]
fn s419_t3_a_replay_answers_the_first_outcome_and_writes_once() {
    let mem = fixture();
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let first = transfer_with(&mem, ROOT, NEW, BKT, 1, fp, 0xC4).unwrap();
    let after_first = mem.snapshot();
    let again = transfer_with(&mem, ROOT, NEW, BKT, 1, fp, 0xC4).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (again.generation, again.audit),
        (first.generation, first.audit)
    );
    assert!(mem.snapshot() == after_first, "a replay writes nothing");
    assert_eq!(bucket_stripes(&mem), vec![2; usize::from(STRIPES)]);
    assert_refused(
        &mem,
        &after_first,
        transfer_with(&mem, ROOT, NEW, BKT, 1, fp, 0xC5),
        err::ERR_IDEMPOTENCY_KEY_REUSED,
        "the same key, another body",
    );
}

/// DENY before anything is read: a request naming another bucket or target than its scope, or revision 0.
#[test]
fn s419_t3_a_request_outside_its_scope_is_refused_before_any_read() {
    let mem = fixture();
    let before = mem.snapshot();
    let scope = MetadataScope::for_test_bucket_ownership_admin(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        pid(ROOT),
        pid(NEW),
        bucket(BKT),
    );
    let id = ProfileIdempotency {
        actor: pid(ROOT),
        operation: OP.into(),
        ..idem(NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xC6)
    };
    for (req, want) in [
        (
            TransferRequest {
                bucket: bucket(0x31),
                target: pid(NEW),
                expected_generation: 1,
                metering: None,
                target_allowance: None,
            },
            md::MD_SCOPE_VIOLATION,
        ),
        (
            TransferRequest {
                bucket: bucket(BKT),
                target: pid(MEMBER),
                expected_generation: 1,
                metering: None,
                target_allowance: None,
            },
            md::MD_SCOPE_VIOLATION,
        ),
        (
            TransferRequest {
                bucket: bucket(BKT),
                target: pid(NEW),
                expected_generation: 0,
                metering: None,
                target_allowance: None,
            },
            err::ERR_MALFORMED_MESSAGE,
        ),
    ] {
        let r = block_on(transfer_bucket_ownership(&mem, &scope, &req, &id, bo_audit));
        assert_refused(&mem, &before, r, want, "outside its scope");
    }
}

// ---- S4.19 PR-B: the owner level moves with the bucket; capacity; AttributionTransfer evidence ----
// SEAM-21 INV-ADM-15 CT-ADM-14 (unit halves): deny and allow pairs below. SEAM-25 INV-BIL-22: one evidence row per
// committed metered transfer, none when metering is off or the transfer is replayed or refused.

/// [`ROOT`]'s second bucket (counted, 100 bytes), so its sum never reaches zero by the transfer alone.
const KEEP: u8 = 0x32;
/// A bucket [`NEW`] already owns (counted, 50 bytes).
const HELD: u8 = 0x33;

/// The metering side storage hands over while its switch is on.
fn metered() -> crate::owner_transfer::MeteredTransfer {
    crate::owner_transfer::MeteredTransfer {
        event_id: OutboxEventId::from_bytes([0xE7; 16]).unwrap(),
        transfer_operation: [0x0A; 16],
        trace_id: Some([0x41; 16]),
        time_ns: 1,
    }
}

/// Plants shard `n` of bucket `b`'s `logical_total_bytes` counter in [`A`].
fn shard(mem: &Mem, b: u8, n: u16, committed: i64, reserved: u64, coverage: u32) {
    use nv_stx_metadata::records::quota::{SCOPE_KIND_BUCKET, UsageCounterShard};
    let dimension = nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0;
    let key = nv_stx_metadata::authority::UsageCounterShardKey {
        bucket: bucket(b),
        dimension,
        shard: n,
    }
    .encode(&read_scope())
    .unwrap();
    let body = UsageCounterShard {
        scope_kind: SCOPE_KIND_BUCKET,
        scope_id: bucket(b).as_bytes().to_vec(),
        dimension: u32::from(dimension),
        shard: u32::from(n),
        committed,
        reserved,
        coverage,
        ..UsageCounterShard::default()
    };
    plant_ns(mem, A, key, &body);
}

/// [`fixture`], plus: the moving bucket's counter on shards 0 (1000, SINCE_CREATE), 3 (200), 5 (−30: a shard may be
/// negative, the sum never) and 9 (30, outside the metered 0..8 set: summed only because the range read found it),
/// so its level L is 1200; [`KEEP`] (ROOT's, 100) and [`HELD`] (NEW's, 50), both counted.
fn metered_fixture() -> Mem {
    use nv_stx_metadata::records::quota::COVERAGE_SINCE_CREATE as SINCE;
    let mem = fixture();
    let s = scope(A, 0x5A, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s, KEEP, b"keep", 0x51))).unwrap();
    block_on(create_bucket(&mem, &create(&s, HELD, b"held", 0x52))).unwrap();
    transfer_with(
        &mem,
        ROOT,
        NEW,
        HELD,
        1,
        NEXT_FP.fetch_add(1, Ordering::SeqCst),
        0xC7,
    )
    .unwrap();
    for (n, c, cov) in [(0, 1000, SINCE), (3, 200, 0), (5, -30, 0), (9, 30, 0)] {
        shard(&mem, BKT, n, c, 0, cov);
    }
    shard(&mem, KEEP, 0, 100, 0, SINCE);
    shard(&mem, HELD, 0, 50, 0, SINCE);
    mem
}

/// Every `metering.evidence` row in the store, decoded by SEAM-25's own decoder.
fn evidence_rows(mem: &Mem) -> Vec<nv_stx_billing::evidence::MeteringEvidence> {
    let ty = nv_stx_metadata::records::outbox::event_type(EventClass::MeteringEvidence);
    mem.snapshot()
        .iter()
        .filter(|(k, _)| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == 0x70))
        .map(|(k, v)| {
            crate::authority::decode_record::<OutboxEvent>(k, v)
                .unwrap()
                .record
        })
        .filter(|e| e.r#type == ty)
        .map(|e| nv_stx_billing::evidence::decode(&e.data).unwrap())
        .collect()
}

/// The owner sums `/usage` reports (summed at read time): `(committed, counted)` per owner.
fn owner_sums(mem: &Mem) -> std::collections::BTreeMap<[u8; 16], (u64, bool)> {
    let u = block_on(crate::scope_usage::read_namespace_usage(
        mem,
        &crate::scope_limits::tests::scope_as(Some(A), 0x71, pid(ROOT)),
        GEN,
    ))
    .unwrap();
    u.owners
        .iter()
        .map(|o| (*o.owner.as_bytes(), (o.committed, o.counted)))
        .collect()
}

/// The store's UsageCounterShard rows, byte for byte.
fn counters(mem: &Mem) -> Vec<(Vec<u8>, Vec<u8>)> {
    mem.snapshot()
        .into_iter()
        .filter(|(k, _)| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == 0x61))
        .collect()
}

/// ALLOW (nv-stx8 condition (5), nv-stx3 conditions 1-2): with metering on, the transfer commits with exactly one
/// `AttributionTransfer` row whose bucket and owners are the record's, whose `levels` is `storage.logical_retained` =
/// the bucket's counter sum over every shard present (1200, shard 9 included) and whose `transfer_operation` is the
/// one handed over; the old owner's sum drops by exactly L and the new owner's rises by exactly L (summed at read
/// time), the old one never below zero; no counter row is written; the audit row keeps the first position.
#[test]
#[allow(clippy::panic)]
fn s419_prb_allow_a_metered_transfer_moves_the_level_and_writes_one_evidence_row() {
    let mem = metered_fixture();
    let before = owner_sums(&mem);
    assert_eq!(before[&ROOT], (1300, true));
    assert_eq!(before[&NEW], (50, true));
    let shards = counters(&mem);
    let audits = rows_of(&mem, 0x70);
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let w = transfer_full(&mem, ROOT, NEW, BKT, 1, (fp, 0xC8), Some(metered()), None).unwrap();
    assert!(!w.replayed);
    assert_eq!(stored(&mem).0.owner_principal, NEW.to_vec());
    let ev = evidence_rows(&mem);
    assert_eq!(ev.len(), 1, "exactly one evidence row");
    let Some(nv_stx_billing::evidence::Body::Transfer(t)) = &ev[0].body else {
        panic!("an AttributionTransfer body: {:?}", ev[0].body);
    };
    assert_eq!(
        (
            t.bucket_id.as_slice(),
            t.from_owner.as_slice(),
            t.to_owner.as_slice()
        ),
        (&[BKT; 16][..], &ROOT[..], &NEW[..])
    );
    let retained = nv_stx_billing::meter::by_id("storage.logical_retained").unwrap();
    assert_eq!(
        t.levels.len(),
        1,
        "storage.staged omitted (F8), storage.versions absent"
    );
    assert_eq!(
        (t.levels[0].meter_ordinal, t.levels[0].delta),
        (u32::from(retained.ordinal.0), 1200)
    );
    assert_eq!(t.transfer_operation, vec![0x0A; 16]);
    assert_eq!(t.time_quality, 2);
    let after = owner_sums(&mem);
    assert_eq!(after[&ROOT], (1300 - 1200, true), "X drops by exactly L");
    assert_eq!(after[&NEW], (50 + 1200, true), "Y rises by exactly L");
    assert_eq!(counters(&mem), shards, "no counter row is written");
    assert_eq!(
        rows_of(&mem, 0x70),
        audits + 2,
        "the audit row and the evidence row"
    );
    assert_eq!(w.audit.0.partition, 0);
    // the whole level moves: the old owner's last counted bucket moved away leaves it at exactly 0, never below
    let w2 = transfer_full(
        &mem,
        ROOT,
        NEW,
        KEEP,
        1,
        (NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xC9),
        Some(metered()),
        None,
    )
    .unwrap();
    assert!(!w2.replayed);
    let last = owner_sums(&mem);
    assert!(
        !last.contains_key(&ROOT),
        "X owns no bucket: listed nowhere, its sum 0"
    );
    assert_eq!(last[&NEW], (1350, true));
}

/// DENY (nv-stx3 condition 2, SEAM-20 INV-ERR-24): a replay of a committed metered transfer answers the first outcome
/// and writes nothing: no second evidence row.
#[test]
fn s419_prb_deny_a_replayed_transfer_writes_no_second_evidence_row() {
    let mem = metered_fixture();
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let first = transfer_full(&mem, ROOT, NEW, BKT, 1, (fp, 0xCA), Some(metered()), None).unwrap();
    let after_first = mem.snapshot();
    let again = transfer_full(&mem, ROOT, NEW, BKT, 1, (fp, 0xCA), Some(metered()), None).unwrap();
    assert!(again.replayed);
    assert_eq!(again.audit, first.audit);
    assert!(mem.snapshot() == after_first, "a replay writes nothing");
    assert_eq!(evidence_rows(&mem).len(), 1, "no second evidence row");
}

/// DENY (XO Q3): with metering on, a bucket with no counted history (shard 0 not SINCE_CREATE, or no counter at all)
/// is `ERR_FEATURE_PLANNED` with nothing written: no owner change, no evidence. ALLOW (PRESERVE): with metering off the
/// same bucket transfers, with no evidence row and no counter read or written.
#[test]
fn s419_prb_deny_metering_on_with_partial_coverage_and_allow_metering_off() {
    let mem = metered_fixture();
    // KEEP made uncounted: its shard 0 says nothing about coverage
    shard(&mem, KEEP, 0, 100, 0, 0);
    let before = mem.snapshot();
    let fp = || (NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xCB);
    assert_refused(
        &mem,
        &before,
        transfer_full(&mem, ROOT, NEW, KEEP, 1, fp(), Some(metered()), None),
        err::ERR_FEATURE_PLANNED,
        "a partial bucket while metering is on",
    );
    // a bucket with no counter row at all (created while metering was off) is the same refusal
    let s = scope(A, 0x5A, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&s, 0x34, b"bare", 0x53))).unwrap();
    let before = mem.snapshot();
    assert_refused(
        &mem,
        &before,
        transfer_full(&mem, ROOT, NEW, 0x34, 1, fp(), Some(metered()), None),
        err::ERR_FEATURE_PLANNED,
        "an uncounted bucket while metering is on",
    );
    assert!(evidence_rows(&mem).is_empty());
    // ALLOW: metering off, the same uncounted bucket moves; no evidence, the counters untouched
    let shards = counters(&mem);
    let w = transfer_full(&mem, ROOT, NEW, KEEP, 1, fp(), None, None).unwrap();
    assert!(!w.replayed);
    assert_eq!(
        evidence_rows(&mem).len(),
        0,
        "metering off: no evidence row"
    );
    assert_eq!(counters(&mem), shards);
    // and a counted bucket with metering off writes no evidence either
    transfer_full(&mem, ROOT, NEW, BKT, 1, fp(), None, None).unwrap();
    assert!(evidence_rows(&mem).is_empty());
}

/// DENY (SEAM-21 §6.1 row 5, nv-stx8 condition (5); test-only allowance, XO Q2 (a)): the new owner holds 50 and the
/// bucket's level is 1200, so an allowance of 1249 has no room: `ADM_TRANSFER_TARGET_CAPACITY` with nothing written
/// (no owner change, no evidence). ALLOW: exactly 1250 fits, and the transfer commits with its one evidence row.
#[test]
fn s419_prb_deny_a_target_over_its_allowance_and_allow_one_that_fits() {
    let mem = metered_fixture();
    let before = mem.snapshot();
    let fp = || (NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xCC);
    let r = transfer_full(&mem, ROOT, NEW, BKT, 1, fp(), Some(metered()), Some(1249));
    assert_refused(
        &mem,
        &before,
        r,
        nv_stx_errors::adm::ADM_TRANSFER_TARGET_CAPACITY,
        "50 + 1200 over 1249",
    );
    assert_eq!(stored(&mem).0.owner_principal, ROOT.to_vec());
    assert!(evidence_rows(&mem).is_empty());
    // the reserved (staged) side counts against the allowance too: 1 reserved byte on the bucket breaks 1250
    shard(&mem, BKT, 3, 200, 1, 0);
    let before = mem.snapshot();
    assert_refused(
        &mem,
        &before,
        transfer_full(&mem, ROOT, NEW, BKT, 1, fp(), Some(metered()), Some(1250)),
        nv_stx_errors::adm::ADM_TRANSFER_TARGET_CAPACITY,
        "50 + 1200 + 1 reserved over 1250",
    );
    shard(&mem, BKT, 3, 200, 0, 0);
    let w = transfer_full(&mem, ROOT, NEW, BKT, 1, fp(), Some(metered()), Some(1250)).unwrap();
    assert!(!w.replayed);
    assert_eq!(stored(&mem).0.owner_principal, NEW.to_vec());
    assert_eq!(evidence_rows(&mem).len(), 1);
}

/// DENY (nv-stx8 condition (6)): headroom against a finite allowance is never judged on a partial sum: one uncounted
/// bucket of the new owner refuses `ERR_FEATURE_PLANNED`, even with metering off and an allowance that would fit,
/// nothing written. ALLOW: the same allowance with no uncounted bucket passes.
#[test]
fn s419_prb_deny_a_finite_allowance_on_a_partial_owner_sum() {
    let mem = metered_fixture();
    shard(&mem, HELD, 0, 50, 0, 0);
    let before = mem.snapshot();
    let fp = || (NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xCD);
    for metering in [Some(metered()), None] {
        assert_refused(
            &mem,
            &before,
            transfer_full(&mem, ROOT, NEW, BKT, 1, fp(), metering, Some(u64::MAX)),
            err::ERR_FEATURE_PLANNED,
            "the new owner's sum is partial",
        );
    }
    shard(
        &mem,
        HELD,
        0,
        50,
        0,
        nv_stx_metadata::records::quota::COVERAGE_SINCE_CREATE,
    );
    transfer_full(&mem, ROOT, NEW, BKT, 1, fp(), None, Some(u64::MAX)).unwrap();
}
