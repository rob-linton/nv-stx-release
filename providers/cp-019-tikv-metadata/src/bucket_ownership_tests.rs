//! S4.19 T3: `transfer_bucket_ownership` over the in-memory double, on the profile tests' fixtures (this module is
//! their child). Tenancy and authz, so one deny and one allow per rule (nv-stx7's SEAM-14 conditions 1-5, nv-stx5's
//! SEAM-03 C1-C6); every DENY leaves the store byte for byte unchanged.
// SEAM-21 INV-ADM-15: owner-only slice; drain, capacity and attribution owed (no usage counter is read or moved here)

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
            },
            md::MD_SCOPE_VIOLATION,
        ),
        (
            TransferRequest {
                bucket: bucket(BKT),
                target: pid(MEMBER),
                expected_generation: 1,
            },
            md::MD_SCOPE_VIOLATION,
        ),
        (
            TransferRequest {
                bucket: bucket(BKT),
                target: pid(NEW),
                expected_generation: 0,
            },
            err::ERR_MALFORMED_MESSAGE,
        ),
    ] {
        let r = block_on(transfer_bucket_ownership(&mem, &scope, &req, &id, bo_audit));
        assert_refused(&mem, &before, r, want, "outside its scope");
    }
}
