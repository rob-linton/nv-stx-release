//! WP-D3-19 task 2 unit half: tenant and namespace limits over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), CP-019's own value reader.
//!
//! - ALLOW: a scope with no document reads generation 0; the tenant's Active root (its administrator with no
//!   authorization provider) sets a namespace ceiling at or below its tenant's, and each committed change writes
//!   exactly one T1 `audit.required` row and one `0x0B` record with it; the document records the CommitId and its
//!   tenant's document is untouched; a replay under the same key and digest answers the first outcome and writes
//!   nothing.
//! - DENY, each with no document, no T1 row and no `0x0B` record written (XO ruling R(1)): a caller who is not the
//!   tenant's Active root at its session's generation (`AUZ_DENIED`, the owner check); a namespace `Max` above its
//!   tenant's ceiling (`ADM_PARENT_LIMIT`); a stale or future `If-Match` and the second of two writes from one
//!   generation (`ERR_REVISION_CONFLICT`); an unenforced dimension (`ADM_DIMENSION_UNSUPPORTED`); the same key with
//!   another digest (`ERR_IDEMPOTENCY_KEY_REUSED`); a tenant target (`ERR_FEATURE_PLANNED`, ruling R(2)), a session
//!   generation of 0, an empty change, another purpose's scope and a scope of another actor, each before any
//!   transaction.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, commit, scope as ns_scope};
use nv_stx_admission::{BurstPolicy, LimitValue};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::{
    GuardedTxn, OutboxEventDraft, PrincipalKey, Record, RecordKey as _, TenantRecordKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::cluster_session::{
    PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED, PrincipalRecord,
};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TENANT_SUSPENDED, TenantRecord};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{NamespaceId, OutboxEventId, PrincipalId, TenantId};

const T: [u8; 16] = [1; 16];
/// The actor's Principal `0x04` state generation its session was verified at.
pub(crate) const GEN: u64 = 3;

fn tenant() -> TenantId {
    TenantId::from_bytes(T).unwrap()
}
fn namespace(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
pub(crate) fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
pub(crate) fn scope_as(ns: Option<u8>, c: u8, who: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_limits_admin(
        tenant(),
        ns.map(namespace),
        commit(c),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        Some(who),
    )
}
fn limits_scope(ns: Option<u8>, c: u8) -> MetadataScope {
    scope_as(ns, c, actor())
}
fn bytes(max: u64) -> LimitsPatch {
    LimitsPatch {
        set: vec![(
            DimensionCode::LOGICAL_TOTAL_BYTES,
            LimitTerms {
                ceiling: LimitValue::Max(max),
                guaranteed: 0,
                burst: BurstPolicy::None,
            },
        )],
        unset: vec![],
    }
}
fn idem_as(fp: u64, d: u8, who: PrincipalId, generation: u64) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: who,
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "namespaces.limits.update".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: generation,
    }
}
fn idem(fp: u64, d: u8) -> ProfileIdempotency {
    idem_as(fp, d, actor(), GEN)
}
/// The caller's audit event: an `audit.required` draft in partition 0 naming the generation change.
fn audit_of(from: u64, to: u64) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
    Ok((
        OutboxEventDraft {
            event_id: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit(0x77)),
            policy_generation: 1,
            trace_id: None,
            data: format!("limits {from}->{to}").into_bytes(),
        },
        [0xAE; 16],
    ))
}

/// Stores `record` at `key` as CP-019 stores a tenant's administrative row (owned by [`T`], no namespace), read back
/// through CP-019's own decoder.
pub(crate) fn plant_admin<R: Record>(mem: &Mem, key: Vec<u8>, record: &R) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: T,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}
/// The tenant's TenantRecord `0x01` (root `root`, in `state`) and `who`'s Principal `0x04` homed in it (in
/// `p_state` at `generation`).
pub(crate) fn owner_rows(
    mem: &Mem,
    root: PrincipalId,
    state: u32,
    who: PrincipalId,
    p_state: u32,
    generation: u64,
) {
    let s = scope_as(Some(2), 0x70, who);
    let t = TenantRecord {
        tenant_id: T.to_vec(),
        root_principal: root.as_bytes().to_vec(),
        state,
        state_generation: 4,
        name: "acme".into(),
    };
    let key = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    plant_admin(mem, key, &t);
    let p = PrincipalRecord {
        principal_id: who.as_bytes().to_vec(),
        kind: 1,
        home_tenant_id: T.to_vec(),
        state: p_state,
        state_generation: generation,
    };
    let key = PrincipalKey {
        home: Some(tenant()),
        principal: who,
    };
    plant_admin(mem, key.encode(&s).unwrap(), &p);
}
/// A store whose tenant root is the actor, Active at [`GEN`]: every write below passes the owner check.
pub(crate) fn owned() -> Mem {
    let mem = Mem::default();
    owner_rows(&mem, actor(), TENANT_ACTIVE, actor(), PRINCIPAL_ACTIVE, GEN);
    mem
}

/// A fresh key fingerprint per call, so no two writes below replay one another unless a test means them to.
static NEXT_FP: AtomicU64 = AtomicU64::new(1);

/// The target's limits as the actor reads them (it must be the tenant's Active root at [`GEN`]).
fn read(mem: &Mem, ns: Option<u8>) -> ScopeLimits {
    block_on(read_scope_limits(mem, &limits_scope(ns, 0x70), GEN)).unwrap()
}
/// The stored document's generation, read past the owner check (0: none), for a store whose caller is refused.
fn stored_generation(mem: &Mem, ns: Option<u8>) -> u64 {
    let s = limits_scope(ns, 0x70);
    let key = match ns {
        Some(n) => LimitsConfigKey::namespace(namespace(n)),
        None => LimitsConfigKey::tenant(tenant()),
    };
    mem.get::<LimitsConfigDocument>(&s, &key)
        .map_or(0, |v| v.record.configured_generation)
}
fn put_in(
    mem: &Mem,
    s: &MetadataScope,
    expected: u64,
    patch: &LimitsPatch,
    key: &ProfileIdempotency,
) -> Result<NamespaceLimitsWritten, MdError> {
    // (S4.19 T3) the enforced-first steps' scopes, of the same tenant, namespace and actor as `s`
    let steps = crate::budget_grant::tests::Steps::of(s);
    block_on(put_namespace_limits(
        mem,
        &PutScopeLimitsRequest {
            scope: s,
            expected_generation: expected,
            patch,
            registry: &DimensionRegistry::production(),
            idem: key,
        },
        &steps.enforce(),
        audit_of,
    ))
}
fn put_as(
    mem: &Mem,
    ns: Option<u8>,
    expected: u64,
    patch: &LimitsPatch,
    key: &ProfileIdempotency,
) -> Result<NamespaceLimitsWritten, MdError> {
    put_in(mem, &limits_scope(ns, 0x72), expected, patch, key)
}
fn put(
    mem: &Mem,
    ns: Option<u8>,
    expected: u64,
    patch: &LimitsPatch,
) -> Result<NamespaceLimitsWritten, MdError> {
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    put_as(mem, ns, expected, patch, &idem(fp, 0xD1))
}
/// The tenant's document at generation 1 with a `logical_total_bytes` ceiling of `max`, written as task 3's writer
/// will (no product path writes it in slice (b)).
fn seed_tenant(mem: &Mem, max: u64) {
    let s = limits_scope(None, 0x71);
    let doc = LimitsConfigDocument {
        scope_kind: u32::from(nv_stx_metadata::records::limits_config::LIMITS_SCOPE_TENANT),
        scope_id: T.to_vec(),
        configured_generation: 1,
        entries: entries_of(&bytes(max).set.into_iter().collect()),
        commit_id: commit(0x71).as_bytes().to_vec(),
    };
    block_on(async {
        let mut txn = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        txn.put_if_revision(&LimitsConfigKey::tenant(tenant()), &doc, None)
            .unwrap();
        txn.commit(None).await.unwrap();
    });
}
fn ceiling(l: &ScopeLimits) -> Option<LimitValue> {
    l.configured
        .get(&DimensionCode::LOGICAL_TOTAL_BYTES)
        .map(|t| t.ceiling)
}
/// The stored rows of namespace-domain `family`.
fn rows_of(mem: &Mem, family: u8) -> usize {
    mem.snapshot()
        .keys()
        .filter(|k| {
            nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| {
                h.family == family && h.domain == nv_stx_metadata::key::DomainClass::Namespace
            })
        })
        .count()
}
/// The stored namespace-domain OutboxEvent `0x70` rows of `class`.
pub(crate) fn events_of(mem: &Mem, class: nv_stx_metadata::outbox::EventClass) -> usize {
    mem.snapshot()
        .iter()
        .filter(|(k, _)| {
            nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| {
                h.family == 0x70 && h.domain == nv_stx_metadata::key::DomainClass::Namespace
            })
        })
        .filter(|(k, v)| {
            crate::authority::decode_record::<nv_stx_metadata::records::outbox::OutboxEvent>(k, v)
                .unwrap()
                .record
                .r#type
                == nv_stx_metadata::records::outbox::event_type(class)
        })
        .count()
}
/// (T1 audit rows, idempotency records) stored: the `audit.required` events only (S4.19 T3 follow-up: an install's
/// `limits.changed` shares partition 0 and is counted on its own).
fn audit_and_records(mem: &Mem) -> (usize, usize) {
    (
        events_of(mem, nv_stx_metadata::outbox::EventClass::AuditRequired),
        rows_of(mem, 0x0B),
    )
}

#[test]
fn allow_a_namespace_ceiling_within_its_tenants_with_one_t1_row_per_commit() {
    let mem = owned();
    assert_eq!(read(&mem, None).generation, 0);
    assert_eq!(read(&mem, Some(2)).generation, 0);
    seed_tenant(&mem, 1000);
    assert_eq!(read(&mem, None).generation, 1);
    // (S4.19 T3) both within the tenant's 1000, raised rather than lowered: the namespace's grant follows each change
    // enforced-first, and a lowered ceiling is a grant decrease, refused until reclaim exists (budget_grant_tests)
    for (g, max) in [(0, 400), (1, 1000)] {
        let w = put(&mem, Some(2), g, &bytes(max)).unwrap();
        assert_eq!((w.generation, w.replayed), (g + 1, false));
        assert_eq!(w.audit.partition, 0);
        // exactly one T1 row and one idempotency record per committed change
        assert_eq!(audit_and_records(&mem), (g as usize + 1, g as usize + 1));
        // and (S4.19 T3 follow-up) one limits.changed per install: each raise installs a new grant generation
        assert_eq!(
            events_of(&mem, nv_stx_metadata::outbox::EventClass::LimitsChanged),
            g as usize + 1
        );
    }
    let n = read(&mem, Some(2));
    assert_eq!(
        (n.generation, ceiling(&n)),
        (2, Some(LimitValue::Max(1000)))
    );
    // the stored document records the scope's CommitId, under the tenant's administrative header
    let s = limits_scope(Some(2), 0x70);
    let doc = mem
        .get::<LimitsConfigDocument>(&s, &LimitsConfigKey::namespace(namespace(2)))
        .unwrap();
    assert_eq!(doc.record.commit_id, commit(0x72).as_bytes().to_vec());
    let key = LimitsConfigKey::namespace(namespace(2)).encode(&s).unwrap();
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend_from_slice(&T);
    assert!(key.starts_with(&want));
    // the tenant's document is untouched by the namespace's writes
    assert_eq!(read(&mem, None).generation, 1);
}

/// SEAM-14 INV-AUZ-62 / SEAM-21 INV-ADM-19 (security deny/allow): only the tenant's Active root, Active at the
/// generation its session was verified at, sets a namespace limit; everyone else is the same `AUZ_DENIED` with nothing
/// written. A generation of 0 is refused before any transaction.
#[test]
fn deny_a_caller_who_is_not_the_tenants_active_root_writes_nothing() {
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    let fp = || NEXT_FP.fetch_add(1, Ordering::SeqCst);
    // another principal of the tenant, Active, at its own session's generation: not the root
    let mem = Mem::default();
    owner_rows(&mem, actor(), TENANT_ACTIVE, other, PRINCIPAL_ACTIVE, GEN);
    let s = scope_as(Some(2), 0x72, other);
    let key = idem_as(fp(), 0xD1, other, GEN);
    assert_eq!(code(put_in(&mem, &s, 0, &bytes(5), &key)), auz::AUZ_DENIED);
    assert_eq!(audit_and_records(&mem), (0, 0));
    // the root, but its tenant suspended; the root suspended; the root at a moved generation; no owner rows at all
    for (t_state, p_state, generation) in [
        (TENANT_SUSPENDED, PRINCIPAL_ACTIVE, GEN),
        (TENANT_ACTIVE, PRINCIPAL_SUSPENDED, GEN),
        (TENANT_ACTIVE, PRINCIPAL_ACTIVE, GEN + 1),
    ] {
        let mem = Mem::default();
        owner_rows(&mem, actor(), t_state, actor(), p_state, generation);
        assert_eq!(code(put(&mem, Some(2), 0, &bytes(5))), auz::AUZ_DENIED);
        assert_eq!(audit_and_records(&mem), (0, 0), "no T1 row, no record");
        assert_eq!(stored_generation(&mem, Some(2)), 0, "no document");
    }
    let empty = Mem::default();
    assert_eq!(code(put(&empty, Some(2), 0, &bytes(5))), auz::AUZ_DENIED);
    assert_eq!(audit_and_records(&empty), (0, 0));
    // a session generation of 0 names none: refused before any transaction
    let mem = owned();
    let begins = mem.begins();
    let zero = idem_as(fp(), 0xD1, actor(), 0);
    assert_eq!(
        code(put_as(&mem, Some(2), 0, &bytes(5), &zero)),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(mem.begins(), begins);
    // ALLOW on the same fixtures: the Active root at its generation, with exactly one T1 row
    put(&mem, Some(2), 0, &bytes(5)).unwrap();
    assert_eq!(audit_and_records(&mem), (1, 1));
}

#[test]
fn deny_a_namespace_ceiling_above_its_tenants_writes_no_t1_row() {
    let mem = owned();
    seed_tenant(&mem, 1000);
    assert_eq!(
        code(put(&mem, Some(2), 0, &bytes(1001))),
        adm::ADM_PARENT_LIMIT
    );
    assert_eq!(read(&mem, Some(2)).generation, 0, "no document");
    assert_eq!(audit_and_records(&mem), (0, 0), "no T1 row, no record");
    // PRESERVE: a tenant with no document is unbounded, so any namespace ceiling passes, with exactly one T1 row
    let fresh = owned();
    put(&fresh, Some(2), 0, &bytes(u64::MAX)).unwrap();
    assert_eq!(audit_and_records(&fresh), (1, 1));
}

#[test]
fn deny_a_tenant_target_as_planned_before_any_transaction() {
    let mem = owned();
    let stored = mem.snapshot();
    assert_eq!(
        code(put(&mem, None, 0, &bytes(5))),
        err::ERR_FEATURE_PLANNED
    );
    assert_eq!(mem.begins(), 0, "no transaction began");
    assert_eq!(mem.snapshot(), stored, "nothing written");
    // PRESERVE: the tenant's GET answers its root
    assert_eq!(read(&mem, None).generation, 0);
}

/// XO ruling (14 November 2026, fail closed) and SEAM-14 INV-AUZ-62: the reads serve the tenant's Active root only.
/// DENY: another principal of the tenant, Active at its own session's generation, reads neither target
/// (`AUZ_DENIED`); a suspended root and a moved generation read neither; a generation of 0 is refused before any
/// transaction. ALLOW on the same store: the Active root reads both, with the stored generation.
#[test]
fn deny_a_read_by_anyone_but_the_tenants_active_root() {
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    let mem = Mem::default();
    owner_rows(&mem, actor(), TENANT_ACTIVE, other, PRINCIPAL_ACTIVE, GEN);
    for ns in [None, Some(2)] {
        let s = scope_as(ns, 0x70, other);
        assert_eq!(
            code(block_on(read_scope_limits(&mem, &s, GEN))),
            auz::AUZ_DENIED,
            "{ns:?}"
        );
    }
    for (p_state, generation) in [(PRINCIPAL_SUSPENDED, GEN), (PRINCIPAL_ACTIVE, GEN + 1)] {
        let mem = Mem::default();
        owner_rows(&mem, actor(), TENANT_ACTIVE, actor(), p_state, generation);
        for ns in [None, Some(2)] {
            let s = limits_scope(ns, 0x70);
            assert_eq!(
                code(block_on(read_scope_limits(&mem, &s, GEN))),
                auz::AUZ_DENIED
            );
        }
    }
    let mem = owned();
    let begins = mem.begins();
    let s = limits_scope(Some(2), 0x70);
    assert_eq!(
        code(block_on(read_scope_limits(&mem, &s, 0))),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(mem.begins(), begins);
    // ALLOW: the root reads both targets
    seed_tenant(&mem, 1000);
    put(&mem, Some(2), 0, &bytes(10)).unwrap();
    assert_eq!(read(&mem, None).generation, 1);
    assert_eq!(read(&mem, Some(2)).generation, 1);
}

/// The PATCH revision race: two writers both read generation 1 and send `If-Match: "lim-1"`; the first commits
/// generation 2, the second is refused with nothing written, and the first's value stands.
#[test]
fn deny_a_stale_if_match_and_the_second_of_two_writes_from_one_generation() {
    let mem = owned();
    put(&mem, Some(2), 0, &bytes(10)).unwrap();
    assert_eq!(put(&mem, Some(2), 1, &bytes(20)).unwrap().generation, 2);
    let before = audit_and_records(&mem);
    assert_eq!(
        code(put(&mem, Some(2), 1, &bytes(30))),
        err::ERR_REVISION_CONFLICT
    );
    for stale in [0, 3] {
        assert_eq!(
            code(put(&mem, Some(2), stale, &bytes(40))),
            err::ERR_REVISION_CONFLICT
        );
    }
    assert_eq!(audit_and_records(&mem), before, "the losers wrote nothing");
    let n = read(&mem, Some(2));
    assert_eq!((n.generation, ceiling(&n)), (2, Some(LimitValue::Max(20))));
}

#[test]
fn a_replay_answers_the_first_outcome_and_a_changed_request_is_refused() {
    let mem = owned();
    let key = idem(0xF00D, 0xD1);
    let first = put_as(&mem, Some(2), 0, &bytes(10), &key).unwrap();
    let again = put_as(&mem, Some(2), 0, &bytes(10), &key).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (again.generation, again.audit, again.audit_event_id),
        (first.generation, first.audit, first.audit_event_id)
    );
    assert_eq!(audit_and_records(&mem), (1, 1), "the replay wrote nothing");
    let changed = idem(0xF00D, 0xD2);
    assert_eq!(
        code(put_as(&mem, Some(2), 1, &bytes(11), &changed)),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(audit_and_records(&mem), (1, 1));
    assert_eq!(read(&mem, Some(2)).generation, 1);
}

#[test]
fn deny_an_unsupported_dimension_a_malformed_change_or_another_scope() {
    let mem = owned();
    let rate = LimitsPatch {
        set: vec![(
            DimensionCode::REQUEST_RATE,
            LimitTerms {
                ceiling: LimitValue::Max(1),
                guaranteed: 0,
                burst: BurstPolicy::None,
            },
        )],
        unset: vec![],
    };
    assert_eq!(
        code(put(&mem, Some(2), 0, &rate)),
        adm::ADM_DIMENSION_UNSUPPORTED
    );
    assert_eq!(audit_and_records(&mem), (0, 0));
    let begins = mem.begins();
    let stored = mem.snapshot();
    let empty = LimitsPatch {
        set: vec![],
        unset: vec![],
    };
    assert_eq!(
        code(put(&mem, Some(2), 0, &empty)),
        adm::ADM_LIMIT_ENCODING_INVALID
    );
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let key = idem(fp, 0xD1);
    // a namespace ObjectIo scope, and a limits scope of another actor, open nothing
    let other = ns_scope(2, 6, None);
    let someone = scope_as(Some(2), 0x73, PrincipalId::from_bytes([0x5B; 16]).unwrap());
    for s in [&other, &someone] {
        assert_eq!(
            code(put_in(&mem, s, 0, &bytes(1), &key)),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(
        code(block_on(read_scope_limits(&mem, &other, GEN))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.begins(), begins, "no transaction began");
    assert_eq!(mem.snapshot(), stored, "nothing written");
}
