//! WP-D3-19 task 2 unit half: tenant and namespace limits over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), CP-019's own value reader.
//!
//! - ALLOW: a scope with no document reads generation 0; a tenant administrator sets a namespace ceiling at or below
//!   its tenant's, and each committed change writes exactly one T1 `audit.required` row and one `0x0B` record with it;
//!   the document records the CommitId and its tenant's document is untouched; a replay under the same key and digest
//!   answers the first outcome and writes nothing.
//! - DENY, each with no document, no T1 row and no `0x0B` record written (XO ruling R(1)): a namespace `Max` above its
//!   tenant's ceiling (`ADM_PARENT_LIMIT`); a stale or future `If-Match` and the second of two writes from one generation
//!   (`ERR_REVISION_CONFLICT`); an unenforced dimension (`ADM_DIMENSION_UNSUPPORTED`); the same key with another digest
//!   (`ERR_IDEMPOTENCY_KEY_REUSED`); a tenant target (`ERR_FEATURE_PLANNED`, ruling R(2)), an empty change, another
//!   purpose's scope and a scope of another actor, each before any transaction.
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
use nv_stx_metadata::authority::{GuardedTxn, OutboxEventDraft, RecordKey as _};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_types::id::{NamespaceId, OutboxEventId, PrincipalId, TenantId};

const T: [u8; 16] = [1; 16];
const SA: AdminRole = AdminRole::SuperAdministrator;
const TA: AdminRole = AdminRole::TenantAdministrator;

fn tenant() -> TenantId {
    TenantId::from_bytes(T).unwrap()
}
fn namespace(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn limits_scope(ns: Option<u8>, c: u8) -> MetadataScope {
    MetadataScope::for_test_limits_admin(
        tenant(),
        ns.map(namespace),
        commit(c),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        Some(actor()),
    )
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
fn idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: actor(),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "namespaces.limits.update".into(),
        committed_unix_ms: 1_800_000_000_000,
    }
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

/// A fresh key fingerprint per call, so no two writes below replay one another unless a test means them to.
static NEXT_FP: AtomicU64 = AtomicU64::new(1);

fn read(mem: &Mem, ns: Option<u8>) -> ScopeLimits {
    block_on(read_scope_limits(mem, &limits_scope(ns, 0x70))).unwrap()
}
fn put_as(
    mem: &Mem,
    ns: Option<u8>,
    expected: u64,
    patch: &LimitsPatch,
    role: AdminRole,
    key: &ProfileIdempotency,
) -> Result<NamespaceLimitsWritten, MdError> {
    let s = limits_scope(ns, 0x72);
    block_on(put_namespace_limits(
        mem,
        &PutScopeLimitsRequest {
            scope: &s,
            expected_generation: expected,
            patch,
            role,
            registry: &DimensionRegistry::production(),
            idem: key,
        },
        audit_of,
    ))
}
fn put(
    mem: &Mem,
    ns: Option<u8>,
    expected: u64,
    patch: &LimitsPatch,
    role: AdminRole,
) -> Result<NamespaceLimitsWritten, MdError> {
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    put_as(mem, ns, expected, patch, role, &idem(fp, 0xD1))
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
/// (T1 audit rows, idempotency records) stored.
fn audit_and_records(mem: &Mem) -> (usize, usize) {
    (rows_of(mem, 0x70), rows_of(mem, 0x0B))
}

#[test]
fn allow_a_namespace_ceiling_within_its_tenants_with_one_t1_row_per_commit() {
    let mem = Mem::default();
    assert_eq!(read(&mem, None).generation, 0);
    assert_eq!(read(&mem, Some(2)).generation, 0);
    seed_tenant(&mem, 1000);
    assert_eq!(read(&mem, None).generation, 1);
    for (g, max) in [(0, 1000), (1, 400)] {
        let w = put(&mem, Some(2), g, &bytes(max), TA).unwrap();
        assert_eq!((w.generation, w.replayed), (g + 1, false));
        assert_eq!(w.audit.partition, 0);
        // exactly one T1 row and one idempotency record per committed change
        assert_eq!(audit_and_records(&mem), (g as usize + 1, g as usize + 1));
    }
    let n = read(&mem, Some(2));
    assert_eq!((n.generation, ceiling(&n)), (2, Some(LimitValue::Max(400))));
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
    // PRESERVE: a super administrator's namespace change is accepted too
    put(&mem, Some(2), 2, &bytes(10), SA).unwrap();
}

#[test]
fn deny_a_namespace_ceiling_above_its_tenants_writes_no_t1_row() {
    let mem = Mem::default();
    seed_tenant(&mem, 1000);
    for role in [TA, SA] {
        assert_eq!(
            code(put(&mem, Some(2), 0, &bytes(1001), role)),
            adm::ADM_PARENT_LIMIT
        );
    }
    assert_eq!(read(&mem, Some(2)).generation, 0, "no document");
    assert_eq!(audit_and_records(&mem), (0, 0), "no T1 row, no record");
    // PRESERVE: a tenant with no document is unbounded, so any namespace ceiling passes, with exactly one T1 row
    let fresh = Mem::default();
    put(&fresh, Some(2), 0, &bytes(u64::MAX), TA).unwrap();
    assert_eq!(audit_and_records(&fresh), (1, 1));
}

#[test]
fn deny_a_tenant_target_as_planned_before_any_transaction() {
    let mem = Mem::default();
    for role in [SA, TA] {
        assert_eq!(
            code(put(&mem, None, 0, &bytes(5), role)),
            err::ERR_FEATURE_PLANNED
        );
    }
    assert_eq!(mem.begins(), 0, "no transaction began");
    assert!(mem.snapshot().is_empty(), "nothing written");
    // PRESERVE: the tenant's GET answers
    assert_eq!(read(&mem, None).generation, 0);
}

/// The PATCH revision race: two writers both read generation 1 and send `If-Match: "lim-1"`; the first commits
/// generation 2, the second is refused with nothing written, and the first's value stands.
#[test]
fn deny_a_stale_if_match_and_the_second_of_two_writes_from_one_generation() {
    let mem = Mem::default();
    put(&mem, Some(2), 0, &bytes(10), TA).unwrap();
    assert_eq!(put(&mem, Some(2), 1, &bytes(20), TA).unwrap().generation, 2);
    let before = audit_and_records(&mem);
    assert_eq!(
        code(put(&mem, Some(2), 1, &bytes(30), TA)),
        err::ERR_REVISION_CONFLICT
    );
    for stale in [0, 3] {
        assert_eq!(
            code(put(&mem, Some(2), stale, &bytes(40), TA)),
            err::ERR_REVISION_CONFLICT
        );
    }
    assert_eq!(audit_and_records(&mem), before, "the losers wrote nothing");
    let n = read(&mem, Some(2));
    assert_eq!((n.generation, ceiling(&n)), (2, Some(LimitValue::Max(20))));
}

#[test]
fn a_replay_answers_the_first_outcome_and_a_changed_request_is_refused() {
    let mem = Mem::default();
    let key = idem(0xF00D, 0xD1);
    let first = put_as(&mem, Some(2), 0, &bytes(10), TA, &key).unwrap();
    let again = put_as(&mem, Some(2), 0, &bytes(10), TA, &key).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (again.generation, again.audit, again.audit_event_id),
        (first.generation, first.audit, first.audit_event_id)
    );
    assert_eq!(audit_and_records(&mem), (1, 1), "the replay wrote nothing");
    let changed = idem(0xF00D, 0xD2);
    assert_eq!(
        code(put_as(&mem, Some(2), 1, &bytes(11), TA, &changed)),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(audit_and_records(&mem), (1, 1));
    assert_eq!(read(&mem, Some(2)).generation, 1);
}

#[test]
fn deny_an_unsupported_dimension_a_malformed_change_or_another_scope() {
    let mem = Mem::default();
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
        code(put(&mem, Some(2), 0, &rate, TA)),
        adm::ADM_DIMENSION_UNSUPPORTED
    );
    assert_eq!(audit_and_records(&mem), (0, 0));
    let begins = mem.begins();
    let empty = LimitsPatch {
        set: vec![],
        unset: vec![],
    };
    assert_eq!(
        code(put(&mem, Some(2), 0, &empty, TA)),
        adm::ADM_LIMIT_ENCODING_INVALID
    );
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let key = idem(fp, 0xD1);
    // a namespace ObjectIo scope, and a limits scope of another actor, open nothing
    let other = ns_scope(2, 6, None);
    let someone = MetadataScope::for_test_limits_admin(
        tenant(),
        Some(namespace(2)),
        commit(0x73),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        Some(PrincipalId::from_bytes([0x5B; 16]).unwrap()),
    );
    for s in [&other, &someone] {
        let req = PutScopeLimitsRequest {
            scope: s,
            expected_generation: 0,
            patch: &bytes(1),
            role: TA,
            registry: &DimensionRegistry::production(),
            idem: &key,
        };
        assert_eq!(
            code(block_on(put_namespace_limits(&mem, &req, audit_of))),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(
        code(block_on(read_scope_limits(&mem, &other))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.begins(), begins, "no transaction began");
    assert!(mem.snapshot().is_empty(), "nothing written");
}
