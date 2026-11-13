//! WP-D3-19 task 2 unit half: tenant and namespace limits over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), CP-019's own value reader.
//!
//! - ALLOW: a scope with no document reads generation 0; a super administrator sets a tenant ceiling (generation 1,
//!   read back, the CommitId recorded, the value stamped for the tenant with no namespace); a tenant administrator sets
//!   a namespace ceiling at or below the tenant's;
//! - DENY, nothing written: a namespace `Max` above its tenant's ceiling (`ADM_PARENT_LIMIT`); a tenant administrator
//!   on its own tenant's limits (`AUZ_DENIED`); a stale or future `If-Match` and the second of two writes from one
//!   generation (`ERR_REVISION_CONFLICT`); a non-settable or unenforced dimension (`ADM_DIMENSION_UNSUPPORTED`); an
//!   empty change before any transaction; a scope that is not a self-marked `LimitsAdmin` one before any transaction.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, commit, scope as ns_scope};
use nv_stx_admission::{BurstPolicy, LimitValue};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::RecordKey as _;
use nv_stx_types::id::{NamespaceId, TenantId};

const T: [u8; 16] = [1; 16];
const SA: AdminRole = AdminRole::SuperAdministrator;
const TA: AdminRole = AdminRole::TenantAdministrator;

fn tenant() -> TenantId {
    TenantId::from_bytes(T).unwrap()
}
fn namespace(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
fn limits_scope(ns: Option<u8>, c: u8) -> MetadataScope {
    MetadataScope::for_test_limits_admin(
        tenant(),
        ns.map(namespace),
        commit(c),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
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
fn read(mem: &Mem, ns: Option<u8>) -> ScopeLimits {
    block_on(read_scope_limits(mem, &limits_scope(ns, 0x70))).unwrap()
}
fn put(
    mem: &Mem,
    ns: Option<u8>,
    expected: u64,
    patch: &LimitsPatch,
    role: AdminRole,
    c: u8,
) -> Result<ScopeLimitsWritten, MdError> {
    let s = limits_scope(ns, c);
    block_on(put_scope_limits(
        mem,
        &PutScopeLimitsRequest {
            scope: &s,
            expected_generation: expected,
            patch,
            role,
            registry: &DimensionRegistry::production(),
        },
    ))
}
fn ceiling(l: &ScopeLimits) -> Option<LimitValue> {
    l.configured
        .get(&DimensionCode::LOGICAL_TOTAL_BYTES)
        .map(|t| t.ceiling)
}

#[test]
fn allow_a_tenant_then_a_namespace_ceiling_within_it() {
    let mem = Mem::default();
    assert_eq!(read(&mem, None).generation, 0);
    assert_eq!(read(&mem, Some(2)).generation, 0);
    let w = put(&mem, None, 0, &bytes(1000), SA, 0x71).unwrap();
    assert_eq!(w.generation, 1);
    let t = read(&mem, None);
    assert_eq!(
        (t.generation, ceiling(&t)),
        (1, Some(LimitValue::Max(1000)))
    );
    // the stored document records the CommitId; CP-019's reader accepts its owner stamp against the tenant key (an
    // administrative value must name the key's tenant and no namespace, `value::check_ownership`)
    let s = limits_scope(None, 0x70);
    let doc = mem
        .get::<LimitsConfigDocument>(&s, &LimitsConfigKey::tenant(tenant()))
        .unwrap();
    assert_eq!(doc.record.commit_id, commit(0x71).as_bytes().to_vec());
    let key = LimitsConfigKey::tenant(tenant()).encode(&s).unwrap();
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend_from_slice(&T);
    assert!(key.starts_with(&want) && mem.snapshot().contains_key(&key));
    // a tenant administrator sets a namespace ceiling at the tenant's, then below it
    for (g, max) in [(0, 1000), (1, 400)] {
        let w = put(&mem, Some(2), g, &bytes(max), TA, 0x72).unwrap();
        assert_eq!(w.generation, g + 1);
    }
    let n = read(&mem, Some(2));
    assert_eq!((n.generation, ceiling(&n)), (2, Some(LimitValue::Max(400))));
    // the tenant's document is untouched by the namespace's writes
    assert_eq!(read(&mem, None).generation, 1);
}

#[test]
fn deny_a_namespace_ceiling_above_its_tenants() {
    let mem = Mem::default();
    put(&mem, None, 0, &bytes(1000), SA, 0x71).unwrap();
    for role in [TA, SA] {
        assert_eq!(
            code(put(&mem, Some(2), 0, &bytes(1001), role, 0x72)),
            adm::ADM_PARENT_LIMIT
        );
    }
    assert_eq!(read(&mem, Some(2)).generation, 0, "nothing written");
    // PRESERVE: a tenant with no document is unbounded, so any namespace ceiling passes
    let fresh = Mem::default();
    put(&fresh, Some(2), 0, &bytes(u64::MAX), TA, 0x73).unwrap();
}

#[test]
fn deny_a_tenant_administrator_on_its_own_tenant() {
    let mem = Mem::default();
    assert_eq!(
        code(put(&mem, None, 0, &bytes(5), TA, 0x71)),
        auz::AUZ_DENIED
    );
    assert_eq!(read(&mem, None).generation, 0, "nothing written");
    // PRESERVE: the super administrator's same change is accepted
    put(&mem, None, 0, &bytes(5), SA, 0x71).unwrap();
}

/// The PATCH revision race: two writers both read generation 1 and send `If-Match: "lim-1"`; the first commits
/// generation 2, the second is refused and the first's value stands.
#[test]
fn deny_a_stale_if_match_and_the_second_of_two_writes_from_one_generation() {
    let mem = Mem::default();
    put(&mem, None, 0, &bytes(10), SA, 0x71).unwrap();
    assert_eq!(
        put(&mem, None, 1, &bytes(20), SA, 0x72).unwrap().generation,
        2
    );
    assert_eq!(
        code(put(&mem, None, 1, &bytes(30), SA, 0x73)),
        err::ERR_REVISION_CONFLICT
    );
    for stale in [0, 3] {
        assert_eq!(
            code(put(&mem, None, stale, &bytes(40), SA, 0x74)),
            err::ERR_REVISION_CONFLICT
        );
    }
    let t = read(&mem, None);
    assert_eq!((t.generation, ceiling(&t)), (2, Some(LimitValue::Max(20))));
}

#[test]
fn deny_an_unsupported_dimension_or_a_malformed_change_or_another_scope() {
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
        code(put(&mem, None, 0, &rate, SA, 0x71)),
        adm::ADM_DIMENSION_UNSUPPORTED
    );
    let empty = LimitsPatch {
        set: vec![],
        unset: vec![],
    };
    let begins = mem.begins();
    assert_eq!(
        code(put(&mem, None, 0, &empty, SA, 0x71)),
        adm::ADM_LIMIT_ENCODING_INVALID
    );
    // a namespace ObjectIo scope opens nothing
    let other = ns_scope(2, 6, None);
    let req = PutScopeLimitsRequest {
        scope: &other,
        expected_generation: 0,
        patch: &bytes(1),
        role: SA,
        registry: &DimensionRegistry::production(),
    };
    assert_eq!(
        code(block_on(put_scope_limits(&mem, &req))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        code(block_on(read_scope_limits(&mem, &other))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.begins(), begins, "no transaction began");
    assert!(mem.snapshot().is_empty(), "nothing written");
}
