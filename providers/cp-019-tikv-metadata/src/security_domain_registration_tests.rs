//! S4.10b2-1: the key-domain registration record write (`crate::security_domain_registration`) over the in-memory
//! double running the real `ScopeGate` (`Mem::gated`), as `TikvTxn` does.
//!
//! ALLOW: a fresh registration inserts its `0xC3` row at revision 1 and ONE T1 audit row in one transaction; the row
//! reads back. RETRY (nv-stx3's condition, at the write layer): a second write of the identical registration (another
//! time, another principal of the same namespace) is the idempotent result, nothing written, no second audit row.
//! DENY, nothing written: a different registration of the same security domain (`Conflict`), a scope of another
//! purpose, a scope acting as another principal, an incomplete body, a body not at revision 1, and an audit draft that
//! fails (the record never commits without its audit row).

use super::*;
use crate::namespace_profile::ProfileIdempotency;
use crate::security_domain_registration::{
    RegistrationCheck, RegistrationOutcome, check_registration, record_registration,
};
use nv_stx_errors::md;
use nv_stx_metadata::authority::SecurityDomainRegistrationKey;
use nv_stx_metadata::records::security_domain_registration::{
    RegistrationParts, SecurityDomainRegistration,
};
use nv_stx_types::ReprTag;
use nv_stx_types::id::{KeyAuthorityId, KmsMemberId, SecurityDomainId};
use nv_stx_types::profile::KeyAuthorityRef;
use std::str::FromStr;

const SDR: u8 = 0xC3;
const OUTBOX_EVENT: u8 = 0x70;

fn sdr_scope(ns: u8, who: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_security_domain_registration(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        who,
    )
}

/// (S4.10b2-1b) The read-only check scope of namespace `ns` acting as `who` (no CommitId).
fn check_scope(ns: u8, who: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_security_domain_registration_check(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        who,
    )
}

fn sd() -> SecurityDomainId {
    SecurityDomainId::from_bytes([0x0C; 16]).unwrap()
}

fn reg(who: PrincipalId, at_ms: u64, authority: u8) -> SecurityDomainRegistration {
    SecurityDomainRegistration::new(&RegistrationParts {
        security_domain: sd(),
        suite: ReprTag {
            code: 0x0202,
            version: 1,
        },
        key_authority: KeyAuthorityRef {
            authority: KeyAuthorityId::from_bytes([authority; 16]).unwrap(),
            custody: nv_stx_types::ProfileRef {
                id: nv_stx_types::ProfileId::from_str("kms-custody-dedicated-dpu").unwrap(),
                version: 1,
            },
            transport: nv_stx_types::ProfileRef {
                id: nv_stx_types::ProfileId::from_str("hybrid-kms").unwrap(),
                version: 1,
            },
        },
        kms_member: KmsMemberId::from_bytes([0x6D; 16]).unwrap(),
        registered_by: who,
        registered_at_ms: at_ms,
    })
}

fn draft() -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
    Ok((
        OutboxEventDraft {
            event_id: OutboxEventId::from_bytes([0xE3; 16]).unwrap(),
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit(0x77)),
            policy_generation: 1,
            trace_id: None,
            data: b"security domain registered".to_vec(),
        },
        [0xAF; 16],
    ))
}

/// The route's idempotency binding of `who`'s key `k` (binding digest `b`).
fn idem(who: PrincipalId, k: u8, b: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: who,
        key_fingerprint: [k; 8],
        binding_digest: [b; 32],
        operation: "namespaces.keys.security_domains.register".into(),
        committed_unix_ms: 1_795_000_000_000,
        principal_state_generation: 1,
    }
}

const ANSWER: &[u8] = br#"{"security_domain_id":"sd","changed":true}"#;

/// A write by the scope's own actor under that actor's key 0x11 (the scope acts as `r`'s registrant unless a test says
/// otherwise).
fn write(
    mem: &Mem,
    s: &MetadataScope,
    r: &SecurityDomainRegistration,
) -> Result<RegistrationOutcome, MdError> {
    let who = s.profile_actor().copied().unwrap_or_else(actor);
    write_as(mem, s, r, &idem(who, 0x11, 0xB1))
}

fn write_as(
    mem: &Mem,
    s: &MetadataScope,
    r: &SecurityDomainRegistration,
    i: &ProfileIdempotency,
) -> Result<RegistrationOutcome, MdError> {
    block_on(record_registration(mem, s, r, i, ANSWER, draft))
}

fn check(
    mem: &Mem,
    s: &MetadataScope,
    suite: ReprTag,
    i: &ProfileIdempotency,
) -> Result<RegistrationCheck, MdError> {
    block_on(check_registration(mem, s, sd(), suite, i))
}

const SUITE: ReprTag = ReprTag {
    code: 0x0202,
    version: 1,
};

const IDEM: u8 = 0x0B;

fn stored(mem: &Mem, ns: u8) -> Option<SecurityDomainRegistration> {
    mem.get::<SecurityDomainRegistration>(
        &sdr_scope(ns, actor()),
        &SecurityDomainRegistrationKey {
            security_domain: sd(),
        },
    )
    .map(|r| r.record)
}

fn nothing_written(mem: &Mem, case: &str) {
    assert_eq!(rows_of(mem, SDR), 0, "{case}: a 0xC3 row");
    assert_eq!(rows_of(mem, OUTBOX_EVENT), 0, "{case}: an audit row");
}

#[test]
fn s410b2_allow_a_fresh_registration_inserts_the_record_and_one_audit_row() {
    let mem = Mem::gated();
    let r = reg(actor(), 1_795_000_000_000, 0x62);
    let out = write(&mem, &sdr_scope(2, actor()), &r).unwrap();
    let RegistrationOutcome::Inserted(audit) = out else {
        panic!("expected an insert, got {out:?}");
    };
    assert_eq!(audit.event_id, [0xAF; 16]);
    assert_eq!(audit.at.partition, 0);
    assert_eq!(stored(&mem, 2).unwrap(), r);
    assert_eq!(rows_of(&mem, SDR), 1);
    assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1);
}

/// nv-stx3's retry condition at the write layer: the KMS registered, the record write was retried (the same
/// Idempotency-Key replays 0x0201, a fresh assertion and a later time): the identical registration is the idempotent
/// result, with nothing written and no second audit row. (nv-stx's condition 2: the time is not compared.)
#[test]
fn s410b2_a_second_write_of_the_identical_registration_is_the_idempotent_result() {
    let mem = Mem::gated();
    let first = reg(actor(), 1_795_000_000_000, 0x62);
    write(&mem, &sdr_scope(2, actor()), &first).unwrap();
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    let retry = reg(other, 1_795_000_009_000, 0x62);
    assert_eq!(
        write(&mem, &sdr_scope(2, other), &retry).unwrap(),
        RegistrationOutcome::Identical { revision: 1 }
    );
    assert_eq!(stored(&mem, 2).unwrap(), first, "the first row is kept");
    assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1, "no second audit row");
}

/// (b2-1 review M1; nv-stx3's SEAM-17 ruling Q5 (b)) a retry after a KMS leader change, whose storage now reads another
/// member (and here another authority view), under a NEW key is the idempotent result: IDENTICAL is the security domain
/// and the suite only. Nothing written, no second audit or idempotency row.
#[test]
fn s410b2_1b_a_retry_after_a_kms_member_change_is_the_idempotent_result() {
    let mem = Mem::gated();
    let first = reg(actor(), 1_795_000_000_000, 0x62);
    write(&mem, &sdr_scope(2, actor()), &first).unwrap();
    let moved = SecurityDomainRegistration {
        kms_member_id: vec![0x6E; 16],
        ..reg(actor(), 1_795_000_001_000, 0x63)
    };
    assert_eq!(
        write_as(
            &mem,
            &sdr_scope(2, actor()),
            &moved,
            &idem(actor(), 0x12, 0xB2)
        )
        .unwrap(),
        RegistrationOutcome::Identical { revision: 1 }
    );
    assert_eq!(stored(&mem, 2).unwrap(), first);
    assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1);
    assert_eq!(rows_of(&mem, IDEM), 1);
}

/// (nv-stx3's condition 2, SEAM-20 §3.16) the SAME key replays the FIRST answer and its audit row, nothing written; the
/// same key with another binding is `ERR_IDEMPOTENCY_KEY_REUSED`, nothing written. The check answers the same.
#[test]
fn s410b2_1b_the_same_key_replays_the_first_answer_and_its_audit_row() {
    let mem = Mem::gated();
    let r = reg(actor(), 1_795_000_000_000, 0x62);
    let RegistrationOutcome::Inserted(first) = write(&mem, &sdr_scope(2, actor()), &r).unwrap()
    else {
        panic!("expected the insert");
    };
    assert_eq!(
        rows_of(&mem, IDEM),
        1,
        "the idempotency record beside the insert"
    );
    let again = reg(actor(), 1_795_000_005_000, 0x62);
    let replay = RegistrationOutcome::Replayed {
        answer: ANSWER.to_vec(),
        audit: first,
    };
    assert_eq!(write(&mem, &sdr_scope(2, actor()), &again).unwrap(), replay);
    assert_eq!(
        check(
            &mem,
            &check_scope(2, actor()),
            SUITE,
            &idem(actor(), 0x11, 0xB1)
        )
        .unwrap(),
        RegistrationCheck::Replayed {
            answer: ANSWER.to_vec(),
            audit: first,
        }
    );
    for e in [
        write_as(
            &mem,
            &sdr_scope(2, actor()),
            &again,
            &idem(actor(), 0x11, 0xB9),
        )
        .unwrap_err(),
        check(
            &mem,
            &check_scope(2, actor()),
            SUITE,
            &idem(actor(), 0x11, 0xB9),
        )
        .unwrap_err(),
    ] {
        assert_eq!(e.code(), nv_stx_errors::err::ERR_IDEMPOTENCY_KEY_REUSED);
    }
    assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1);
    assert_eq!(rows_of(&mem, IDEM), 1);
}

/// (nv-stx3's SEAM-17 ruling Q5 (b)) the pre-KMS check: absent before anything is recorded; after the record, a new key
/// with the same domain and suite is `Identical` (the stored row), another suite a `Conflict`; another namespace sees
/// nothing; the check writes nothing; a scope of another purpose or actor is refused.
#[test]
fn s410b2_1b_the_check_reads_absent_identical_or_conflict_and_writes_nothing() {
    let mem = Mem::gated();
    let new_key = idem(actor(), 0x12, 0xB2);
    assert_eq!(
        check(&mem, &check_scope(2, actor()), SUITE, &new_key).unwrap(),
        RegistrationCheck::Absent
    );
    let r = reg(actor(), 1_795_000_000_000, 0x62);
    write(&mem, &sdr_scope(2, actor()), &r).unwrap();
    assert_eq!(
        check(&mem, &check_scope(2, actor()), SUITE, &new_key).unwrap(),
        RegistrationCheck::Identical(Box::new(r))
    );
    for suite in [
        ReprTag {
            code: 0x0203,
            version: 1,
        },
        ReprTag {
            code: 0x0202,
            version: 2,
        },
    ] {
        assert_eq!(
            check(&mem, &check_scope(2, actor()), suite, &new_key).unwrap(),
            RegistrationCheck::Conflict { revision: 1 }
        );
    }
    assert_eq!(
        check(&mem, &check_scope(3, actor()), SUITE, &new_key).unwrap(),
        RegistrationCheck::Absent
    );
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    assert_eq!(
        check(&mem, &check_scope(2, other), SUITE, &new_key)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        check(&mem, &grant_scope(2), SUITE, &new_key)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(rows_of(&mem, SDR), 1);
    assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1);
    assert_eq!(rows_of(&mem, IDEM), 1);
}

/// (S4.10b2-1b; nv-stx's SEAM-03 ruling of 22 November 2026 (b)) DENY: the record refuses the read-only check scope
/// (nothing written) and the check refuses the record's self-marked scope. ALLOW: the record writes under its own
/// scope, and the check then reads it under the check scope.
#[test]
fn s410b2_1b_only_the_record_scope_writes_and_the_check_scope_only_reads() {
    let mem = Mem::gated();
    let r = reg(actor(), 1_795_000_000_000, 0x62);
    assert_eq!(
        write(&mem, &check_scope(2, actor()), &r)
            .unwrap_err()
            .code(),
        md::MD_SCOPE_VIOLATION
    );
    nothing_written(&mem, "a record under the check scope");
    assert_eq!(rows_of(&mem, IDEM), 0);
    assert_eq!(
        check(
            &mem,
            &sdr_scope(2, actor()),
            SUITE,
            &idem(actor(), 0x12, 0xB2)
        )
        .unwrap_err()
        .code(),
        md::MD_SCOPE_VIOLATION
    );
    assert!(matches!(
        write(&mem, &sdr_scope(2, actor()), &r).unwrap(),
        RegistrationOutcome::Inserted(_)
    ));
    assert_eq!(
        check(
            &mem,
            &check_scope(2, actor()),
            SUITE,
            &idem(actor(), 0x12, 0xB2)
        )
        .unwrap(),
        RegistrationCheck::Identical(Box::new(r))
    );
}

/// (S4.10b2-1b; nv-stx's SEAM-03 ruling of 22 November 2026 (a) 1) a key's 0x0B row is its own actor's: another
/// principal of the namespace presenting the SAME key (same fingerprint and binding) never replays the first actor's
/// answer or audit row; it reads its own (absent) record and the stored registration (`Identical`). PRESERVE: the first
/// actor's same key still replays its own first answer.
#[test]
fn s410b2_1b_another_actors_same_key_never_replays_and_the_own_actor_does() {
    let mem = Mem::gated();
    let r = reg(actor(), 1_795_000_000_000, 0x62);
    let RegistrationOutcome::Inserted(first) = write(&mem, &sdr_scope(2, actor()), &r).unwrap()
    else {
        panic!("expected the insert");
    };
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    let same_key = |who| idem(who, 0x11, 0xB1);
    assert_eq!(
        check(&mem, &check_scope(2, other), SUITE, &same_key(other)).unwrap(),
        RegistrationCheck::Identical(Box::new(r.clone()))
    );
    assert_eq!(
        write_as(
            &mem,
            &sdr_scope(2, other),
            &reg(other, 1_795_000_001_000, 0x62),
            &same_key(other)
        )
        .unwrap(),
        RegistrationOutcome::Identical { revision: 1 }
    );
    assert_eq!(
        check(&mem, &check_scope(2, actor()), SUITE, &same_key(actor())).unwrap(),
        RegistrationCheck::Replayed {
            answer: ANSWER.to_vec(),
            audit: first,
        }
    );
    assert_eq!(rows_of(&mem, IDEM), 1);
    assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1);
}

/// DENY: a different registration of the same security domain (another suite code or version) is refused and changes
/// nothing.
#[test]
fn s410b2_deny_a_different_registration_of_the_same_domain_is_a_conflict() {
    let mem = Mem::gated();
    let first = reg(actor(), 1_795_000_000_000, 0x62);
    write(&mem, &sdr_scope(2, actor()), &first).unwrap();
    let other_version = SecurityDomainRegistration {
        suite_version: 2,
        ..first.clone()
    };
    let other_suite = SecurityDomainRegistration {
        suite_code: 0x0203,
        ..first.clone()
    };
    for (k, r) in [(0x13, other_version), (0x14, other_suite)] {
        assert_eq!(
            write_as(&mem, &sdr_scope(2, actor()), &r, &idem(actor(), k, 0xB3)).unwrap(),
            RegistrationOutcome::Conflict { revision: 1 }
        );
    }
    assert_eq!(stored(&mem, 2).unwrap(), first);
    assert_eq!(rows_of(&mem, OUTBOX_EVENT), 1);
    assert_eq!(rows_of(&mem, IDEM), 1);
}

/// DENY, nothing written: a scope of another purpose (the profile update's), a purpose-59 scope acting as another
/// principal than the registration names, an incomplete body (no key authority), a body not at revision 1, and a
/// failing audit draft (no record without its audit row). PRESERVE: the same registration then writes.
#[test]
fn s410b2_deny_another_scope_actor_body_or_audit_writes_nothing() {
    let mem = Mem::gated();
    let r = reg(actor(), 1_795_000_000_000, 0x62);
    let violation = |e: MdError| assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    violation(write(&mem, &grant_scope(2), &r).unwrap_err());
    nothing_written(&mem, "the profile update's scope");
    violation(
        write(
            &mem,
            &sdr_scope(2, PrincipalId::from_bytes([0x5B; 16]).unwrap()),
            &r,
        )
        .unwrap_err(),
    );
    nothing_written(&mem, "another actor");
    let no_authority = SecurityDomainRegistration {
        key_authority: None,
        ..r.clone()
    };
    assert_eq!(
        write(&mem, &sdr_scope(2, actor()), &no_authority)
            .unwrap_err()
            .code(),
        md::MD_VALUE_MALFORMED
    );
    let revision_2 = SecurityDomainRegistration {
        revision: 2,
        ..r.clone()
    };
    assert_eq!(
        write(&mem, &sdr_scope(2, actor()), &revision_2)
            .unwrap_err()
            .code(),
        md::MD_VALUE_MALFORMED
    );
    nothing_written(&mem, "a malformed body");
    let failing = || -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
        Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build())
    };
    assert!(
        block_on(record_registration(
            &mem,
            &sdr_scope(2, actor()),
            &r,
            &idem(actor(), 0x11, 0xB1),
            ANSWER,
            failing
        ))
        .is_err()
    );
    nothing_written(&mem, "a failing audit draft");
    // PRESERVE: the same registration then writes
    assert!(matches!(
        write(&mem, &sdr_scope(2, actor()), &r).unwrap(),
        RegistrationOutcome::Inserted(_)
    ));
}

/// The record is the namespace's own: namespace 3 sees none of namespace 2's registration, and records its own.
#[test]
fn s410b2_a_registration_is_its_namespaces_own() {
    let mem = Mem::gated();
    write(
        &mem,
        &sdr_scope(2, actor()),
        &reg(actor(), 1_795_000_000_000, 0x62),
    )
    .unwrap();
    assert!(stored(&mem, 3).is_none());
    assert!(matches!(
        write(
            &mem,
            &sdr_scope(3, actor()),
            &reg(actor(), 1_795_000_000_000, 0x63)
        )
        .unwrap(),
        RegistrationOutcome::Inserted(_)
    ));
    assert_eq!(rows_of(&mem, SDR), 2);
}
