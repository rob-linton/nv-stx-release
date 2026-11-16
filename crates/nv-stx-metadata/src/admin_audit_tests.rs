//! (S1.18 (C) slice 1) The Administrative audit keys, records and ranges: the key bytes written out by hand (§3.4.1
//! header, §3.4.6 tuples), both halves of every scope rule, and the records' schema IDs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::records::admin_audit::{ADMIN_AUDIT_HEAD_SCHEMA_ID, MAX_ADMIN_AUDIT_EVENT_BODY};
use nv_stx_errors::Deadline;
use nv_stx_types::id::{CommitId, NamespaceId, TenantId};
use std::time::{Duration, Instant};

const A: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0xB2; 16];

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}
fn commit() -> CommitId {
    CommitId::from_bytes([0xC7; 16]).unwrap()
}
fn audit(tenant: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_admin_audit(
        tenant.map(|t| TenantId::from_bytes(t).unwrap()),
        commit(),
        deadline(),
    )
}
fn seal(tenant: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_admin_audit_seal(
        tenant.map(|t| TenantId::from_bytes(t).unwrap()),
        commit(),
        deadline(),
    )
}
fn code<T: core::fmt::Debug>(r: Result<T, MdError>) -> nv_stx_errors::ErrorCode {
    r.unwrap_err().code()
}

/// ALLOW: the keys are the §3.4.1/§3.4.6 bytes, written out here by hand, under the tenant's header and the system's.
#[test]
fn t2_keys_are_the_hand_written_bytes() {
    let s = audit(Some(A));
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend_from_slice(&A);
    want.extend_from_slice(&[0x20, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 7]);
    assert_eq!(
        AdminAuditEventKey {
            partition: 0,
            seq: 7
        }
        .encode(&s)
        .unwrap(),
        want
    );
    let mut want = vec![0x01, 0x20, 0x01];
    want.extend_from_slice(&A);
    want.extend_from_slice(&[0x21, 0x00, 0x00]);
    assert_eq!(AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap(), want);
    let sys = seal(None);
    assert_eq!(
        AdminAuditBatchKey {
            partition: 0,
            batch_seq: 2
        }
        .encode(&sys)
        .unwrap(),
        vec![0x01, 0x20, 0x00, 0x22, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 2]
    );
    // both audit purposes build the same key for the same scope
    assert_eq!(
        AdminAuditHeadKey { partition: 0 }
            .encode(&seal(Some(A)))
            .unwrap(),
        AdminAuditHeadKey { partition: 0 }.encode(&s).unwrap()
    );
}

/// DENY: a zero seq or batch_seq is no key; no other purpose and no namespace-domain scope builds an audit key.
#[test]
fn t2_keys_are_built_only_by_the_audit_scopes() {
    let s = audit(Some(A));
    assert_eq!(
        code(
            AdminAuditEventKey {
                partition: 0,
                seq: 0
            }
            .encode(&s)
        ),
        md::MD_KEY_MALFORMED
    );
    assert_eq!(
        code(
            AdminAuditBatchKey {
                partition: 0,
                batch_seq: 0
            }
            .encode(&s)
        ),
        md::MD_KEY_MALFORMED
    );
    let ns = MetadataScope::for_grant_test(
        TenantId::from_bytes(A).unwrap(),
        NamespaceId::from_bytes([2; 16]).unwrap(),
        ScopePurpose::AdminAudit,
        None,
        deadline(),
    );
    let object_io = MetadataScope::for_grant_test(
        TenantId::from_bytes(A).unwrap(),
        NamespaceId::from_bytes([2; 16]).unwrap(),
        ScopePurpose::ObjectIo,
        None,
        deadline(),
    );
    let bootstrap = MetadataScope::for_test_cluster_bootstrap(
        nv_stx_types::principal::PrincipalContext {
            principal: nv_stx_types::id::PrincipalId::from_bytes([4; 16]).unwrap(),
            kind: nv_stx_types::principal::PrincipalKind::LocalUser,
            home: nv_stx_types::principal::PrincipalHome::System,
            credential: nv_stx_types::principal::CredentialRef {
                id: nv_stx_types::id::CredentialId::from_bytes([5; 16]).unwrap(),
                generation: nv_stx_types::generation::CredentialGeneration::new(1).unwrap(),
            },
            authority: nv_stx_types::principal::AuthorityScope::Cluster(
                nv_stx_types::id::ClusterId::from_bytes([6; 16]).unwrap(),
            ),
        },
        deadline(),
        commit(),
    );
    for other in [&ns, &object_io, &bootstrap] {
        assert_eq!(
            code(AdminAuditHeadKey { partition: 0 }.encode(other)),
            md::MD_SCOPE_VIOLATION
        );
        assert_eq!(
            code(
                AdminAuditEventKey {
                    partition: 0,
                    seq: 1
                }
                .encode(other)
            ),
            md::MD_SCOPE_VIOLATION
        );
        assert_eq!(
            code(
                AdminAuditBatchKey {
                    partition: 0,
                    batch_seq: 1
                }
                .encode(other)
            ),
            md::MD_SCOPE_VIOLATION
        );
        assert_eq!(
            code(admin_audit_batch_range(other, 0)),
            md::MD_SCOPE_VIOLATION
        );
    }
}

/// ALLOW: a key read back under its own scope parses. DENY: another tenant's key, the system's key under a tenant scope
/// (and the reverse), another family's key, a trailing byte and a zero seq are refused before the tuple is used.
#[test]
fn t2_scanned_keys_parse_only_under_their_own_header() {
    let a = audit(Some(A));
    let b = audit(Some(B));
    let sys = audit(None);
    let ev = AdminAuditEventKey {
        partition: 0,
        seq: 9,
    };
    let bk = AdminAuditBatchKey {
        partition: 0,
        batch_seq: 3,
    };
    assert_eq!(
        AdminAuditEventKey::decode_under(&a, &ev.encode(&a).unwrap()).unwrap(),
        ev
    );
    assert_eq!(
        AdminAuditBatchKey::decode_under(&sys, &bk.encode(&sys).unwrap()).unwrap(),
        bk
    );
    for (under, built) in [(&a, &b), (&a, &sys), (&sys, &a)] {
        assert_eq!(
            code(AdminAuditEventKey::decode_under(
                under,
                &ev.encode(built).unwrap()
            )),
            md::MD_KEY_MALFORMED
        );
        assert_eq!(
            code(AdminAuditBatchKey::decode_under(
                under,
                &bk.encode(built).unwrap()
            )),
            md::MD_KEY_MALFORMED
        );
    }
    // another family's key under the right header
    assert_eq!(
        code(AdminAuditEventKey::decode_under(
            &a,
            &bk.encode(&a).unwrap()
        )),
        md::MD_KEY_MALFORMED
    );
    let mut trailing = ev.encode(&a).unwrap();
    trailing.push(0);
    assert_eq!(
        code(AdminAuditEventKey::decode_under(&a, &trailing)),
        md::MD_KEY_MALFORMED
    );
    let mut zero = ev.encode(&a).unwrap();
    let n = zero.len();
    zero[n - 8..].copy_from_slice(&[0; 8]);
    assert_eq!(
        code(AdminAuditEventKey::decode_under(&a, &zero)),
        md::MD_KEY_MALFORMED
    );
}

/// The ranges: one partition of one family under the scope's own header, `after + 1` onwards; `u64::MAX` has no
/// successor.
#[test]
fn t2_ranges_are_one_partition_of_one_family() {
    let a = audit(Some(A));
    let r = admin_audit_batch_range(&a, 0).unwrap();
    let mut p = vec![0x01, 0x20, 0x01];
    p.extend_from_slice(&A);
    p.extend_from_slice(&[0x22, 0x00, 0x00]);
    assert_eq!(r.start, p);
    let mut end = p.clone();
    *end.last_mut().unwrap() = 0x01;
    assert_eq!(r.end, end);
    let r = admin_audit_event_range(&seal(Some(A)), 0, 4).unwrap();
    let mut s = vec![0x01, 0x20, 0x01];
    s.extend_from_slice(&A);
    s.extend_from_slice(&[0x20, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 5]);
    assert_eq!(r.start, s);
    let mut e = vec![0x01, 0x20, 0x01];
    e.extend_from_slice(&A);
    e.extend_from_slice(&[0x20, 0x00, 0x01]);
    assert_eq!(r.end, e);
    assert_eq!(
        code(admin_audit_event_range(&a, 0, u64::MAX)),
        md::MD_KEY_MALFORMED
    );
}

/// The records: the event and batch bytes verbatim, the batch under the one AuditBatch schema ID (an alias, never a
/// second claim), the head under 0x1203; each in the Administrative domain at its family.
#[test]
fn t2_records_bind_their_families_and_schemas() {
    assert_eq!(
        (
            <AdminAuditEvent as Record>::DOMAIN,
            <AdminAuditEvent as Record>::FAMILY,
            <AdminAuditEvent as Record>::SCHEMA_ID
        ),
        (DomainClass::Administrative, 0x20, 0x1202)
    );
    assert_eq!(
        (
            <AdminAuditHead as Record>::DOMAIN,
            <AdminAuditHead as Record>::FAMILY,
            <AdminAuditHead as Record>::SCHEMA_ID
        ),
        (
            DomainClass::Administrative,
            0x21,
            ADMIN_AUDIT_HEAD_SCHEMA_ID
        )
    );
    assert_eq!(
        (
            <AdminAuditBatch as Record>::DOMAIN,
            <AdminAuditBatch as Record>::FAMILY,
            <AdminAuditBatch as Record>::SCHEMA_ID,
            <AdminAuditBatch as Record>::SCHEMA_VERSION
        ),
        (
            DomainClass::Administrative,
            0x22,
            <AuditBatchBody as Record>::SCHEMA_ID,
            <AuditBatchBody as Record>::SCHEMA_VERSION
        )
    );
    // the namespace 0x90 binding is unchanged
    assert_eq!(
        (
            <AuditBatchBody as Record>::DOMAIN,
            <AuditBatchBody as Record>::FAMILY
        ),
        (DomainClass::Namespace, 0x90)
    );
    let bytes = vec![0x0A, 0x01, 0x02];
    let b = AdminAuditBatch(AuditBatchBody::new(bytes.clone()).unwrap());
    let mut out = Vec::new();
    b.encode_body(&mut out).unwrap();
    assert_eq!(out, bytes);
    assert_eq!(AdminAuditBatch::decode_body(&out, 1).unwrap(), b);
    let e = AdminAuditEvent::new(vec![0x5E; 40]).unwrap();
    let mut out = Vec::new();
    e.encode_body(&mut out).unwrap();
    assert_eq!(out, vec![0x5E; 40]);
    assert_eq!(AdminAuditEvent::decode_body(&out, 1).unwrap(), e);
    // DENY: an oversized event body read back, a newer schema version
    assert_eq!(
        code(AdminAuditEvent::decode_body(
            &vec![1; MAX_ADMIN_AUDIT_EVENT_BODY + 1],
            1
        )),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(
        code(AdminAuditHead::decode_body(&[0x08, 0x02], 2)),
        md::MD_SCHEMA_TOO_NEW
    );
    let mut out = Vec::new();
    AdminAuditHead { next_seq: 2 }
        .encode_body(&mut out)
        .unwrap();
    assert_eq!(out, vec![0x08, 0x02]);
}
