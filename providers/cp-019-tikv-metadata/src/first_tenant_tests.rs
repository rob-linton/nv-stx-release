//! The first-tenant latch's unit half (P9 9b-1) over the bucket-admin tests' TEST-ONLY in-memory `MetadataAuthority`
//! (never integration evidence, INV-MD-46). Its commit keeps CP-019's rules: a marker is required unless the scope is
//! self-marked, every expectation is checked before anything is applied, and a scope writes only the families it
//! admits.
//!
//! - allow: the first claim writes exactly one row, `01 20 00 2B`, with an all-zero owner, read back through CP-019's
//!   reader; the same call again (the same CommitId, as after an ambiguous commit) is `Claimed` and writes nothing;
//! - resume allow: the same statement digest under another CommitId (a re-signed copy) is `Resumed` with the LATCHED
//!   IDs, never the request's, and writes nothing;
//! - deny: another statement digest (one nonce changed) is `MD_CONFLICT` and writes nothing;
//! - scope deny, both ways: a namespace scope can neither claim nor encode nor write the latch, and the bootstrap
//!   scope can neither encode nor write a namespace record (`MD_SCOPE_VIOLATION`, nothing written).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::first_tenant::{
    BootstrapLatch, FrontRefusal, LatchOutcome, StartOutcome, StartStatement, check_front,
    check_front_against_latch, claim_latch, first_tenant_start, read_latch,
};
use nv_stx_metadata::authority::ClusterBootstrapKey;
use nv_stx_metadata::records::cluster_bootstrap::ClusterBootstrap;

const DIGEST: [u8; 32] = [0xD5; 32];

fn principal() -> PrincipalContext {
    let tenant = TenantId::from_bytes([0x01; 16]).unwrap();
    PrincipalContext {
        principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tenant),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    }
}

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}

/// The bootstrap scope whose CommitId is `commit(c)`.
fn boot(c: u8) -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap(principal(), deadline(), commit(c))
}

/// A namespace `ObjectIo` scope of tenant 1, namespace 2.
fn ns_scope() -> MetadataScope {
    MetadataScope::for_test(TestScopeParts {
        tenant: TenantId::from_bytes([0x01; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x02; 16]).unwrap(),
        principal: principal(),
        policy_generation: PolicyGeneration::new(1).unwrap(),
        namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        deadline: deadline(),
        bucket_admin: None,
    })
}

fn latch(digest: [u8; 32], t: u8, n: u8) -> BootstrapLatch {
    BootstrapLatch {
        statement_digest: digest,
        tenant: TenantId::from_bytes([t; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

/// ALLOW: the first claim writes the latch alone, at `01 20 00 2B`, owner all-zero (CP-019's reader checks the owner
/// against the system key header), with the request's IDs and this scope's CommitId. The same call again is `Claimed`
/// and writes nothing.
#[test]
fn allow_the_first_claim_writes_only_the_latch() {
    let mem = Mem::default();
    let s = boot(1);
    assert_eq!(
        block_on(claim_latch(&mem, &s, &latch(DIGEST, 0x0A, 0x0B))).unwrap(),
        LatchOutcome::Claimed
    );
    let rows = mem.snapshot();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows.keys().next().unwrap().as_slice(),
        &[0x01, 0x20, 0x00, 0x2B]
    );
    let held = mem
        .get::<ClusterBootstrap>(&s, &ClusterBootstrapKey)
        .unwrap();
    assert_eq!(held.record.statement_digest, DIGEST.to_vec());
    assert_eq!(held.record.tenant_id, vec![0x0A; 16]);
    assert_eq!(held.record.namespace_id, vec![0x0B; 16]);
    assert_eq!(held.record.commit_id, commit(1).as_bytes().to_vec());

    assert_eq!(
        block_on(claim_latch(&mem, &s, &latch(DIGEST, 0x0A, 0x0B))).unwrap(),
        LatchOutcome::Claimed
    );
    assert_eq!(mem.snapshot(), rows);
}

/// ALLOW (resume): the same statement digest under another CommitId (a re-signed copy, or a restart after the latch
/// committed) answers the LATCHED IDs, never the request's, and writes nothing.
#[test]
fn allow_a_resume_reuses_the_latched_ids() {
    let mem = Mem::default();
    block_on(claim_latch(&mem, &boot(1), &latch(DIGEST, 0x0A, 0x0B))).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        block_on(claim_latch(&mem, &boot(2), &latch(DIGEST, 0x0C, 0x0D))).unwrap(),
        LatchOutcome::Resumed {
            tenant: TenantId::from_bytes([0x0A; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
        }
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY: another statement (one nonce changed, so another payload digest) is `MD_CONFLICT` and writes nothing, under
/// a new CommitId and under the latch's own.
#[test]
fn deny_another_statement_writes_nothing() {
    let mem = Mem::default();
    block_on(claim_latch(&mem, &boot(1), &latch(DIGEST, 0x0A, 0x0B))).unwrap();
    let before = mem.snapshot();
    let mut other = DIGEST;
    other[0] ^= 0x01;
    for c in [2, 1] {
        assert_eq!(
            code(block_on(claim_latch(
                &mem,
                &boot(c),
                &latch(other, 0x0A, 0x0B)
            ))),
            md::MD_CONFLICT
        );
    }
    assert_eq!(mem.snapshot(), before);
}

/// DENY, both ways: a namespace scope can neither claim, nor encode, nor write the latch; the bootstrap scope can
/// neither encode nor write a namespace record. `MD_SCOPE_VIOLATION`, nothing written. ALLOW on the same store: the
/// bootstrap scope then claims.
#[test]
fn deny_the_latch_and_the_namespace_across_scopes() {
    let mem = Mem::default();
    let ns = ns_scope();
    assert_eq!(
        code(block_on(claim_latch(&mem, &ns, &latch(DIGEST, 0x0A, 0x0B)))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(
        code(ClusterBootstrapKey.encode(&ns)),
        md::MD_SCOPE_VIOLATION
    );
    let row = ClusterBootstrap {
        statement_digest: DIGEST.to_vec(),
        tenant_id: vec![0x0A; 16],
        namespace_id: vec![0x0B; 16],
        commit_id: commit(1).as_bytes().to_vec(),
    };
    let mut txn = block_on(mem.begin(&ns, TxnOptions::publication(ns.deadline()))).unwrap();
    assert_eq!(
        code(txn.put_if_revision(&ClusterBootstrapKey, &row, None)),
        md::MD_SCOPE_VIOLATION
    );
    block_on(txn.rollback()).unwrap();

    let b = boot(1);
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([0x14; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    };
    assert_eq!(code(head.encode(&b)), md::MD_SCOPE_VIOLATION);
    let mut txn = block_on(mem.begin(&b, TxnOptions::publication(b.deadline()))).unwrap();
    assert_eq!(
        code(txn.put_if_revision(&head, &ObjectHead::default(), None)),
        md::MD_SCOPE_VIOLATION
    );
    block_on(txn.rollback()).unwrap();
    assert!(mem.snapshot().is_empty());

    assert_eq!(
        block_on(claim_latch(&mem, &b, &latch(DIGEST, 0x0A, 0x0B))).unwrap(),
        LatchOutcome::Claimed
    );
}

/// (P9 9b-2; XO ruling of 10 November 2026) The start decision. ALLOW: a current statement claims; then the same
/// statement, now expired, is a no-op that answers the latched IDs and writes nothing.
#[test]
fn allow_an_expired_statement_whose_latch_is_recorded_is_a_noop() {
    let mem = Mem::default();
    assert_eq!(
        block_on(first_tenant_start(
            &mem,
            &boot(1),
            &StartStatement::Current(latch(DIGEST, 0x0A, 0x0B))
        ))
        .unwrap(),
        StartOutcome::Claimed
    );
    let before = mem.snapshot();
    assert_eq!(
        block_on(first_tenant_start(
            &mem,
            &boot(2),
            &StartStatement::Expired {
                statement_digest: DIGEST
            }
        ))
        .unwrap(),
        StartOutcome::AlreadyLatched {
            tenant: TenantId::from_bytes([0x0A; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
        }
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        block_on(read_latch(&mem, &boot(3))).unwrap(),
        Some(latch(DIGEST, 0x0A, 0x0B))
    );
}

/// (XO ruling of 10 November 2026, option (a)) ALLOW: after the start latched the pair storage drew, a front row
/// armed from that outcome names exactly the latched namespace, through the start's answer and through the store's
/// latch alike, so the lb alias resolves to the namespace storage created. A resumed start answers the same pair.
#[test]
fn allow_a_front_row_armed_from_the_latched_pair() {
    let mem = Mem::default();
    let drawn = latch(DIGEST, 0x0A, 0x0B);
    assert_eq!(
        block_on(first_tenant_start(
            &mem,
            &boot(1),
            &StartStatement::Current(drawn)
        ))
        .unwrap(),
        StartOutcome::Claimed
    );
    // the arming step reads the pair back (never from the statement or the request)
    let held = block_on(read_latch(&mem, &boot(2))).unwrap().unwrap();
    assert_eq!(
        check_front(Some(&held), held.tenant, held.namespace),
        Ok(())
    );
    assert_eq!(
        block_on(check_front_against_latch(
            &mem,
            &boot(3),
            drawn.tenant,
            drawn.namespace
        ))
        .unwrap(),
        Ok(())
    );
    let StartOutcome::AlreadyLatched { tenant, namespace } = block_on(first_tenant_start(
        &mem,
        &boot(4),
        &StartStatement::Expired {
            statement_digest: DIGEST,
        },
    ))
    .unwrap() else {
        panic!("an expired statement with its own latch is AlreadyLatched")
    };
    assert_eq!(check_front(Some(&held), tenant, namespace), Ok(()));
}

/// DENY: a front row armed before the latch exists, or naming another namespace or tenant than the latched pair, is
/// refused; reading the latch for the check writes nothing.
#[test]
fn deny_a_front_row_armed_before_the_latch_or_naming_another_pair() {
    let mem = Mem::default();
    let t = TenantId::from_bytes([0x0A; 16]).unwrap();
    let n = NamespaceId::from_bytes([0x0B; 16]).unwrap();
    assert_eq!(
        block_on(check_front_against_latch(&mem, &boot(1), t, n)).unwrap(),
        Err(FrontRefusal::NotLatched)
    );
    assert!(mem.snapshot().is_empty());
    block_on(claim_latch(&mem, &boot(1), &latch(DIGEST, 0x0A, 0x0B))).unwrap();
    let before = mem.snapshot();
    let other_ns = NamespaceId::from_bytes([0x0C; 16]).unwrap();
    let other_tn = TenantId::from_bytes([0x0D; 16]).unwrap();
    assert_eq!(
        block_on(check_front_against_latch(&mem, &boot(2), t, other_ns)).unwrap(),
        Err(FrontRefusal::OtherNamespace)
    );
    assert_eq!(
        block_on(check_front_against_latch(&mem, &boot(2), other_tn, n)).unwrap(),
        Err(FrontRefusal::OtherTenant)
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        code(block_on(check_front_against_latch(&mem, &ns_scope(), t, n))),
        md::MD_SCOPE_VIOLATION
    );
}

/// DENY: an expired statement with no latch, or with another statement's latch, is `MD_CONFLICT` and writes
/// nothing; a namespace scope cannot read the latch.
#[test]
fn deny_an_unlatched_or_mismatched_expired_statement() {
    let mem = Mem::default();
    let expired = StartStatement::Expired {
        statement_digest: DIGEST,
    };
    assert_eq!(
        code(block_on(first_tenant_start(&mem, &boot(1), &expired))),
        md::MD_CONFLICT
    );
    assert!(mem.snapshot().is_empty());
    let mut other = DIGEST;
    other[0] ^= 0x01;
    block_on(claim_latch(&mem, &boot(1), &latch(other, 0x0A, 0x0B))).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(block_on(first_tenant_start(&mem, &boot(2), &expired))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        code(block_on(read_latch(&mem, &ns_scope()))),
        md::MD_SCOPE_VIOLATION
    );
}
