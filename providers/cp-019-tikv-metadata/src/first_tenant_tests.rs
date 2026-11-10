//! The first-tenant latch's unit half (P9 9b-1; R-CRED) over the bucket-admin tests' TEST-ONLY in-memory
//! `MetadataAuthority` (never integration evidence, INV-MD-46). Its commit keeps CP-019's rules: a marker is required
//! unless the scope is self-marked, every expectation is checked before anything is applied, and a scope writes only
//! the families it admits.
//!
//! - allow: the first claim writes the latch v2 and its owner (the mirror, `0x08`, `0x45`), all four rows, read back
//!   through CP-019's reader; the stored secret opens with the ring under the latched pair; the same call again is
//!   `Claimed` and writes nothing;
//! - resume allow: the same statement digest under another CommitId and another draw answers the LATCHED IDs and blob,
//!   never the request's, and writes nothing (a resume mints nothing);
//! - deny: another statement digest is `MD_CONFLICT`; an owner row that already exists aborts the whole claim; no
//!   `Active` ring member refuses before anything begins; a scope other than this pair's owner-mint scope is
//!   `MD_SCOPE_VIOLATION`; nothing written in each;
//! - v1: a v1 statement on an empty store is refused (`MD_VALUE_MALFORMED`, nothing written); a stored v1 latch still
//!   decodes and answers `AlreadyLatched` with no owner.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::first_tenant::{
    BootstrapLatch, FrontRefusal, LatchOutcome, LatchOwner, OwnerMint, StartOutcome,
    StartStatement, check_front, check_front_against_latch, claim_latch, first_tenant_start,
    read_latch,
};
use crate::principal_admin::{CreatePrincipalRequest, create_principal};
use nv_stx_auth::s3cred::SECRET_LEN;
use nv_stx_auth::s3cred::SecretOpener;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, RingSecretSealer};
use nv_stx_errors::auz;
use nv_stx_metadata::authority::{
    ClusterBootstrapKey, OP_CREATE_PRINCIPAL, PrincipalMirrorKey, S3CredentialByIdKey,
    S3CredentialKey,
};
use nv_stx_metadata::records::cluster_bootstrap::{
    CLUSTER_BOOTSTRAP_SCHEMA_VERSION_V1, ClusterBootstrap, OWNER_SECRET_SEALED_LEN,
};
use nv_stx_metadata::records::credential::S3CredentialBody;
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_types::NamespaceScope;
use zeroize::Zeroizing;

const DIGEST: [u8; 32] = [0xD5; 32];
const AKID: &str = "NXOOOOOOOOOOOOOOOOOO";
const RING_KEY: [u8; 32] = [0x6b; 32];
const SECRET: [u8; SECRET_LEN] = [0x5c; SECRET_LEN];
const BLOB: [u8; OWNER_SECRET_SEALED_LEN] = [0x5E; OWNER_SECRET_SEALED_LEN];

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

fn pair(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([t; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

/// The system-only bootstrap scope (no pair: latch reads, expired and v1 statements) whose CommitId is `commit(c)`.
fn boot(c: u8) -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap(principal(), deadline(), commit(c))
}

/// The owner-mint bootstrap scope of the pair `(t, n)`, CommitId `commit(c)`.
fn mint_scope(c: u8, t: u8, n: u8) -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap_owner(pair(t, n), deadline(), commit(c))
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
        owner: None,
    }
}

fn sealer() -> RingSecretSealer {
    RingSecretSealer::new(Some((1, Zeroizing::new(RING_KEY)))).unwrap()
}

/// The owner a claim mints: principal `0x60 + k`, credential `0x70 + k`.
fn owner<'a>(sealer: &'a RingSecretSealer, k: u8, akid: &'a str) -> OwnerMint<'a> {
    OwnerMint {
        principal: PrincipalId::from_bytes([0x60 + k; 16]).unwrap(),
        credential: CredentialId::from_bytes([0x70 + k; 16]).unwrap(),
        access_key_id: akid,
        secret: &SECRET,
        owner_secret_sealed: BLOB,
        created_at_ms: 1_700_000_000_000,
        sealer,
    }
}

/// The latch as a claim of `owner(.., k, AKID)` for `(t, n)` records it.
fn latched(digest: [u8; 32], t: u8, n: u8, k: u8) -> BootstrapLatch {
    BootstrapLatch {
        owner: Some(LatchOwner {
            principal: PrincipalId::from_bytes([0x60 + k; 16]).unwrap(),
            credential: CredentialId::from_bytes([0x70 + k; 16]).unwrap(),
            access_key_id: AKID.to_owned(),
            owner_secret_sealed: BLOB,
        }),
        ..latch(digest, t, n)
    }
}

fn claim(mem: &Mem, c: u8, l: &BootstrapLatch, o: &OwnerMint<'_>) -> Result<LatchOutcome, MdError> {
    let s = mint_scope(c, l.tenant.as_bytes()[0], l.namespace.as_bytes()[0]);
    block_on(claim_latch(mem, &s, l, o))
}

/// A v1 latch row (P9 9b-1: no owner fields, header version 1), stored as that release wrote it.
fn insert_v1_latch(mem: &Mem, digest: [u8; 32], t: u8, n: u8) {
    let key = ClusterBootstrapKey.encode(&boot(1)).unwrap();
    let row = ClusterBootstrap {
        statement_digest: digest.to_vec(),
        tenant_id: vec![t; 16],
        namespace_id: vec![n; 16],
        commit_id: commit(1).as_bytes().to_vec(),
        ..ClusterBootstrap::default()
    };
    let body = nv_stx_metadata::records::publication::encode_body(&row).unwrap();
    let header = ValueHeader {
        domain: <ClusterBootstrap as Record>::DOMAIN,
        family: <ClusterBootstrap as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <ClusterBootstrap as Record>::SCHEMA_ID,
        schema_version: CLUSTER_BOOTSTRAP_SCHEMA_VERSION_V1,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    mem.rows.lock().unwrap().insert(key, bytes);
}

/// ALLOW: the first claim writes the latch v2 and its owner, four rows, all through CP-019's reader: the latch at
/// `01 20 00 2B` names the owner and the sealed blob; the mirror is a LocalUser homed in the latched tenant; `0x08` and
/// `0x45` are coupled and the stored secret opens with the ring under the latched pair only. The same call again is
/// `Claimed` and writes nothing.
#[test]
fn allow_the_first_claim_writes_the_latch_and_its_owner() {
    let mem = Mem::default();
    let s = sealer();
    let l = latch(DIGEST, 0x0A, 0x0B);
    assert_eq!(
        claim(&mem, 1, &l, &owner(&s, 1, AKID)).unwrap(),
        LatchOutcome::Claimed
    );
    let rows = mem.snapshot();
    assert_eq!(rows.len(), 4);
    assert!(rows.contains_key([0x01, 0x20, 0x00, 0x2B].as_slice()));
    assert_eq!(
        block_on(read_latch(&mem, &boot(2))).unwrap(),
        Some(latched(DIGEST, 0x0A, 0x0B, 1))
    );
    let ms = mint_scope(9, 0x0A, 0x0B);
    let p = PrincipalId::from_bytes([0x61; 16]).unwrap();
    let c = CredentialId::from_bytes([0x71; 16]).unwrap();
    let m = mem
        .get::<PrincipalMirror>(&ms, &PrincipalMirrorKey { principal: p })
        .unwrap()
        .record;
    assert_eq!(
        (m.principal_kind().unwrap(), m.principal_home().unwrap()),
        (PrincipalKind::LocalUser, PrincipalHome::Tenant(l.tenant))
    );
    let body = mem
        .get::<S3CredentialBody>(
            &ms,
            &S3CredentialKey {
                access_key_id: AKID.as_bytes().to_vec(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(body.credential_id, c.as_bytes().to_vec());
    assert_eq!(body.principal_id, p.as_bytes().to_vec());
    assert!(
        mem.get::<nv_stx_metadata::records::policy_state::S3CredentialById>(
            &ms,
            &S3CredentialByIdKey { credential: c }
        )
        .is_some()
    );
    let stored = body.sealed_secret.as_ref().unwrap();
    assert_ne!(stored.ciphertext.as_slice(), SECRET.as_slice());
    let sealed = nv_stx_auth::s3cred::SealedSecret {
        key_id: stored.key_id,
        nonce: stored.nonce.as_slice().try_into().unwrap(),
        ct: stored.ciphertext.as_slice().try_into().unwrap(),
        tag: stored.tag.as_slice().try_into().unwrap(),
    };
    let opener = RingSecretOpener::new([(1, Zeroizing::new(RING_KEY))]).unwrap();
    assert_eq!(*opener.open(pair(0x0A, 0x0B), c, &sealed).unwrap(), SECRET);
    assert!(opener.open(pair(0x0A, 0x0C), c, &sealed).is_err());

    assert_eq!(
        claim(&mem, 1, &l, &owner(&s, 1, AKID)).unwrap(),
        LatchOutcome::Claimed
    );
    assert_eq!(mem.snapshot(), rows);
}

/// ALLOW (resume): the same statement digest under another CommitId and another draw (pair and owner) answers the
/// LATCHED pair, owner and blob, never the request's, and writes nothing: a resume mints nothing.
#[test]
fn allow_a_resume_mints_nothing_and_answers_the_latch() {
    let mem = Mem::default();
    let s = sealer();
    claim(&mem, 1, &latch(DIGEST, 0x0A, 0x0B), &owner(&s, 1, AKID)).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        claim(
            &mem,
            2,
            &latch(DIGEST, 0x0C, 0x0D),
            &owner(&s, 2, "NXQQQQQQQQQQQQQQQQQQ")
        )
        .unwrap(),
        LatchOutcome::Resumed(latched(DIGEST, 0x0A, 0x0B, 1))
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY: another statement (one byte of the digest changed) is `MD_CONFLICT` and writes nothing, under a new CommitId
/// and under the latch's own.
#[test]
fn deny_another_statement_writes_nothing() {
    let mem = Mem::default();
    let s = sealer();
    claim(&mem, 1, &latch(DIGEST, 0x0A, 0x0B), &owner(&s, 1, AKID)).unwrap();
    let before = mem.snapshot();
    let mut other = DIGEST;
    other[0] ^= 0x01;
    for c in [2, 1] {
        assert_eq!(
            code(claim(
                &mem,
                c,
                &latch(other, 0x0A, 0x0B),
                &owner(&s, 2, AKID)
            )),
            md::MD_CONFLICT
        );
    }
    assert_eq!(mem.snapshot(), before);
}

/// DENY (nv-stx, point 5): an owner row that already exists (here the access key, created by CreatePrincipal in the
/// same namespace) aborts the whole claim: `MD_CONFLICT`, no latch, nothing overwritten. ALLOW on the same store: a
/// fresh access key claims.
#[test]
fn deny_an_existing_owner_row_aborts_the_claim() {
    let mem = Mem::default();
    let s = sealer();
    let admin = MetadataScope::for_test(TestScopeParts {
        tenant: TenantId::from_bytes([0x0A; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
        principal: principal(),
        policy_generation: PolicyGeneration::new(1).unwrap(),
        namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        deadline: deadline(),
        bucket_admin: Some(OP_CREATE_PRINCIPAL),
    });
    block_on(create_principal(
        &mem,
        &s,
        &CreatePrincipalRequest {
            scope: &admin,
            principal: PrincipalId::from_bytes([0x5A; 16]).unwrap(),
            credential: CredentialId::from_bytes([0x5B; 16]).unwrap(),
            access_key_id: AKID,
            secret: &SECRET,
            created_at_ms: 1,
            commit_id: commit(0x50),
        },
    ))
    .unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(claim(
            &mem,
            1,
            &latch(DIGEST, 0x0A, 0x0B),
            &owner(&s, 1, AKID)
        )),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(block_on(read_latch(&mem, &boot(2))).unwrap(), None);
    assert_eq!(
        claim(
            &mem,
            2,
            &latch(DIGEST, 0x0A, 0x0B),
            &owner(&s, 1, "NXRRRRRRRRRRRRRRRRRR")
        )
        .unwrap(),
        LatchOutcome::Claimed
    );
}

/// DENY (nv-stx5, point 2): no `Active` ring member refuses the claim before anything begins (retryable,
/// `AUZ_DEPENDENCY_UNAVAILABLE`), nothing written.
#[test]
fn deny_no_active_ring_member_writes_nothing() {
    let mem = Mem::default();
    let none = RingSecretSealer::new(None).unwrap();
    assert_eq!(
        code(claim(
            &mem,
            1,
            &latch(DIGEST, 0x0A, 0x0B),
            &owner(&none, 1, AKID)
        )),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    assert!(mem.snapshot().is_empty());
}

/// DENY, every way: the system-only bootstrap scope, the owner-mint scope of another pair, and a namespace `ObjectIo`
/// scope cannot claim (`MD_SCOPE_VIOLATION`); a namespace scope can neither encode nor write the latch; the bootstrap
/// scope can write no other namespace record. Nothing written. ALLOW on the same store: the pair's scope claims.
#[test]
fn deny_the_latch_and_the_owner_across_scopes() {
    let mem = Mem::default();
    let s = sealer();
    let l = latch(DIGEST, 0x0A, 0x0B);
    for (scope, what) in [
        (boot(1), "the system-only scope"),
        (mint_scope(1, 0x0A, 0x0C), "another pair's scope"),
        (ns_scope(), "an ObjectIo scope"),
    ] {
        assert_eq!(
            code(block_on(claim_latch(&mem, &scope, &l, &owner(&s, 1, AKID)))),
            md::MD_SCOPE_VIOLATION,
            "{what}"
        );
    }
    let ns = ns_scope();
    assert_eq!(
        code(ClusterBootstrapKey.encode(&ns)),
        md::MD_SCOPE_VIOLATION
    );
    let mut txn = block_on(mem.begin(&ns, TxnOptions::publication(ns.deadline()))).unwrap();
    assert_eq!(
        code(txn.put_if_revision(&ClusterBootstrapKey, &ClusterBootstrap::default(), None)),
        md::MD_SCOPE_VIOLATION
    );
    block_on(txn.rollback()).unwrap();

    let b = mint_scope(1, 0x0A, 0x0B);
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([0x14; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    };
    let mut txn = block_on(mem.begin(&b, TxnOptions::publication(b.deadline()))).unwrap();
    assert_eq!(
        code(txn.put_if_revision(&head, &ObjectHead::default(), None)),
        md::MD_SCOPE_VIOLATION
    );
    block_on(txn.rollback()).unwrap();
    assert!(mem.snapshot().is_empty());

    assert_eq!(
        claim(&mem, 1, &l, &owner(&s, 1, AKID)).unwrap(),
        LatchOutcome::Claimed
    );
}

/// (P9 9b-2; R-CRED) The start decision. ALLOW: a current statement claims and answers the latch it wrote; then the
/// same statement, now expired, is a no-op answering the same four IDs and blob bytes (nv-stx5, point 5).
#[test]
fn allow_an_expired_statement_whose_latch_is_recorded_is_a_noop() {
    let mem = Mem::default();
    let s = sealer();
    let claimed = block_on(first_tenant_start(
        &mem,
        &mint_scope(1, 0x0A, 0x0B),
        &StartStatement::Current {
            latch: latch(DIGEST, 0x0A, 0x0B),
            owner: owner(&s, 1, AKID),
        },
    ))
    .unwrap();
    assert_eq!(
        claimed,
        StartOutcome::Claimed(latched(DIGEST, 0x0A, 0x0B, 1))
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
        StartOutcome::AlreadyLatched(claimed.latch().clone())
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY (nv-stx5's and nv-stx's ruling (a)): a v1 statement (no owner_recipient) on an empty store is refused before
/// any write, with the interim non-retryable `MD_VALUE_MALFORMED`; with another statement's latch it is `MD_CONFLICT`.
/// ALLOW: a stored v1 latch (P9 9b-1) still decodes, and its own v1 statement, current or expired, answers
/// `AlreadyLatched` with no owner and writes nothing.
#[test]
fn a_v1_statement_never_writes_a_new_latch_but_resumes_its_own() {
    let mem = Mem::default();
    let v1 = StartStatement::CurrentWithoutOwner {
        statement_digest: DIGEST,
    };
    assert_eq!(
        code(block_on(first_tenant_start(&mem, &boot(1), &v1))),
        md::MD_VALUE_MALFORMED
    );
    assert!(mem.snapshot().is_empty());

    insert_v1_latch(&mem, DIGEST, 0x0A, 0x0B);
    let before = mem.snapshot();
    assert_eq!(
        block_on(read_latch(&mem, &boot(2))).unwrap(),
        Some(latch(DIGEST, 0x0A, 0x0B))
    );
    for st in [
        v1,
        StartStatement::Expired {
            statement_digest: DIGEST,
        },
    ] {
        assert_eq!(
            block_on(first_tenant_start(&mem, &boot(3), &st)).unwrap(),
            StartOutcome::AlreadyLatched(latch(DIGEST, 0x0A, 0x0B))
        );
    }
    let mut other = DIGEST;
    other[0] ^= 0x01;
    assert_eq!(
        code(block_on(first_tenant_start(
            &mem,
            &boot(4),
            &StartStatement::CurrentWithoutOwner {
                statement_digest: other
            }
        ))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
}

/// (XO ruling of 10 November 2026, option (a)) ALLOW: after the start latched the pair storage drew, a front row
/// armed from that outcome names exactly the latched namespace, through the start's answer and through the store's
/// latch alike.
#[test]
fn allow_a_front_row_armed_from_the_latched_pair() {
    let mem = Mem::default();
    let s = sealer();
    let out = block_on(first_tenant_start(
        &mem,
        &mint_scope(1, 0x0A, 0x0B),
        &StartStatement::Current {
            latch: latch(DIGEST, 0x0A, 0x0B),
            owner: owner(&s, 1, AKID),
        },
    ))
    .unwrap();
    let held = block_on(read_latch(&mem, &boot(2))).unwrap().unwrap();
    assert_eq!(&held, out.latch());
    assert_eq!(
        check_front(Some(&held), held.tenant, held.namespace),
        Ok(())
    );
    assert_eq!(
        block_on(check_front_against_latch(
            &mem,
            &boot(3),
            held.tenant,
            held.namespace
        ))
        .unwrap(),
        Ok(())
    );
}

/// DENY: a front row armed before the latch exists, or naming another namespace or tenant than the latched pair, is
/// refused; reading the latch for the check writes nothing.
#[test]
fn deny_a_front_row_armed_before_the_latch_or_naming_another_pair() {
    let mem = Mem::default();
    let s = sealer();
    let t = TenantId::from_bytes([0x0A; 16]).unwrap();
    let n = NamespaceId::from_bytes([0x0B; 16]).unwrap();
    assert_eq!(
        block_on(check_front_against_latch(&mem, &boot(1), t, n)).unwrap(),
        Err(FrontRefusal::NotLatched)
    );
    assert!(mem.snapshot().is_empty());
    claim(&mem, 1, &latch(DIGEST, 0x0A, 0x0B), &owner(&s, 1, AKID)).unwrap();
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
    let s = sealer();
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
    claim(&mem, 1, &latch(other, 0x0A, 0x0B), &owner(&s, 1, AKID)).unwrap();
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
