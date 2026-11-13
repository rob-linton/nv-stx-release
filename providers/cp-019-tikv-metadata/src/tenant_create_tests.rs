//! `insert_tenant`'s unit half (P9 9b-3) over the bucket-admin tests' TEST-ONLY in-memory `MetadataAuthority` (never
//! integration evidence, INV-MD-46), under the tenant-rows bootstrap scope. The rows are read back through CP-019's
//! reader, which checks each value's owner stamp against its key header.
//!
//! - allow: after the latch, the three rows land at `01 20 01 ‖ t ‖ 01`, `01 20 00 02 ‖ esc(name)` and
//!   `01 20 01 ‖ t ‖ 04 ‖ root`, in one commit of the caller's transaction; the same create again is
//!   `AlreadyCreated` and writes nothing (nv-stx's idempotency condition);
//! - deny: the name held by another tenant is `NameTaken` and writes nothing; the same tenant with another name or
//!   root is `TenantExists`; rows for a tenant other than the scope's, or a scope whose latch is absent or records
//!   another tenant, are `MD_SCOPE_VIOLATION` with nothing written.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::first_tenant::{BootstrapLatch, claim_latch};
use crate::tenant_create::{TenantInsert, TenantInsertError, insert_tenant};
use nv_stx_metadata::authority::{PrincipalKey, TenantNameIndexKey, TenantRecordKey};
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::tenant_create::{TenantCreate, TenantRows, tenant_create_rows};
use nv_stx_metadata::records::tenant_name_index::TenantNameIndex;
use nv_stx_metadata::records::tenant_record::TenantRecord;
use nv_stx_types::name::TenantName;

fn principal() -> PrincipalContext {
    PrincipalContext {
        principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tid(0x0A)),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    }
}

fn tid(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}

/// The latch scope (no tenant) whose CommitId is `commit(c)`.
fn boot(c: u8) -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap(principal(), deadline(), commit(c))
}

/// The tenant-rows scope of tenant `t`.
fn rows_scope(t: u8) -> MetadataScope {
    MetadataScope::for_test_cluster_bootstrap_tenant(principal(), deadline(), commit(1), tid(t))
}

/// Latches tenant `t` (namespace 0x0B).
fn latch(mem: &Mem, t: u8) {
    let l = BootstrapLatch {
        statement_digest: [0xD5; 32],
        tenant: tid(t),
        namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
    };
    block_on(claim_latch(mem, &boot(1), &l)).unwrap();
}

fn rows(t: u8, name: &str, root: u8) -> TenantRows {
    tenant_create_rows(&TenantCreate {
        tenant: tid(t),
        name: TenantName::parse(name).unwrap(),
        root: PrincipalId::from_bytes([root; 16]).unwrap(),
    })
}

/// One transaction under `s`: `insert_tenant`, then commit on `Ok`, rollback on `Err`.
fn create(mem: &Mem, s: &MetadataScope, r: &TenantRows) -> Result<TenantInsert, TenantInsertError> {
    block_on(async {
        let mut txn = mem.begin(s, TxnOptions::publication(s.deadline())).await?;
        match insert_tenant(&mut txn, s, r).await {
            Ok(o) => {
                txn.commit(None).await?;
                Ok(o)
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(e)
            }
        }
    })
}

fn scope_violation(r: Result<TenantInsert, TenantInsertError>, what: &str) {
    match r {
        Err(TenantInsertError::Md(e)) => assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{what}"),
        other => panic!("{what}: {other:?}"),
    }
}

/// ALLOW: the three rows, at their keys, read back through CP-019's reader (owner stamps checked); the same create
/// again is idempotent and writes nothing.
#[test]
fn p9_9b3_allow_insert_tenant_writes_the_three_rows_once() {
    let mem = Mem::default();
    latch(&mem, 0x0A);
    let s = rows_scope(0x0A);
    let r = rows(0x0A, "acme", 0x61);
    let before = mem.snapshot().len();
    assert_eq!(create(&mem, &s, &r).unwrap(), TenantInsert::Inserted);
    assert_eq!(mem.snapshot().len(), before + 3);
    let rec = mem
        .get::<TenantRecord>(&s, &TenantRecordKey { tenant: tid(0x0A) })
        .unwrap();
    assert_eq!(rec.record, r.record);
    assert_eq!(rec.record.name, "acme");
    let idx = mem
        .get::<TenantNameIndex>(
            &s,
            &TenantNameIndexKey {
                name: TenantName::parse("acme").unwrap(),
            },
        )
        .unwrap();
    assert_eq!(idx.record.tenant_id, vec![0x0A; 16]);
    let root = mem
        .get::<PrincipalRecord>(
            &s,
            &PrincipalKey {
                home: Some(tid(0x0A)),
                principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
            },
        )
        .unwrap();
    assert_eq!(root.record.home_tenant_id, vec![0x0A; 16]);
    let after = mem.snapshot();
    assert_eq!(create(&mem, &s, &r).unwrap(), TenantInsert::AlreadyCreated);
    assert_eq!(mem.snapshot(), after);
}

/// DENY: the same tenant with another name or another root is `TenantExists`, nothing written.
#[test]
fn p9_9b3_deny_a_taken_name_or_a_different_tenant_row() {
    let mem = Mem::default();
    latch(&mem, 0x0A);
    let s = rows_scope(0x0A);
    create(&mem, &s, &rows(0x0A, "acme", 0x61)).unwrap();
    let before = mem.snapshot();
    assert!(matches!(
        create(&mem, &s, &rows(0x0A, "other", 0x61)),
        Err(TenantInsertError::TenantExists)
    ));
    assert!(matches!(
        create(&mem, &s, &rows(0x0A, "acme", 0x62)),
        Err(TenantInsertError::TenantExists)
    ));
    assert_eq!(mem.snapshot(), before);
}

/// DENY: the name held by another tenant (0x02 `acme` → 0x0C planted, as an earlier create would leave it) is
/// `NameTaken` for tenant 0x0A, nothing written.
#[test]
fn p9_9b3_deny_a_name_held_by_another_tenant() {
    let mem = Mem::default();
    latch(&mem, 0x0A);
    let s = rows_scope(0x0A);
    // plant 0x02 "acme" -> 0x0C, as another tenant's earlier create would have left it
    block_on(async {
        let mut txn = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let k = TenantNameIndexKey {
            name: TenantName::parse("acme").unwrap(),
        };
        txn.put_if_revision(
            &k,
            &TenantNameIndex {
                tenant_id: vec![0x0C; 16],
            },
            None,
        )
        .unwrap();
        txn.commit(None).await.unwrap();
    });
    let before = mem.snapshot();
    assert!(matches!(
        create(&mem, &s, &rows(0x0A, "acme", 0x61)),
        Err(TenantInsertError::NameTaken)
    ));
    assert_eq!(mem.snapshot(), before);
}

/// DENY (scope): rows for a tenant other than the scope's; a scope whose latch is absent; a scope whose latch records
/// another tenant; the latch scope itself (no tenant). Each `MD_SCOPE_VIOLATION`, nothing written.
#[test]
fn p9_9b3_deny_rows_outside_the_scope_tenant_or_the_latch() {
    let unlatched = Mem::default();
    scope_violation(
        create(&unlatched, &rows_scope(0x0A), &rows(0x0A, "acme", 0x61)),
        "no latch",
    );
    assert!(unlatched.snapshot().is_empty());
    let mem = Mem::default();
    latch(&mem, 0x0A);
    let before = mem.snapshot();
    scope_violation(
        create(&mem, &rows_scope(0x0A), &rows(0x0C, "acme", 0x61)),
        "rows of another tenant",
    );
    scope_violation(
        create(&mem, &rows_scope(0x0C), &rows(0x0C, "acme", 0x61)),
        "a scope whose tenant the latch does not record",
    );
    scope_violation(
        create(&mem, &boot(1), &rows(0x0A, "acme", 0x61)),
        "the latch scope (no tenant)",
    );
    assert_eq!(mem.snapshot(), before);
}
