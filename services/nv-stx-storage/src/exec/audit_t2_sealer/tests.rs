//! S1.18 (C) slice 2b: the T2 sealer's loop over the T1 sealer's in-memory metadata double (every read and write
//! through the real `ScopeGate`; commits apply all or nothing), with REAL kernel grants: storage enables
//! `admin-audit-seal-mint`, so every scope here is built from a grant the kernel minted. The chains are checked with
//! SEAM-18's own reader rule (`verify_chain`, the planted AuditEvent `0x20` rows as the completeness source), an oracle
//! independent of the sealer. Unit evidence only, never integration evidence: the real-TiKV half is the bed's.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use nv_stx_cp_019_tikv_metadata::audit_t2::{AdminAuditDraft, append_admin_audit};
use nv_stx_errors::md;
use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage};
use nv_stx_identity::keystore::Pkcs8KeyStore;
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_metadata::admin_audit::{AdminAuditBatchKey, AdminAuditEventKey, AdminAuditHeadKey};
use nv_stx_metadata::authority::{GuardedTxn, MdError};
use nv_stx_metadata::records::admin_audit::{AdminAuditBatch, AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::audit_batch::AuditBatchBody;
use nv_stx_telemetry::audit::batch::{
    AuditBatch, ChainStart, SourceEvent, Verified, decode_batch, verify_chain,
};
use nv_stx_types::generation::AdmissionGeneration;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, tid};
use crate::scc_session::AdmissionLive;

const NODE: [u8; 16] = [0x1E; 16];

fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

fn tenant() -> TenantId {
    tid(0x7E)
}

/// The `AdminAuditSeal` scope of `stream`, from a real kernel grant (to key the planted rows exactly as a seal reads
/// them).
fn seal_scope(stream: AdminAuditSealScope) -> MetadataScope {
    let l = local();
    let live = AdmissionLive {
        local: l,
        admission: Some(l.admission),
    };
    let g = mint_admin_audit_seal_grant(
        &live,
        &l,
        stream,
        CommitId::from_bytes([0xC1; 16]).unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
    .unwrap();
    MetadataScope::for_admin_audit_seal(g)
}

/// Event `i`'s bytes: 24 bytes that start with `i`, so each is distinct.
fn ev(i: u64) -> Vec<u8> {
    let mut v = vec![0x5E; 24];
    v[..8].copy_from_slice(&i.to_be_bytes());
    v
}

/// Plants events `from..=to` in `stream`'s administrative stream.
fn plant(mem: &Mem, stream: AdminAuditSealScope, from: u64, to: u64, base: u64) {
    let s = seal_scope(stream);
    for i in from..=to {
        mem.plant_admin_event(&s, i, ev(base + i));
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// `stream`'s stored batches, in `batch_seq` order (gap-free from 1).
fn batches(mem: &Mem, stream: AdminAuditSealScope) -> Vec<AuditBatch> {
    let rows = mem.admin_batches(&seal_scope(stream));
    for (i, (seq, _)) in rows.iter().enumerate() {
        assert_eq!(*seq, u64::try_from(i).unwrap() + 1, "batch_seq gap-free");
    }
    rows.iter().map(|(_, b)| decode_batch(b).unwrap()).collect()
}

/// SEAM-18's reader over `stream`'s chain, with the planted events `1..=n` (`base` offset) as the source.
fn verify(mem: &Mem, stream: AdminAuditSealScope, n: u64, base: u64) -> Verified {
    let src: Vec<(u64, Vec<u8>)> = (1..=n).map(|i| (i, ev(base + i))).collect();
    let src: Vec<SourceEvent<'_>> = src
        .iter()
        .map(|(seq, data)| SourceEvent {
            commit_order: *seq,
            data,
        })
        .collect();
    verify_chain(&batches(mem, stream), ChainStart::GENESIS, Some(&src), sha).unwrap()
}

fn sealer() -> AdminAuditSealer {
    AdminAuditSealer::new(NODE, None, crate::stamp::tests::ANY)
}

/// ALLOW: one sweep seals the system stream's pending events, batch after batch (300 events: 256 + 44), under real
/// grants, and SEAM-18's reader finds every event once. A tenant's stream is not swept: it is sealed only after a kick.
/// Inside the sweep interval nothing is due and the admission is not even asked.
#[test]
fn one_sweep_seals_the_system_streams_pending_events_and_a_tenant_only_when_kicked() {
    let mem = Mem::default();
    let t = AdminAuditSealScope::Tenant(tenant());
    plant(&mem, AdminAuditSealScope::System, 1, 300, 0);
    plant(&mem, t, 1, 3, 1_000);
    let l = local();
    let t2 = sealer();
    let run = block_on(t2.run_once(&mem, &l, || Some(l.admission)));
    assert_eq!(
        run,
        T2Run {
            batches: 2,
            events: 300,
            refused: 0,
            failed: 0
        }
    );
    let v = verify(&mem, AdminAuditSealScope::System, 300, 0);
    assert_eq!((v.batches, v.events, v.unsigned), (2, 300, 2));
    assert!(v.completeness_checked);
    // three seals (two batches, then nothing), each its own transaction: two commits and one rollback
    assert_eq!(mem.counts(), (3, 2, 1));
    assert!(batches(&mem, t).is_empty(), "a tenant is never swept");
    // inside the sweep interval: nothing due, nothing begun, the admission not asked
    let run = block_on(t2.run_once(&mem, &l, || -> Option<AdmissionRef> {
        panic!("no stream is due")
    }));
    assert_eq!(run, T2Run::default());
    assert_eq!(mem.counts(), (0, 0, 0));
    // the kick seals the tenant's stream on the next pass; the system's is untouched
    t2.kick(tenant());
    let run = block_on(t2.run_once(&mem, &l, || Some(l.admission)));
    assert_eq!((run.batches, run.events), (1, 3));
    let v = verify(&mem, t, 3, 1_000);
    assert_eq!((v.batches, v.events), (1, 3));
    assert_eq!(batches(&mem, AdminAuditSealScope::System).len(), 2);
}

/// The loop is bounded per pass: a backlog of 16 batches and 10 events seals MAX_SEALS_PER_STREAM batches, and the
/// stream stays due, so the next pass (inside the sweep interval) seals the rest; the chain stays whole.
#[test]
fn a_backlog_beyond_the_bound_is_sealed_over_the_next_passes() {
    let mem = Mem::default();
    let n = u64::try_from(MAX_SEALS_PER_STREAM * 256).unwrap() + 10;
    plant(&mem, AdminAuditSealScope::System, 1, n, 0);
    let l = local();
    let t2 = sealer();
    let run = block_on(t2.run_once(&mem, &l, || Some(l.admission)));
    assert_eq!(run.batches, MAX_SEALS_PER_STREAM);
    let run = block_on(t2.run_once(&mem, &l, || Some(l.admission)));
    assert_eq!((run.batches, run.events), (1, 10));
    let v = verify(&mem, AdminAuditSealScope::System, n, 0);
    assert_eq!(v.events, n);
    assert_eq!(
        block_on(t2.run_once(&mem, &l, || Some(l.admission))),
        T2Run::default()
    );
}

/// DENY: with no live admission, a stale one, or a non-storage instance, the kernel refuses the grant: nothing is
/// begun or sealed, and a `tracing::warn!` says so. PRESERVE: admitted again, the next sweep seals every event.
#[test]
fn a_refused_grant_seals_nothing_and_warns() {
    let mem = Mem::default();
    plant(&mem, AdminAuditSealScope::System, 1, 5, 0);
    let l = local();
    let mut stale = l.admission;
    stale.generation = AdmissionGeneration::new(9).unwrap();
    let lb = {
        let mut lb = l;
        lb.issuer.role = ServiceRole::Lb;
        lb.admission.service = lb.issuer;
        lb
    };
    for (what, who, admission) in [
        ("no admission", l, None),
        ("a stale admission", l, Some(stale)),
        ("not a storage instance", lb, Some(lb.admission)),
    ] {
        let t2 = sealer();
        t2.kick(tenant());
        let (run, log) =
            crate::exec::tests::captured(|| block_on(t2.run_once(&mem, &who, || admission)));
        assert_eq!(
            run,
            T2Run {
                refused: 2,
                ..T2Run::default()
            },
            "{what}"
        );
        assert_eq!(mem.counts(), (0, 0, 0), "{what}: nothing begun");
        assert!(
            batches(&mem, AdminAuditSealScope::System).is_empty(),
            "{what}"
        );
        assert!(
            log.contains("WARN") && log.contains("refused the seal grant"),
            "{what}: {log}"
        );
    }
    // PRESERVE: admitted, the sweep seals them
    let t2 = sealer();
    let run = block_on(t2.run_once(&mem, &l, || Some(l.admission)));
    assert_eq!((run.batches, run.events, run.refused), (1, 5, 0));
    assert_eq!(verify(&mem, AdminAuditSealScope::System, 5, 0).events, 5);
}

/// A refused tenant seal is retried at the next sweep, not on every tick (no warning per second).
#[test]
fn a_refused_tenant_is_deferred_to_the_next_sweep() {
    let t2 = sealer();
    t2.kick(tenant());
    let now = Instant::now();
    assert_eq!(
        t2.due(now),
        vec![
            AdminAuditSealScope::System,
            AdminAuditSealScope::Tenant(tenant())
        ]
    );
    t2.again_at_sweep(AdminAuditSealScope::Tenant(tenant()));
    assert!(t2.due(now).is_empty(), "not before the sweep");
    assert_eq!(
        t2.due(now + SWEEP_EVERY),
        vec![
            AdminAuditSealScope::System,
            AdminAuditSealScope::Tenant(tenant())
        ]
    );
}

/// DENY, per right, on the scope built from a real grant (nv-stx's ruling 4, nv-stx5's rights): it cannot read or
/// write the AuditHead `0x21`, write an AuditEvent `0x20`, delete a `0x20` or `0x22` row, or do an AdminAudit append.
/// PRESERVE on the same scope: the sealer's own rights (the `0x20` range read, the newest `0x22` read, a `0x22`
/// insert-if-absent).
#[test]
fn a_grant_built_scope_cannot_touch_the_head_delete_or_append() {
    let mem = Mem::default();
    let s = seal_scope(AdminAuditSealScope::System);
    let mut txn = block_on(mem.begin(&s, TxnOptions::publication(s.deadline()))).unwrap();
    let violation = |r: Result<(), MdError>, what: &str| {
        assert_eq!(r.unwrap_err().code(), md::MD_SCOPE_VIOLATION, "{what}");
    };
    let head = AdminAuditHeadKey { partition: 0 };
    violation(
        txn.put(&head, &AdminAuditHead { next_seq: 2 }),
        "0x21 write",
    );
    violation(
        txn.put_if_revision(&head, &AdminAuditHead { next_seq: 2 }, None),
        "0x21 insert",
    );
    violation(
        block_on(txn.get::<AdminAuditHead>(&head)).map(|_| ()),
        "0x21 read",
    );
    violation(
        block_on(txn.get_for_update::<AdminAuditHead>(&head)).map(|_| ()),
        "0x21 locked read",
    );
    let event_key = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    };
    violation(
        txn.put_if_revision(&event_key, &AdminAuditEvent::new(ev(1)).unwrap(), None),
        "0x20 write",
    );
    violation(txn.delete::<AdminAuditEvent>(&event_key), "0x20 delete");
    let batch_key = AdminAuditBatchKey {
        partition: 0,
        batch_seq: 1,
    };
    violation(txn.delete::<AdminAuditBatch>(&batch_key), "0x22 delete");
    violation(
        block_on(append_admin_audit(
            &mut txn,
            &s,
            AdminAuditDraft::new(ev(1)),
        ))
        .map(|_| ()),
        "AdminAudit append",
    );
    // PRESERVE: the sealer's own rights on the same scope
    assert!(block_on(txn.admin_audit_events_after(0, 0, 256)).is_ok());
    assert!(block_on(txn.last_admin_audit_batch(0)).is_ok());
    let body = AdminAuditBatch(AuditBatchBody::new(vec![1; 8]).unwrap());
    assert!(txn.put_if_revision(&batch_key, &body, None).is_ok());
}

/// T1's `SealSigner` signs T2 batches (a direct reuse of the `audit-seal` signature): a sealed batch carries the leaf,
/// its key ID and a signature, and the reader counts it signed.
#[test]
fn t2_batches_are_signed_with_t1s_seal_signer() {
    let now = 1_793_980_000;
    let ca = BedCa::new("test-ca", now - 3600, now + 86_400).unwrap();
    let leaf = ca
        .issue_leaf("storage", LeafUsage::Both, now - 60, now + 86_400)
        .unwrap();
    let store = Pkcs8KeyStore::new("k", leaf.key_pkcs8_der).unwrap();
    let spki = leaf_spki_sha256(&leaf.cert_der).unwrap();
    let signer = SealSigner::new(Arc::new(store), "k", leaf.cert_der.clone(), spki).unwrap();
    let mem = Mem::default();
    plant(&mem, AdminAuditSealScope::System, 1, 3, 0);
    let l = local();
    let t2 = AdminAuditSealer::new(NODE, Some(Arc::new(signer)), crate::stamp::tests::ANY);
    let run = block_on(t2.run_once(&mem, &l, || Some(l.admission)));
    assert_eq!(run.batches, 1);
    let b = &batches(&mem, AdminAuditSealScope::System)[0];
    assert_eq!(b.sealer_cert_chain, vec![leaf.cert_der]);
    assert_eq!(b.sealed_by.as_ref().unwrap().identity_key_id, spki.to_vec());
    assert!(!b.signature.is_empty());
    let v = verify(&mem, AdminAuditSealScope::System, 3, 0);
    assert_eq!((v.signed_unchecked, v.unsigned), (1, 0));
}
