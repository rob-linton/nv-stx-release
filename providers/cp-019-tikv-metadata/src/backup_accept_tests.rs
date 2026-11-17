//! S4.18 T2-1b-3: the checkpoint ACCEPT transaction over the in-memory double (the ticket tests' snapshot source and
//! reader leases), with [`Kernel`] standing in for the storage kernel's `accept_checkpoint`.
//!
//! - ALLOW: open → accept: BackupState `accepted` set and `open` cleared, the Checkpoint `Accepted` with the digest and
//!   bytes, the BackupCoverage `0x0C` row accepted at seq 1 (and the listed key version's `0x0B` row), exactly one
//!   `bak.checkpoint.accepted` row, and the lease released. A resend with the same readback replays, writing nothing.
//! - DENY: another namespace's ticket (concealed, nothing written); a proposal naming another namespace (A2, nothing
//!   written); a stale ck (A4, refresh-class: nothing written, the lease kept); a tampered inventory commitment
//!   (A13: `Rejected` with `BAK_PROPOSAL_GAP`, one `bak.checkpoint.rejected` row, the lease released); an accept on an
//!   abandoned or rejected ticket (nothing written); a second accept with another digest (refused, never a second
//!   `Accepted`).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Mutex;

use super::*;
use crate::backup_accept::{AcceptRequest, CheckpointAccept, STALE, Verdict, accept, ticket_view};
use crate::test_doubles::backup_accept::{Kernel, profile_bytes, proposal, readback};
use crate::test_doubles::backup_read::destination;
use nv_stx_backup::proposal::{BakCode, BakRefusal, Check, CheckpointProposal, KeyDependency};
use nv_stx_metadata::authority::{BackupCoverageKey, BackupKeyDependencyKey, DestinationKey};
use nv_stx_metadata::records::backup::{BackupCoverage, BackupKeyDependency};

const DEST: [u8; 16] = [0x0D; 16];

fn tenant() -> TenantId {
    TenantId::from_bytes([1; 16]).unwrap()
}

fn ns(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}

/// Namespace A with policy 1, its Destination and the open ticket of checkpoint `c`.
fn ready(c: u8) -> (Mem, MetadataScope) {
    let mem = seeded(A, 1);
    let s = tscope(A);
    plant(
        &mem,
        &s,
        DestinationKey { dest_id: DEST }.encode(&s).unwrap(),
        &destination(DEST, profile_bytes()),
    );
    assert!(matches!(
        opened(&mem, &s, 1, c, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    (mem, s)
}

/// The kernel holding the all-good proposal of the open ticket (`tamper` applied before CP-005 "stores" it).
fn kernel(
    mem: &Mem,
    s: &MetadataScope,
    keys: Vec<KeyDependency>,
    tamper: impl FnOnce(&mut CheckpointProposal),
) -> Kernel {
    let t = ticket_view(&tenant(), &ns(A), pid(1), &state(mem, s, 1).open.unwrap()).unwrap();
    let mut p = proposal(&t, 0, keys);
    tamper(&mut p);
    let read = readback(&t, &p);
    Kernel {
        proposal: p,
        read: Some(read),
        tenant: tenant(),
        namespace: ns(A),
    }
}

/// One accept; every audit row the closure was asked for is pushed to `seen`.
fn accepted(
    mem: &Mem,
    s: &MetadataScope,
    k: &Kernel,
    seen: &Mutex<Vec<Verdict>>,
) -> Result<CheckpointAccept, MdError> {
    let req = AcceptRequest {
        proposal: &k.proposal,
        key_provider: b"kms-1",
    };
    block_on(accept(mem, s, req, k, |v: &Verdict| {
        seen.lock().unwrap().push(v.clone());
        Ok(draft(0xA0))
    }))
}

const KEY: KeyDependency = KeyDependency {
    security_domain: [7; 16],
    bep: [0xBE; 16],
    purpose: 6,
    key_id: [8; 16],
    key_version: 3,
    provider: [0xA0; 16],
    wrap_alg: 1,
};

#[test]
fn t21b3_allow_accept_writes_the_a_commit_coverage_and_one_audit_and_releases_the_lease() {
    let (mem, s) = ready(0xC1);
    assert_eq!(leases(&mem), 1);
    let k = kernel(&mem, &s, vec![KEY], |_| {});
    let barrier_ts = state(&mem, &s, 1).open.unwrap().barrier.unwrap().barrier_ts;
    let seen = Mutex::new(Vec::new());
    let CheckpointAccept::Accepted {
        manifest_digest,
        audit,
        accepted_commit_ts,
    } = accepted(&mem, &s, &k, &seen).unwrap()
    else {
        panic!("not accepted");
    };
    assert_eq!(audit.partition, 0);
    // SEAM-24 INV-BAK-04: (the owner's ruling) the A-commit's start TSO, above the barrier, in both rows
    assert!(
        accepted_commit_ts > barrier_ts,
        "{accepted_commit_ts} > {barrier_ts}"
    );
    let st = state(&mem, &s, 1);
    assert!(st.open.is_none(), "the ticket is closed");
    let a = st.accepted.unwrap();
    assert_eq!(
        (a.seq, a.manifest_digest.as_slice(), a.accepted_commit_ts),
        (1, &manifest_digest[..], accepted_commit_ts)
    );
    let c = checkpoint_row(&mem, &s, 0xC1);
    assert_eq!(c.state, CheckpointState::Accepted as i32);
    assert_eq!(c.manifest_digest.as_deref(), Some(&manifest_digest[..]));
    assert_eq!(c.accepted_commit_ts, Some(a.accepted_commit_ts));
    // the receipts' sizes: manifest 101 + snapshot part 102 + inventory part 103
    assert_eq!((c.bytes, c.code.as_str()), (Some(306), ""));
    let cov = mem
        .get::<BackupCoverage>(&s, &BackupCoverageKey { namespace: ns(A) })
        .unwrap()
        .record;
    assert_eq!(cov.first_accepted_seq, Some(1));
    let dep = mem
        .get::<BackupKeyDependency>(
            &s,
            &BackupKeyDependencyKey {
                key_id: [8; 16],
                key_version: 3,
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        (dep.repositories.len(), dep.repositories[0].first_seq),
        (1, 1)
    );
    let v = seen.lock().unwrap().clone();
    let [Verdict::Accepted(f)] = v.as_slice() else {
        panic!("one accepted row, got {v:?}");
    };
    assert_eq!(
        (f.checkpoint, f.seq, f.manifest_digest, f.bytes),
        (ck(0xC1), 1, manifest_digest, 306)
    );
    assert_eq!(leases(&mem), 0, "the ticket's lease is released");

    // a resend after a lost answer replays the digest and writes nothing; no second audit row
    let before = mem.snapshot();
    assert_eq!(
        accepted(&mem, &s, &k, &seen).unwrap(),
        CheckpointAccept::Replayed {
            manifest_digest,
            accepted_commit_ts
        }
    );
    assert_eq!(mem.snapshot(), before);
    // DENY: another digest for the accepted checkpoint is refused, never a second Accepted
    let other = Kernel {
        read: k.read.clone().map(|mut r| {
            r.body.extension_state_digest = vec![9; 32];
            r
        }),
        ..kernel_like(&k)
    };
    assert_eq!(
        accepted(&mem, &s, &other, &seen).unwrap(),
        CheckpointAccept::Refused(STALE)
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

fn kernel_like(k: &Kernel) -> Kernel {
    Kernel {
        proposal: k.proposal.clone(),
        read: k.read.clone(),
        tenant: k.tenant,
        namespace: k.namespace,
    }
}

#[test]
fn t21b3_allow_no_key_listed_still_moves_the_coverage_to_accepted() {
    let (mem, s) = ready(0xC1);
    let k = kernel(&mem, &s, vec![], |_| {});
    let seen = Mutex::new(Vec::new());
    assert!(matches!(
        accepted(&mem, &s, &k, &seen).unwrap(),
        CheckpointAccept::Accepted { .. }
    ));
    let cov = mem
        .get::<BackupCoverage>(&s, &BackupCoverageKey { namespace: ns(A) })
        .unwrap()
        .record;
    assert_eq!(cov.first_accepted_seq, Some(1));
}

#[test]
fn t21b3_deny_another_namespace_or_a_stale_ck_writes_nothing_and_keeps_the_lease() {
    let (mem, s) = ready(0xC1);
    let k = kernel(&mem, &s, vec![], |_| {});
    let seen = Mutex::new(Vec::new());
    let before = mem.snapshot();
    // namespace B's scope never reaches A's policy or ticket: concealed
    let e = accepted(&mem, &tscope(B), &k, &seen).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    // a proposal naming namespace B under A's scope: A2, uniform
    let foreign = kernel(&mem, &s, vec![], |p| p.namespace = ns(B));
    let r = accepted(&mem, &s, &foreign, &seen).unwrap();
    assert_eq!(
        r,
        CheckpointAccept::Refused(BakRefusal {
            check: Check::A2,
            code: BakCode::ScopeMismatch
        })
    );
    // a stale ck: the open ticket is another checkpoint's (refresh-class)
    let stale = kernel(&mem, &s, vec![], |p| p.checkpoint_id = ck(0xC7));
    assert_eq!(
        accepted(&mem, &s, &stale, &seen).unwrap(),
        CheckpointAccept::Refused(STALE)
    );
    // a fenced builder (A1) is refresh-class too
    let fenced = kernel(&mem, &s, vec![], |p| p.builder_fence = 9);
    assert!(matches!(
        accepted(&mem, &s, &fenced, &seen).unwrap(),
        CheckpointAccept::Refused(BakRefusal {
            check: Check::A1,
            ..
        })
    ));
    assert_eq!(mem.snapshot(), before);
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(leases(&mem), 1);
    // a scope of another purpose is refused before any read
    assert_eq!(
        block_on(accept(
            &mem,
            &scope(A, 1, None),
            AcceptRequest {
                proposal: &k.proposal,
                key_provider: b"kms-1",
            },
            &k,
            |_: &Verdict| Ok(draft(1)),
        ))
        .unwrap_err()
        .code(),
        md::MD_SCOPE_VIOLATION
    );
    // PRESERVE: the ticket still accepts
    assert!(matches!(
        accepted(&mem, &s, &k, &seen).unwrap(),
        CheckpointAccept::Accepted { .. }
    ));
}

#[test]
fn t21b3_deny_a_tampered_commitment_is_rejected_with_its_audit_and_releases_the_lease() {
    let (mem, s) = ready(0xC1);
    // CP-005 claims 5 records where the kernel's recount at T finds none
    let k = kernel(&mem, &s, vec![], |p| p.inventory.records = 5);
    let seen = Mutex::new(Vec::new());
    let CheckpointAccept::Rejected { refusal, .. } = accepted(&mem, &s, &k, &seen).unwrap() else {
        panic!("not rejected");
    };
    assert_eq!(
        (refusal.check, refusal.code),
        (Check::A13, BakCode::ProposalGap)
    );
    let c = checkpoint_row(&mem, &s, 0xC1);
    assert_eq!(
        (c.state, c.code.as_str(), c.manifest_digest.is_none()),
        (CheckpointState::Rejected as i32, "BAK_PROPOSAL_GAP", true)
    );
    let st = state(&mem, &s, 1);
    assert!(st.open.is_none() && st.accepted.is_none());
    let v = seen.lock().unwrap().clone();
    let [Verdict::Rejected(f)] = v.as_slice() else {
        panic!("one rejected row, got {v:?}");
    };
    assert_eq!(
        (f.checkpoint, f.attempt, f.code.as_str()),
        (ck(0xC1), 1, "BAK_PROPOSAL_GAP")
    );
    assert_eq!(leases(&mem), 0);
    // no coverage moves on a rejection
    assert!(
        mem.get::<BackupCoverage>(&s, &BackupCoverageKey { namespace: ns(A) })
            .is_none()
    );
    // DENY: the rejected checkpoint never accepts afterwards, even with an honest proposal
    let before = mem.snapshot();
    let honest = Kernel {
        proposal: {
            let mut p = k.proposal.clone();
            p.inventory.records = 0;
            p
        },
        ..kernel_like(&k)
    };
    assert_eq!(
        accepted(&mem, &s, &honest, &seen).unwrap(),
        CheckpointAccept::Refused(STALE)
    );
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn t21b3_deny_accept_on_an_abandoned_ticket_writes_nothing() {
    let (mem, s) = ready(0xC1);
    let k = kernel(&mem, &s, vec![], |_| {});
    let code = AbandonCause::Requested {
        code: "BAK_PROPOSAL_FENCED".into(),
    };
    assert!(matches!(
        abandoned(&mem, &s, 1, 0xC1, code).unwrap(),
        TicketClose::Abandoned { .. }
    ));
    let before = mem.snapshot();
    let seen = Mutex::new(Vec::new());
    assert_eq!(
        accepted(&mem, &s, &k, &seen).unwrap(),
        CheckpointAccept::Refused(STALE)
    );
    assert_eq!(mem.snapshot(), before);
    assert!(seen.lock().unwrap().is_empty());
    assert_eq!(
        checkpoint_row(&mem, &s, 0xC1).state,
        CheckpointState::Abandoned as i32
    );
}

#[test]
fn t21b3_deny_a_fenced_lease_is_refresh_class_and_writes_nothing() {
    let (mem, s) = ready(0xC1);
    let k = kernel(&mem, &s, vec![], |_| {});
    let lease: [u8; 16] = state(&mem, &s, 1)
        .open
        .unwrap()
        .snapshot_lease
        .try_into()
        .unwrap();
    mem.rows
        .lock()
        .unwrap()
        .remove(&dg::lease_key(&lease).unwrap());
    let before = mem.snapshot();
    let seen = Mutex::new(Vec::new());
    assert_eq!(
        accepted(&mem, &s, &k, &seen).unwrap(),
        CheckpointAccept::Refused(BakRefusal {
            check: Check::A4,
            code: BakCode::SnapshotFenced
        })
    );
    assert_eq!(mem.snapshot(), before);
}
