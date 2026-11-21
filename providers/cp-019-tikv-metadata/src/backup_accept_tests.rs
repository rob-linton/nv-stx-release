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
//! - (S4.18 T2-1e-2b) ALLOW: two key versions of two providers give two `0x0B` rows with their own providers and one
//!   coverage write (F2, F3); the A13 reads carry every live row's `key_ref`. DENY: a failed A-commit leaves no `0x0B`
//!   row (nv-stx8's K2); a stored `0x0B` row of another provider fails the accept with nothing written.
//! - (S4.18 T2-1e-2b) DENY: of two concurrent acceptances of one namespace, the one committing second conflicts and
//!   writes nothing, whether they share a `0x0B` row or only the coverage; ALLOW: its retry keeps both (no lost
//!   update).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use core::num::NonZeroU64;
use std::sync::Mutex;

use super::*;
use crate::backup_accept::{
    AcceptRequest, CheckpointAccept, CheckpointAcceptance, STALE, Verdict, accept, ticket_view,
};
use crate::test_doubles::backup_accept::{Kernel, profile_bytes, proposal, readback};
use crate::test_doubles::backup_read::destination;
use nv_stx_backup::proposal::{
    BakCode, BakRefusal, Check, CheckpointProposal, KeyDependency, MdReads,
};
use nv_stx_metadata::authority::{
    BackupCoverageKey, BackupKeyDependencyKey, DestinationKey, GuardedTxn, MetadataAuthority,
    TxnOptions, upsert_key_dependencies,
};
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

/// The `0x0B` row of `k`'s key version, if any.
fn dep_row(mem: &Mem, s: &MetadataScope, k: &KeyDependency) -> Option<BackupKeyDependency> {
    mem.get::<BackupKeyDependency>(
        s,
        &BackupKeyDependencyKey {
            key_id: k.key_id,
            key_version: k.key_version,
        },
    )
    .map(|v| v.record)
}

/// S4.18 T2-1e-2b (F2, F3) ALLOW: two key versions of two providers in one accept give two `0x0B` rows, each recording
/// its own version's provider, purpose and domain, both naming the repository at seq 1; the coverage is read for update
/// and written ONCE (two writes of one row in one transaction cannot both match the revision read, and the double's
/// commit refuses that, as TiKV's compare-and-set does).
#[test]
fn t21e2b_allow_two_key_versions_two_providers_two_rows_one_coverage_write() {
    let (mem, s) = ready(0xC1);
    let key2 = KeyDependency {
        key_id: [9; 16],
        key_version: 4,
        provider: [0xB0; 16],
        ..KEY
    };
    let k = kernel(&mem, &s, vec![KEY, key2], |_| {});
    let seen = Mutex::new(Vec::new());
    let reads_before = mem.read_log().len();
    assert!(matches!(
        accepted(&mem, &s, &k, &seen).unwrap(),
        CheckpointAccept::Accepted { .. }
    ));
    for want in [KEY, key2] {
        let d = dep_row(&mem, &s, &want).expect("a 0x0B row per key version");
        assert_eq!(d.provider, want.provider.to_vec(), "its own provider (F2)");
        assert_eq!(
            (d.purpose, d.security_domain.as_slice()),
            (u32::from(want.purpose), &want.security_domain[..])
        );
        assert_eq!(
            (
                d.repositories.len(),
                d.repositories[0].first_seq,
                d.repositories[0].last_seq
            ),
            (1, 1, 1)
        );
    }
    let cov_key = BackupCoverageKey { namespace: ns(A) }.encode(&s).unwrap();
    let cov_reads = mem.read_log()[reads_before..]
        .iter()
        .filter(|(k, locking)| *k == cov_key && *locking)
        .count();
    assert_eq!(cov_reads, 1, "the coverage is read for update once (F3)");
    // guard 3's reader (SEAM-22 §3.20) sees both versions as Found, and a version no backup lists as None
    let scope = nv_stx_types::scope::NamespaceScope {
        tenant: tenant(),
        namespace: ns(A),
    };
    let (_, mut snap) = block_on(mem.raw_snapshot(None)).unwrap();
    let dep_of = |snap: &mut _, k: &KeyDependency| {
        block_on(crate::backup_coverage::backup_dependency_in(
            snap,
            &scope,
            BackupKeyDependencyKey {
                key_id: k.key_id,
                key_version: k.key_version,
            },
        ))
    };
    use crate::backup_coverage::Dependency;
    assert_eq!(dep_of(&mut snap, &KEY), Dependency::Found);
    assert_eq!(dep_of(&mut snap, &key2), Dependency::Found);
    let unlisted = KeyDependency {
        key_version: 99,
        ..KEY
    };
    assert_eq!(dep_of(&mut snap, &unlisted), Dependency::None);
    assert_eq!(
        mem.get::<BackupCoverage>(&s, &BackupCoverageKey { namespace: ns(A) })
            .unwrap()
            .record
            .first_accepted_seq,
        Some(1)
    );
}

/// S4.18 T2-1e-2b (nv-stx8's K2) DENY: an A-commit whose transaction fails at commit (a concurrent writer moved the
/// BackupState row it compare-and-sets) leaves no `0x0B` row, no coverage, and the Checkpoint `Open`; the retry on the
/// restored row accepts with every row (ALLOW: an accepted checkpoint has all of its `0x0B` rows).
#[test]
fn t21e2b_deny_a_failed_a_commit_leaves_no_key_dependency_row() {
    let (mem, s) = ready(0xC1);
    let k = kernel(&mem, &s, vec![KEY], |_| {});
    let sk = BackupStateKey { policy: pid(1) }.encode(&s).unwrap();
    let stored = mem.snapshot().get(&sk).cloned().unwrap();
    let req = AcceptRequest {
        proposal: &k.proposal,
    };
    // the audit closure runs inside the transaction, before its commit: a concurrent writer's change lands there
    let e = block_on(accept(&mem, &s, req, &k, |_: &Verdict| {
        mem.rows.lock().unwrap().remove(&sk);
        Ok(draft(0xA0))
    }))
    .unwrap_err();
    assert_ne!(
        e.code(),
        err::ERR_INTERNAL,
        "a commit conflict, not a staging fault"
    );
    assert!(
        dep_row(&mem, &s, &KEY).is_none(),
        "no 0x0B row without its A-commit"
    );
    assert!(
        mem.get::<BackupCoverage>(&s, &BackupCoverageKey { namespace: ns(A) })
            .is_none()
    );
    assert_eq!(
        checkpoint_row(&mem, &s, 0xC1).state,
        CheckpointState::Open as i32
    );
    // ALLOW: the row restored, the same accept commits the A-commit with its 0x0B row
    mem.insert_value(sk, stored);
    let seen = Mutex::new(Vec::new());
    assert!(matches!(
        accepted(&mem, &s, &k, &seen).unwrap(),
        CheckpointAccept::Accepted { .. }
    ));
    assert_eq!(
        checkpoint_row(&mem, &s, 0xC1).state,
        CheckpointState::Accepted as i32
    );
    assert!(dep_row(&mem, &s, &KEY).is_some());
}

/// S4.18 T2-1e-2b DENY: a stored `0x0B` row of the key version naming another provider is a fault: the accept fails
/// with nothing written, never overwriting the row's provider.
#[test]
fn t21e2b_deny_a_stored_key_dependency_of_another_provider_writes_nothing() {
    let (mem, s) = ready(0xC1);
    let k = kernel(&mem, &s, vec![KEY], |_| {});
    plant(
        &mem,
        &s,
        BackupKeyDependencyKey {
            key_id: KEY.key_id,
            key_version: KEY.key_version,
        }
        .encode(&s)
        .unwrap(),
        &BackupKeyDependency {
            security_domain: KEY.security_domain.to_vec(),
            purpose: u32::from(KEY.purpose),
            provider: vec![0xEE; 16],
            repositories: vec![nv_stx_metadata::records::backup::RepositoryDependency {
                repository_id: vec![0x0F; 16],
                first_seq: 1,
                last_seq: 1,
                state: nv_stx_metadata::records::backup::RepositoryState::Live as i32,
            }],
        },
    );
    let before = mem.snapshot();
    let seen = Mutex::new(Vec::new());
    assert_eq!(
        accepted(&mem, &s, &k, &seen).unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(mem.snapshot(), before);
}

/// The kernel double, keeping the [`MdReads`] it was handed.
struct Capture<'a> {
    kernel: &'a Kernel,
    md: Mutex<Option<MdReads>>,
}

impl CheckpointAcceptance for Capture<'_> {
    fn accept(&self, md: &MdReads) -> Result<[u8; 32], BakRefusal> {
        *self.md.lock().unwrap() = Some(md.clone());
        self.kernel.accept(md)
    }
    fn readback_commitment(&self) -> Option<[u8; 32]> {
        self.kernel.readback_commitment()
    }
}

/// S4.18 T2-1e-2b: the accept's A13 reads carry every live `0x22` row's non-empty `key_ref` at `T`, verbatim (sorted,
/// one each), for the kernel to parse; a row with none, and a Retired row's, are not carried.
#[test]
fn t21e2b_the_accept_carries_each_live_rows_key_ref_to_the_kernel() {
    let mem = seeded(A, 1);
    let s = tscope(A);
    plant(
        &mem,
        &s,
        DestinationKey { dest_id: DEST }.encode(&s).unwrap(),
        &destination(DEST, profile_bytes()),
    );
    let row = |rid: u8, key_ref: Vec<u8>, retired: bool| {
        let mut e = r6_entry();
        e.record_id = vec![rid; 16];
        e.key_ref = key_ref;
        if retired {
            e.protection_state = ProtectionState::Retired as i32;
            e.retiring_since_ts = Some(1);
        }
        let k = RecordDirectoryKey {
            bucket: bucket(3),
            key: ObjectKey::from_wire_bytes(b"k").unwrap(),
            record: RecordId::from_bytes([rid; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap();
        (k, e)
    };
    for (k, e) in [
        row(0x31, vec![0x4B; 96], false),
        row(0x32, vec![0x4B; 96], false),
        row(0x33, vec![0x4A; 96], false),
        row(0x34, Vec::new(), false),
        row(0x35, vec![0x49; 96], true),
    ] {
        plant(&mem, &s, k, &e);
    }
    assert!(matches!(
        opened(&mem, &s, 1, 0xC1, 1).unwrap(),
        TicketOpen::Opened(_)
    ));
    let k = kernel(&mem, &s, vec![], |p| {
        p.inventory.records = 4;
        p.inventory.stored_bytes = 4 * 4096;
    });
    let cap = Capture {
        kernel: &k,
        md: Mutex::new(None),
    };
    let req = AcceptRequest {
        proposal: &k.proposal,
    };
    assert!(matches!(
        block_on(accept(&mem, &s, req, &cap, |_: &Verdict| Ok(draft(0xA0)))).unwrap(),
        CheckpointAccept::Accepted { .. }
    ));
    let md = cap.md.lock().unwrap().clone().unwrap();
    assert_eq!(md.recount.records, 4);
    assert_eq!(md.key_refs, vec![vec![0x4A; 96], vec![0x4B; 96]]);
}

/// One acceptance's coverage and `0x0B` writes for `keys` in namespace `n`, staged as the A-commit's `cover` stages
/// them: each `0x0B` row read for update and `repo` merged in (a new entry through `seq`, or its `last_seq` raised to
/// the max), then [`upsert_key_dependencies`] at the revisions read.
async fn stage_cover<T: GuardedTxn>(
    t: &mut T,
    n: NamespaceId,
    keys: &[KeyDependency],
    repo: [u8; 16],
    seq: u64,
) -> Result<(), MdError> {
    use nv_stx_metadata::records::backup::{RepositoryDependency, RepositoryState};
    let mut rows = Vec::new();
    for k in keys {
        let dk = BackupKeyDependencyKey {
            key_id: k.key_id,
            key_version: k.key_version,
        };
        let (mut dep, rev) = match t.get_for_update::<BackupKeyDependency>(&dk).await? {
            Some(v) => (v.record, Some(v.revision)),
            None => (
                BackupKeyDependency {
                    security_domain: k.security_domain.to_vec(),
                    purpose: u32::from(k.purpose),
                    provider: k.provider.to_vec(),
                    repositories: Vec::new(),
                },
                None,
            ),
        };
        match dep
            .repositories
            .iter_mut()
            .find(|r| r.repository_id == repo)
        {
            Some(r) => r.last_seq = r.last_seq.max(seq),
            None => {
                dep.repositories.push(RepositoryDependency {
                    repository_id: repo.to_vec(),
                    first_seq: seq,
                    last_seq: seq,
                    state: RepositoryState::Live as i32,
                });
                dep.repositories
                    .sort_by(|a, b| a.repository_id.cmp(&b.repository_id));
            }
        }
        rows.push((dk, dep, rev));
    }
    let rows: Vec<_> = rows.iter().map(|(k, d, r)| (*k, d, *r)).collect();
    upsert_key_dependencies(t, n, &rows, NonZeroU64::new(seq).unwrap()).await
}

/// S4.18 T2-1e-2b, the coverage compare-and-set under two concurrent acceptances of one namespace (the XO's condition
/// for e-2). The rules: SEAM-03 INV-MD-02 (a ticket scope writes a `0xB0` row only by insert-if-absent or
/// compare-and-set at the revision its transaction read) and SEAM-24 INV-BAK-28 (the coverage is written ONCE per
/// acceptance and keeps its `first_accepted_seq`; a `0x0B` row names every repository depending on its key version).
/// [`upsert_key_dependencies`] runs over the gated double (the real `ScopeGate`, as `TikvTxn`), whose commit applies
/// each write only at the revision it expects (TiKV's compare-and-set) and tracks no read set, so the writes' own
/// expectations are the only defence. Each interleaving: A stages (reads, writes at what it read), B commits its own
/// acceptance of the same namespace, then A commits.
/// - Shared key version: the coverage accepted (first 2) and KEY's `0x0B` row naming RA through 3; A (RA, seq 9) and
///   B (RB, seq 4) both read both rows.
/// - Coverage only: B is key-less (main's old empty-key path) over a never-accepted coverage (the row namespace
///   creation writes); A lists KEY, whose `0x0B` row nobody else writes, so only the coverage's compare-and-set can
///   see B.
///
/// DENY: A's commit is `MD_CONFLICT` and the store is byte-for-byte what B left; B's `first_accepted_seq` and B's
/// repository entry survive. ALLOW: A retried after B (re-reading) commits and the result holds both: the first
/// accepted seq stays the first (2, or B's 4), and KEY's row lists RA and RB with RA's `last_seq` the max (9).
#[test]
fn upsert_key_dependencies_concurrent_accepts_conflict_and_lose_no_update() {
    use nv_stx_errors::md;
    use nv_stx_metadata::records::backup::{RepositoryDependency, RepositoryState};
    const RA: [u8; 16] = [0x5A; 16];
    const RB: [u8; 16] = [0x5B; 16];
    let s = tscope(A);
    let cov_key = BackupCoverageKey { namespace: ns(A) };
    let dep_key = BackupKeyDependencyKey {
        key_id: KEY.key_id,
        key_version: KEY.key_version,
    };
    let repo = |id: [u8; 16], first_seq, last_seq| RepositoryDependency {
        repository_id: id.to_vec(),
        first_seq,
        last_seq,
        state: RepositoryState::Live as i32,
    };
    let key_row = |repositories| BackupKeyDependency {
        security_domain: KEY.security_domain.to_vec(),
        purpose: u32::from(KEY.purpose),
        provider: KEY.provider.to_vec(),
        repositories,
    };
    let first = |mem: &Mem| {
        mem.get::<BackupCoverage>(&s, &cov_key)
            .unwrap()
            .record
            .first_accepted_seq
    };
    // A staged, B committed, A committed: A conflicts and writes nothing; then A's retry (re-reading) commits
    type Acc<'k> = (&'k [KeyDependency], [u8; 16], u64);
    fn race(mem: &Mem, s: &MetadataScope, a: Acc<'_>, b: Acc<'_>, after_b: &dyn Fn(&Mem)) {
        block_on(async {
            let opts = || TxnOptions::publication(s.deadline());
            let mut ta = mem.begin(s, opts()).await.unwrap();
            stage_cover(&mut ta, ns(A), a.0, a.1, a.2).await.unwrap();
            let mut tb = mem.begin(s, opts()).await.unwrap();
            stage_cover(&mut tb, ns(A), b.0, b.1, b.2).await.unwrap();
            tb.commit(None).await.unwrap();
            after_b(mem);
            let left_by_b = mem.snapshot();
            assert_eq!(
                code(ta.commit(None).await),
                md::MD_CONFLICT,
                "the second committer conflicts"
            );
            assert_eq!(mem.snapshot(), left_by_b, "A wrote nothing");
            after_b(mem);
            let mut retry = mem.begin(s, opts()).await.unwrap();
            stage_cover(&mut retry, ns(A), a.0, a.1, a.2).await.unwrap();
            retry.commit(None).await.unwrap();
        });
    }

    // Shared key version
    let mem = Mem::gated();
    plant(
        &mem,
        &s,
        cov_key.encode(&s).unwrap(),
        &BackupCoverage {
            first_accepted_seq: Some(2),
        },
    );
    plant(
        &mem,
        &s,
        dep_key.encode(&s).unwrap(),
        &key_row(vec![repo(RA, 2, 3)]),
    );
    race(&mem, &s, (&[KEY], RA, 9), (&[KEY], RB, 4), &|mem| {
        assert_eq!(first(mem), Some(2), "B keeps the stored first");
        assert_eq!(
            dep_row(mem, &s, &KEY).unwrap(),
            key_row(vec![repo(RA, 2, 3), repo(RB, 4, 4)]),
            "B's repository entry"
        );
    });
    assert_eq!(first(&mem), Some(2), "the first stays the first");
    assert_eq!(
        dep_row(&mem, &s, &KEY).unwrap(),
        key_row(vec![repo(RA, 2, 9), repo(RB, 4, 4)]),
        "both repositories, RA's last_seq the max"
    );

    // Coverage only
    let mem = Mem::gated();
    plant(
        &mem,
        &s,
        cov_key.encode(&s).unwrap(),
        &BackupCoverage {
            first_accepted_seq: None,
        },
    );
    race(&mem, &s, (&[KEY], RA, 9), (&[], RB, 4), &|mem| {
        assert_eq!(first(mem), Some(4), "B's acceptance is the first");
        assert!(dep_row(mem, &s, &KEY).is_none(), "no 0x0B row of A's yet");
    });
    assert_eq!(
        first(&mem),
        Some(4),
        "B's first is not overwritten by A's 9"
    );
    assert_eq!(
        dep_row(&mem, &s, &KEY).unwrap(),
        key_row(vec![repo(RA, 9, 9)])
    );
}
