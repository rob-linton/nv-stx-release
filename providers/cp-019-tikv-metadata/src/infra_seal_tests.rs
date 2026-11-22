//! OD-TEL-24 (borrowed): the infrastructure sealer's pure halves and the appenders' `sealed_through`, over an in-memory
//! row map that stands in for what `seal_infra_audit` and the appenders read (the same functions, in the same order).
//! The metadata half (snapshot reads, the batch row's lock, commit) runs only against real TiKV (INV-MD-46): these are
//! unit evidence, never integration evidence. Security-relevant (audit integrity, SEAM-18 INV-TEL-02/05): each DENY
//! has its ALLOW on the same fixture.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::{ReleaseAudit, ReleaseOutcome, release_apply};
use super::*;
use crate::membership_audit::{
    InfraAppend, ReleaseAuditIds, ReleaseFacts, infra_append, release_event,
};
use nv_stx_errors::{md, tel};
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, Member, MemberState, cluster_membership_key, encode_cluster_membership,
};
use nv_stx_metadata::records::infra_audit::{
    INFRA_AUDIT_PARTITION as P, infra_audit_event_key, infra_audit_head_key,
};
use nv_stx_metadata::records::member_lease::member_lease_key;
use nv_stx_telemetry::audit::batch::{ChainStart, SourceEvent, VerifyFailure, verify_chain};
use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_types::id::AuditEventId;

const X: [u8; 16] = [0x58; 16];
const Y: [u8; 16] = [0x59; 16];
const NODE: [u8; 16] = [0x4E; 16];

fn ids() -> ReleaseAuditIds {
    ReleaseAuditIds {
        event_id: AuditEventId::from_bytes([0xA7; 16]).unwrap(),
        occurred_ns: 1_793_000_000_000_000_000,
    }
}

/// One encoded `top.membership.changed` record (its release TSO names it).
fn event(n: u64) -> Vec<u8> {
    release_event(
        &ReleaseFacts {
            writer: &X,
            victim: &Y,
            cluster_epoch: 4,
            pending_buckets: 1,
            release_tso: n,
        },
        &ids(),
    )
    .unwrap()
}

const UNSIGNED: InfraSealer<'static> = InfraSealer {
    node: NODE,
    sealed_unix_ns: 1_793_000_000_000_000_000,
    sign: None,
};

/// The rows of the infrastructure families, as committed.
#[derive(Default, Clone)]
struct World(BTreeMap<Vec<u8>, Vec<u8>>);

impl World {
    fn apply(&mut self, writes: Writes) {
        for (k, v) in writes {
            self.0.insert(k, v);
        }
    }

    fn newest(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let r = infra_audit_batch_range(P).unwrap();
        self.0
            .range(r.start..r.end)
            .next_back()
            .map(|(k, v)| (k.clone(), v.clone()))
    }

    fn sealed_through(&self) -> u64 {
        let n = self.newest();
        sealed_through(P, n.as_ref().map(|(k, v)| (k.as_slice(), v.as_slice()))).unwrap()
    }

    /// An appender's reads (the head, the row at its next seq, the newest batch), then `infra_append`; committed on Ok.
    fn append(&mut self, ev: Vec<u8>) -> Result<InfraAppend, MdError> {
        let hkey = infra_audit_head_key(P).unwrap();
        let head = self.0.get(&hkey).cloned();
        let (next, _) = crate::membership_audit::infra_head(&hkey, head.as_deref()).unwrap();
        let row_at_next = self
            .0
            .contains_key(&infra_audit_event_key(P, next).unwrap());
        let (a, w) = infra_append(
            &hkey,
            head.as_deref(),
            row_at_next,
            self.sealed_through(),
            ev,
        )?;
        self.apply(w);
        Ok(a)
    }

    /// The seal's reads (the newest batch, the events after it, the batch row at its next `batch_seq`), then
    /// `infra_seal_apply` (`seal_infra_audit`'s order); committed on Ok.
    fn seal_with(
        &mut self,
        sealer: &InfraSealer<'_>,
    ) -> Result<(InfraSealOutcome, usize), MdError> {
        let newest = self.newest();
        let prev = newest
            .as_ref()
            .map(|(k, v)| newest_batch(P, k, v))
            .transpose()?;
        let er = infra_audit_event_range(P, prev.as_ref().map_or(0, |b| b.last_audit_seq)).unwrap();
        let rows: Vec<(Vec<u8>, Vec<u8>)> = self
            .0
            .range(er.start..er.end)
            .take(MAX_BATCH_EVENTS)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let target = self.0.get(&next_batch_key(P, prev.as_ref())?).cloned();
        let (out, w) = infra_seal_apply(P, prev.as_ref(), &rows, target.as_deref(), sealer)?;
        let n = w.len();
        self.apply(w);
        Ok((out, n))
    }

    fn seal(&mut self) -> InfraSealOutcome {
        self.seal_with(&UNSIGNED).unwrap().0
    }

    /// Every batch, in `batch_seq` order, decoded.
    fn batches(&self) -> Vec<AuditBatch> {
        let r = infra_audit_batch_range(P).unwrap();
        self.0
            .range(r.start..r.end)
            .map(|(k, v)| newest_batch(P, k, v).unwrap())
            .collect()
    }

    /// The stream's events `(seq, bytes)`, the reader's T2 source.
    fn events(&self) -> Vec<(u64, Vec<u8>)> {
        let r = infra_audit_event_range(P, 0).unwrap();
        self.0
            .range(r.start..r.end)
            .map(|(k, v)| {
                let (_, seq) = decode_infra_audit_event_key(k).unwrap();
                (seq, decode_infra_audit_event(k, v).unwrap().0.into_bytes())
            })
            .collect()
    }
}

fn verify(batches: &[AuditBatch], events: &[(u64, Vec<u8>)]) -> Result<u64, VerifyFailure> {
    let src: Vec<SourceEvent<'_>> = events
        .iter()
        .map(|(s, d)| SourceEvent {
            commit_order: *s,
            data: d,
        })
        .collect();
    verify_chain(batches, ChainStart::GENESIS, Some(&src), sha).map(|v| v.events)
}

/// A release (S6.23 M6b-1's `release_apply`, the real write path) over the world's head and `sealed_through`: a
/// created-on-empty record with no lease or window rows, so only the audit reserve can refuse it.
fn release(w: &World) -> Result<(ReleaseOutcome, Writes), MdError> {
    let joining = |n: [u8; 16], g: u64| Member {
        node: n.to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: g,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let rkey = cluster_membership_key().unwrap();
    let rec = ClusterMembership {
        cluster_epoch: 3,
        protocol_floor: 1,
        created_on_empty: true,
        members: vec![joining(X, 1), joining(Y, 4)],
    };
    let rval = encode_cluster_membership(&rkey, &rec, 7).unwrap();
    let lkey = member_lease_key(&Y).unwrap();
    let hkey = infra_audit_head_key(P).unwrap();
    let head = w.0.get(&hkey).cloned();
    let (next, _) = crate::membership_audit::infra_head(&hkey, head.as_deref()).unwrap();
    let ids = ids();
    release_apply(
        (&rkey, Some(&rval)),
        (&lkey, None),
        &[],
        &X,
        &Y,
        7,
        (None, Vec::new()),
        100,
        &ReleaseAudit {
            head: (&hkey, head.as_deref()),
            row_at_next: w.0.contains_key(&infra_audit_event_key(P, next).unwrap()),
            sealed_through: w.sealed_through(),
            ids: &ids,
        },
    )
}

/// ALLOW: 922 appends (the last at lag 921, `warn`), then one seal covers 1..256 and the lag drops to 922 - 256 = 666,
/// `normal`; a release the unsealed lag (922, `mutation-floor`) refuses now commits at seq 923. DENY (kept from
/// M6b-1): before the seal the same release and a plain append answer `TEL_AUDIT_RESERVE_FULL` and write nothing.
#[test]
fn a_seal_lowers_the_lag_and_a_refused_release_then_commits() {
    let mut w = World::default();
    for n in 1..=922 {
        let a = w.append(event(n)).unwrap();
        assert_eq!((a.seq, a.lag), (n, n - 1));
    }
    assert_eq!(tier_at(&w), ReserveTier::MutationFloor);
    // DENY: the unsealed backlog refuses at the floor; nothing is written
    let before = w.0.clone();
    assert_eq!(
        release(&w).map_err(|e| e.code()),
        Err(tel::TEL_AUDIT_RESERVE_FULL)
    );
    assert_eq!(
        w.append(event(923)).map_err(|e| e.code()),
        Err(tel::TEL_AUDIT_RESERVE_FULL)
    );
    assert_eq!(w.0, before, "a refused append writes nothing");
    // the precondition of a full batch: 256 of these events fit the budget
    assert!(MAX_BATCH_EVENTS * (event(1).len() + 4) <= INFRA_BATCH_BUDGET);
    assert_eq!(
        w.seal(),
        InfraSealOutcome::Sealed {
            batch_seq: 1,
            first_seq: 1,
            last_seq: 256
        }
    );
    assert_eq!(w.sealed_through(), 256);
    assert_eq!(tier_at(&w), ReserveTier::Normal);
    // ALLOW: the release now commits, its record at 923 with lag 666
    let (out, writes) = release(&w).unwrap();
    assert!(matches!(
        out,
        ReleaseOutcome::Released { audit_seq: 923, .. }
    ));
    w.apply(writes);
    let a = w.append(event(924)).unwrap();
    assert_eq!((a.seq, a.lag, a.tier), (924, 667, ReserveTier::Normal));
}

/// The tier the next append would be judged at.
fn tier_at(w: &World) -> ReserveTier {
    let hkey = infra_audit_head_key(P).unwrap();
    let (next, _) =
        crate::membership_audit::infra_head(&hkey, w.0.get(&hkey).map(Vec::as_slice)).unwrap();
    nv_stx_telemetry::audit::reserve::tier_of(
        next - 1 - w.sealed_through(),
        crate::membership_audit::INFRA_HEAD_BUDGET,
    )
}

/// Contiguity: the second batch starts at `sealed_through + 1` with `prev_batch_digest` the first's `batch_digest`; the
/// reader (`verify_chain` with the AuditEvent rows as the T2 source) accepts the chain, every event once. A seal with
/// nothing new writes nothing; an idle stream seals nothing. DENY: a tampered event, and a source row the batch does not
/// carry, fail the reader.
#[test]
fn batches_chain_contiguously_and_the_reader_accepts_them() {
    let mut w = World::default();
    assert_eq!(
        w.seal_with(&UNSIGNED).unwrap(),
        (InfraSealOutcome::Nothing, 0)
    );
    for n in 1..=3 {
        w.append(event(n)).unwrap();
    }
    assert!(matches!(
        w.seal(),
        InfraSealOutcome::Sealed {
            batch_seq: 1,
            first_seq: 1,
            last_seq: 3
        }
    ));
    assert_eq!(
        w.seal_with(&UNSIGNED).unwrap(),
        (InfraSealOutcome::Nothing, 0)
    );
    for n in 4..=5 {
        w.append(event(n)).unwrap();
    }
    assert_eq!(
        w.seal(),
        InfraSealOutcome::Sealed {
            batch_seq: 2,
            first_seq: 4,
            last_seq: 5
        }
    );
    let bs = w.batches();
    assert_eq!(bs.len(), 2);
    assert_eq!(bs[1].prev_batch_digest, bs[0].batch_digest);
    assert_eq!(bs[1].first_audit_seq, bs[0].last_audit_seq + 1);
    assert_eq!(
        (
            bs[0].signature.is_empty(),
            bs[0].sealer_cert_chain.is_empty()
        ),
        (true, true)
    );
    let events = w.events();
    assert_eq!(verify(&bs, &events), Ok(5));
    // DENY: one event's bytes changed inside a sealed batch
    let mut tampered = bs.clone();
    tampered[1].events[0][10] ^= 0x01;
    assert_eq!(
        verify(&tampered, &events),
        Err(VerifyFailure::EventsDigest { batch_seq: 2 })
    );
    // DENY: a stored row whose bytes differ from what was sealed (the completeness check)
    let mut forged = events.clone();
    forged[3].1[10] ^= 0x01;
    assert_eq!(
        verify(&bs, &forged),
        Err(VerifyFailure::Completeness { batch_seq: 2 })
    );
}

/// The single-sealer exclusion: two sealers read the same newest batch; the first's batch commits, and the second finds
/// the row at its `batch_seq` (its lock waited for the first's commit) and writes nothing, with no error
/// (`Lost`, retried on its next tick, which then seals the rest). The chain stays whole.
#[test]
fn a_concurrent_sealer_that_lost_writes_nothing() {
    let mut w = World::default();
    for n in 1..=4 {
        w.append(event(n)).unwrap();
    }
    let rows: Vec<(Vec<u8>, Vec<u8>)> = {
        let er = infra_audit_event_range(P, 0).unwrap();
        w.0.range(er.start..er.end)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    // both read before either commits: no batch, events 1..=4
    let (first, writes) = infra_seal_apply(P, None, &rows, None, &UNSIGNED).unwrap();
    assert!(matches!(
        first,
        InfraSealOutcome::Sealed { batch_seq: 1, .. }
    ));
    w.apply(writes);
    let target = w.0.get(&next_batch_key(P, None).unwrap()).cloned();
    assert!(target.is_some());
    let other = InfraSealer {
        node: [0x4F; 16],
        ..UNSIGNED
    };
    assert_eq!(
        infra_seal_apply(P, None, &rows, target.as_deref(), &other).unwrap(),
        (InfraSealOutcome::Lost, Vec::new())
    );
    // the loser's next tick sees the winner's batch: nothing left
    assert_eq!(w.seal_with(&other).unwrap(), (InfraSealOutcome::Nothing, 0));
    assert_eq!(verify(&w.batches(), &w.events()), Ok(4));
}

/// The signer is the caller's: it runs once over the sealed batch, and its output is stored as written. DENY: a signer
/// that fails leaves nothing to write (no unsigned fallback for a sealer that has one).
#[test]
fn the_callers_signer_signs_and_a_failing_signer_writes_nothing() {
    let mut w = World::default();
    w.append(event(1)).unwrap();
    let calls = AtomicUsize::new(0);
    // a stand-in signer with a real signer's shape (SEAM-18 §3.8: a signed batch names its key and certificate); the
    // signature itself is checked with storage's svc leaf in nv-stx-storage's audit_sealer tests
    let sign = |b: &mut AuditBatch| -> Result<(), NvStxError> {
        calls.fetch_add(1, Ordering::Relaxed);
        let by = b.sealed_by.as_mut().unwrap();
        by.sealer_cert_sha256 = sha(&[0x30; 8]).to_vec();
        by.identity_key_id = vec![0x1D; 32];
        b.signature = vec![0x5A; 64];
        b.sealer_cert_chain = vec![vec![0x30; 8]];
        Ok(())
    };
    let signed = InfraSealer {
        sign: Some(&sign),
        ..UNSIGNED
    };
    let fail = |_: &mut AuditBatch| -> Result<(), NvStxError> {
        Err(NvStxError::builder(err::ERR_INTERNAL).build())
    };
    let failing = InfraSealer {
        sign: Some(&fail),
        ..UNSIGNED
    };
    let before = w.0.clone();
    assert_eq!(
        w.seal_with(&failing).map_err(|e| e.code()),
        Err(err::ERR_INTERNAL)
    );
    assert_eq!(w.0, before);
    assert!(matches!(
        w.seal_with(&signed).unwrap().0,
        InfraSealOutcome::Sealed { .. }
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let b = &w.batches()[0];
    assert_eq!((b.signature.len(), b.sealer_cert_chain.len()), (64, 1));
}

/// DENY (fail closed): a gap in the events after the newest batch, a batch stored under another `batch_seq`, and a batch
/// of another partition are `MD_VALUE_MALFORMED`, never sealed over or counted.
#[test]
fn a_gap_or_a_foreign_batch_is_corruption() {
    let mut w = World::default();
    for n in 1..=3 {
        w.append(event(n)).unwrap();
    }
    let mut gap = w.clone();
    gap.0.remove(&infra_audit_event_key(P, 2).unwrap());
    assert_eq!(
        gap.seal_with(&UNSIGNED).map_err(|e| e.code()),
        Err(md::MD_VALUE_MALFORMED)
    );
    // ALLOW: the same world without the gap seals
    w.seal();
    let (k, v) = w.newest().unwrap();
    assert!(newest_batch(P, &k, &v).is_ok());
    // the batch's value moved to batch_seq 2's key, and read as partition 1's
    let (body, _) = decode_infra_audit_batch(&k, &v).unwrap();
    let k2 = infra_audit_batch_key(P, 2).unwrap();
    let v2 = encode_infra_audit_batch(&k2, &body, 1).unwrap();
    assert_eq!(
        newest_batch(P, &k2, &v2).map_err(|e| e.code()),
        Err(md::MD_VALUE_MALFORMED)
    );
    let k1 = infra_audit_batch_key(1, 1).unwrap();
    let v1 = encode_infra_audit_batch(&k1, &body, 1).unwrap();
    assert_eq!(
        newest_batch(1, &k1, &v1).map_err(|e| e.code()),
        Err(md::MD_VALUE_MALFORMED)
    );
}

/// (OD-TEL-24 follow-up) `TikvTxn::last_infra_audit_batch`'s range-and-gate step (`gated_batch_range`, shared with the
/// in-memory double): ALLOW partition 0's whole `0x14` range under a `BudgetGrantAdmin` scope and its own gate. DENY
/// partition 1 under that gate, and the range under another purpose's scope (its gate or the budget gate).
#[test]
fn the_typed_batch_read_is_partition_0_under_a_budget_scope_only() {
    use nv_stx_errors::Deadline;
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_metadata::records::budget_grant::GRANT_KIND_NAMESPACE;
    use nv_stx_types::id::{CommitId, NamespaceId, PrincipalId, TenantId};
    let deadline = Deadline::after(
        std::time::Instant::now(),
        std::time::Duration::from_secs(30),
    );
    let budget = MetadataScope::for_test_budget_grant_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([2; 16]).unwrap(),
        GRANT_KIND_NAMESPACE,
        PrincipalId::from_bytes([0x5A; 16]).unwrap(),
        CommitId::from_bytes([0xB1; 16]).unwrap(),
        deadline,
    );
    let gate = ScopeGate::new(&budget).unwrap();
    assert_eq!(
        gated_batch_range(&budget, &gate, P).unwrap(),
        infra_audit_batch_range(P).unwrap()
    );
    assert_eq!(
        gated_batch_range(&budget, &gate, 1).map_err(|e| e.code()),
        Err(md::MD_SCOPE_VIOLATION)
    );
    let limits = MetadataScope::for_test_limits_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        Some(NamespaceId::from_bytes([2; 16]).unwrap()),
        CommitId::from_bytes([0xB2; 16]).unwrap(),
        deadline,
        Some(PrincipalId::from_bytes([0x5A; 16]).unwrap()),
    );
    let lgate = ScopeGate::new(&limits).unwrap();
    assert_eq!(
        gated_batch_range(&limits, &lgate, P).map_err(|e| e.code()),
        Err(md::MD_SCOPE_VIOLATION)
    );
    assert_eq!(
        gated_batch_range(&limits, &gate, P).map_err(|e| e.code()),
        Err(md::MD_SCOPE_VIOLATION)
    );
}
