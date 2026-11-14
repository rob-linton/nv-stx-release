//! S1.18 (C) slice 2: the T2 seal step over slice 1's in-memory store (every read and write through the real
//! `ScopeGate`, values through CP-019's `header_of` and `decode_record`, commits all or nothing). The chain is checked
//! with SEAM-18's own reader rule (`verify_chain`, with the AuditEvent `0x20` rows as the completeness source), an
//! oracle independent of the sealer. Unit evidence only, never integration evidence (INV-MD-46): the real-TiKV half
//! (the reverse scan, the newest row's lock, two processes) is owed to the `tikv-pd-fit` scenarios.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::audit_t2::tests::{
    Store, TA, TB, append_and_commit, audit, code, deadline, plant_batch, plant_head, sealer, sha,
    t2_batch, tid,
};
use crate::audit_t2::{
    AdminAuditDraft, AdminAuditPosition, MAX_ADMIN_AUDIT_DRAFT, append_admin_audit,
};
use crate::authority::decode_record;
use crate::bucket_admin::tests::block_on;
use core::future::Future;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::{Context, Waker};
use nv_stx_errors::{md, tel};
use nv_stx_metadata::admin_audit::AdminAuditEventKey;
use nv_stx_metadata::records::admin_audit::AdminAuditEvent;
use nv_stx_telemetry::audit::batch::{
    ChainStart, SourceEvent, Verified, decode_batch, verify_chain,
};
use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_types::id::{CommitId, NamespaceId};

const NODE: [u8; 16] = [0x1E; 16];
const NOW: i64 = 1_763_000_000_000_000_000;

/// A fresh CommitId per call: one sealer scope per commit.
fn fresh_commit() -> CommitId {
    static N: AtomicU64 = AtomicU64::new(1);
    let mut b = [0xC5u8; 16];
    b[8..].copy_from_slice(&N.fetch_add(1, Ordering::SeqCst).to_be_bytes());
    CommitId::from_bytes(b).unwrap()
}

/// An `AdminAuditSeal` scope of `t` (the system's for `None`) with a fresh CommitId.
fn seal_scope(t: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_admin_audit_seal(t.map(tid), fresh_commit(), deadline())
}

fn stamp() -> T2SealStamp<'static> {
    T2SealStamp {
        node: NODE,
        sealed_unix_ns: NOW,
        signer: None,
    }
}

/// Event `i`'s bytes: `size` (≥ 8) bytes that start with `i`, so each event is distinct.
fn ev(i: u64, size: usize) -> Vec<u8> {
    let mut v = vec![0x5E; size];
    v[..8].copy_from_slice(&i.to_be_bytes());
    v
}

/// Appends events `from..from + n` of `size` bytes to `t`'s stream, each in its own committed transaction.
fn append_n(store: &Store, t: Option<[u8; 16]>, from: u64, n: u64, size: usize) {
    for i in from..from + n {
        let p = append_and_commit(store, &audit(t), AdminAuditDraft::new(ev(i, size))).unwrap();
        assert_eq!(p.seq, i);
    }
}

/// One append in its own transaction, as a future (the kill test polls it).
async fn append_async(
    store: &Store,
    t: Option<[u8; 16]>,
    d: AdminAuditDraft,
) -> Result<AdminAuditPosition, MdError> {
    let s = audit(t);
    let mut txn = store.txn(&s);
    match append_admin_audit(&mut txn, &s, d).await {
        Ok(p) => {
            txn.commit(None).await?;
            Ok(p)
        }
        Err(e) => {
            txn.rollback().await?;
            Err(e)
        }
    }
}

/// One seal of `t`'s stream in its own transaction under a fresh scope.
async fn seal_once(
    store: &Store,
    t: Option<[u8; 16]>,
) -> Result<Option<AdminAuditSealed>, MdError> {
    let s = seal_scope(t);
    seal_admin_audit_commit(store.txn(&s), &s, &stamp()).await
}

/// Seals `t`'s stream until a seal finds nothing (#2319's seal loop: batch after batch while there is more).
async fn seal_all(store: &Store, t: Option<[u8; 16]>) -> Vec<AdminAuditSealed> {
    let mut out = Vec::new();
    while let Some(b) = seal_once(store, t).await.unwrap() {
        out.push(b);
    }
    out
}

/// `t`'s stored batches, decoded, in key (`batch_seq`) order.
fn batches(store: &Store, t: Option<[u8; 16]>) -> Vec<AuditBatch> {
    let snap = store.snapshot();
    store
        .family_rows(&sealer(t), 0x22)
        .iter()
        .map(|k| {
            let row = decode_record::<AdminAuditBatch>(k, &snap[k])
                .unwrap()
                .record;
            decode_batch(row.as_bytes()).unwrap()
        })
        .collect()
}

/// `t`'s stored AuditEvent rows, `(seq, bytes)` in key order.
fn events(store: &Store, t: Option<[u8; 16]>) -> Vec<(u64, Vec<u8>)> {
    let snap = store.snapshot();
    let s = sealer(t);
    store
        .family_rows(&s, 0x20)
        .iter()
        .map(|k| {
            let key = AdminAuditEventKey::decode_under(&s, k).unwrap();
            let e = decode_record::<AdminAuditEvent>(k, &snap[k])
                .unwrap()
                .record;
            (key.seq, e.into_bytes())
        })
        .collect()
}

/// SEAM-18's reader rule over `t`'s stored chain from the genesis, with every stored event row as the completeness
/// source: each batch valid and chained, the ranges contiguous, every event in a range present once, in order.
fn verify(store: &Store, t: Option<[u8; 16]>) -> Verified {
    let rows = events(store, t);
    let src: Vec<SourceEvent<'_>> = rows
        .iter()
        .map(|(seq, data)| SourceEvent {
            commit_order: *seq,
            data,
        })
        .collect();
    verify_chain(&batches(store, t), ChainStart::GENESIS, Some(&src), sha).unwrap()
}

/// The event rows of `t` are exactly seqs `1..next_seq`, each once (gap-free, no duplicate).
fn assert_gap_free(store: &Store, t: Option<[u8; 16]>, what: &str) {
    let next = store.head(&audit(t)).unwrap_or(1);
    let seqs: Vec<u64> = events(store, t).iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, (1..next).collect::<Vec<_>>(), "{what}");
}

/// ALLOW: after 600 appends a seal loop writes batches 1..=3 covering seqs 1..=600 in order, each once (256, 256, 88),
/// each chained on the one before; SEAM-18's reader accepts the chain with every event row as its source. A second
/// seal finds nothing and writes nothing (the store is byte-identical). The head is never touched, and another tenant's
/// unsealed stream is left alone. Under a tenant's scope and the system's.
#[test]
fn t2_seal_after_n_appends_covers_1_to_n_in_order_once_and_a_second_seal_writes_nothing() {
    for (t, other) in [(Some(TA), Some(TB)), (None, Some(TA))] {
        let store = Store::default();
        append_n(&store, t, 1, 600, 24);
        append_n(&store, other, 1, 3, 24);
        let other_before = (events(&store, other), batches(&store, other).len());
        // nothing sealed yet: the first seal starts the chain at batch 1
        let sealed = block_on(seal_all(&store, t));
        assert_eq!(
            sealed,
            vec![
                AdminAuditSealed {
                    partition: 0,
                    batch_seq: 1,
                    first_seq: 1,
                    last_seq: 256
                },
                AdminAuditSealed {
                    partition: 0,
                    batch_seq: 2,
                    first_seq: 257,
                    last_seq: 512
                },
                AdminAuditSealed {
                    partition: 0,
                    batch_seq: 3,
                    first_seq: 513,
                    last_seq: 600
                },
            ],
            "{t:?}"
        );
        let v = verify(&store, t);
        assert_eq!(
            (v.batches, v.events, v.unsigned, v.completeness_checked),
            (3, 600, 3, true)
        );
        assert_eq!(v.next.audit_seq, 601);
        // the stream's own batches: its stream, its head range, the sealer's node and role
        for b in batches(&store, t) {
            assert_eq!(
                b.stream.as_ref().unwrap().stream_kind,
                StreamKind::T2 as i32
            );
            assert_eq!(b.sealed_by.as_ref().unwrap().node_id, NODE.to_vec());
            assert_eq!(b.sealed_by.as_ref().unwrap().role, ROLE_STORAGE);
            assert_eq!(b.sealed_unix_ns, NOW);
        }
        assert_eq!(store.head(&audit(t)), Some(601));
        // a second seal: nothing new, nothing written
        let before = store.snapshot();
        assert_eq!(block_on(seal_once(&store, t)).unwrap(), None);
        assert_eq!(store.snapshot(), before);
        // the other stream is untouched and still unsealed
        assert_eq!(
            (events(&store, other), batches(&store, other).len()),
            other_before
        );
        // new events after the chain: the next seal continues it at batch 4
        append_n(&store, t, 601, 2, 24);
        assert_eq!(
            block_on(seal_all(&store, t)),
            vec![AdminAuditSealed {
                partition: 0,
                batch_seq: 4,
                first_seq: 601,
                last_seq: 602
            }]
        );
        assert_eq!(verify(&store, t).events, 602);
    }
}

/// ALLOW: an empty stream (no head, no event, no batch) seals nothing and writes nothing.
#[test]
fn t2_seal_empty_stream_is_a_no_op() {
    let store = Store::default();
    for t in [Some(TA), None] {
        assert_eq!(block_on(seal_once(&store, t)).unwrap(), None);
    }
    assert!(store.snapshot().is_empty());
}

/// The batch closes before `T2_BATCH_BUDGET`: ten events at the 12 KiB draft bound cost 12292 bytes each, so four fit
/// the 55 KiB budget and a fifth would not: batches of 4, 4 and 2, each one MD value.
#[test]
fn t2_seal_closes_at_the_byte_budget() {
    assert_eq!(T2_BATCH_BUDGET, 55 * 1024);
    let store = Store::default();
    append_n(&store, Some(TA), 1, 10, MAX_ADMIN_AUDIT_DRAFT);
    let sealed = block_on(seal_all(&store, Some(TA)));
    assert_eq!(
        sealed
            .iter()
            .map(AdminAuditSealed::events)
            .collect::<Vec<_>>(),
        vec![4, 4, 2]
    );
    assert_eq!(verify(&store, Some(TA)).events, 10);
}

/// The head is gap-free, so a missing seq ends the batch: with rows 1, 2, 3 and 5 (seq 4 missing, a corrupt stream)
/// the seal covers 1..=3 and stops; the next seal finds no seq 4 and writes nothing. Seq 5 is never sealed past the gap.
#[test]
fn t2_seal_stops_at_the_first_missing_seq() {
    let store = Store::default();
    let s = audit(Some(TA));
    let mut t = store.txn(&s);
    for seq in [1, 2, 3, 5] {
        t.put_if_revision(
            &AdminAuditEventKey { partition: 0, seq },
            &AdminAuditEvent::new(ev(seq, 16)).unwrap(),
            None,
        )
        .unwrap();
    }
    block_on(t.commit(None)).unwrap();
    plant_head(&store, Some(TA), 6);
    assert_eq!(
        block_on(seal_all(&store, Some(TA))),
        vec![AdminAuditSealed {
            partition: 0,
            batch_seq: 1,
            first_seq: 1,
            last_seq: 3
        }]
    );
    let b = batches(&store, Some(TA));
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].events, vec![ev(1, 16), ev(2, 16), ev(3, 16)]);
}

/// Two sealers race on the same partition, on the empty chain (batch 1) and then on batch 2: both derive the same next
/// `batch_seq` from the store and queue it; exactly one commits, and the loser's commit fails (`MD_CONFLICT`) with
/// nothing of its own written (the stored batch is the winner's, byte for byte, and the store is unchanged by the
/// loser). The loser's retry re-derives the chain and continues it.
#[test]
fn t2_seal_two_sealers_race_each_batch_seq_exactly_one_commits() {
    let store = Store::default();
    append_n(&store, Some(TA), 1, 3, 24);
    let (late, early) = (
        T2SealStamp {
            sealed_unix_ns: NOW + 1,
            ..stamp()
        },
        stamp(),
    );
    for (round, want_seq) in [(0u64, 1u64), (1, 2)] {
        let (sa, sb) = (seal_scope(Some(TA)), seal_scope(Some(TA)));
        let mut a = store.txn(&sa);
        let mut b = store.txn(&sb);
        let qa = block_on(seal_admin_audit(&mut a, &sa, &early))
            .unwrap()
            .unwrap();
        let qb = block_on(seal_admin_audit(&mut b, &sb, &late))
            .unwrap()
            .unwrap();
        assert_eq!((qa.batch_seq, qb.batch_seq), (want_seq, want_seq));
        assert_eq!(qa, qb);
        block_on(a.commit(None)).unwrap();
        let after_winner = store.snapshot();
        assert_eq!(
            code(block_on(b.commit(None))),
            md::MD_CONFLICT,
            "round {round}"
        );
        assert_eq!(
            store.snapshot(),
            after_winner,
            "round {round}: the loser wrote"
        );
        let stored = batches(&store, Some(TA));
        assert_eq!(stored.len() as u64, want_seq);
        assert_eq!(
            stored.last().unwrap().sealed_unix_ns,
            NOW,
            "the winner's batch"
        );
        // more events for the next round
        append_n(&store, Some(TA), 4 + round * 2, 2, 24);
    }
    // the loser retries: the chain is re-derived from the store and continued at batch 3
    assert_eq!(
        block_on(seal_all(&store, Some(TA))),
        vec![AdminAuditSealed {
            partition: 0,
            batch_seq: 3,
            first_seq: 6,
            last_seq: 7
        }]
    );
    let v = verify(&store, Some(TA));
    assert_eq!((v.batches, v.events), (3, 7));
}

/// The kill test (#2319's shape): the process dies (its future dropped, every open transaction abandoned) after each
/// possible number of polls of a run that seals, appends and seals again, with the store pending once at every read
/// and around every commit. At every crash point the committed event rows are exactly seqs `1..head`, each once, and the
/// committed batches form a chain SEAM-18's reader accepts over them. A restarted sealer (nothing carried over from the
/// crashed one) then seals the rest, and the chain covers every event once, in order.
#[test]
fn t2_seal_crash_at_every_poll_point_loses_no_event_and_duplicates_no_batch() {
    const BIG: usize = MAX_ADMIN_AUDIT_DRAFT;
    let fixture = || {
        let store = Store::default();
        // ten events: three batches (4, 4, 2) at the byte budget, so the run commits between batches
        append_n(&store, Some(TA), 1, 10, BIG);
        store.set_yields(true);
        store
    };
    // seal, append five more, seal again
    async fn run(store: &Store) {
        seal_all(store, Some(TA)).await;
        for i in 11..=15 {
            append_async(store, Some(TA), AdminAuditDraft::new(ev(i, BIG)))
                .await
                .unwrap();
        }
        seal_all(store, Some(TA)).await;
    }
    // the polls a whole run takes
    let total = {
        let store = fixture();
        let mut f = core::pin::pin!(run(&store));
        let mut cx = Context::from_waker(Waker::noop());
        let mut n = 0usize;
        while f.as_mut().poll(&mut cx).is_pending() {
            n += 1;
        }
        assert_eq!(verify(&store, Some(TA)).events, 15);
        n
    };
    assert!(total >= 40, "the run yields ({total} polls)");
    let mut batch_counts = std::collections::BTreeSet::new();
    let mut heads = std::collections::BTreeSet::new();
    for polls in 0..=total + 1 {
        let store = fixture();
        {
            let mut f = core::pin::pin!(run(&store));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..polls {
                if f.as_mut().poll(&mut cx).is_ready() {
                    break;
                }
            }
            // the crash: the run and every transaction in it are dropped here
        }
        let what = format!("crash after {polls} polls");
        assert_gap_free(&store, Some(TA), &what);
        let v = verify(&store, Some(TA));
        assert!(v.completeness_checked);
        batch_counts.insert(v.batches);
        let head = store.head(&audit(Some(TA))).unwrap();
        heads.insert(head);
        // the restart: a new sealer, nothing in memory, seals the rest
        store.set_yields(false);
        block_on(seal_all(&store, Some(TA)));
        let v = verify(&store, Some(TA));
        assert_eq!(
            v.events,
            head - 1,
            "{what}: every committed event sealed once"
        );
        assert_eq!(v.next.audit_seq, head, "{what}");
        assert_eq!(
            block_on(seal_once(&store, Some(TA))).unwrap(),
            None,
            "{what}"
        );
    }
    // the crash points fell between every two commits of the run: 0..=5 batches, heads 11..=16
    assert_eq!(
        batch_counts,
        (0..=5).collect(),
        "batches at the crash points"
    );
    assert_eq!(heads, (11..=16).collect(), "heads at the crash points");
}

/// End to end with slice 1: 922 unsealed events put the head at SEAM-18 §3.9's mutation floor, and the next append is
/// refused with `TEL_AUDIT_RESERVE_FULL`, nothing written. One seal loop (4 batches: 256, 256, 256, 154) brings the lag
/// to 0, and the next append is admitted at seq 923 in the normal tier; the chain then covers 1..=923.
#[test]
fn t2_seal_relieves_the_reserve_full_refusal_end_to_end() {
    let store = Store::default();
    append_n(&store, Some(TA), 1, 922, 16);
    let before = store.snapshot();
    assert_eq!(
        code(append_and_commit(
            &store,
            &audit(Some(TA)),
            AdminAuditDraft::new(ev(923, 16))
        )),
        tel::TEL_AUDIT_RESERVE_FULL
    );
    assert_eq!(store.snapshot(), before);
    let sealed = block_on(seal_all(&store, Some(TA)));
    assert_eq!(
        sealed
            .iter()
            .map(AdminAuditSealed::events)
            .collect::<Vec<_>>(),
        vec![256, 256, 256, 154]
    );
    let p = append_and_commit(&store, &audit(Some(TA)), AdminAuditDraft::new(ev(923, 16))).unwrap();
    assert_eq!((p.seq, p.lag, p.tier), (923, 0, ReserveTier::Normal));
    assert_eq!(block_on(seal_all(&store, Some(TA))).len(), 1);
    let v = verify(&store, Some(TA));
    assert_eq!((v.batches, v.events), (5, 923));
}

/// DENY (SEAM-03 INV-MD-02): a scope that is not `AdminAuditSeal` (the append's, a namespace ObjectIo scope, the seal
/// purpose on a namespace scope) is refused with `MD_SCOPE_VIOLATION` before anything is read or queued.
#[test]
fn t2_seal_wrong_purpose_is_refused_before_any_read() {
    let store = Store::default();
    append_n(&store, Some(TA), 1, 3, 24);
    let ns = |p| {
        MetadataScope::for_grant_test(
            tid(TA),
            NamespaceId::from_bytes([2; 16]).unwrap(),
            p,
            None,
            deadline(),
        )
    };
    let reads = store.reads();
    for wrong in [
        audit(Some(TA)),
        ns(ScopePurpose::ObjectIo),
        ns(ScopePurpose::AdminAuditSeal),
    ] {
        let own = seal_scope(Some(TA));
        let mut t = store.txn(&own);
        assert_eq!(
            code(block_on(seal_admin_audit(&mut t, &wrong, &stamp()))),
            md::MD_SCOPE_VIOLATION,
            "{:?}",
            wrong.purpose()
        );
        assert!(t.writes.is_empty());
    }
    assert_eq!(store.reads(), reads);
    // and the seal purpose on a namespace scope reaches nothing through its own transaction either
    let wrong = ns(ScopePurpose::AdminAuditSeal);
    let mut t = store.txn(&wrong);
    assert_eq!(
        code(block_on(seal_admin_audit(
            &mut t,
            &seal_scope(Some(TA)),
            &stamp()
        ))),
        md::MD_SCOPE_VIOLATION
    );
    assert!(batches(&store, Some(TA)).is_empty());
}

/// DENY: a newest batch that is not this stream's (another tenant's batch stored under this tenant's row) is
/// corruption, `MD_VALUE_MALFORMED`, and nothing is queued or written: the chain is never continued from a foreign
/// batch.
#[test]
fn t2_seal_refuses_to_chain_onto_a_foreign_batch() {
    let store = Store::default();
    append_n(&store, Some(TA), 1, 3, 24);
    plant_batch(&store, Some(TA), 1, &t2_batch(Some(TB), 1, 1));
    let before = store.snapshot();
    let s = seal_scope(Some(TA));
    let mut t = store.txn(&s);
    assert_eq!(
        code(block_on(seal_admin_audit(&mut t, &s, &stamp()))),
        md::MD_VALUE_MALFORMED
    );
    assert!(t.writes.is_empty());
    assert_eq!(
        code(block_on(seal_once(&store, Some(TA)))),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(store.snapshot(), before);
}

/// A test signer: sets the certificate digest and key ID, a signature over `seal_input` and a one-certificate chain;
/// or refuses.
struct TestSigner {
    refuse: bool,
}

impl T2BatchSigner for TestSigner {
    fn sign(&self, b: &mut AuditBatch) -> Result<(), NvStxError> {
        if self.refuse {
            return Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build());
        }
        let by = b.sealed_by.as_mut().unwrap();
        by.sealer_cert_sha256 = vec![0xCE; 32];
        by.identity_key_id = vec![0x1D; 32];
        b.signature = sha(&nv_stx_telemetry::audit::batch::seal_input(b)).to_vec();
        b.sealer_cert_chain = vec![vec![0x30; 64]];
        Ok(())
    }
}

/// ALLOW: with a signer the batch is signed before it is encoded (the reader counts it signed, its digests unchanged);
/// DENY pair: a signer that refuses fails the seal, nothing written.
#[test]
fn t2_seal_signs_when_a_signer_is_given_and_a_refusal_writes_nothing() {
    let store = Store::default();
    append_n(&store, Some(TA), 1, 2, 24);
    let refuse = TestSigner { refuse: true };
    let s = seal_scope(Some(TA));
    let st = T2SealStamp {
        signer: Some(&refuse),
        ..stamp()
    };
    let before = store.snapshot();
    assert_eq!(
        code(block_on(seal_admin_audit_commit(store.txn(&s), &s, &st))),
        nv_stx_errors::err::ERR_INTERNAL
    );
    assert_eq!(store.snapshot(), before);
    let ok = TestSigner { refuse: false };
    let s = seal_scope(Some(TA));
    let st = T2SealStamp {
        signer: Some(&ok),
        ..stamp()
    };
    let sealed = block_on(seal_admin_audit_commit(store.txn(&s), &s, &st))
        .unwrap()
        .unwrap();
    assert_eq!(
        (sealed.batch_seq, sealed.first_seq, sealed.last_seq),
        (1, 1, 2)
    );
    let v = verify(&store, Some(TA));
    assert_eq!((v.batches, v.unsigned, v.signed_unchecked), (1, 0, 1));
    assert_eq!(batches(&store, Some(TA))[0].sealer_cert_chain.len(), 1);
}
