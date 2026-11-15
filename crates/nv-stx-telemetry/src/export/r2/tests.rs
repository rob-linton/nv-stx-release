//! The R2 cursor rule (CT-TEL-11 R2 half, unit), the J1 batcher and the chain anchor (CT-TEL-58 unit half).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::audit::batch::{decode_batch, verify_chain};

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    d.as_ref().try_into().unwrap()
}

const NODE: [u8; 16] = [7; 16];

fn sent(seq: u64, d: u8) -> Sent {
    Sent {
        batch_seq: seq,
        batch_digest: [d; 32],
    }
}

fn ack(seq: u64, d: u8, outcome: AckOutcome) -> AuditAckRequest {
    AuditAckRequest {
        sink: "siem".into(),
        batch_seq: seq,
        batch_digest: vec![d; 32],
        outcome: outcome as i32,
        receipt: b"r-1".to_vec(),
        retained_until: String::new(),
    }
}

fn at(seq: u64, d: u8) -> R2Cursor {
    R2Cursor {
        batch_seq: seq,
        batch_digest: [d; 32],
    }
}

/// ALLOW: `Durable` for the exact digest of the batch sent, the cursor's next, moves the cursor to it.
#[test]
fn durable_for_the_exact_digest_advances() {
    assert_eq!(
        advance(
            R2Cursor::NONE,
            Some(sent(1, 9)),
            &ack(1, 9, AckOutcome::Durable)
        ),
        Ok(at(1, 9))
    );
    assert_eq!(
        advance(at(4, 1), Some(sent(5, 2)), &ack(5, 2, AckOutcome::Durable)),
        Ok(at(5, 2))
    );
}

/// DENY: `Received` never advances.
#[test]
fn received_never_advances() {
    assert_eq!(
        advance(at(4, 1), Some(sent(5, 2)), &ack(5, 2, AckOutcome::Received)),
        Err(Hold::NotDurable)
    );
}

/// DENY: `Rejected` never advances.
#[test]
fn rejected_never_advances() {
    assert_eq!(
        advance(at(4, 1), Some(sent(5, 2)), &ack(5, 2, AckOutcome::Rejected)),
        Err(Hold::Rejected)
    );
}

/// DENY: `Durable` for another digest than the batch sent never advances.
#[test]
fn a_wrong_digest_never_advances() {
    assert_eq!(
        advance(at(4, 1), Some(sent(5, 2)), &ack(5, 3, AckOutcome::Durable)),
        Err(Hold::WrongDigest)
    );
}

/// DENY: a replayed or older `batch_seq` never moves the cursor (back or anywhere).
#[test]
fn a_replayed_or_older_seq_never_advances() {
    assert_eq!(
        advance(at(4, 1), Some(sent(4, 1)), &ack(4, 1, AckOutcome::Durable)),
        Err(Hold::Replayed)
    );
    assert_eq!(
        advance(at(4, 1), Some(sent(2, 1)), &ack(2, 1, AckOutcome::Durable)),
        Err(Hold::Replayed)
    );
}

/// DENY: a gap (not the cursor's next) or a batch the host never sent never advances.
#[test]
fn a_gap_or_an_unsent_batch_never_advances() {
    assert_eq!(
        advance(at(4, 1), Some(sent(6, 2)), &ack(6, 2, AckOutcome::Durable)),
        Err(Hold::NotNext)
    );
    assert_eq!(
        advance(at(4, 1), None, &ack(5, 2, AckOutcome::Durable)),
        Err(Hold::NotNext)
    );
    assert_eq!(
        advance(at(4, 1), Some(sent(5, 2)), &ack(6, 2, AckOutcome::Durable)),
        Err(Hold::NotNext)
    );
}

/// The ack decoder refuses an out-of-bound receipt, a bad digest and an unspecified outcome.
#[test]
fn the_ack_body_is_bounded() {
    let ok = ack(1, 9, AckOutcome::Durable);
    assert!(decode_ack_request(&ok.encode_to_vec()).is_ok());
    let mut big = ok.clone();
    big.receipt = vec![0; MAX_RECEIPT_BYTES + 1];
    assert_eq!(
        decode_ack_request(&big.encode_to_vec()),
        Err(R2BodyError::Invalid("receipt"))
    );
    let mut short = ok.clone();
    short.batch_digest = vec![1; 31];
    assert_eq!(
        decode_ack_request(&short.encode_to_vec()),
        Err(R2BodyError::Invalid("batch_digest"))
    );
    let mut none = ok;
    none.outcome = 0;
    assert_eq!(
        decode_ack_request(&none.encode_to_vec()),
        Err(R2BodyError::Invalid("outcome"))
    );
    let req = AuditBatchesRequest {
        sink: "siem".into(),
        cursor: None,
        max_count: 0,
    };
    assert_eq!(
        decode_batches_request(&req.encode_to_vec()),
        Err(R2BodyError::Invalid("max_count"))
    );
}

fn event(n: u8, len: usize) -> Vec<u8> {
    vec![n; len]
}

/// The J1 batcher: the first batch is the genesis (CT-TEL-58: a new sink starts at the chain anchor), every batch is
/// the exact event bytes, the chain verifies with the journal records as the completeness source, and sealing again
/// from the position after a batch continues the same chain.
#[test]
fn j1_batches_chain_from_the_anchor_and_verify() {
    // journal seqs 3, 5, 9, 10: other record types sit between them
    let records: Vec<(u64, Vec<u8>)> = vec![
        (3, event(1, 100)),
        (5, event(2, 200)),
        (9, event(3, 300)),
        (10, event(4, 400)),
    ];
    let start = delivery_start(None);
    assert_eq!(start, ChainStart::GENESIS);
    let all = seal_j1(start, &records, NODE, 1_000, 8, sha).unwrap();
    assert_eq!(all.len(), 1, "four small events close no batch early");
    let (b, bytes) = &all[0];
    assert_eq!(
        (b.batch_seq, b.first_audit_seq, b.last_audit_seq),
        (1, 1, 4)
    );
    assert_eq!(b.prev_batch_digest, vec![0; 32]);
    assert!(b.signature.is_empty() && b.sealer_cert_chain.is_empty());
    assert_eq!(
        &decode_batch(bytes).unwrap(),
        b,
        "the stored bytes decode to the batch"
    );
    assert_eq!(
        b.events,
        records.iter().map(|r| r.1.clone()).collect::<Vec<_>>()
    );

    // one batch per two events: seal the first two, then continue after the first batch
    let first = seal_j1(start, &records[..2], NODE, 1_000, 8, sha).unwrap();
    let next = after(&first[0].0).unwrap();
    assert_eq!((next.batch_seq, next.audit_seq, next.next_order), (2, 3, 6));
    let second = seal_j1(next, &records[2..], NODE, 2_000, 8, sha).unwrap();
    let chain = [first[0].0.clone(), second[0].0.clone()];
    let src: Vec<SourceEvent<'_>> = records
        .iter()
        .map(|(s, e)| batch::SourceEvent {
            commit_order: *s,
            data: e,
        })
        .collect();
    let v = verify_chain(&chain, ChainStart::GENESIS, Some(&src), sha).unwrap();
    assert_eq!((v.batches, v.events, v.unsigned), (2, 4, 2));
    // a J1 range never belongs to another stream kind
    let mut t1 = first[0].0.clone();
    t1.stream.as_mut().unwrap().stream_kind = StreamKind::T1 as i32;
    assert!(crate::audit::batch::encode_batch(&t1).is_err());
}

use crate::audit::batch::SourceEvent;

/// The close rule: a batch closes at the event that reaches the J1 close size, so each sealed batch fits one body.
#[test]
fn j1_batches_close_at_the_byte_bound() {
    let records: Vec<(u64, Vec<u8>)> = (1..=40u64).map(|s| (s, event(1, 12 * 1024))).collect();
    let out = seal_j1(ChainStart::GENESIS, &records, NODE, 1, 64, sha).unwrap();
    assert!(out.len() >= 4);
    for (b, bytes) in &out {
        let before_last: usize = b.events.iter().rev().skip(1).map(Vec::len).sum();
        assert!(before_last < J1_CLOSE_EVENT_BYTES);
        assert!(bytes.len() < 256 * 1024 - 1024, "{}", bytes.len());
    }
    let n: usize = out.iter().map(|(b, _)| b.events.len()).sum();
    assert_eq!(n, 40);
    // max_batches bounds the work
    assert_eq!(
        seal_j1(ChainStart::GENESIS, &records, NODE, 1, 2, sha)
            .unwrap()
            .len(),
        2
    );
}

/// DENY: an event the batch contract refuses (empty) seals nothing.
#[test]
fn j1_refuses_an_empty_event() {
    assert!(seal_j1(ChainStart::GENESIS, &[(1, Vec::new())], NODE, 1, 1, sha).is_err());
}
