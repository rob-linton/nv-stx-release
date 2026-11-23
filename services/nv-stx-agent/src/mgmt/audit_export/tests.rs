//! R2 audit delivery, the host's side (S4.22 S4; CT-TEL-11 R2 half, unit; CT-TEL-58 unit half): the cursor rules over
//! a real host journal, the restart from the journalled cursor, the forward-only fold and R1 left whole.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};

use nv_stx_telemetry::audit::batch::{ChainStart, SourceEvent, decode_batch, verify_chain};
use nv_stx_telemetry::export::r2::{AckOutcome, AuditAckRequest, AuditBatchesRequest};

use super::*;
use crate::journal::store::{AUDIT_RECORD, Store};

const NODE: [u8; 16] = [0x06; 16];

/// A fresh journal directory under the test temp root.
fn jdir(tag: &str) -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("nvstx-r2-{tag}-{}-{n}", std::process::id()));
    // the store's audit directory is the sibling `<dir>.audit`, outside the directory: cleared too, or a later same-named
    // journal opens read-only beside its orphan audit- files (train evictions, 23 Nov 2026)
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&d));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn open_journal(dir: &std::path::Path) -> Arc<Mutex<dyn Journal>> {
    Arc::new(Mutex::new(Store::open_settled(dir, NODE).unwrap()))
}

/// J1 as the journal holds it: every `0x0100` frame above `after`, each seq once.
struct JournalAudit(Arc<Mutex<dyn Journal>>);

impl AuditSource for JournalAudit {
    fn records(&self, after: Option<u64>, limit: usize) -> Result<Vec<(u64, Vec<u8>)>, ()> {
        let j = self.0.lock().map_err(|_| ())?;
        Ok(j.frames()
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD && after.is_none_or(|a| f.seq > a))
            .take(limit)
            .map(|f| (f.seq, f.payload.clone()))
            .collect())
    }
}

struct Sinks(Vec<String>);

impl AuditSinks for Sinks {
    fn audit_sinks(&self) -> Vec<String> {
        self.0.clone()
    }
}

fn host(j: &Arc<Mutex<dyn Journal>>) -> AuditExportHost {
    AuditExportHost::open(
        Arc::clone(j),
        Arc::new(JournalAudit(Arc::clone(j))),
        Arc::new(Sinks(vec!["siem".to_owned()])),
        NODE,
        Arc::new(|| 1_762_400_000_000),
    )
    .unwrap()
}

/// Appends `n` audit records (and one other state record before each, so J1's seqs have gaps).
fn audit(j: &Arc<Mutex<dyn Journal>>, n: u8) {
    let mut g = j.lock().unwrap();
    for i in 0..n {
        g.append_batch(&[(0x0031, 1, vec![0xEE; 4])]).unwrap();
        g.append_batch(&[(AUDIT_RECORD, 1, vec![i.wrapping_add(1); 64])])
            .unwrap();
    }
}

fn get(h: &AuditExportHost, max: u32) -> AuditBatchesResponse {
    h.batches(&AuditBatchesRequest {
        sink: "siem".into(),
        cursor: None,
        max_count: max,
    })
    .unwrap()
}

fn ack_of(bytes: &[u8], outcome: AckOutcome, digest: Option<[u8; 32]>) -> AuditAckRequest {
    let b = decode_batch(bytes).unwrap();
    AuditAckRequest {
        sink: "siem".into(),
        batch_seq: b.batch_seq,
        batch_digest: digest.map_or(b.batch_digest.clone(), |d| d.to_vec()),
        outcome: outcome as i32,
        receipt: b"receipt-1".to_vec(),
        retained_until: "2027-11-15T00:00:00Z".into(),
    }
}

fn cursor_frames(j: &Arc<Mutex<dyn Journal>>) -> usize {
    j.lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == RECORD_TYPE)
        .count()
}

fn audit_frames(j: &Arc<Mutex<dyn Journal>>) -> Vec<(u64, Vec<u8>)> {
    JournalAudit(Arc::clone(j))
        .records(None, usize::MAX)
        .unwrap()
}

/// ALLOW: a fresh sink starts at the chain anchor (the genesis batch: CT-TEL-58, J1 carries no chain), and `Durable`
/// for the exact digest moves the cursor, journalled as one `0x80B1` record; the view reports it; R1 is untouched.
#[test]
fn a_durable_ack_for_the_exact_digest_advances_and_is_journalled() {
    let d = jdir("allow");
    let j = open_journal(&d);
    audit(&j, 3);
    let r1 = audit_frames(&j);
    let h = host(&j);
    let r = get(&h, 4);
    assert_eq!(r.cursor.as_ref().unwrap().batch_seq, 0);
    assert_eq!(r.batches.len(), 1);
    let b = decode_batch(&r.batches[0]).unwrap();
    assert_eq!(
        (b.batch_seq, b.first_audit_seq, b.last_audit_seq),
        (1, 1, 3)
    );
    assert_eq!(b.prev_batch_digest, vec![0; 32], "the genesis batch");
    assert!(b.signature.is_empty(), "J1 is unsigned until anchored");
    // the events are the journal's exact bytes
    assert_eq!(b.events, r1.iter().map(|x| x.1.clone()).collect::<Vec<_>>());
    // a re-send is the same bytes
    assert_eq!(get(&h, 4).batches, r.batches);

    let a = h
        .ack(&ack_of(&r.batches[0], AckOutcome::Durable, None))
        .unwrap();
    assert!(a.advanced, "{a:?}");
    assert_eq!(a.cursor.as_ref().unwrap().batch_seq, 1);
    assert_eq!(cursor_frames(&j), 1);
    let v = h.cursor_views();
    assert_eq!(v["siem"].batch_seq, "1");
    assert_eq!(
        v["siem"].batch_digest.as_deref(),
        Some(
            b.batch_digest
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
                .as_str()
        )
    );
    assert!(v["siem"].last_success.is_some());
    // SEAM-18 INV-TEL-05: R1 is never trimmed by delivery
    assert_eq!(audit_frames(&j), r1);
    // nothing more to send
    assert!(get(&h, 4).batches.is_empty());
}

/// Each refusal: the ack is answered, the cursor stays, nothing is journalled.
fn refused(tag: &str, make: impl Fn(&[u8]) -> AuditAckRequest, hold: &str) {
    let d = jdir(tag);
    let j = open_journal(&d);
    audit(&j, 2);
    let h = host(&j);
    let r = get(&h, 1);
    let a = h.ack(&make(&r.batches[0])).unwrap();
    assert!(!a.advanced, "{tag}");
    assert_eq!(a.hold, hold, "{tag}");
    assert_eq!(a.cursor.unwrap().batch_seq, 0, "{tag}");
    assert_eq!(cursor_frames(&j), 0, "{tag}: nothing journalled");
    assert_eq!(h.cursor_views()["siem"].batch_seq, "0", "{tag}");
    // the same batch is served again, byte for byte
    assert_eq!(get(&h, 1).batches, r.batches, "{tag}");
}

/// DENY: `Received` never advances.
#[test]
fn received_never_advances() {
    refused(
        "received",
        |b| ack_of(b, AckOutcome::Received, None),
        "not_durable",
    );
}

/// DENY: `Rejected` never advances.
#[test]
fn rejected_never_advances() {
    refused(
        "rejected",
        |b| ack_of(b, AckOutcome::Rejected, None),
        "rejected",
    );
}

/// DENY: `Durable` for another digest than the batch the host sent never advances.
#[test]
fn a_wrong_digest_never_advances() {
    refused(
        "digest",
        |b| ack_of(b, AckOutcome::Durable, Some([0x5A; 32])),
        "wrong_digest",
    );
}

/// DENY: a replayed or older `batch_seq` never moves the cursor, and a seq the host never sent never does either.
#[test]
fn a_replayed_or_unsent_seq_never_advances() {
    let d = jdir("replay");
    let j = open_journal(&d);
    audit(&j, 2);
    let h = host(&j);
    let first = get(&h, 1).batches[0].clone();
    assert!(
        h.ack(&ack_of(&first, AckOutcome::Durable, None))
            .unwrap()
            .advanced
    );
    // the same ack again: a replay
    let again = h.ack(&ack_of(&first, AckOutcome::Durable, None)).unwrap();
    assert_eq!((again.advanced, again.hold.as_str()), (false, "replayed"));
    // a batch_seq the host has not sent
    let mut unsent = ack_of(&first, AckOutcome::Durable, None);
    unsent.batch_seq = 2;
    let u = h.ack(&unsent).unwrap();
    assert_eq!((u.advanced, u.hold.as_str()), (false, "not_next"));
    assert_eq!(cursor_frames(&j), 1, "only the first durable ack");
}

/// DENY: a sink that is not an R2 sink of the stored configuration is refused for both methods.
#[test]
fn an_unconfigured_sink_is_refused() {
    let d = jdir("sink");
    let j = open_journal(&d);
    audit(&j, 1);
    let h = host(&j);
    let req = AuditBatchesRequest {
        sink: "otel".into(),
        cursor: None,
        max_count: 1,
    };
    assert_eq!(h.batches(&req).unwrap_err(), STATUS_NOT_CONFIGURED);
    let b = get(&h, 1).batches[0].clone();
    let mut a = ack_of(&b, AckOutcome::Durable, None);
    a.sink = "otel".into();
    assert_eq!(h.ack(&a).unwrap_err(), STATUS_NOT_CONFIGURED);
    assert_eq!(cursor_frames(&j), 0);
}

/// A restart resumes from the journalled cursor: the journal reopened from disk folds the `0x80B1` record (a known
/// critical type: the journal opens writable), and the next batch continues the chain, which verifies whole against
/// J1 as the completeness source.
#[test]
fn a_restart_resumes_from_the_journalled_cursor() {
    let d = jdir("restart");
    let first = {
        let j = open_journal(&d);
        audit(&j, 2);
        let h = host(&j);
        let b = get(&h, 1).batches[0].clone();
        assert!(
            h.ack(&ack_of(&b, AckOutcome::Durable, None))
                .unwrap()
                .advanced
        );
        // a sent, unacknowledged batch is not durable: it is not resumed from
        audit(&j, 1);
        assert_eq!(get(&h, 2).batches.len(), 1);
        b
    };
    let j = open_journal(&d);
    assert!(!j.lock().unwrap().read_only(), "0x80B1 is a known type");
    audit(&j, 1);
    let h = host(&j);
    assert_eq!(h.cursor_views()["siem"].batch_seq, "1");
    let r = get(&h, 4);
    assert_eq!(r.cursor.as_ref().unwrap().batch_seq, 1);
    let second = decode_batch(&r.batches[0]).unwrap();
    assert_eq!((second.batch_seq, second.first_audit_seq), (2, 3));
    let b1 = decode_batch(&first).unwrap();
    assert_eq!(second.prev_batch_digest, b1.batch_digest);
    let all = audit_frames(&j);
    let src: Vec<SourceEvent<'_>> = all
        .iter()
        .map(|(s, e)| SourceEvent {
            commit_order: *s,
            data: e,
        })
        .collect();
    let v = verify_chain(
        &[b1, second.clone()],
        ChainStart::GENESIS,
        Some(&src),
        sha256,
    )
    .unwrap();
    assert_eq!((v.batches, v.events), (2, 4));
    assert!(
        h.ack(&ack_of(&r.batches[0], AckOutcome::Durable, None))
            .unwrap()
            .advanced
    );
    assert_eq!(h.cursor_views()["siem"].batch_seq, "2");
}

fn cursor_frame(seq: u64, batch_seq: u64, sink: &str) -> Frame {
    Frame {
        flags: 0,
        seq,
        record_type: RECORD_TYPE,
        payload_version: PAYLOAD_VERSION,
        payload: rec::encode(&AuditExportCursorRecord {
            sink: sink.into(),
            stream_kind: J1,
            batch_seq,
            batch_digest: [u8::try_from(batch_seq).unwrap(); 32],
            last_audit_seq: batch_seq,
            last_position: batch_seq * 2,
            acked_unix_ms: 1,
        })
        .unwrap(),
    }
}

/// The fold is the last frame per decoded (sink, stream) and forward only: a later frame at or below the folded
/// `batch_seq` is ignored, never folded backwards; the compaction owner keys by the decoded fields and keeps the
/// fold unchanged.
#[test]
fn the_cursor_folds_forward_only_per_sink_and_stream() {
    let frames = [
        cursor_frame(10, 3, "siem"),
        cursor_frame(11, 1, "worm"),
        cursor_frame(12, 2, "siem"),
        cursor_frame(13, 3, "siem"),
    ];
    let f = fold_cursors(frames.iter()).unwrap();
    assert_eq!(f[&("siem".to_owned(), J1)].batch_seq, 3);
    assert_eq!(f[&("worm".to_owned(), J1)].batch_seq, 1);
    // the owner: one key per (sink, stream), from the decoded fields, whatever the frame's position
    let o = AuditExportCursorFold;
    assert_eq!(o.key(&frames[0]).unwrap(), o.key(&frames[3]).unwrap());
    assert_ne!(o.key(&frames[0]).unwrap(), o.key(&frames[1]).unwrap());
    assert!(
        !o.may_drop(&frames[0], &frames[2]).unwrap(),
        "never below a lower kept frame"
    );
    assert!(o.may_drop(&frames[2], &frames[0]).unwrap());
    let all: Vec<&Frame> = frames.iter().collect();
    o.check(&all, &[&frames[0], &frames[1]]).unwrap();
    assert!(o.check(&all, &[&frames[2], &frames[1]]).is_err());
    // damage is never folded as "no cursor"
    let mut bad = cursor_frame(14, 4, "siem");
    bad.payload.push(0);
    assert!(fold_cursors([bad].iter()).is_err());
}
