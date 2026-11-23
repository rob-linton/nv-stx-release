//! WP-D0-11 (e) slice 2c-2: the sealer's pure half. Batches chain from the genesis and from the newest batch; the
//! cursor and the chain must agree; the close rules hold; a signed batch verifies under its leaf and a tampered one
//! does not; and a seal lost before its commit is planned again from the same state, so the chain the reader verifies
//! (`verify_chain`, with the outbox as the source) has no gap and no duplicate across the crash. The metadata half
//! (lock, reads, insert-if-absent, cursor advance, commit) runs against real TiKV on the bed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage};
use nv_stx_identity::keystore::Pkcs8KeyStore;
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_metadata::authority::OutboxEventKey;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_telemetry::audit::batch::{
    AuditBatch, ChainStart, SourceEvent, decode_batch, encode_batch, seal_input, verify_chain,
};
use nv_stx_types::id::OutboxEventId;

use super::*;

const T: [u8; 16] = [2; 16];
const N: [u8; 16] = [3; 16];
const NODE: [u8; 16] = [1; 16];
const P: u16 = 5;

fn ev(order: u64, audit: bool, data: Vec<u8>) -> (OutboxEventKey, OutboxEvent) {
    let id = OutboxEventId::from_bytes([u8::try_from(order % 250).unwrap() + 1; 16]).unwrap();
    let class = if audit {
        EventClass::AuditRequired
    } else {
        EventClass::RoutingInvalidate
    };
    (
        OutboxEventKey {
            partition: P,
            commit_order: order,
            event: id,
        },
        OutboxEvent {
            bytes_through: None,
            id: id.as_bytes().to_vec(),
            r#type: event_type(class),
            time_ns: 1,
            partition: u32::from(P),
            commit_order: order,
            commit_id: Vec::new(),
            policy_generation: 1,
            trace_id: Vec::new(),
            data,
        },
    )
}

/// `events` (gap-free) as the broker's class-filtered read of them answers the sealer.
fn fp(events: &[(OutboxEventKey, OutboxEvent)]) -> OutboxClassPage {
    let after = events.first().map_or(0, |(k, _)| k.commit_order - 1);
    nv_stx_metadata::authority::outbox_class_page(
        events.to_vec(),
        after,
        MAX_OUTBOX_READ,
        EventClass::AuditRequired,
    )
}

fn data(order: u64) -> Vec<u8> {
    vec![u8::try_from(order).unwrap(); 40]
}

/// A storage `svc` leaf signer, generated at test time (`BedCa`), never a fixture (also the run tests', S6.28 C′).
pub(super) fn signer() -> SealSigner {
    let now = 1_793_980_000;
    let ca = BedCa::new("test-ca", now - 3600, now + 86_400).unwrap();
    let leaf = ca
        .issue_leaf("storage", LeafUsage::Both, now - 60, now + 86_400)
        .unwrap();
    let store = Pkcs8KeyStore::new("k", leaf.key_pkcs8_der).unwrap();
    let spki = leaf_spki_sha256(&leaf.cert_der).unwrap();
    SealSigner::new(Arc::new(store), "k", leaf.cert_der, spki).unwrap()
}

fn built(p: Plan, signer: Option<&SealSigner>) -> AuditBatch {
    build(p, T, N, P, NODE, 1_793_980_000_000_000_000, signer).unwrap()
}

fn source(events: &[(OutboxEventKey, OutboxEvent)]) -> Vec<(u64, Vec<u8>)> {
    events
        .iter()
        .filter(|(_, e)| e.r#type == event_type(EventClass::AuditRequired))
        .map(|(k, e)| (k.commit_order, e.data.clone()))
        .collect()
}

fn verify(
    batches: &[AuditBatch],
    src: &[(u64, Vec<u8>)],
) -> nv_stx_telemetry::audit::batch::Verified {
    let src: Vec<SourceEvent<'_>> = src
        .iter()
        .map(|(o, d)| SourceEvent {
            commit_order: *o,
            data: d,
        })
        .collect();
    verify_chain(batches, ChainStart::GENESIS, Some(&src), sha).unwrap()
}

#[test]
fn the_genesis_batch_takes_the_audit_events_and_consumes_the_range() {
    let events = [
        ev(1, true, data(1)),
        ev(2, false, data(2)),
        ev(3, true, data(3)),
    ];
    let p = plan(None, 0, &fp(&events)).unwrap().unwrap();
    assert_eq!(
        (p.batch_seq, p.first_audit_seq, p.first_order, p.last_order),
        (1, 1, 1, 3)
    );
    assert_eq!(p.prev_batch_digest, [0; 32]);
    assert_eq!(p.events, vec![data(1), data(3)]);
    // only non-audit events: nothing is sealed and the cursor does not move
    assert_eq!(plan(None, 0, &fp(&[ev(1, false, data(1))])).unwrap(), None);
}

#[test]
fn the_next_batch_chains_from_the_newest_and_the_cursor_must_agree() {
    let events = [ev(1, true, data(1)), ev(2, true, data(2))];
    let b1 = built(plan(None, 0, &fp(&events)).unwrap().unwrap(), None);
    let more = [ev(3, true, data(3))];
    let p2 = plan(Some(&b1), 2, &fp(&more)).unwrap().unwrap();
    assert_eq!(
        (
            p2.batch_seq,
            p2.first_audit_seq,
            p2.first_order,
            p2.last_order
        ),
        (2, 3, 3, 3)
    );
    assert_eq!(p2.prev_batch_digest.to_vec(), b1.batch_digest);
    // DENY: a cursor behind or ahead of the newest batch, or a moved cursor with no batch, refuses the seal
    for acked in [1, 3] {
        assert_eq!(
            plan(Some(&b1), acked, &fp(&more)).unwrap_err().code(),
            err::ERR_INTERNAL
        );
    }
    assert_eq!(
        plan(None, 2, &fp(&more)).unwrap_err().code(),
        err::ERR_INTERNAL
    );
}

#[test]
fn a_batch_closes_at_256_events_or_before_the_value_budget() {
    let many: Vec<_> = (1..=300).map(|o| ev(o, true, vec![7; 10])).collect();
    let p = plan(None, 0, &fp(&many)).unwrap().unwrap();
    assert_eq!((p.events.len(), p.last_order), (256, 256));
    // events of the largest AuditEvent (12 KiB, the batch codec's per-event bound)
    let big: Vec<_> = (1..=6).map(|o| ev(o, true, vec![7; 12 * 1024])).collect();
    let p = plan(None, 0, &fp(&big)).unwrap().unwrap();
    assert_eq!(p.events.len(), BATCH_BUDGET / (12 * 1024 + 4));
    assert!(p.events.len() < 6);
    assert_eq!(p.last_order, u64::try_from(p.events.len()).unwrap());
    // the largest batch, signed, still fits one MD value
    let b = built(p, Some(&signer()));
    let bytes = encode_batch(&b).unwrap();
    assert!(bytes.len() <= MAX_AUDIT_BATCH_BODY, "{}", bytes.len());
}

/// The `audit-seal` signature: a signed batch verifies under its leaf's key over `seal_input` and names that leaf;
/// DENY: the same batch with its sealing time changed after signing does not verify; an unsigned batch is counted as
/// unsigned, never as signed.
#[test]
fn a_signed_batch_verifies_under_its_leaf_and_a_tampered_one_does_not() {
    let s = signer();
    let events = [ev(1, true, data(1)), ev(2, true, data(2))];
    let b = built(plan(None, 0, &fp(&events)).unwrap().unwrap(), Some(&s));
    let b = decode_batch(&encode_batch(&b).unwrap()).unwrap();
    let leaf = &b.sealer_cert_chain[0];
    let by = b.sealed_by.as_ref().unwrap();
    assert_eq!(by.sealer_cert_sha256, sha(leaf).to_vec());
    assert_eq!(by.identity_key_id, leaf_spki_sha256(leaf).unwrap().to_vec());
    assert_eq!(by.role, ROLE_STORAGE);
    let spki = leaf_spki(leaf).unwrap();
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[spki.len() - 65..]);
    assert!(key.verify(&seal_input(&b), &b.signature).is_ok());
    let mut tampered = b.clone();
    tampered.sealed_unix_ns += 1;
    assert!(
        key.verify(&seal_input(&tampered), &tampered.signature)
            .is_err()
    );
    let v = verify(std::slice::from_ref(&b), &source(&events));
    assert_eq!((v.signed_unchecked, v.unsigned), (1, 0));
    let unsigned = built(plan(None, 0, &fp(&events)).unwrap().unwrap(), None);
    let v = verify(std::slice::from_ref(&unsigned), &source(&events));
    assert_eq!((v.signed_unchecked, v.unsigned), (0, 1));
}

/// The crash row (logical half): a seal lost before its commit leaves the cursor and the chain unchanged, so the next
/// seal plans the same batch again; after it commits, later events continue the chain, and the reader finds every
/// audit event of the outbox exactly once.
#[test]
fn a_seal_lost_before_its_commit_is_planned_again_and_the_chain_stays_whole() {
    let s = signer();
    let first = [
        ev(1, true, data(1)),
        ev(2, false, data(2)),
        ev(3, true, data(3)),
    ];
    let lost = plan(None, 0, &fp(&first)).unwrap().unwrap();
    let again = plan(None, 0, &fp(&first)).unwrap().unwrap();
    assert_eq!(lost, again);
    let b1 = built(again, Some(&s));
    let later = [ev(4, true, data(4)), ev(5, true, data(5))];
    let b2 = built(plan(Some(&b1), 3, &fp(&later)).unwrap().unwrap(), Some(&s));
    let all: Vec<_> = first.iter().chain(later.iter()).cloned().collect();
    let v = verify(&[b1, b2], &source(&all));
    assert_eq!((v.batches, v.events, v.next.next_order), (2, 4, 6));
    assert!(v.completeness_checked);
}

#[test]
fn the_seal_failpoints_arm_only_on_their_exact_items() {
    assert_eq!(
        SealFailpoint::parse("io.w6.before_commit=x, audit.t1.before_commit=abort"),
        Some(SealFailpoint::BeforeCommit)
    );
    assert_eq!(
        SealFailpoint::parse("audit.t1.after_commit=abort"),
        Some(SealFailpoint::AfterCommit)
    );
    assert_eq!(SealFailpoint::parse("audit.t1.before_commit=yes"), None);
    assert_eq!(SealFailpoint::parse("io.w6.before_commit=fp-"), None);
}

/// WP-D0-13 task 6: a full page of other classes (a burst of `gc.handoff` events) is read past, never sealed and
/// never a stall; the batch over the next page still starts at `acked + 1`, so its range spans the skipped events and
/// the chain verifies with no position unscanned.
#[test]
fn a_full_page_without_an_audit_event_is_read_past_and_the_range_still_starts_after_the_cursor() {
    let n = u64::from(MAX_OUTBOX_READ);
    let skipped: Vec<_> = (1..=n).map(|o| ev(o, false, data(o % 200))).collect();
    assert_eq!(skip_past(&fp(&skipped)), Some(n));
    // a full page holding one audit event, a short page, and an empty one are planned, never skipped
    let mut with_audit = skipped.clone();
    with_audit[7] = ev(8, true, data(8));
    assert_eq!(skip_past(&fp(&with_audit)), None);
    assert_eq!(skip_past(&fp(&skipped[..10])), None);
    assert_eq!(skip_past(&fp(&[])), None);
    // the next page: the audit event that made the partition dirty
    let next = [ev(n + 1, false, data(1)), ev(n + 2, true, data(2))];
    let p = plan(None, 0, &fp(&next)).unwrap().unwrap();
    assert_eq!((p.first_order, p.last_order), (1, n + 2));
    assert_eq!(p.events, vec![data(2)]);
    let b = built(p, None);
    let all: Vec<_> = skipped.iter().chain(next.iter()).cloned().collect();
    let v = verify(&[b], &source(&all));
    assert_eq!(v.events, 1);
}

/// WP-D0-13 task 6 PR-2 (the #1026 review MED): a long run of pages without an audit event is read past at most
/// MAX_SKIP_PAGES pages per seal transaction, then the seal pauses where it got to; the next pass reads on from that
/// hint, but only while the cursor has not moved (once a batch moved it, it reads from the cursor again).
#[test]
fn a_long_run_without_audit_events_pauses_at_the_skip_cap_and_reads_on_from_its_hint() {
    let n = u64::from(MAX_OUTBOX_READ);
    let page = |from: u64| -> Vec<_> {
        (from..from + n)
            .map(|o| ev(o, false, data(o % 200)))
            .collect()
    };
    // a pass over 40 full pages of handoffs: reads past 15, pauses at the 16th
    let mut after = scan_from(0, None);
    let mut skipped = 0;
    let paused = loop {
        match scan_step(skipped, &fp(&page(after + 1))) {
            Scan::Next(o) => {
                after = o;
                skipped += 1;
            }
            Scan::Pause(o) => break o,
            Scan::Plan => panic!("no audit event was read"),
        }
    };
    assert_eq!(skipped, MAX_SKIP_PAGES - 1);
    assert_eq!(paused, n * MAX_SKIP_PAGES as u64);
    // the next pass reads on from the hint, while the cursor is still 0
    assert_eq!(scan_from(0, Some((0, paused))), paused);
    // a batch moved the cursor: the hint no longer holds
    assert_eq!(scan_from(7, Some((0, paused))), 7);
    assert_eq!(scan_from(7, Some((7, 7))), 7);
    // a page with an audit event, or a short page, is planned at once
    let mut with_audit = page(1);
    with_audit[3] = ev(4, true, data(4));
    assert_eq!(scan_step(MAX_SKIP_PAGES, &fp(&with_audit)), Scan::Plan);
    assert_eq!(scan_step(0, &fp(&page(1)[..9])), Scan::Plan);
}

/// OD-TEL-24 (borrowed): an infrastructure T2 batch sealed by CP-019's pure half with this sealer's `svc` leaf signer
/// (the closure `seal_infra` hands it) round-trips its MD row, verifies under the leaf it carries in
/// `sealer_cert_chain` (ECDSA P-256 over `seal_input`) and passes the reader rule with the AuditEvent rows as its T2
/// source. DENY: a changed sealing time fails the signature; a changed event fails the reader (`EventsDigest`). The
/// test leaf is generated at test time (`BedCa`), never a fixture.
#[test]
fn an_infra_batch_signed_by_the_svc_leaf_verifies_and_a_tampered_one_does_not() {
    use nv_stx_cp_019_tikv_metadata::authority::infra_seal::{
        InfraSealOutcome, InfraSealer, infra_seal_apply, newest_batch,
    };
    use nv_stx_metadata::records::admin_audit::AdminAuditEvent;
    use nv_stx_metadata::records::infra_audit::{encode_infra_audit_event, infra_audit_event_key};
    use nv_stx_telemetry::audit::batch::VerifyFailure;
    let rows: Vec<(Vec<u8>, Vec<u8>)> = (1..=3)
        .map(|s| {
            let k = infra_audit_event_key(0, s).unwrap();
            let v =
                encode_infra_audit_event(&k, &AdminAuditEvent::new(data(s)).unwrap(), 1).unwrap();
            (k, v)
        })
        .collect();
    let s = signer();
    let sign = |b: &mut AuditBatch| s.sign(b);
    let sealer = InfraSealer {
        node: NODE,
        sealed_unix_ns: 1_793_980_000_000_000_000,
        sign: Some(&sign),
    };
    let (out, writes) = infra_seal_apply(0, None, &rows, None, &sealer).unwrap();
    assert_eq!(
        out,
        InfraSealOutcome::Sealed {
            batch_seq: 1,
            first_seq: 1,
            last_seq: 3
        }
    );
    let b = newest_batch(0, &writes[0].0, &writes[0].1).unwrap();
    let leaf = &b.sealer_cert_chain[0];
    let by = b.sealed_by.as_ref().unwrap();
    assert_eq!(by.sealer_cert_sha256, sha(leaf).to_vec());
    assert_eq!(by.identity_key_id, leaf_spki_sha256(leaf).unwrap().to_vec());
    assert_eq!((by.node_id.as_slice(), by.role), (&NODE[..], ROLE_STORAGE));
    let spki = leaf_spki(leaf).unwrap();
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[spki.len() - 65..]);
    assert!(key.verify(&seal_input(&b), &b.signature).is_ok());
    let src: Vec<(u64, Vec<u8>)> = (1..=3).map(|s| (s, data(s))).collect();
    let check = |batches: &[AuditBatch]| {
        let s: Vec<SourceEvent<'_>> = src
            .iter()
            .map(|(o, d)| SourceEvent {
                commit_order: *o,
                data: d,
            })
            .collect();
        verify_chain(batches, ChainStart::GENESIS, Some(&s), sha)
    };
    let v = check(std::slice::from_ref(&b)).unwrap();
    assert_eq!((v.events, v.signed_unchecked, v.unsigned), (3, 1, 0));
    // DENY: the sealing time changed after signing
    let mut late = b.clone();
    late.sealed_unix_ns += 1;
    assert!(key.verify(&seal_input(&late), &late.signature).is_err());
    // DENY: an event changed inside the batch
    let mut tampered = b.clone();
    tampered.events[1][0] ^= 0x01;
    assert_eq!(
        check(std::slice::from_ref(&tampered)).unwrap_err(),
        VerifyFailure::EventsDigest { batch_seq: 1 }
    );
}
