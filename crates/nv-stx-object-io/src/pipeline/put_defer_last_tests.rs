//! q79 slice 2 (design note S6.19-q79-design-multirecord, SEAM-05 ruling (a) of lane nv-stx on #2169): a body of
//! 2..=16 records holds its LAST record until every earlier record is durable. PRESERVE: the earlier records are written
//! (one parallel wait set over the stripe's jobs still in flight), the last is handed over with the earlier receipts in
//! object order, and once it is written its receipt completes the body. DENY: a body of one record (its single-sync path
//! is unchanged) or of a stream lane is never held here; a failed earlier write fails the PUT and nothing is handed over,
//! so no carrier is ever written.
use super::*;

/// The `TLV_OBJECT_META` type the carrier record carries.
const META: u16 = nv_stx_format::object_meta::TLV_OBJECT_META;

fn held_session<'s>(
    ctx: &'s RequestContext,
    st: &'s MemStore,
    len: usize,
    budget: &'static GatherBudget,
) -> PutSession<'s, MemStore> {
    PutSession::begin_with(
        ctx,
        st,
        scope(2),
        &put_req(len as u64),
        &LIMITS,
        lease(),
        budget,
    )
    .unwrap()
}

/// PRESERVE: three records on one store. The window that cuts the last writes the two earlier ones (one batch), the
/// last is held, and `finish_deferred` gives both earlier receipts and the last record's bytes. Written with
/// its mark, the last record's receipt completes the body, whose bytes on the store equal the body.
#[test]
fn the_last_record_is_held_until_the_earlier_ones_are_durable() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let ctx = context();
    let st = MemStore::default();
    let b = body(2 * 4096 + 7);
    let mut s = held_session(&ctx, &st, b.len(), &BUDGET);
    assert!(s.defer_last_record());
    let mut ids = Counter(0);
    for w in b.chunks(5000) {
        block_on(s.write(w, &mut ids)).unwrap();
    }
    assert_eq!(st.0.lock().unwrap().payloads.concat(), b[..2 * 4096]);
    let (mut ready, held) = s.finish_deferred().unwrap();
    let held = held.expect("the last record is held");
    assert_eq!(ready.receipts().len(), 2);
    assert_eq!(
        ready
            .receipts()
            .iter()
            .map(|r| r.record_id.as_bytes()[0])
            .collect::<Vec<_>>(),
        vec![1, 2],
        "earlier receipts in object order"
    );
    assert_eq!(ready.logical_length(), b.len() as u64);
    let id = RecordId::from_bytes([0x77; 16]).unwrap();
    let r = block_on(held.write(id, Some(b"v5".to_vec()))).unwrap();
    assert_eq!(r.logical_length, 7);
    ready.push_deferred_receipt(r).unwrap();
    assert_eq!(ready.receipts().len(), 3);
    let w = st.0.lock().unwrap();
    assert_eq!(w.payloads.concat(), b);
    assert!(
        w.tlvs[2].iter().any(|t| t.typ == META),
        "the last record carries the mark"
    );
    assert!(
        w.tlvs[..2].iter().flatten().all(|t| t.typ != META),
        "earlier records carry none"
    );
}

/// PRESERVE (ruling (a) condition 1): a striped body of ten records under variant (ii). Batches stay in flight while
/// the body streams; the window that cuts the last record waits for all of them at once. When `finish_deferred` answers,
/// every earlier record (1..=9) has its receipt in order and no job is in flight, and the last (10) never reached a
/// drive.
#[test]
fn a_striped_body_waits_for_every_earlier_job_at_once() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for mode in [StripeMode::Batch, StripeMode::Record] {
        let ctx = context();
        let st = MemStore::default();
        let mut drives = FakeDrives::new(9);
        drives.slow = Some(POOL_A);
        let b = body(9 * 4096 + 7);
        let mut s = held_session(&ctx, &st, b.len(), &BUDGET);
        assert!(
            s.set_stripe(&ctx, plan(&drives, 0, mode)).unwrap(),
            "{mode:?}"
        );
        assert!(
            s.defer_last_record(),
            "{mode:?}: a striped body is held too"
        );
        let mut ids = Counter(0);
        for w in b.chunks(5000) {
            block_on(s.write(w, &mut ids)).unwrap();
        }
        let (ready, held) = s.finish_deferred().unwrap();
        assert_eq!(held.expect("held").payload, b[9 * 4096..], "{mode:?}");
        assert_eq!(
            ready
                .receipts()
                .iter()
                .map(|r| r.record_id.as_bytes()[0])
                .collect::<Vec<_>>(),
            (1..=9).collect::<Vec<u8>>(),
            "{mode:?}"
        );
        let l = drives.log();
        assert_eq!((l.records, l.live), (9, 0), "{mode:?}");
        assert!(l.payloads.iter().all(|(id, _)| *id != 10), "{mode:?}");
        if matches!(mode, StripeMode::Batch) {
            assert!(l.most >= 2, "batches were in flight together: {}", l.most);
        }
    }
}

/// DENY (ruling (a) condition 4): an earlier batch the store refuses fails the PUT. Nothing is handed over, so the
/// carrier is never written, and every later write is refused.
#[test]
fn a_failed_earlier_record_fails_the_put_and_hands_nothing_over() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let ctx = context();
    let st = MemStore::default();
    st.0.lock().unwrap().fail_record = Some(1);
    let b = body(5 * 4096 + 7);
    let mut s = held_session(&ctx, &st, b.len(), &BUDGET);
    assert!(s.defer_last_record());
    let mut ids = Counter(0);
    let mut first = None;
    for w in b.chunks(5000) {
        if let Err(e) = block_on(s.write(w, &mut ids)) {
            first = Some(e);
            break;
        }
    }
    assert_eq!(
        first.map(|e| e.code()),
        Some(err::ERR_DEPENDENCY_UNAVAILABLE)
    );
    assert_eq!(
        block_on(s.write(b"", &mut ids)).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(s.finish_deferred().unwrap_err().code(), err::ERR_INTERNAL);
    assert!(st.0.lock().unwrap().payloads.is_empty());
}

/// DENY (ruling (a) condition 2): a body of one record, a stream-lane body (17 records) and a session that already cut
/// a record are never held as a multi-record body; the one-record body keeps its own hold.
#[test]
fn one_record_stream_lane_and_started_bodies_are_not_held_as_multi_record() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let ctx = context();
    let st = MemStore::default();
    let mut one = held_session(&ctx, &st, 4096, &BUDGET);
    assert!(!one.defer_last_record(), "one record");
    assert!(
        one.defer_single_record(),
        "its single-record hold is unchanged"
    );
    assert!(!one.defer_last_record(), "never both");
    let mut stream = held_session(&ctx, &st, 16 * 4096 + 1, &BUDGET);
    assert!(stream.stream().is_some());
    assert!(!stream.defer_last_record(), "stream lane");
    let mut sixteen = held_session(&ctx, &st, 16 * 4096, &BUDGET);
    assert!(
        sixteen.defer_last_record(),
        "16 records: 15 earlier + the carrier"
    );
    let mut started = held_session(&ctx, &st, 3 * 4096, &BUDGET);
    let mut ids = Counter(0);
    block_on(started.write(&body(4096), &mut ids)).unwrap();
    assert!(!started.defer_last_record(), "a record is already cut");
}

/// DENY: the last record's receipt is refused unless the earlier receipts and it add up to the body.
#[test]
fn the_last_receipt_must_complete_the_body() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let ctx = context();
    let st = MemStore::default();
    let b = body(4096 + 9);
    let mut s = held_session(&ctx, &st, b.len(), &BUDGET);
    assert!(s.defer_last_record());
    let mut ids = Counter(0);
    block_on(s.write(&b, &mut ids)).unwrap();
    let (mut ready, held) = s.finish_deferred().unwrap();
    let held = held.unwrap();
    let mut r = block_on(held.write(RecordId::from_bytes([0x77; 16]).unwrap(), None)).unwrap();
    let good = r.clone();
    r.logical_length = 8;
    assert_eq!(
        ready.push_deferred_receipt(r).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    ready.push_deferred_receipt(good).unwrap();
    assert_eq!(ready.receipts().len(), 2);
}

/// S6.29 q121 (the SEAM-04 owner's ruling on #2259, 13 November 2026): the held last record and a chained carrier are
/// their PUT's data records, so they take its size-gate hint like every earlier batch: `Direct` at the gate, `Buffered`
/// below it, `Pool` with the gate off. A Complete's root-page carrier (`CommitLane::for_record`) holds no PUT's bytes
/// and stays `Pool`. The held record's receipt is still the store's own answer after its write (rider (b); CP-014's
/// covering sync and its small/unaligned rule are pinned in its own tests).
#[test]
fn s629_the_held_last_record_and_a_kept_lanes_carrier_take_their_puts_hint() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let b = body(2 * 4096 + 7);
    let n = b.len() as u64;
    for (gate, want) in [
        (0, WriteIo::Pool),
        (n + 1, WriteIo::Buffered),
        (n, WriteIo::Direct),
    ] {
        let limits = EngineLimits {
            direct_min_object_bytes: gate,
            ..LIMITS
        };
        let ctx = context();
        // the held last record
        let st = MemStore::default();
        let mut s =
            PutSession::begin_with(&ctx, &st, scope(2), &put_req(n), &limits, lease(), &BUDGET)
                .unwrap();
        assert!(s.defer_last_record());
        let mut ids = Counter(0);
        for w in b.chunks(5000) {
            block_on(s.write(w, &mut ids)).unwrap();
        }
        let (mut ready, held) = s.finish_deferred().unwrap();
        let r = block_on(held.expect("held").write(
            RecordId::from_bytes([0x77; 16]).unwrap(),
            Some(b"v5".to_vec()),
        ))
        .unwrap();
        ready.push_deferred_receipt(r).unwrap();
        assert_eq!(st.0.lock().unwrap().payloads.concat(), b, "gate {gate}");
        assert_eq!(
            st.0.lock().unwrap().ios,
            vec![want, want],
            "gate {gate}: the earlier batch and the held record"
        );
        // a carrier on the lane a finished PUT kept
        let st = MemStore::default();
        let mut s =
            PutSession::begin_with(&ctx, &st, scope(2), &put_req(n), &limits, lease(), &BUDGET)
                .unwrap();
        let mut ids = Counter(0);
        for w in b.chunks(5000) {
            block_on(s.write(w, &mut ids)).unwrap();
        }
        let (_, lane) = s.finish_keeping_lane().unwrap();
        block_on(
            lane.expect("kept")
                .write_commit(RecordId::from_bytes([0x78; 16]).unwrap(), b"v5".to_vec()),
        )
        .unwrap();
        assert_eq!(
            st.0.lock().unwrap().ios.last(),
            Some(&want),
            "gate {gate}: the chained carrier"
        );
    }
    // a Complete's root-page carrier: Pool
    let ctx = context();
    let st = MemStore::default();
    let lane = CommitLane::for_record(&st, scope(2), &ctx, lease()).unwrap();
    block_on(lane.write_payload(
        RecordId::from_bytes([0x79; 16]).unwrap(),
        b"root",
        b"v5".to_vec(),
    ))
    .unwrap();
    assert_eq!(st.0.lock().unwrap().ios, vec![WriteIo::Pool]);
}
