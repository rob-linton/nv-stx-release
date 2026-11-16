//! S6.27, the PUT copy-cut (item b): sessions fed shared windows (`PutSession::write_shared`).
//!
//! Two oracles. Bytes: the shared session stores exactly what a copied-window session stores, and the SHA-256 is the
//! hashlib literal of the body. Identity: the store (or the drive job) is handed the received windows' own memory,
//! checked by pointer range against each window's allocation, so a copy anywhere between `write_shared` and the store
//! fails it. The DENY halves run the copying path through the same identity oracle, which must refuse it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

/// `b` cut into windows of `window` bytes, each window its own allocation (as each received frame is).
fn shared_windows(b: &[u8], window: usize) -> Vec<bytes::Bytes> {
    b.chunks(window.max(1))
        .map(|w| bytes::Bytes::from(w.to_vec()))
        .collect()
}

/// Whether every part lies wholly inside one of `windows`' allocations, and the parts, read in order from those
/// allocations, are the body: the identity oracle (where the bytes live), independent of the bytes the store kept.
fn parts_are_window_memory(
    parts: &[Vec<(usize, usize)>],
    windows: &[bytes::Bytes],
    b: &[u8],
) -> bool {
    let ranges: Vec<(usize, usize)> = windows
        .iter()
        .map(|w| (w.as_ptr() as usize, w.as_ptr() as usize + w.len()))
        .collect();
    let mut at = 0usize;
    for &(p, n) in parts.iter().flatten() {
        let Some((wi, &(lo, _))) = ranges
            .iter()
            .enumerate()
            .find(|(_, (lo, hi))| p >= *lo && p + n <= *hi)
        else {
            return false;
        };
        // the part's offset in its window, mapped back to the body: the bytes it names are the body's next `n`
        let off = p - lo;
        let window_start: usize = windows[..wi].iter().map(|w| w.len()).sum();
        if window_start + off != at {
            return false;
        }
        at += n;
    }
    at == b.len()
}

/// A session over `b` in shared windows of `window` bytes; its `finish`.
fn shared_session_over(st: &MemStore, windows: &[bytes::Bytes], len: usize) -> PutReady {
    let ctx = context();
    let mut s =
        PutSession::begin(&ctx, st, scope(2), &put_req(len as u64), &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    for w in windows {
        block_on(s.write_shared(w.clone(), &mut ids)).unwrap();
    }
    s.finish().unwrap()
}

/// S6.27 (item b), bytes identical: for window sizes that split records anywhere (1, 4095, 4096, 5000 and 61,440
/// bytes against 4 KiB records), a session fed shared windows stores exactly the records a copied-window session
/// stores: the same payloads, batches, receipts, length and SHA-256 (the hashlib literal of the body, one pass).
#[test]
fn s627_shared_windows_store_the_same_records_as_copied_windows() {
    let b = body(3 * 4096 + 7);
    for window in [1usize, 4095, 4096, 5000, 61_440] {
        let copied = MemStore::default();
        let r_copied = session_over(&copied, &b, window);
        let shared = MemStore::default();
        let windows = shared_windows(&b, window);
        let r_shared = shared_session_over(&shared, &windows, b.len());
        let (c, s) = (copied.0.lock().unwrap(), shared.0.lock().unwrap());
        assert_eq!(
            s.payloads, c.payloads,
            "window {window}: the stored records"
        );
        assert_eq!(s.payloads.concat(), b, "window {window}: the body");
        assert_eq!(s.batches, c.batches, "window {window}: the batches (syncs)");
        assert_eq!(r_shared.receipts(), r_copied.receipts(), "window {window}");
        assert_eq!(r_shared.logical_length(), r_copied.logical_length());
        assert_eq!(
            hex(r_shared.sha256().expect("whole digest")),
            SHA256_BODY_12295,
            "window {window}"
        );
        // the shared session wrote through the gathered call only, the copied one through the flat call only
        assert_eq!(
            (s.flat_calls(), c.gathered_calls),
            (0, 0),
            "window {window}"
        );
        assert!(
            s.gathered_calls > 0 && c.flat_calls() > 0,
            "window {window}"
        );
    }
}

/// S6.27 (item b), no copy: every part the store is handed is the received windows' own memory, in body order, and no
/// record is ever written flat (joined). The oracle is where the bytes live (the windows' allocations), not their
/// values: any copy of a window between `write_shared` and the store (a `to_vec`, a record buffer, a join) hands the
/// store memory outside every window and fails it. DENY (the oracle discriminates): the copied-window session's
/// payloads are not window memory.
#[test]
fn s627_the_store_is_handed_the_windows_own_memory() {
    let b = body(3 * 4096 + 7);
    for window in [1000usize, 5000, 61_440] {
        let st = MemStore::default();
        let windows = shared_windows(&b, window);
        let _ = shared_session_over(&st, &windows, b.len());
        let w = st.0.lock().unwrap();
        assert_eq!(w.parts.len(), 4, "window {window}: four records");
        assert!(
            parts_are_window_memory(&w.parts, &windows, &b),
            "window {window}: the parts are the windows' memory"
        );
        assert_eq!(w.flat_calls(), 0, "window {window}: nothing joined");
    }
    // DENY: copied windows reach the store as fresh buffers, which the oracle refuses
    let st = MemStore::default();
    let windows = shared_windows(&b, 5000);
    let _ = session_over(&st, &b, 5000);
    let copied: Vec<Vec<(usize, usize)>> =
        st.0.lock()
            .unwrap()
            .payloads
            .iter()
            .map(|p| vec![(p.as_ptr() as usize, p.len())])
            .collect();
    assert!(!parts_are_window_memory(&copied, &windows, &b));
}

/// S6.27 (item b) over the drives: a striped (variant (ii)) session fed shared windows hands each drive job the windows'
/// own memory as `OwnedRecord::parts`, and the stored bytes, the jobs and the receipts are the copied session's.
#[test]
fn s627_shared_windows_reach_the_drives_as_the_windows_own_memory() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let b = body(9 * 4096 + 7);
    let copied_drives = FakeDrives::new(10);
    let (on, err, r_copied) = striped_over(
        &MemStore::default(),
        &b,
        5000,
        &BUDGET,
        plan(&copied_drives, 0, StripeMode::Batch),
    );
    assert!(on && err.is_none(), "{err:?}");
    let drives = FakeDrives::new(10);
    let windows = shared_windows(&b, 5000);
    let ctx = context();
    let st = MemStore::default();
    let mut s = PutSession::begin_with(
        &ctx,
        &st,
        scope(2),
        &put_req(b.len() as u64),
        &LIMITS,
        lease(),
        &BUDGET,
    )
    .unwrap();
    assert!(
        s.set_stripe(&ctx, plan(&drives, 0, StripeMode::Batch))
            .unwrap()
    );
    let mut ids = Counter(0);
    for w in &windows {
        block_on(s.write_shared(w.clone(), &mut ids)).unwrap();
    }
    let r_shared = s.finish().unwrap();
    assert_eq!(r_shared.receipts(), r_copied.unwrap().receipts());
    let (l, c) = (drives.log(), copied_drives.log());
    assert_eq!(l.jobs, c.jobs, "the same jobs on the same pools");
    let mut stored = l.payloads.clone();
    stored.sort_by_key(|(id, _)| *id);
    assert_eq!(
        stored.into_iter().flat_map(|(_, p)| p).collect::<Vec<u8>>(),
        b
    );
    let mut parts = l.parts.clone();
    parts.sort_by_key(|(id, _)| *id);
    let parts: Vec<Vec<(usize, usize)>> = parts.into_iter().map(|(_, p)| p).collect();
    assert_eq!(parts.len(), 10, "every record went as parts");
    assert!(parts_are_window_memory(&parts, &windows, &b));
    assert!(c.parts.is_empty(), "the copied session sends flat payloads");
    assert!(
        st.0.lock().unwrap().payloads.is_empty(),
        "nothing through the session's own store"
    );
}

/// S6.27: an inline body (B4) fed shared windows is buffered exactly as `write` buffers it (its bytes go to TiKV),
/// with no record written.
#[test]
fn s627_an_inline_body_fed_shared_windows_is_the_copied_inline_body() {
    let ctx = context();
    let b = body(10);
    let st = MemStore::default();
    let mut s =
        PutSession::begin_object(&ctx, &st, scope(2), &put_req(10), &LIMITS, lease()).unwrap();
    let mut ids = Counter(0);
    for w in shared_windows(&b, 3) {
        block_on(s.write_shared(w, &mut ids)).unwrap();
    }
    let r = s.finish().unwrap();
    assert_eq!(r.inline().map(InlineBody::bytes), Some(b.as_slice()));
    assert!(r.receipts().is_empty());
    let w = st.0.lock().unwrap();
    assert_eq!((w.write_calls, w.gathered_calls), (0, 0), "no record write");
}

/// S6.27 DENY: a session fed both ways mid-record refuses (the cutter never mixes a record buffer and parts), and the
/// session is ended (the same windows fed one way complete: the tests above).
#[test]
fn s627_a_session_fed_both_ways_mid_record_refuses() {
    let ctx = context();
    let b = body(3 * 4096 + 7);
    for shared_first in [true, false] {
        let st = MemStore::default();
        let mut s = PutSession::begin(
            &ctx,
            &st,
            scope(2),
            &put_req(b.len() as u64),
            &LIMITS,
            lease(),
        )
        .unwrap();
        let mut ids = Counter(0);
        let (head, tail) = b.split_at(1000);
        if shared_first {
            block_on(s.write_shared(bytes::Bytes::copy_from_slice(head), &mut ids)).unwrap();
            let e = block_on(s.write(tail, &mut ids)).unwrap_err();
            assert_eq!(e.code(), err::ERR_INTERNAL);
        } else {
            block_on(s.write(head, &mut ids)).unwrap();
            let e = block_on(s.write_shared(bytes::Bytes::copy_from_slice(tail), &mut ids))
                .unwrap_err();
            assert_eq!(e.code(), err::ERR_INTERNAL);
        }
        assert!(s.finish().is_err(), "the session is ended");
    }
}
