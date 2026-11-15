//! q79 C2 (design note S6.19-q79-design-chunked, SEAM-05 order (a) along the chain, lane nv-stx's ruling on #2200): a
//! chunked body (a stream-lane PUT of more than 16 records) is held as a chain. PRESERVE: the last record of every chunk
//! but the final one is written alone with a `CHUNK_LINK` naming its chunk's earlier records (ID, locator, and since q79
//! slice 3 the logical length and whole-payload CRC-32C: link v2) and the previous link, only once both have receipts;
//! the final record is held and handed over with the chain's tail (chunk count, the final chunk's identities, the last
//! link) and only the final chunk's earlier entries.
//! DENY: a short body, a wrong identity count or a session already written is never chained; a failed write fails the
//! PUT and nothing is handed over, so no carrier is ever written.
use super::*;
use nv_stx_format::object_meta::{
    ChunkLink, EntryCheck, MetaEarlierRecord, TLV_CHUNK_LINK, TLV_OBJECT_META,
};

const REC: usize = 4096;

fn chained_session<'s>(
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

/// q79 slice 3: the entry check of record bytes `b`, from an oracle independent of the receipts: its length and the
/// byte-table reference CRC-32C (`crc32c_table`, never the hot path's `crc32c`).
fn crc_check(b: &[u8]) -> EntryCheck {
    EntryCheck::Crc {
        logical_length: b.len() as u64,
        payload_crc32c: nv_stx_format::crc32c::crc32c_table(0, b),
    }
}

/// Record `i`'s bytes of body `b`.
fn rec(b: &[u8], i: usize) -> &[u8] {
    &b[i * REC..((i + 1) * REC).min(b.len())]
}

/// The link records' indices of `n` records (the last of every chunk but the final one).
fn links(n: usize) -> Vec<usize> {
    (1..chunk_count(n)).map(|k| k * 16 - 1).collect()
}

/// PRESERVE: bodies of 32 (2 chunks, the final one of 16 records), 33 (3 chunks, the final one the carrier alone: no
/// earlier digest, L1 on #2200) and 40 records (3 chunks). Every link record is written in a call of its own, carries
/// one `CHUNK_LINK` (no other record carries one, none an OBJECT_META), names chunk k's identities and its 15 earlier
/// records (IDs, the store's locators, each record's own length and CRC-32C, checked against the bytes by the reference
/// CRC: link v2) and, past chunk 0, the previous link (its ID, locator, length and CRC-32C). The final record is never
/// written by the session; `finish_deferred` hands it over with every other receipt in object order and the chain's
/// tail, and its write completes the body.
#[test]
fn q79_c2_each_link_record_names_its_chunk_and_the_previous_link() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for n in [32usize, 33, 40] {
        let ctx = context();
        let st = MemStore::default();
        let b = body((n - 1) * REC + 7);
        let ids = chunk_ids(chunk_count(n));
        let mut s = chained_session(&ctx, &st, b.len(), &BUDGET);
        assert!(s.stream().is_some(), "{n}: a stream-lane PUT");
        assert!(s.defer_chained(ids.clone()), "{n}");
        let mut counter = Counter(0);
        for w in b.chunks(5000) {
            block_on(s.write(w, &mut counter)).unwrap();
        }
        let (mut ready, held) = s.finish_deferred().unwrap();
        let held = held.expect("the final record is held");
        let receipts = ready.receipts().to_vec();
        assert_eq!(receipts.len(), n - 1, "{n}");
        {
            let w = st.0.lock().unwrap();
            assert_eq!(
                w.payloads.len(),
                n - 1,
                "{n}: the final record is not written"
            );
            assert_eq!(w.payloads.concat(), b[..(n - 1) * REC], "{n}");
            // every link record is a call of its own: the batch boundaries fall around it
            let mut at = 0;
            let mut alone = Vec::new();
            for &len in &w.batches {
                if len == 1 {
                    alone.push(at);
                }
                at += len;
            }
            for (i, t) in w.tlvs.iter().enumerate() {
                assert!(t.iter().all(|x| x.typ != TLV_OBJECT_META), "{n}: {i}");
                let link: Vec<_> = t.iter().filter(|x| x.typ == TLV_CHUNK_LINK).collect();
                if !links(n).contains(&i) {
                    assert!(link.is_empty(), "{n}: record {i} is no link");
                    continue;
                }
                assert!(alone.contains(&i), "{n}: link {i} is written alone");
                assert_eq!(link.len(), 1, "{n}: {i}");
                assert_eq!(link[0].flags, TLV_CRITICAL | TLV_IN_AAD);
                // q79 slice 3: the writer emits CHUNK_LINK v2 only
                assert_eq!(link[0].value.get(8..10), Some(&[2u8, 0][..]), "{n}: v2");
                let l = ChunkLink::decode(&link[0].value).expect("a well-formed link");
                let k = i / 16;
                assert_eq!(l.chunk_index as usize, k, "{n}");
                assert_eq!(&l.commit_id, ids[k].commit_id.as_bytes());
                assert_eq!(&l.manifest_id, ids[k].manifest_id.as_bytes());
                assert_eq!(l.earlier.len(), 15, "{n}: {i}");
                for (j, e) in l.earlier.iter().enumerate() {
                    let r = &receipts[k * 16 + j];
                    assert_eq!(&e.record_id, r.record_id.as_bytes());
                    assert_eq!(e.locator, r.locator);
                    assert_eq!(
                        e.check,
                        crc_check(rec(&b, k * 16 + j)),
                        "{n}: record {}",
                        k * 16 + j
                    );
                }
                match l.prev {
                    None => assert_eq!(k, 0, "{n}: only chunk 0 names no prev"),
                    Some(p) => {
                        let r = &receipts[i - 16];
                        assert_eq!(
                            &p.record_id,
                            r.record_id.as_bytes(),
                            "{n}: prev is link {}",
                            i - 16
                        );
                        assert_eq!(p.locator, r.locator);
                        assert_eq!(p.check, crc_check(rec(&b, i - 16)));
                    }
                }
            }
        }
        let chain = held.chain().expect("a chained tail").clone();
        let chunks = chunk_count(n);
        assert_eq!(chain.chunks as usize, chunks, "{n}");
        assert_eq!(chain.final_ids, ids[chunks - 1]);
        let last_link = *links(n).last().unwrap();
        assert_eq!(
            &chain.prev.record_id,
            receipts[last_link].record_id.as_bytes()
        );
        assert_eq!(chain.prev.check, crc_check(rec(&b, last_link)));
        let start = (chunks - 1) * 16;
        let want: Vec<MetaEarlierRecord> = (start..n - 1)
            .map(|i| MetaEarlierRecord {
                record_id: *receipts[i].record_id.as_bytes(),
                locator: receipts[i].locator,
                check: crc_check(rec(&b, i)),
            })
            .collect();
        assert_eq!(
            held.earlier(),
            &want[..],
            "{n}: the final chunk's earlier entries only"
        );
        assert_eq!(held.payload, rec(&b, n - 1), "{n}");
        let id = RecordId::from_bytes([0xF7; 16]).unwrap();
        let r = block_on(held.write(id, Some(b"v6".to_vec()))).unwrap();
        ready.push_deferred_receipt(r).unwrap();
        assert_eq!(ready.receipts().len(), n, "{n}");
        assert_eq!(st.0.lock().unwrap().payloads.concat(), b, "{n}");
    }
}

/// PRESERVE over the drives: a striped stream-lane body of 40 records writes one job at a time (the stream's depth 1),
/// so a link record is never in flight beside its chunk's records; the chain's tail and the receipts are as on one
/// store.
#[test]
fn q79_c2_a_chained_body_over_the_drives_keeps_one_job_in_flight() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let ctx = context();
    let st = MemStore::default();
    let drives = FakeDrives::new(40);
    let b = body(39 * REC + 7);
    let mut s = chained_session(&ctx, &st, b.len(), &BUDGET);
    assert!(
        s.set_stripe(&ctx, plan(&drives, 0, StripeMode::Batch))
            .unwrap()
    );
    assert!(s.defer_chained(chunk_ids(3)));
    let mut counter = Counter(0);
    for w in b.chunks(5000) {
        block_on(s.write(w, &mut counter)).unwrap();
    }
    let (ready, held) = s.finish_deferred().unwrap();
    let held = held.expect("held");
    assert_eq!(ready.receipts().len(), 39);
    let l = drives.log();
    assert_eq!((l.records, l.live, l.most), (39, 0, 1));
    // the link records (IDs 16 and 32) are jobs of one record each
    for id in [16u8, 32] {
        assert!(
            l.jobs.iter().any(|(_, r)| r == &vec![id]),
            "link {id} alone"
        );
    }
    assert_eq!(held.chain().expect("tail").chunks, 3);
    assert_eq!(held.chain().unwrap().prev.record_id, [32; 16]);
}

/// DENY: a short body (no stream lane), a wrong identity count and a session that has received a byte are never
/// chained, and a refused session writes as before.
#[test]
fn q79_c2_a_short_body_a_wrong_identity_count_or_a_started_session_is_never_chained() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    let ctx = context();
    let st = MemStore::default();
    let mut short = chained_session(&ctx, &st, 10 * REC, &BUDGET);
    assert!(!short.defer_chained(chunk_ids(2)), "a short body");
    for wrong in [0, 2, 4] {
        let mut s = chained_session(&ctx, &st, 40 * REC, &BUDGET);
        assert!(
            !s.defer_chained(chunk_ids(wrong)),
            "{wrong} identities for 3 chunks"
        );
    }
    let mut started = chained_session(&ctx, &st, 40 * REC, &BUDGET);
    block_on(started.write(&body(10), &mut Counter(0))).unwrap();
    assert!(!started.defer_chained(chunk_ids(3)), "a byte received");
    let mut held = chained_session(&ctx, &st, 40 * REC, &BUDGET);
    assert!(held.defer_chained(chunk_ids(3)));
    assert!(!held.defer_chained(chunk_ids(3)), "already chained");
}

/// DENY: a failed write (an earlier record of chunk 0, or a link record) fails the PUT; no later link is written and
/// `finish_deferred` hands nothing over, so no carrier can be written.
#[test]
fn q79_c2_a_failed_write_fails_the_put_and_hands_nothing_over() {
    static BUDGET: GatherBudget = GatherBudget::new(1 << 20);
    for fail in [5usize, 15] {
        let ctx = context();
        let st = MemStore::default();
        st.0.lock().unwrap().fail_record = Some(fail);
        let b = body(39 * REC + 7);
        let mut s = chained_session(&ctx, &st, b.len(), &BUDGET);
        assert!(s.defer_chained(chunk_ids(3)));
        let mut counter = Counter(0);
        let failed = b
            .chunks(5000)
            .map(|w| block_on(s.write(w, &mut counter)))
            .any(|r| r.is_err());
        assert!(failed, "record {fail}: the write fails");
        assert!(
            s.finish_deferred().is_err(),
            "record {fail}: nothing handed over"
        );
        let w = st.0.lock().unwrap();
        assert!(
            w.tlvs.iter().flatten().all(|t| t.typ != TLV_CHUNK_LINK),
            "record {fail}: no link record is written"
        );
    }
}
