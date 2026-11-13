//! q79 C3 (design note S6.19-q79-design-chunked, "resumable staging"): a chunked PUT's publication interrupted after a
//! chunk staged is finished by a later attempt under the SAME identities (a replay resuming an answered PUT). PRESERVE:
//! a chunk whose own marker reads Committed is not staged again (no duplicate rows, chunk 0's handoff not re-emitted)
//! and the version publishes whole. DENY (the backstop, review H1 on #2200): a skipped chunk whose RecordDirectory row
//! is no longer Protected (CP-017 retired it) refuses the version, so no version ever names retired rows.
use super::*;
use nv_stx_metadata::authority::{
    GuardedTxn, ManifestPageKey, MetadataAuthority, MetadataScope, RecordDirectoryKey,
    ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::record_directory::{ProtectionState, RecordDirectoryEntry};

struct Case {
    ctx: Arc<RequestContext>,
    put: PutRequest,
    ready: PutReady,
    verdict: PermitVerdict,
    chunks: Vec<ChunkIds>,
}

/// Twenty 4 KiB records (two chunks), finished and verdicted.
fn case() -> Case {
    let b = body(4096 * 20);
    let ctx = context();
    let st = MemStore::default();
    let put = put_req(b.len() as u64);
    let mut s = PutSession::begin(&ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
    block_on(s.write(&b, &mut Counter(0))).unwrap();
    let ready = s.finish().unwrap();
    let verdict = ready
        .verdict(commit(), [0x5A; 16], b.len() as u64, ready.sha256())
        .unwrap();
    let chunks = chunk_ids(chunk_count(ready.receipts().len()));
    Case {
        ctx,
        put,
        ready,
        verdict,
        chunks,
    }
}

fn req(c: &Case) -> PublishRequest<'_> {
    PublishRequest {
        tso_ordered: false,
        ctx: &c.ctx,
        put: &c.put,
        verdict: &c.verdict,
        commit_id: commit(),
        manifest_id: ManifestId::from_bytes([0x71; 16]).unwrap(),
        receipts: c.ready.receipts(),
        inline: None,
        etag: b"\"e\"".to_vec(),
        committed_at_ns: 1,
        placement_generation: 1,
        quota: None,
        chunks: &c.chunks,
        audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA3; 16]).unwrap(),
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x22; 16]).unwrap(),
        handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x23; 16]).unwrap(),
        staged_event_id: Some(nv_stx_types::id::OutboxEventId::from_bytes([0x24; 16]).unwrap()),
        committed_event_id: None,
        metering_event_id: None,
        gate: None,
        job: None,
        versioning: None,
        retention: Default::default(),
        writer: None,
        ec: None,
    }
}

fn version(md: &Mem, c: &Case) -> bool {
    read::<ObjectVersion>(
        md,
        &c.ctx,
        &ObjectVersionKey {
            bucket: c.put.bucket,
            key: c.put.key.clone(),
            generation: c.put.generation,
        },
    )
    .is_some()
}

fn staged_handoffs(md: &Mem, c: &Case) -> usize {
    crate::pipeline::publication::tests::handoffs(md, &c.ctx)
        .into_iter()
        .filter(|(_, _, h)| matches!(h, crate::pipeline::gc_handoff::Handoff::StagedChunks { .. }))
        .count()
}

fn dir_key(c: &Case, i: usize) -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: c.put.bucket,
        key: c.put.key.clone(),
        record: c.ready.receipts()[i].record_id,
    }
}

/// PRESERVE: the first attempt stages chunk 0 and then chunk 1's commit is undetermined, either not applied or applied
/// with its reply lost. The second attempt under the same identities skips every chunk whose marker reads Committed
/// (the page and rows are written once: a re-stage would conflict on its expected-absent rows), emits chunk 0's
/// StagedChunks handoff only once, and publishes the version whole.
#[test]
fn q79_c3_a_resumed_publication_skips_the_staged_chunks_and_publishes_whole() {
    for applied in [false, true] {
        let c = case();
        let md = Mem::default();
        {
            let mut s = md.0.lock().unwrap();
            if applied {
                s.applied_ambiguous_on.insert(2);
            } else {
                s.ambiguous_on.insert(2);
            }
        }
        let e = block_on(publish(&md, &req(&c))).unwrap_err();
        assert_eq!(e.code(), io::IO_CANDIDATE_ABANDONED, "applied {applied}");
        assert!(!version(&md, &c));
        assert_eq!(staged_handoffs(&md, &c), 1);
        let out = block_on(publish(&md, &req(&c))).expect("the resumed publication commits");
        assert_eq!(out.commit_id, commit());
        assert!(
            version(&md, &c),
            "applied {applied}: the version is written"
        );
        assert_eq!(
            staged_handoffs(&md, &c),
            1,
            "applied {applied}: chunk 0's handoff once"
        );
        for ch in &c.chunks {
            assert!(
                read::<nv_stx_metadata::records::record_directory::ManifestPageBody>(
                    &md,
                    &c.ctx,
                    &ManifestPageKey {
                        bucket: c.put.bucket,
                        key: c.put.key.clone(),
                        manifest: ch.manifest_id,
                        page: 0,
                    },
                )
                .is_some()
            );
        }
        assert!((0..20).all(|i| {
            read::<RecordDirectoryEntry>(&md, &c.ctx, &dir_key(&c, i))
                .is_some_and(|r| r.record.protection_state == ProtectionState::Protected as i32)
        }));
    }
}

/// DENY (the backstop): after the first attempt staged chunk 0, CP-017 flips one of its rows to Retiring. The resumed
/// publication skips chunk 0, re-reads its rows locked in the version transaction, finds one not Protected, and
/// refuses (`IO_INTEGRITY_FAILURE`): no version names the retired row. ALLOW: with the row still Protected the same
/// resume publishes (the PRESERVE test above).
#[test]
fn q79_c3_a_skipped_chunk_with_a_retiring_row_refuses_the_version() {
    let c = case();
    let md = Mem::default();
    md.0.lock().unwrap().ambiguous_on.insert(2);
    assert!(block_on(publish(&md, &req(&c))).is_err());
    let scope = MetadataScope::from_verified(&c.ctx, ScopePurpose::ObjectIo).unwrap();
    block_on(async {
        let mut txn = md
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .unwrap();
        let k = dir_key(&c, 3);
        let cur = txn.get::<RecordDirectoryEntry>(&k).await.unwrap().unwrap();
        let mut rec = cur.record.clone();
        rec.protection_state = ProtectionState::Retiring as i32;
        rec.retiring_since_ts = Some(1);
        txn.put_if_revision(&k, &rec, Some(cur.revision)).unwrap();
        let m = crate::pipeline::multipart::marker(
            c.put.bucket,
            &c.put.key,
            c.put.generation,
            CommitId::from_bytes([0x6E; 16]).unwrap(),
        );
        txn.commit(Some(m)).await.unwrap();
    });
    let e = block_on(publish(&md, &req(&c))).unwrap_err();
    assert_eq!(e.code(), io::IO_INTEGRITY_FAILURE);
    assert!(!version(&md, &c), "no version over a retiring row");
}
