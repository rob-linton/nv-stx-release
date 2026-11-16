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
        .verdict(
            commit(),
            [0x5A; 16],
            b.len() as u64,
            ready.sha256().expect("whole digest"),
        )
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
        answered: false,
        committed_event_id: None,
        metering_event_id: None,
        gate: None,
        job: None,
        versioning: None,
        retention: Default::default(),
        writer: None,
        ec: None,
        copies: None,
        release: None,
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

// q79 C3b (lane nv-stx's SEAM-05 ruling of 13 November 2026 on #2200 H1): an ANSWERED chunked PUT's chunks retire only
// under its own `Abandoned` marker. Its first chunk transaction emits a kind-6 handoff; CP-017 skips it (consumed, the
// cursor moves on) while the marker is absent, and every writer of that marker emits its own kind-6 handoff in the
// same transaction, so the chunks retire after the withdrawal, exactly once, in either order.
mod answered {
    use super::*;
    use crate::pipeline::delete::{
        DeleteRequest, WithdrawRequest, WithdrawalIds, delete_current, withdraw_given_up_only,
    };
    use crate::pipeline::gc_handoff::{AnsweredChunks, Handoff, partition};
    use crate::pipeline::reclaim::{ANSWERED_SKIPS, Consumed, LiveLeases, consume_handoffs};
    use crate::pipeline::reconcile::{CommitTarget, Resolution, reconcile_commit};
    use nv_stx_errors::NvStxError;
    use nv_stx_types::id::{AuditEventId, OutboxEventId};

    fn answered_req(c: &Case) -> PublishRequest<'_> {
        PublishRequest {
            answered: true,
            ..req(c)
        }
    }

    /// The answered PUT's first attempt stages chunk 0 (its kind-6 handoff with it); chunk 1's commit is lost.
    fn staged(c: &Case) -> Mem {
        let md = Mem::default();
        md.0.lock().unwrap().ambiguous_on.insert(2);
        let e = block_on(publish(&md, &answered_req(c))).unwrap_err();
        assert_eq!(e.code(), io::IO_CANDIDATE_ABANDONED);
        assert_eq!(kind6(&md, c), 1, "chunk 0's transaction emits kind 6");
        assert_eq!(
            staged_handoffs(&md, c),
            0,
            "never kind 4 for an answered PUT"
        );
        md
    }

    fn kind6(md: &Mem, c: &Case) -> usize {
        crate::pipeline::publication::tests::handoffs(md, &c.ctx)
            .into_iter()
            .filter(|(_, _, h)| {
                matches!(h, Handoff::AnsweredStagedChunks { commit: k, .. } if *k == commit())
            })
            .count()
    }

    fn chunks_of(c: &Case) -> AnsweredChunks {
        AnsweredChunks {
            commit: commit(),
            lease: c.ready.receipts()[0].staging_lease_id,
            chunks: c.chunks.iter().map(|ch| ch.manifest_id).collect(),
            event_id: OutboxEventId::from_bytes([0x2A; 16]).unwrap(),
            time_ns: 1,
            part: None,
        }
    }

    fn mint() -> impl FnMut() -> Result<CommitId, NvStxError> {
        static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
        || {
            let [a, b] = NEXT
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                .to_be_bytes();
            Ok(CommitId::from_bytes([0xE7, a, b, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap())
        }
    }

    /// One CP-017 pass over the object's partition, as after a restart: a fresh lease table (nothing live), the
    /// persisted cursor.
    fn consume(md: &Mem, c: &Case) -> Consumed {
        let scope = MetadataScope::for_maintenance(
            &c.ctx,
            nv_stx_errors::Deadline::after(
                std::time::Instant::now(),
                std::time::Duration::from_secs(30),
            ),
        );
        block_on(consume_handoffs(
            md,
            &scope,
            partition(c.put.bucket, &c.put.key),
            c.put.bucket,
            &LiveLeases::default(),
            u64::MAX,
            1_000,
            mint(),
        ))
        .unwrap()
    }

    fn chunk0(md: &Mem, c: &Case) -> Vec<i32> {
        (0..16)
            .map(|i| {
                read::<RecordDirectoryEntry>(md, &c.ctx, &dir_key(c, i))
                    .unwrap()
                    .record
                    .protection_state
            })
            .collect()
    }

    fn all(state: ProtectionState) -> Vec<i32> {
        vec![state as i32; 16]
    }

    fn ids() -> [WithdrawalIds; 1] {
        [WithdrawalIds {
            audit_event_id: AuditEventId::from_bytes([0xA7; 16]).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes([0x27; 16]).unwrap(),
            wake: None,
        }]
    }

    #[derive(Clone, Copy, Debug)]
    enum Writer {
        /// reconcile's abandon (the background publisher's ambiguous commit settled by its CommitId)
        Reconcile,
        /// a DELETE of the key's head withdrawing the given-up PUT (S6.23 D2-2)
        Delete,
        /// a blind DELETE's withdraw-only batch (S6.23 D2-3)
        WithdrawOnly,
    }

    /// The unversioned bucket record a DELETE reads (as `delete_tests::seed_bucket`).
    fn seed_bucket(md: &Mem, c: &Case) {
        use nv_stx_metadata::authority::{BucketRecordKey, Record, RecordKey};
        use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
        use nv_stx_types::Cbe;
        let b = bucket_ctx();
        let rec = BucketRecord {
            bucket_id: b.bucket.as_bytes().to_vec(),
            name: b"photos".to_vec(),
            owner_principal: vec![6; 16],
            created_at_ns: 1,
            versioning: Versioning::Unversioned as i32,
            encryption_profile: b.encryption.id.as_bytes().to_vec(),
            pipeline_generation: b.pipeline_generation.get(),
            bucket_policy_generation: 1,
            state: BucketState::Active as i32,
            context: b.to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
        };
        let scope = MetadataScope::from_verified(&c.ctx, ScopePurpose::ObjectIo).unwrap();
        let key = BucketRecordKey { bucket: b.bucket }.encode(&scope).unwrap();
        let mut body = Vec::new();
        rec.encode_body(&mut body).unwrap();
        md.0.lock().unwrap().rows.insert(key, (body, 1));
    }

    /// A small committed version of another generation, so the key has a head for a DELETE to remove.
    fn head(md: &Mem, c: &Case) -> InternalGenerationId {
        let g = InternalGenerationId::from_bytes([0x12; 16]).unwrap();
        let b = body(5);
        let st = MemStore::default();
        let put = PutRequest {
            generation: g,
            ..put_req(5)
        };
        let mut s = PutSession::begin(&c.ctx, &st, scope(2), &put, &LIMITS, lease()).unwrap();
        // record IDs past the chunked PUT's (1..=20), so no directory row collides
        block_on(s.write(&b, &mut Counter(200))).unwrap();
        let ready = s.finish().unwrap();
        let verdict = ready
            .verdict(
                CommitId::from_bytes([0x62; 16]).unwrap(),
                [0x5B; 16],
                5,
                ready.sha256().expect("whole digest"),
            )
            .unwrap();
        block_on(publish(
            md,
            &PublishRequest {
                put: &put,
                verdict: &verdict,
                commit_id: CommitId::from_bytes([0x62; 16]).unwrap(),
                manifest_id: ManifestId::from_bytes([0x72; 16]).unwrap(),
                receipts: ready.receipts(),
                chunks: &[],
                staged_event_id: None,
                audit_event_id: AuditEventId::from_bytes([0xA4; 16]).unwrap(),
                outbox_event_id: OutboxEventId::from_bytes([0x25; 16]).unwrap(),
                handoff_event_id: OutboxEventId::from_bytes([0x28; 16]).unwrap(),
                ..req(c)
            },
        ))
        .unwrap();
        g
    }

    fn withdraw(md: &Mem, c: &Case, w: Writer, ch: &AnsweredChunks) {
        let list = [(commit(), c.put.generation)];
        match w {
            Writer::Reconcile => {
                let target = CommitTarget {
                    bucket: c.put.bucket,
                    key: &c.put.key,
                    generation: c.put.generation,
                    chunks: Some(ch),
                };
                let r = block_on(reconcile_commit(md, &c.ctx, commit(), &target)).unwrap();
                assert_eq!(r, Resolution::Withdrawn);
            }
            Writer::Delete => {
                seed_bucket(md, c);
                let g = head(md, c);
                block_on(delete_current(
                    md,
                    &DeleteRequest {
                        ctx: &c.ctx,
                        bucket: c.put.bucket,
                        key: &c.put.key,
                        generation: g,
                        commit_id: CommitId::from_bytes([0xD0; 16]).unwrap(),
                        handoff_event_id: OutboxEventId::from_bytes([0x26; 16]).unwrap(),
                        removed_event_id: None,
                        now_ns: 1,
                        withdraw: &list,
                        withdraw_ids: &ids(),
                        withdraw_chunks: std::slice::from_ref(ch),
                        versioning: None,
                        marker_generation: None,
                        bypass_governance: false,
                    },
                ))
                .unwrap();
            }
            Writer::WithdrawOnly => {
                let out = block_on(withdraw_given_up_only(
                    md,
                    &WithdrawRequest {
                        ctx: &c.ctx,
                        bucket: c.put.bucket,
                        key: &c.put.key,
                        withdraw: &list,
                        withdraw_ids: &ids(),
                        withdraw_chunks: std::slice::from_ref(ch),
                        now_ns: 1,
                    },
                ))
                .unwrap();
                assert_eq!(out.withdrawn, vec![commit()]);
            }
        }
        assert_eq!(
            kind6(md, c),
            2,
            "{w:?}: the withdrawal emits its own kind 6"
        );
    }

    /// PRESERVE (condition 4): while the answered PUT's marker is absent its kind-6 handoff retires nothing and is
    /// consumed as a skip (counted), never stopping the cursor; a later pass sees nothing new.
    #[test]
    fn q79_c3b_an_unwithdrawn_answered_put_keeps_its_chunks_and_never_stops_the_cursor() {
        let c = case();
        let md = staged(&c);
        let before = ANSWERED_SKIPS.load(std::sync::atomic::Ordering::Relaxed);
        let one = consume(&md, &c);
        assert!(!one.stopped, "the cursor moves past the kind-6 handoff");
        assert!(one.events >= 1);
        assert_eq!(one.retired_rows, 0);
        assert!(ANSWERED_SKIPS.load(std::sync::atomic::Ordering::Relaxed) > before);
        assert_eq!(chunk0(&md, &c), all(ProtectionState::Protected));
        assert_eq!(consume(&md, &c), Consumed::default());
        // the resumed publication still publishes whole over the kept chunk
        block_on(publish(&md, &answered_req(&c))).expect("the replay publishes");
        assert!(version(&md, &c));
    }

    /// ALLOW, one test per `Abandoned` writer (condition 2), in both orders (condition 1): (A) the withdrawal lands
    /// before CP-017 reads chunk 0's handoff, which then retires the chunk while the withdrawal's own handoff flips
    /// nothing; (B) chunk 0's handoff was skipped before the withdrawal, whose own handoff retires the chunk. Each pass
    /// runs as after a restart between the withdrawal's commit and the consumption (a fresh lease table, the persisted
    /// cursor): the rows retire exactly once, and a further pass does nothing.
    #[test]
    fn q79_c3b_every_abandoned_writer_hands_the_chunks_over_in_either_order() {
        for w in [Writer::Reconcile, Writer::Delete, Writer::WithdrawOnly] {
            for skipped_first in [false, true] {
                let c = case();
                let md = staged(&c);
                let ch = chunks_of(&c);
                if skipped_first {
                    assert_eq!(consume(&md, &c).retired_rows, 0, "{w:?}");
                }
                withdraw(&md, &c, w, &ch);
                let done = consume(&md, &c);
                assert!(!done.stopped, "{w:?} {skipped_first}");
                // the DELETE path also retires the removed head's own record (its Deleted handoff)
                let head_rows = usize::from(matches!(w, Writer::Delete));
                assert_eq!(done.retired_rows, 16 + head_rows, "{w:?} {skipped_first}");
                assert_eq!(
                    chunk0(&md, &c),
                    all(ProtectionState::Retiring),
                    "{w:?} {skipped_first}"
                );
                assert_eq!(consume(&md, &c), Consumed::default(), "{w:?}: exactly once");
            }
        }
    }

    /// q79 C4 (C3 review M1, the XO's order of 13 November 2026): a late resume after the withdrawal and its handoffs
    /// were consumed (chunk 0 already retired) skips chunk 0, stages chunk 1 fresh and re-emits the kind-6 handoff in
    /// that transaction; the version is refused (chunk 0's rows are Retiring), and CP-017 then retires chunk 1 too:
    /// nothing the late resume staged is left behind.
    #[test]
    fn q79_c4_a_late_resume_after_a_consumed_withdrawal_retires_its_fresh_chunks() {
        let c = case();
        let md = staged(&c);
        withdraw(&md, &c, Writer::WithdrawOnly, &chunks_of(&c));
        assert_eq!(consume(&md, &c).retired_rows, 16);
        assert!(block_on(publish(&md, &answered_req(&c))).is_err());
        assert!(!version(&md, &c), "no version over retired rows");
        assert_eq!(
            kind6(&md, &c),
            3,
            "the fresh chunk's transaction re-emits kind 6"
        );
        let late = consume(&md, &c);
        assert!(!late.stopped);
        assert_eq!(late.retired_rows, 4, "chunk 1's four fresh rows");
        assert!((16..20).all(|i| {
            read::<RecordDirectoryEntry>(&md, &c.ctx, &dir_key(&c, i))
                .is_some_and(|r| r.record.protection_state == ProtectionState::Retiring as i32)
        }));
    }

    /// DENY (condition 3): an answered PUT that published retires nothing from its kind-6 handoff, even past an
    /// `Abandoned` marker check: the marker reads Committed and a version exists, both read in the flip transaction.
    #[test]
    fn q79_c3b_a_published_answered_put_retires_nothing() {
        let c = case();
        let md = staged(&c);
        block_on(publish(&md, &answered_req(&c))).expect("the replay publishes");
        let done = consume(&md, &c);
        assert!(!done.stopped);
        assert_eq!(done.retired_rows, 0);
        assert_eq!(chunk0(&md, &c), all(ProtectionState::Protected));
    }

    /// DENY: a chunked withdrawal naming a commit the DELETE does not withdraw is a wiring fault, refused before any
    /// transaction; nothing is withdrawn.
    #[test]
    fn q79_c3b_a_chunked_withdrawal_of_an_unlisted_commit_is_refused() {
        let c = case();
        let md = staged(&c);
        let mut ch = chunks_of(&c);
        ch.commit = CommitId::from_bytes([0x6F; 16]).unwrap();
        let list = [(commit(), c.put.generation)];
        let e = block_on(withdraw_given_up_only(
            &md,
            &WithdrawRequest {
                ctx: &c.ctx,
                bucket: c.put.bucket,
                key: &c.put.key,
                withdraw: &list,
                withdraw_ids: &ids(),
                withdraw_chunks: std::slice::from_ref(&ch),
                now_ns: 1,
            },
        ))
        .unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::err::ERR_INTERNAL);
        assert_eq!(kind6(&md, &c), 1);
    }
}
