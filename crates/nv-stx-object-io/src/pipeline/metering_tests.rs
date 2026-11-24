//! S6.25 item 1(b) (SEAM-25 §3.8, §3.10; SEAM-05 §3.14 E6): the version's `metering.evidence` event in the PUT
//! publication's own transaction.
//!
//! The oracle is independent of the engine's return value: every assertion on evidence scans the rows the `Mem` double
//! committed (SEAM-03's outbox key range, decoded with SEAM-03's outbox codec and SEAM-25's own evidence decoder,
//! `nv_stx_billing::evidence::decode`), and pairs them with the ObjectVersion rows it committed. Every fail-closed rule
//! has its DENY and its ALLOW or PRESERVE pair. Never integration evidence: real TiKV is the bed's.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use nv_stx_billing::evidence as bil;
use nv_stx_errors::Effect;
use nv_stx_metadata::authority::{MAX_MUTATIONS, MAX_WRITE_BYTES, OUTBOX_PARTITIONS};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_metadata::records::policy_state::BucketState;

use super::*;
use crate::pipeline::metering_event;
use crate::pipeline::multipart::tests::{seed_bucket, seed_bucket_in};

const METER_EVENT: [u8; 16] = [0x25; 16];

fn metered_req<'a>(c: &'a Case, ctx: &'a RequestContext) -> PublishRequest<'a> {
    let mut r = c.req(ctx);
    r.metering_event_id = Some(OutboxEventId::from_bytes(METER_EVENT).unwrap());
    // main's S4.6 versioning: a versioned or Suspended bucket publishes only with a bound provider (else 501), so the
    // metering cases bind the AWS-table double; an Unversioned bucket is unchanged by it
    r.versioning = Some(&crate::pipeline::versioning::tests::Aws { attachment: false });
    r
}

fn publish_m(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    m: Metering,
) -> Result<(PublishOutcome, Option<LifecycleDelta>), NvStxError> {
    block_on(publish_metered_paced(
        md,
        &metered_req(c, ctx),
        &TestPacer::new(),
        m,
    ))
}

/// Every committed `metering.evidence` row, as (partition, commit order, envelope), scanned from the double's rows.
pub(crate) fn evidence_rows(md: &Mem, ctx: &RequestContext) -> Vec<(u16, u64, OutboxEvent)> {
    let ty = event_type(EventClass::MeteringEvidence);
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for p in 0..OUTBOX_PARTITIONS {
        let r = nv_stx_metadata::authority::outbox_after_range(&scope(ctx), p, 0).unwrap();
        for (k, (b, _)) in s.rows.range(r.start..r.end) {
            let ev = OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap();
            if ev.r#type == ty {
                let order = u64::from_be_bytes(k[k.len() - 24..k.len() - 16].try_into().unwrap());
                out.push((p, order, ev));
            }
        }
    }
    out
}

/// The lifecycle body of an evidence row, through SEAM-25's own decoder (which also runs the payload rules).
pub(crate) fn lifecycle(ev: &OutboxEvent) -> bil::LifecycleDelta {
    match bil::decode(&ev.data).unwrap().body {
        Some(bil::Body::Lifecycle(l)) => l,
        other => panic!("not a lifecycle body: {other:?}"),
    }
}

fn ld(meter_ordinal: u32, delta: i64) -> bil::LevelDelta {
    bil::LevelDelta {
        meter_ordinal,
        delta,
    }
}

/// The commit IDs of every committed ObjectVersion row.
fn version_commits(md: &Mem) -> BTreeSet<Vec<u8>> {
    md.0.lock()
        .unwrap()
        .rows
        .iter()
        .filter(|(k, _)| {
            nv_stx_metadata::key::read_header(k)
                .unwrap()
                .0
                .record_family
                == nv_stx_metadata::authority::FAMILY_OBJECT_VERSION
        })
        .map(|(_, (b, _))| {
            ObjectVersion::decode_body(b, ObjectVersion::SCHEMA_VERSION)
                .unwrap()
                .commit_id
        })
        .collect()
}

/// INV-BIL-05 both ways, once per CommitId: the committed evidence rows name exactly the committed versions' commits,
/// each once.
fn assert_evidence_iff_version(md: &Mem, ctx: &RequestContext) {
    let refs: Vec<Vec<u8>> = evidence_rows(md, ctx)
        .iter()
        .map(|(_, _, e)| lifecycle(e).commit_ref)
        .collect();
    let set: BTreeSet<Vec<u8>> = refs.iter().cloned().collect();
    assert_eq!(
        set.len(),
        refs.len(),
        "at most one evidence row per CommitId"
    );
    assert_eq!(
        set,
        version_commits(md),
        "an evidence row exactly for each committed version"
    );
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// ---------------------------------------------------------------- ALLOW: one row, in the transaction, with the values

/// CT-BIL-06 ALLOW: one metered PUT commits exactly one `metering.evidence` row, in the audit event's partition right
/// after it, with the caller's event ID and the commit's identity; its payload decodes through SEAM-25's codec with
/// the bucket, the owner from the BucketRecord, the actor, `+L`/`+1`, the commit time in ms (Unqualified) and the
/// commit as `commit_ref`. The returned delta is the same value.
#[test]
fn ct_bil_06_a_metered_put_commits_exactly_one_evidence_row_with_its_values() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let c = Case::new(0x11, 0x61, &[5000]);
    let (out, d) = publish_m(&md, &ctx, &c, Metering::Enabled).unwrap();
    let rows = evidence_rows(&md, &ctx);
    assert_eq!(rows.len(), 1);
    let (p, order, ev) = &rows[0];
    let audit = out.audit.unwrap();
    assert_eq!((*p, *order), (audit.partition, audit.commit_order + 1));
    assert_eq!(ev.id, METER_EVENT.to_vec());
    assert_eq!(ev.commit_id, c.commit.as_bytes().to_vec());
    assert_eq!(ev.time_ns, 1_762_000_000_000_000_000);
    let l = lifecycle(ev);
    assert_eq!(l.bucket_id, vec![3; 16]);
    assert_eq!(l.owner_principal, vec![6; 16]);
    assert_eq!(
        l.actor_principal,
        ctx.principal().principal.as_bytes().to_vec()
    );
    assert_eq!(l.transition, 1);
    assert_eq!(l.deltas, vec![ld(1, 5000), ld(3, 1)]);
    assert_eq!((l.effective_ms, l.time_quality), (1_762_000_000_000, 2));
    assert_eq!(l.commit_ref, c.commit.as_bytes().to_vec());
    assert_eq!(
        Some(bil::Body::Lifecycle(l)),
        metering_event::evidence(&d.unwrap()).body
    );
    assert_eq!(out.outbox_events, 2, "the audit event and the evidence");
    assert_evidence_iff_version(&md, &ctx);
}

/// SEAM-25 §3.8 table: versioning decides the transition. Unversioned overwrite: transition 2, `+L_new − L_old`, no
/// version change (an equal length: no delta, the event still written), with the `gc.handoff` in the same emit (3
/// events, evidence last). Versioning Enabled: every PUT is a new version (`+L`, `+1`), nothing handed over.
#[test]
fn versioning_decides_the_transition_and_the_deltas() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    publish_m(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[5000]),
        Metering::Enabled,
    )
    .unwrap();
    let (out, _) = publish_m(
        &md,
        &ctx,
        &Case::new(0x13, 0x63, &[7000]),
        Metering::Enabled,
    )
    .unwrap();
    assert_eq!(out.outbox_events, 3, "audit, gc.handoff, evidence");
    publish_m(
        &md,
        &ctx,
        &Case::new(0x15, 0x65, &[7000]),
        Metering::Enabled,
    )
    .unwrap();
    let rows = evidence_rows(&md, &ctx);
    let got: Vec<(u32, Vec<bil::LevelDelta>)> = rows
        .iter()
        .map(|(_, _, e)| {
            let l = lifecycle(e);
            (l.transition, l.deltas)
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (1, vec![ld(1, 5000), ld(3, 1)]),
            (2, vec![ld(1, 2000)]),
            (2, vec![]),
        ]
    );
    let audit = out.audit.unwrap();
    assert_eq!(rows[1].1, audit.commit_order + 2, "the evidence is last");
    assert_evidence_iff_version(&md, &ctx);

    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Enabled);
    publish_m(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[5000]),
        Metering::Enabled,
    )
    .unwrap();
    let (out, _) = publish_m(
        &md,
        &ctx,
        &Case::new(0x13, 0x63, &[7000]),
        Metering::Enabled,
    )
    .unwrap();
    assert_eq!(
        out.outbox_events, 2,
        "a versioned bucket hands nothing over"
    );
    let got: Vec<(u32, Vec<bil::LevelDelta>)> = evidence_rows(&md, &ctx)
        .iter()
        .map(|(_, _, e)| {
            let l = lifecycle(e);
            (l.transition, l.deltas)
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (1, vec![ld(1, 5000), ld(3, 1)]),
            (1, vec![ld(1, 7000), ld(3, 1)]),
        ]
    );
    assert_evidence_iff_version(&md, &ctx);
}

/// The capture's head rules on held values: a delete-marker head is replaced at `L_old = 0`; a head with no current
/// version replaces nothing (`+L`, `+1`); in a versioning-Enabled bucket an object head is kept (`+L`, `+1`).
#[test]
fn the_capture_counts_a_delete_marker_as_zero_and_an_empty_head_as_nothing() {
    let ctx = context();
    let c = Case::new(0x11, 0x61, &[5000]);
    let req = metered_req(&c, &ctx);
    let head = |kind: EntryKind, current: Vec<u8>| Versioned {
        record: ObjectHead {
            current,
            current_kind: kind as i32,
            summary: Some(HeadSummary {
                logical_length: 900,
                ..Default::default()
            }),
            ..Default::default()
        },
        revision: 1,
    };
    let owner = [6u8; 16];
    let unversioned = MeteredBucket {
        owner: &owner,
        keeps_old_version: false,
    };
    let enabled = MeteredBucket {
        owner: &owner,
        keeps_old_version: true,
    };
    let run = |h: &Versioned<ObjectHead>, b: MeteredBucket<'_>| {
        let d = capture(&req, Some(h), Some(b), Metering::Enabled)
            .unwrap()
            .unwrap();
        (d.transition as u32, d.deltas)
    };
    use nv_stx_kernel::resources::metering::LevelDelta as K;
    let k = |meter_ordinal, delta| K {
        meter_ordinal,
        delta,
    };
    let marker = head(EntryKind::DeleteMarker, vec![0x10; 16]);
    assert_eq!(run(&marker, unversioned), (2, vec![k(1, 5000)]));
    let object = head(EntryKind::Object, vec![0x10; 16]);
    assert_eq!(run(&object, unversioned), (2, vec![k(1, 4100)]));
    assert_eq!(run(&object, enabled), (1, vec![k(1, 5000), k(3, 1)]));
    let empty = head(EntryKind::Object, Vec::new());
    assert_eq!(run(&empty, unversioned), (1, vec![k(1, 5000), k(3, 1)]));
    // disabled: nothing, whatever the head
    assert_eq!(
        capture(&req, Some(&object), None, Metering::Disabled).unwrap(),
        None
    );
}

/// SEAM-25 §3.8 "no lookup" (INV-BIL-05): the BucketRecord is read exactly once per attempt, the fenced read every
/// attempt makes anyway; metering adds no read of it. Two attempts (one conflict): two reads, enabled or disabled.
#[test]
fn the_bucket_record_is_read_once_per_attempt() {
    let ctx = context();
    for m in [Metering::Enabled, Metering::Disabled] {
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        md.0.lock().unwrap().conflict_on.insert(1);
        publish_m(&md, &ctx, &Case::new(0x11, 0x61, &[5000]), m).unwrap();
        let key = BucketRecordKey {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
        }
        .encode(&scope(&ctx))
        .unwrap();
        let s = md.0.lock().unwrap();
        assert_eq!(s.begins, 2, "{m:?}: two attempts");
        assert_eq!(s.reads_of.get(&key).copied(), Some(2), "{m:?}");
    }
}

// ---------------------------------------------------------------- atomicity, both ways

/// INV-BIL-05 DENY: a commit that fails undetermined with nothing applied, an outbox that refuses the emit
/// (`MD_OUTBOX_BACKPRESSURE`) and a marker write that fails: each leaves no version row and no evidence row.
#[test]
fn deny_a_failed_commit_emit_or_marker_write_leaves_neither_version_nor_evidence() {
    let ctx = context();
    let c = Case::new(0x11, 0x61, &[5000]);
    /// (where the fault is, how it is armed, the publication's answer)
    type Fault<'a> = (&'a str, &'a dyn Fn(&mut Store), nv_stx_errors::ErrorCode);
    let cases: [Fault<'_>; 3] = [
        (
            "commit",
            &|s| {
                s.ambiguous_on.insert(1);
            },
            io::IO_COMMIT_AMBIGUOUS,
        ),
        (
            "emit_all",
            &|s| {
                s.fail_outbox_put = Some(md::MD_OUTBOX_BACKPRESSURE);
            },
            md::MD_OUTBOX_BACKPRESSURE,
        ),
        (
            "marker",
            &|s| {
                s.fail_marker_on.insert(1);
            },
            md::MD_QUORUM_UNAVAILABLE,
        ),
    ];
    for (at, arm, code) in cases {
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        arm(&mut md.0.lock().unwrap());
        let e = publish_m(&md, &ctx, &c, Metering::Enabled).unwrap_err();
        assert_eq!(e.code(), code, "{at}");
        assert!(evidence_rows(&md, &ctx).is_empty(), "{at}: no evidence");
        assert!(version_commits(&md).is_empty(), "{at}: no version");
        assert!(md.0.lock().unwrap().markers.is_empty(), "{at}: no marker");
        // ALLOW pair: the same store, the fault cleared, publishes the version with its one row
        {
            let mut s = md.0.lock().unwrap();
            s.ambiguous_on.clear();
            s.fail_outbox_put = None;
            s.fail_marker_on.clear();
        }
        publish_m(&md, &ctx, &c, Metering::Enabled).unwrap();
        assert_eq!(evidence_rows(&md, &ctx).len(), 1, "{at}");
        assert_evidence_iff_version(&md, &ctx);
    }
}

/// INV-IO-52 with INV-BIL-05: three conflicts, then a commit: four attempts, exactly one evidence row.
#[test]
fn three_conflicts_then_a_commit_write_exactly_one_row() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    md.0.lock().unwrap().conflict_on = (1..=3).collect();
    publish_m(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[5000]),
        Metering::Enabled,
    )
    .unwrap();
    assert_eq!(md.0.lock().unwrap().commits, 4);
    assert_eq!(evidence_rows(&md, &ctx).len(), 1);
    assert_evidence_iff_version(&md, &ctx);
}

/// Once per CommitId (INV-IO-21): a commit applied whose answer is lost has its evidence row with its version (the
/// "every version has its evidence" direction), and re-publishing the same request answers `IO_COMMIT_AMBIGUOUS` and
/// adds nothing: still one row.
#[test]
fn a_lost_answer_keeps_its_evidence_and_a_republish_adds_none() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    md.0.lock().unwrap().applied_ambiguous_on.insert(1);
    let c = Case::new(0x11, 0x61, &[5000]);
    let e = publish_m(&md, &ctx, &c, Metering::Enabled).unwrap_err();
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    assert_eq!(evidence_rows(&md, &ctx).len(), 1);
    assert_evidence_iff_version(&md, &ctx);
    let e = publish_m(&md, &ctx, &c, Metering::Enabled).unwrap_err();
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    assert_eq!(evidence_rows(&md, &ctx).len(), 1);
    assert_evidence_iff_version(&md, &ctx);
}

// ---------------------------------------------------------------- refused publications count nothing

/// A refusing gate (the D36 permit-view fold).
#[derive(Debug)]
struct Refuse;

impl PublishGate for Refuse {
    fn admit(&self, _: &GateFacts<'_>) -> Result<(), NvStxError> {
        Err(NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build())
    }
}

/// DENY: G3 failing on the current head, a refusing PublishGate and a bucket no longer accepting writes count nothing:
/// the refused PUT adds no evidence row (the earlier version's one row stays the only one).
#[test]
fn deny_a_refused_publication_counts_nothing() {
    let ctx = context();
    // G3: If-None-Match * over a present head
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    publish_m(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[5000]),
        Metering::Enabled,
    )
    .unwrap();
    let c = Case::new(0x13, 0x63, &[10]).with(PutCondition::IfNoneMatchAny);
    let e = publish_m(&md, &ctx, &c, Metering::Enabled).unwrap_err();
    assert_eq!(e.code(), io::IO_PRECONDITION_FAILED);
    assert_eq!(evidence_rows(&md, &ctx).len(), 1, "G3");
    assert_evidence_iff_version(&md, &ctx);

    // the PublishGate
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let c = Case::new(0x11, 0x61, &[5000]);
    let mut req = metered_req(&c, &ctx);
    req.gate = Some(&Refuse);
    let e = block_on(publish_metered_paced(
        &md,
        &req,
        &TestPacer::new(),
        Metering::Enabled,
    ))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert!(evidence_rows(&md, &ctx).is_empty(), "gate");
    assert!(version_commits(&md).is_empty(), "gate");

    // a Deleting bucket
    let md = Mem::default();
    seed_bucket_in(&md, &ctx, Versioning::Unversioned, BucketState::Deleting);
    let e = publish_m(&md, &ctx, &c, Metering::Enabled).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert!(evidence_rows(&md, &ctx).is_empty(), "deleting");
    assert!(version_commits(&md).is_empty(), "deleting");
}

/// Owner ruling STOP-5 (accepted by the SEAM-05 owner): DENY: with metering on, a PUT into a Suspended bucket is refused
/// `ERR_FEATURE_DISABLED` (`Effect::None`) before the attempt's first write: no row of any kind, no commit, no evidence.
/// PRESERVE: metering off, the same PUT publishes as before, with no evidence. ALLOW: Enabled and Unversioned buckets
/// with metering on publish with their evidence row.
#[test]
fn deny_a_suspended_bucket_is_refused_with_metering_on_and_unchanged_with_it_off() {
    let ctx = context();
    let c = Case::new(0x11, 0x61, &[5000]);
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Suspended);
    let before = md.0.lock().unwrap().rows.clone();
    let e = publish_m(&md, &ctx, &c, Metering::Enabled).unwrap_err();
    assert_eq!(e.code(), err::ERR_FEATURE_DISABLED);
    assert_eq!(e.effect(), Effect::None);
    {
        let s = md.0.lock().unwrap();
        assert_eq!(s.rows, before, "nothing written");
        assert_eq!(
            (s.begins, s.commits),
            (1, 0),
            "one attempt, never committed or retried"
        );
    }

    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Suspended);
    let (out, d) = publish_m(&md, &ctx, &c, Metering::Disabled).unwrap();
    assert_eq!((out.version_seq, d), (1, None));
    assert!(evidence_rows(&md, &ctx).is_empty());
    assert_eq!(version_commits(&md).len(), 1);

    for v in [Versioning::Enabled, Versioning::Unversioned] {
        let md = Mem::default();
        seed_bucket(&md, &ctx, v);
        publish_m(&md, &ctx, &c, Metering::Enabled).unwrap();
        assert_eq!(evidence_rows(&md, &ctx).len(), 1, "{v:?}");
        assert_evidence_iff_version(&md, &ctx);
    }
}

/// DENY: metering on with no evidence event ID (a wiring fault) and metering on with no BucketRecord (an owner it
/// cannot name) are `ERR_INTERNAL`; the first before any transaction, even for a chunked PUT (no chunk is staged).
#[test]
fn deny_an_enabled_publication_with_no_event_id_or_no_owner() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let c = Case::new(0x11, 0x61, &vec![10; 40]);
    let chunks: Vec<ChunkIds> = (0..chunk_count(40))
        .map(|i| {
            let i = u8::try_from(i).unwrap();
            ChunkIds {
                commit_id: CommitId::from_bytes([0xD0 + i; 16]).unwrap(),
                manifest_id: ManifestId::from_bytes([0xE0 + i; 16]).unwrap(),
            }
        })
        .collect();
    let mut req = c.req(&ctx);
    req.chunks = &chunks;
    let e = block_on(publish_metered_paced(
        &md,
        &req,
        &TestPacer::new(),
        Metering::Enabled,
    ))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert_eq!(
        md.0.lock().unwrap().begins,
        0,
        "no transaction, no chunk staged"
    );

    let md = Mem::default();
    let e = publish_m(
        &md,
        &ctx,
        &Case::new(0x11, 0x61, &[5000]),
        Metering::Enabled,
    )
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    assert!(evidence_rows(&md, &ctx).is_empty());
    assert!(version_commits(&md).is_empty());
}

// ---------------------------------------------------------------- bounds, PRESERVE, INV-BIL-29

/// SEAM-03 INV-MD-08 / SEAM-05 INV-IO-04: the largest single publication transaction with metering on (an unversioned
/// overwrite of [`MAX_INLINE_RECORDS`] records with ten tags and an `object.committed` event: four outbox events)
/// writes at most 256 mutations and 1 MiB, the marker included.
#[test]
fn the_largest_metered_publication_stays_within_the_transaction_bounds() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    publish_m(&md, &ctx, &Case::new(0x11, 0x61, &[10]), Metering::Enabled).unwrap();
    let tags = (0..10u8)
        .map(|i| {
            let mut k = vec![b'k'; 128];
            k[0] = b'a' + i;
            (k, vec![b'v'; 256])
        })
        .collect();
    let c =
        Case::new(0x13, 0x63, &vec![10; MAX_INLINE_RECORDS as usize]).with_metadata(PutMetadata {
            tags,
            ..PutMetadata::default()
        });
    let mut req = metered_req(&c, &ctx);
    req.committed_event_id = Some(OutboxEventId::from_bytes([0x26; 16]).unwrap());
    let (out, _) = block_on(publish_metered_paced(
        &md,
        &req,
        &TestPacer::new(),
        Metering::Enabled,
    ))
    .unwrap();
    assert_eq!(
        out.outbox_events, 4,
        "audit, gc.handoff, object.committed, evidence"
    );
    let s = md.0.lock().unwrap();
    let last = s.applied.last().unwrap();
    // the marker row: its body as encoded, and a key bound well above its real length (header, IDs, key bytes)
    let mut marker_body = Vec::new();
    s.markers
        .last()
        .unwrap()
        .encode_body(&mut marker_body)
        .unwrap();
    let marker_bytes = marker_body.len() + 2 * 1024;
    let mutations = last.len() + 1;
    let bytes: usize = last.iter().map(|(k, b)| k.len() + b.len()).sum::<usize>() + marker_bytes;
    assert!(
        mutations <= usize::from(MAX_MUTATIONS),
        "{mutations} mutations"
    );
    assert!(bytes <= MAX_WRITE_BYTES as usize, "{bytes} bytes");
    drop(s);
    assert_eq!(evidence_rows(&md, &ctx).len(), 2);
}

/// PRESERVE (SEAM-25 §3.22.4, the default): metering disabled, the write set is byte-identical to [`publish`]'s, even
/// with an evidence event ID named, for a new key and an unversioned overwrite; no evidence row is written.
#[test]
fn preserve_disabled_metering_writes_exactly_what_publish_writes() {
    let ctx = context();
    let plain = Mem::default();
    let metered = Mem::default();
    for md in [&plain, &metered] {
        seed_bucket(md, &ctx, Versioning::Unversioned);
    }
    for (g, commit) in [(0x11, 0x61), (0x13, 0x63)] {
        let c = Case::new(g, commit, &[5000]);
        let a = block_on(publish_paced(&plain, &c.req(&ctx), &TestPacer::new())).unwrap();
        let (b, d) = publish_m(&metered, &ctx, &c, Metering::Disabled).unwrap();
        assert_eq!((a, None), (b, d));
    }
    assert_eq!(
        plain.0.lock().unwrap().rows,
        metered.0.lock().unwrap().rows,
        "byte-identical write sets"
    );
    assert!(evidence_rows(&metered, &ctx).is_empty());
}

/// INV-BIL-29 (scan): a PUT of a 1,024-byte key made of a marker pattern commits an evidence payload in which neither
/// the marker nor the version's generation appears. ALLOW pair: the scan finds the marker where it is (the key row).
#[test]
fn inv_bil_29_the_evidence_payload_never_carries_the_key_or_the_version() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let marker = b"KEYMARK!";
    let key = marker.repeat(128);
    assert_eq!(key.len(), 1024);
    let mut c = Case::new(0x11, 0x61, &[5000]);
    c.put.key = ObjectKey::from_wire_bytes(&key).unwrap();
    publish_m(&md, &ctx, &c, Metering::Enabled).unwrap();
    let rows = evidence_rows(&md, &ctx);
    assert_eq!(rows.len(), 1);
    let data = &rows[0].2.data;
    assert!(!contains(data, marker), "no key bytes in the payload");
    assert!(!contains(data, c.put.generation.as_bytes()), "no version");
    // the scan is not vacuous: the marker is in the committed head key
    assert!(
        md.0.lock()
            .unwrap()
            .rows
            .keys()
            .any(|k| contains(k, marker))
    );
}
