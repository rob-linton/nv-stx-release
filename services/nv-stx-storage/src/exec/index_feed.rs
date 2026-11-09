//! S4.2 slice (d), storage half: the built-in `content_type` index consumer (SEAM-03 §3.11, §3.12; the XO's async
//! ruling of 8 November 2026: the index is `required = false`, so its IndexEntry `0x50` rows are written by this outbox
//! consumer, never by the publication transaction). With the index enabled (`namespace_profiles.content_type_index`),
//! every PutObject publication and every CompleteMultipartUpload writes its version's `object.committed` event in its
//! own transaction, as for the `object.committed` feed ([`super::committed_feed`], whose queue, tick and note shape
//! this module follows). After the commit the PUT (or Complete) arm queues the namespace and partition here
//! ([`IndexFeed::committed`]); every [`INDEX_TICK`] a background thread ([`IndexFeed::run_once`]) drains each queued
//! partition, a page of at most [`PAGE`] events at a time:
//! 1. one metadata transaction reads the consumer row [`CONSUMER`] (OutboxConsumer `0x72`), the partition's outbox
//!    events after its `acked_order` (SEAM-03 `outbox_after`), and for each `object.committed` event the version
//!    (ObjectVersion `0x11`) to take its `content_type`; it is rolled back;
//! 2. a second transaction puts one IndexEntry `0x50` per event whose version still exists and has a non-empty, utf8
//!    content type, puts the built-in IndexDefinition `0x51` of each bucket the page names (created `Building` when absent)
//!    with its watermark's frontier entry for this partition set to the page's last commit order, advances the cursor
//!    (guarded by the row's revision) and commits with a standalone PublicationMarker.
//!
//! Entries, watermarks and the cursor commit together, so a crash repeats the page with the same keys and values
//! (idempotent). Gone versions, delete markers, versions without a content type and undecodable payloads advance the
//! cursor with no entry. A page holds at most [`PAGE`] events, so its write set stays inside SEAM-03's bounds: at most
//! [`PAGE`] entries, [`PAGE`] definitions, the cursor and the marker (≤ 202 of 256 mutations; an entry key is at most
//! ~4 KiB, so ≤ ~410 KiB of 1 MiB).
//!
//! Residuals (named for the query and backfill slices): the watermark of a bucket advances only on a page that names
//! that bucket, so another bucket's watermark can lag the partition (behind, never ahead: a search reports less than
//! complete, never false-complete); a definition is created `Building` when this consumer first sees its bucket and stays
//! so (a search refuses it with `MD_INDEX_NOT_READY`, INV-MD-28) until backfill (slice (e)) has indexed the objects
//! published before the index was enabled and flips it `Ready`; a stored state is never changed here; an entry whose version is later
//! deleted or overwritten is not removed (the query must resolve each hit's generation). As the feed's: a namespace is
//! drained again only after a PUT notes it in this process (the first note queues all its partitions).
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    GuardedTxn, IndexDefinitionKey, IndexEntryKey, MarkerPut, MetadataAuthority, MetadataScope,
    ObjectVersionKey, OutboxConsumerKey, RecordKey, TxnOptions, commit_placed,
};
use nv_stx_metadata::key::IndexValue;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::index::{
    FIELD_CONTENT_TYPE, IndexDefinition, IndexEntry, IndexState, IndexWatermark,
};
use nv_stx_metadata::records::outbox::{OutboxConsumer, event_type};
use nv_stx_metadata::records::publication::{
    EntryKind, MarkerOutcome, ObjectVersion, PublicationMarker,
};
use nv_stx_object_io::pipeline::committed_event::Committed;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    BucketId, CommitKind, InternalGenerationKind, OutboxEventId, OutboxEventKind,
};

use super::entropy::OsEntropy;

/// How often the index thread looks for queued partitions.
pub(crate) const INDEX_TICK: Duration = Duration::from_millis(200);
/// The consumer ID of the index's cursor rows (SEAM-03 §3.12; 1..=64 printable ASCII).
pub(crate) const CONSUMER: &str = "md.index.content-type";
/// The most outbox events one page reads (module doc: keeps the write set inside SEAM-03's bounds).
pub(crate) const PAGE: u32 = 100;
/// One step's metadata deadline.
const STEP_DEADLINE: Duration = Duration::from_secs(10);
/// The most namespaces the consumer tracks.
const NAMESPACES_CAP: usize = 1_024;
const PARTITIONS: u16 = nv_stx_metadata::authority::OUTBOX_PARTITIONS;
/// The PublicationMarker key of an index commit.
const MARKER_KEY: &[u8] = b"content-type-index-feed";

type NsKey = ([u8; 16], [u8; 16]);

/// A namespace the consumer has seen, with the latest kernel-minted context and bucket handed over for it.
struct Space {
    ctx: RequestContext,
    bucket: BucketId,
    dirty: BTreeSet<u16>,
}

/// What one [`IndexFeed::run_once`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IndexRun {
    /// IndexEntry rows put.
    pub(crate) indexed: usize,
    /// Pages committed.
    pub(crate) pages: usize,
    /// Pages that failed (retried on the next tick).
    pub(crate) failed: usize,
}

/// The built-in content-type index consumer: the namespaces and partitions queued for indexing.
#[derive(Default)]
pub(crate) struct IndexFeed {
    spaces: Mutex<HashMap<NsKey, Space>>,
}

impl core::fmt::Debug for IndexFeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IndexFeed").finish_non_exhaustive()
    }
}

impl IndexFeed {
    /// A fresh `object.committed` event ID for one publication (SEAM-02 0x0022, the storage kernel's); `None` when the
    /// entropy source fails, and the PUT then refuses (`ERR_INTERNAL`) rather than commit without its event.
    pub(crate) fn event_id(&self) -> Option<OutboxEventId> {
        ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new()).ok()
    }

    /// After a publication committed its events in `partition`: queue the partition. A namespace seen for the first
    /// time queues all its partitions (the resume after a restart).
    pub(crate) fn committed(&self, ctx: &RequestContext, bucket: BucketId, partition: u16) {
        let Ok(mut spaces) = self.spaces.lock() else {
            return;
        };
        let s = ctx.scope();
        let ns = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
        if let Some(space) = spaces.get_mut(&ns) {
            space.ctx = ctx.clone();
            space.bucket = bucket;
            space.dirty.insert(partition);
        } else if spaces.len() < NAMESPACES_CAP {
            spaces.insert(
                ns,
                Space {
                    ctx: ctx.clone(),
                    bucket,
                    dirty: (0..PARTITIONS).collect(),
                },
            );
        } else {
            tracing::warn!(
                "content-type index: namespace table full; this namespace is not indexed"
            );
        }
    }

    /// After a publication whose outbox position is not known committed (a reconcile settled it): queue every
    /// partition of its namespace.
    pub(crate) fn committed_somewhere(&self, ctx: &RequestContext, bucket: BucketId) {
        for p in 0..PARTITIONS {
            self.committed(ctx, bucket, p);
        }
    }

    /// After a publication failed with `e`: an error that names a reconcile (the commit may have landed) queues every
    /// partition, so a committed event is indexed even when no reconcile settles it.
    pub(crate) fn publish_failed(&self, ctx: &RequestContext, bucket: BucketId, e: &NvStxError) {
        if e.reconcile().is_some() {
            self.committed_somewhere(ctx, bucket);
        }
    }

    /// Drains every queued partition once (page after page while a partition has more), and re-queues one whose page
    /// failed.
    pub(crate) async fn run_once<M: MetadataAuthority>(&self, md: &M) -> IndexRun {
        let work: Vec<(NsKey, RequestContext, BucketId, Vec<u16>)> = match self.spaces.lock() {
            Ok(mut spaces) => spaces
                .iter_mut()
                .filter(|(_, s)| !s.dirty.is_empty())
                .map(|(ns, s)| {
                    (
                        *ns,
                        s.ctx.clone(),
                        s.bucket,
                        std::mem::take(&mut s.dirty).into_iter().collect(),
                    )
                })
                .collect(),
            Err(_) => return IndexRun::default(),
        };
        let mut run = IndexRun::default();
        for (ns, ctx, bucket, partitions) in work {
            for p in partitions {
                loop {
                    let scope = MetadataScope::for_maintenance(
                        &ctx,
                        Deadline::after(Instant::now(), STEP_DEADLINE),
                    );
                    match self.drain_page(md, &scope, bucket, p, &mut run).await {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(e) => {
                            tracing::warn!(partition = p, code = %e.code(), "content-type index: a page failed; retried next tick");
                            run.failed = run.failed.saturating_add(1);
                            self.requeue(ns, p);
                            break;
                        }
                    }
                }
            }
        }
        run
    }

    fn requeue(&self, ns: NsKey, partition: u16) {
        if let Ok(mut spaces) = self.spaces.lock()
            && let Some(s) = spaces.get_mut(&ns)
        {
            s.dirty.insert(partition);
        }
    }

    /// Steps 1-2 of the module doc for one page of `partition`; `true` when the page was full (read the next).
    async fn drain_page<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        partition: u16,
        run: &mut IndexRun,
    ) -> Result<bool, NvStxError> {
        let ck = OutboxConsumerKey {
            consumer_id: CONSUMER.into(),
            partition,
        };
        // step 1: read, then roll back
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let page = read_page(&mut t, scope, &ck, partition).await;
        let _ = t.rollback().await;
        let page = page?;
        if page.last == page.acked {
            return Ok(false);
        }
        // step 2: entries, watermarks and the cursor in one commit
        let indexed = page.entries.len();
        write_page(md, scope, bucket, &ck, partition, &page).await?;
        run.indexed = run.indexed.saturating_add(indexed);
        run.pages = run.pages.saturating_add(1);
        Ok(page.full)
    }
}

/// One page read in step 1: the cursor, the page's last commit order (`acked` when it is empty), the entries to put,
/// the buckets its `object.committed` events name, and whether the page was full.
struct Page {
    acked: u64,
    last: u64,
    entries: Vec<IndexEntryKey>,
    buckets: BTreeSet<BucketId>,
    full: bool,
}

async fn read_page<T: GuardedTxn + Send>(
    t: &mut T,
    scope: &MetadataScope,
    ck: &OutboxConsumerKey,
    partition: u16,
) -> Result<Page, NvStxError> {
    let acked = t
        .get::<OutboxConsumer>(ck)
        .await?
        .map_or(0, |c| c.record.acked_order);
    let rows = t.outbox_after(partition, acked, PAGE).await?;
    let full = rows.len() >= PAGE as usize;
    let last = rows.last().map_or(acked, |(k, _)| k.commit_order);
    let wanted = event_type(EventClass::ObjectCommitted);
    let mut entries = Vec::new();
    let mut buckets = BTreeSet::new();
    for (k, ev) in rows {
        if ev.r#type != wanted {
            continue;
        }
        let Some(c) = Committed::decode(&ev.data) else {
            tracing::warn!(
                partition,
                order = k.commit_order,
                "content-type index: an event payload does not decode; skipped"
            );
            continue;
        };
        buckets.insert(c.bucket);
        let version = t
            .get::<ObjectVersion>(&ObjectVersionKey {
                bucket: c.bucket,
                key: c.key.clone(),
                generation: c.generation,
            })
            .await?;
        let Some(v) = version.map(|v| v.record) else {
            tracing::debug!(
                partition,
                order = k.commit_order,
                "content-type index: the version is gone; no entry"
            );
            continue;
        };
        if v.kind == EntryKind::DeleteMarker as i32 || v.content_type.is_empty() {
            continue;
        }
        let Ok(value) = String::from_utf8(v.content_type) else {
            tracing::warn!(
                partition,
                order = k.commit_order,
                "content-type index: a content type is not utf8; no entry"
            );
            continue;
        };
        let entry = IndexEntryKey {
            bucket: c.bucket,
            field_id: FIELD_CONTENT_TYPE,
            value: IndexValue::Str(value),
            key: c.key,
            generation: c.generation,
        };
        // a key the codec refuses (past the 4,096-byte bound) is skipped here, so it never fails the page's commit
        if let Err(e) = entry.encode(scope) {
            tracing::warn!(partition, order = k.commit_order, code = %e.code(), "content-type index: the entry key does not encode; no entry");
            continue;
        }
        entries.push(entry);
    }
    Ok(Page {
        acked,
        last,
        entries,
        buckets,
        full,
    })
}

/// Step 2: puts `page`'s entries and definitions and moves the cursor from `page.acked` to `page.last`, refusing
/// (`ERR_INTERNAL`, retried) when the row moved meanwhile.
async fn write_page<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    ck: &OutboxConsumerKey,
    partition: u16,
    page: &Page,
) -> Result<(), NvStxError> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let queued = async {
        // SEAM-03 INV-MD-16: the cursor row is locked before it is written
        let cursor = t.get_for_update::<OutboxConsumer>(ck).await?;
        let (acked, revision, fence) = cursor.as_ref().map_or((0, None, 1), |c| {
            (
                c.record.acked_order,
                Some(c.revision),
                c.record.consumer_fence,
            )
        });
        if acked != page.acked {
            return Err(internal("the cursor moved while its page was indexed"));
        }
        let snapshot_ts = t.start_ts();
        for b in &page.buckets {
            let dk = IndexDefinitionKey {
                bucket: *b,
                field_id: FIELD_CONTENT_TYPE,
            };
            // SEAM-03 INV-MD-16: the definition is locked before its watermark is written
            let (def, rev) = match t.get_for_update::<IndexDefinition>(&dk).await? {
                Some(v) => (v.record, Some(v.revision)),
                // SEAM-03 INV-MD-28: never Ready on first sight; objects published before the index was enabled have
                // no entries, so only backfill (slice (e)) may declare the bucket complete. A stored state is kept.
                None => (
                    IndexDefinition::builtin_content_type(
                        *b.as_bytes(),
                        IndexState::Building,
                        None,
                    ),
                    None,
                ),
            };
            let mut frontier = def
                .watermark
                .as_ref()
                .map_or_else(|| vec![0; usize::from(PARTITIONS)], |w| w.frontier.clone());
            if frontier.len() != usize::from(PARTITIONS) {
                return Err(internal(
                    "a stored index watermark names another partition count",
                ));
            }
            // SEAM-03 INV-MD-28: the watermark names exactly what the entries reflect (Frontier v1, never ahead)
            if let Some(f) = frontier.get_mut(usize::from(partition)) {
                *f = (*f).max(page.last);
            }
            let def = IndexDefinition {
                watermark: Some(IndexWatermark {
                    snapshot_ts,
                    frontier,
                }),
                ..def
            };
            t.put_if_revision(&dk, &def, rev)?;
        }
        for k in &page.entries {
            t.put(k, &IndexEntry {})?;
        }
        let now_ns = i64::try_from(crate::acceptor::bed_system_clock().0)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        t.put_if_revision(
            ck,
            &OutboxConsumer {
                consumer_id: CONSUMER.into(),
                mandatory: false,
                class_filter: vec![EventClass::ObjectCommitted.as_str().into()],
                max_evidence_version: 0,
                acked_order: page.last,
                consumer_fence: fence,
                updated_ns: now_ns,
            },
            revision,
        )?;
        Ok::<_, NvStxError>(())
    }
    .await;
    if let Err(e) = queued {
        let _ = t.rollback().await;
        return Err(e);
    }
    // SEAM-20 INV-ERR-13: a writing commit carries its reconcile identity
    let marker = PublicationMarker {
        commit_id: mint_bytes::<CommitKind>()?.to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: MARKER_KEY.to_vec(),
        generation: mint_bytes::<InternalGenerationKind>()?.to_vec(),
        expires_after_ns: 0,
    };
    // D37 K1: an index commit publishes no object; its marker stays at `0x16 commit_id`
    commit_placed(t, MarkerPut::standalone, marker).await?;
    Ok(())
}

fn internal(why: &'static str) -> NvStxError {
    tracing::warn!(why, "content-type index: a step was refused");
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// A fresh storage-kernel ID of kind `K` (SEAM-02 INV-DM-24: random, never derived; an entropy failure is an error).
fn mint_bytes<K: ids::IssuedBy<Storage>>() -> Result<[u8; 16], NvStxError> {
    ids::mint::<Storage, K>(&mut OsEntropy::new())
        .map(|id| *id.as_bytes())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

// the run loop over the audit sealer's in-memory metadata double: entries, watermark, cursor, idempotence
#[cfg(test)]
mod tests;
