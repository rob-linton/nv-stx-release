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
//! A definition is created `Building` when this consumer first sees its bucket, and a page that leaves a definition
//! `Building` queues its bucket's backfill ([`backfill_page`]): it indexes the objects published before the index was
//! enabled from their heads and then flips it `Ready` (INV-MD-28). The backfill's position (the last object key it
//! indexed) is stored in the definition itself (`backfill_after`), committed with each page's entries, so a restarted
//! process continues where the last committed page stopped; the flip to `Ready` clears it. The first drain of a
//! namespace in this process also reads that namespace's definitions ([`IndexFeed::run_once`]) and queues a backfill
//! for every one still `Building`, whether or not a page names its bucket.
//!
//! Residuals: the watermark of a bucket advances only on a page that names that bucket, so another bucket's watermark
//! can lag the partition (behind, never ahead: a search reports less than complete, never false-complete); the consumer
//! never changes a stored state; an entry whose version is later deleted or overwritten is not removed (the query must
//! resolve each hit's generation). As the feed's: a namespace is drained (and its `Building` definitions picked up)
//! only after a PUT notes it in this process (the first note queues all its partitions), so after a restart an
//! interrupted backfill waits for one PUT into its namespace.
//!
//! S6.25 (F) residual (SEAM-14 ruling 2 Q2, 10 November 2026): this feed stays commit-driven. Unlike the committed feed
//! it has no outbox-grant path for an idle namespace: its IndexEntry `0x50` and IndexDefinition `0x51` writes are
//! admitted under neither `OutboxScan` nor `FeedDelivery`, so an idle namespace's undelivered index events wait for its
//! next PUT. A later slice brings its own grant purpose for them.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    GuardedTxn, IndexDefinitionKey, IndexEntryKey, MarkerPut, MetadataAuthority, MetadataScope,
    ObjectVersionKey, OutboxConsumerKey, OutboxConsumerPage, RecordKey, TxnOptions, commit_placed,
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
    BucketId, CommitKind, InternalGenerationId, InternalGenerationKind, OutboxEventId,
    OutboxEventKind,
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
/// A backfill job: the namespace and the bucket.
type JobKey = (NsKey, [u8; 16]);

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
    /// IndexEntry rows the backfill put.
    pub(crate) backfilled: usize,
    /// Definitions the backfill declared `Ready`.
    pub(crate) readied: usize,
}

/// A bucket whose definition is `Building`, with the context its backfill runs under (the position is stored in the
/// definition's `backfill_after`).
struct Backfill {
    ctx: RequestContext,
}

/// The most backfill pages one bucket takes per tick, so the consumer keeps its turn.
const BACKFILL_PAGES_PER_TICK: usize = 16;
/// The most IndexDefinition rows one pick-up read returns (SEAM-03's range-read bound).
const DEFINITIONS_PAGE: u32 = nv_stx_metadata::authority::MAX_OUTBOX_READ;

/// The built-in content-type index consumer: the namespaces and partitions queued for indexing, the buckets whose
/// definitions are being backfilled, and the namespaces whose `Building` definitions were picked up in this process.
pub(crate) struct IndexFeed {
    spaces: Mutex<HashMap<NsKey, Space>>,
    backfill: Mutex<HashMap<JobKey, Backfill>>,
    swept: Mutex<HashSet<NsKey>>,
    /// (P3b-2 S2) The cursor's `updated_ns` clock: a tick with no reading skips, writing nothing.
    stamp: crate::stamp::TickStamp,
}

impl core::fmt::Debug for IndexFeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IndexFeed").finish_non_exhaustive()
    }
}

impl IndexFeed {
    /// An index consumer with nothing queued, stamping its cursor from `stamp`.
    pub(crate) fn new(stamp: crate::stamp::StampClock) -> Self {
        Self {
            spaces: Mutex::default(),
            backfill: Mutex::default(),
            swept: Mutex::default(),
            stamp: crate::stamp::TickStamp::new(stamp, "content-type index"),
        }
    }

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
        // P3b-2 S2: no reading, no tick (the queued partitions stay queued for the next)
        if !self.stamp.ready() {
            return IndexRun::default();
        }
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
            self.pick_up_building(md, ns, &ctx, &mut run).await;
            for p in partitions {
                loop {
                    let scope = MetadataScope::for_maintenance(
                        &ctx,
                        Deadline::after(Instant::now(), STEP_DEADLINE),
                    );
                    match self.drain_page(md, &scope, bucket, p, &mut run).await {
                        Ok((full, building)) => {
                            self.note_building(ns, &ctx, building);
                            if !full {
                                break;
                            }
                        }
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

    /// Runs the queued backfills once ([`Self::run_backfills`]); the index thread calls it after [`Self::run_once`].
    pub(crate) async fn backfill_once<M: MetadataAuthority>(&self, md: &M) -> IndexRun {
        let mut run = IndexRun::default();
        self.run_backfills(md, &mut run).await;
        run
    }

    /// Queues a backfill for each bucket of `ns` whose definition a page left `Building` (once per bucket).
    fn note_building(&self, ns: NsKey, ctx: &RequestContext, building: Vec<BucketId>) {
        if building.is_empty() {
            return;
        }
        if let Ok(mut jobs) = self.backfill.lock() {
            for b in building {
                jobs.entry((ns, *b.as_bytes()))
                    .or_insert_with(|| Backfill { ctx: ctx.clone() });
            }
        }
    }

    /// The first drain of `ns` in this process: reads the namespace's IndexDefinition rows (SEAM-03
    /// `index_definitions_after`, page by page) and queues a backfill for every built-in content-type definition still
    /// `Building`, so a backfill a restart interrupted resumes from its stored position even when no page names its
    /// bucket. A failed read leaves `ns` unswept and re-queues its partition 0, so the next tick tries again.
    async fn pick_up_building<M: MetadataAuthority>(
        &self,
        md: &M,
        ns: NsKey,
        ctx: &RequestContext,
        run: &mut IndexRun,
    ) {
        match self.swept.lock() {
            Ok(s) if !s.contains(&ns) => {}
            _ => return,
        }
        let mut after = None;
        let mut building = Vec::new();
        loop {
            let scope =
                MetadataScope::for_maintenance(ctx, Deadline::after(Instant::now(), STEP_DEADLINE));
            let page = async {
                let mut t = md
                    .begin(&scope, TxnOptions::publication(scope.deadline()))
                    .await?;
                let rows = t.index_definitions_after(after, DEFINITIONS_PAGE).await;
                let _ = t.rollback().await;
                rows
            }
            .await;
            let rows = match page {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!(code = %e.code(), "content-type index: the definitions of a namespace could not be read; retried next tick");
                    run.failed = run.failed.saturating_add(1);
                    self.requeue(ns, 0);
                    return;
                }
            };
            let full = rows.len() >= DEFINITIONS_PAGE as usize;
            after = rows.last().map(|(k, _)| *k);
            building.extend(
                rows.into_iter()
                    .filter(|(k, d)| {
                        k.field_id == FIELD_CONTENT_TYPE && d.state == IndexState::Building as u32
                    })
                    .map(|(k, _)| k.bucket),
            );
            if !full {
                break;
            }
        }
        self.note_building(ns, ctx, building);
        if let Ok(mut s) = self.swept.lock() {
            s.insert(ns);
        }
    }

    /// Up to [`BACKFILL_PAGES_PER_TICK`] backfill pages of each queued bucket; a finished job (its definition
    /// `Ready`, or no longer `Building`) leaves the queue, a failed page is retried next tick from the stored position.
    async fn run_backfills<M: MetadataAuthority>(&self, md: &M, run: &mut IndexRun) {
        let jobs: Vec<(JobKey, RequestContext)> = match self.backfill.lock() {
            Ok(jobs) => jobs.iter().map(|(k, j)| (*k, j.ctx.clone())).collect(),
            Err(_) => return,
        };
        for (job, ctx) in jobs {
            let Ok(bucket) = BucketId::from_bytes(job.1) else {
                continue;
            };
            let mut done = false;
            for _ in 0..BACKFILL_PAGES_PER_TICK {
                let scope = MetadataScope::for_maintenance(
                    &ctx,
                    Deadline::after(Instant::now(), STEP_DEADLINE),
                );
                match backfill_page(md, &scope, bucket).await {
                    Ok(Backfilled::More { indexed }) => {
                        run.backfilled = run.backfilled.saturating_add(indexed);
                    }
                    Ok(Backfilled::Done { indexed, readied }) => {
                        run.backfilled = run.backfilled.saturating_add(indexed);
                        if readied {
                            run.readied = run.readied.saturating_add(1);
                        }
                        done = true;
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(code = %e.code(), "content-type index: a backfill page failed; retried next tick");
                        run.failed = run.failed.saturating_add(1);
                        break;
                    }
                }
            }
            if done && let Ok(mut jobs) = self.backfill.lock() {
                jobs.remove(&job);
            }
        }
    }

    fn requeue(&self, ns: NsKey, partition: u16) {
        if let Ok(mut spaces) = self.spaces.lock()
            && let Some(s) = spaces.get_mut(&ns)
        {
            s.dirty.insert(partition);
        }
    }

    /// Steps 1-2 of the module doc for one page of `partition`: whether the page was full (read the next), and the
    /// buckets whose definitions the page left `Building` (to backfill).
    async fn drain_page<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        partition: u16,
        run: &mut IndexRun,
    ) -> Result<(bool, Vec<BucketId>), NvStxError> {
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
            return Ok((false, Vec::new()));
        }
        // step 2: entries, watermarks and the cursor in one commit
        let indexed = page.entries.len();
        let building = write_page(md, scope, bucket, &ck, partition, &page, &self.stamp).await?;
        run.indexed = run.indexed.saturating_add(indexed);
        run.pages = run.pages.saturating_add(1);
        Ok((page.full, building))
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
    // WP-D3-02 task 2: the consumer's registration bounds the read (only object.committed is served); before its
    // first page commits there is none, and that first read is bounded by exactly the classes the commit registers
    // (`write_page` writes the row with `object.committed` only). A trimmed prefix (§3.12 retention) resets to the
    // first retained event with one WARN and the gap-reset counter.
    let read = match t.outbox_consumer_after(ck, &[], PAGE).await {
        Ok(Some(r)) => r,
        Ok(None) => OutboxConsumerPage {
            acked: 0,
            page: super::reclaim::outbox_class_after_or_reset(
                t,
                CONSUMER,
                partition,
                0,
                PAGE,
                EventClass::ObjectCommitted,
            )
            .await?,
        },
        Err(e) if e.code() == nv_stx_errors::md::MD_FEED_GAP => {
            let acked = t
                .get::<OutboxConsumer>(ck)
                .await?
                .map_or(0, |c| c.record.acked_order);
            OutboxConsumerPage {
                acked,
                page: super::reclaim::outbox_class_after_or_reset(
                    t,
                    CONSUMER,
                    partition,
                    acked,
                    PAGE,
                    EventClass::ObjectCommitted,
                )
                .await?,
            }
        }
        Err(e) => return Err(e),
    };
    let acked = read.acked;
    let full = read.page.more;
    let last = read.page.through;
    let wanted = event_type(EventClass::ObjectCommitted);
    let mut entries = Vec::new();
    let mut buckets = BTreeSet::new();
    for (k, ev) in read.page.events {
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
    stamp: &crate::stamp::TickStamp,
) -> Result<Vec<BucketId>, NvStxError> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let mut building = Vec::new();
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
            if def.state == IndexState::Building as u32 {
                building.push(*b);
            }
            t.put_if_revision(&dk, &def, rev)?;
        }
        for k in &page.entries {
            t.put(k, &IndexEntry {})?;
        }
        let now_ns = stamp.unix_ns()?;
        t.put_if_revision(
            ck,
            &OutboxConsumer {
                bytes_acked: None,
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
    commit_index(t, bucket).await?;
    Ok(building)
}

/// Commits an index transaction with its standalone PublicationMarker.
async fn commit_index<T: GuardedTxn>(t: T, bucket: BucketId) -> Result<(), NvStxError> {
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

/// What one backfill page did.
enum Backfilled {
    /// More heads follow; the page stored its last object key in the definition.
    More { indexed: usize },
    /// The bucket's heads are all indexed (or the definition is no longer `Building`); `readied` when this page
    /// declared it `Ready`.
    Done { indexed: usize, readied: bool },
}

/// One backfill page of `bucket` (S4.2 (d), INV-MD-28): the objects published before the index was enabled have no
/// `object.committed` event, so they are indexed from their heads.
/// 1. A read transaction (rolled back): the definition, which must still be `Building` (otherwise the job ends), and
///    its stored position `backfill_after`; the next [`PAGE`] heads after that object key (from the bucket's first
///    for none; SEAM-03 `heads_after`); and each listable head's current ObjectVersion for its content type.
/// 2. A write transaction puts the entries and re-reads the definition locked; it must still be `Building` at the
///    position step 1 read (otherwise the page is refused and retried). On a page with more heads to follow it stores
///    the page's last object key as `backfill_after`, so a restart continues there. On the bucket's last page, when the
///    definition has its watermark, it puts it `Ready` (`definition_generation` + 1) with the position cleared;
///    without a watermark it stays `Building` at its last position. It commits with a standalone marker.
///
/// Every head is visible at a read timestamp after the index was enabled; an object published later has its event,
/// which the consumer indexes; so once the walk ends, every object is reflected up to the watermark the consumer
/// keeps. Puts are idempotent, so a page repeated after a crash writes the same rows. Entries of versions later
/// overwritten or deleted stay (the query resolves each hit's generation against its head).
async fn backfill_page<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
) -> Result<Backfilled, NvStxError> {
    let dk = IndexDefinitionKey {
        bucket,
        field_id: FIELD_CONTENT_TYPE,
    };
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = async {
        let Some(def) = t
            .get::<IndexDefinition>(&dk)
            .await?
            .filter(|d| d.record.state == IndexState::Building as u32)
        else {
            return Ok::<_, NvStxError>(None);
        };
        let stored = def.record.backfill_after;
        let after = (!stored.is_empty()).then(|| stored.clone());
        let heads = t.heads_after(bucket, after, PAGE).await?;
        let mut entries = Vec::new();
        for (hk, head) in &heads {
            if head.current_kind != EntryKind::Object as i32 {
                continue;
            }
            let Ok(generation) = <[u8; 16]>::try_from(head.current.as_slice())
                .map_err(|_| ())
                .and_then(|g| InternalGenerationId::from_bytes(g).map_err(|_| ()))
            else {
                continue;
            };
            let version = t
                .get::<ObjectVersion>(&ObjectVersionKey {
                    bucket,
                    key: hk.key.clone(),
                    generation,
                })
                .await?;
            let Some(v) = version.map(|v| v.record) else {
                continue;
            };
            if v.kind == EntryKind::DeleteMarker as i32 || v.content_type.is_empty() {
                continue;
            }
            let Ok(value) = String::from_utf8(v.content_type) else {
                tracing::warn!("content-type index: backfill: a content type is not utf8; no entry");
                continue;
            };
            let entry = IndexEntryKey {
                bucket,
                field_id: FIELD_CONTENT_TYPE,
                value: IndexValue::Str(value),
                key: hk.key.clone(),
                generation,
            };
            if let Err(e) = entry.encode(scope) {
                tracing::warn!(code = %e.code(), "content-type index: backfill: the entry key does not encode; no entry");
                continue;
            }
            entries.push(entry);
        }
        let last = heads.last().map(|(hk, _)| hk.key.as_bytes().to_vec());
        Ok(Some((stored, entries, last, heads.len() < PAGE as usize)))
    }
    .await;
    let _ = t.rollback().await;
    let Some((stored, entries, last, end)) = read? else {
        return Ok(Backfilled::Done {
            indexed: 0,
            readied: false,
        });
    };
    let indexed = entries.len();
    // the position after this page: its last object key (an empty last page keeps the stored one)
    let resume = last.unwrap_or_else(|| stored.clone());
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let written = async {
        // SEAM-03 INV-MD-16: the definition is locked before its position or state is written
        let Some(d) = t.get_for_update::<IndexDefinition>(&dk).await? else {
            return Ok::<_, NvStxError>(None);
        };
        if d.record.state != IndexState::Building as u32 {
            return Ok(None);
        }
        if d.record.backfill_after != stored {
            return Err(internal(
                "the backfill position moved while its page was read",
            ));
        }
        for k in &entries {
            t.put(k, &IndexEntry {})?;
        }
        // SEAM-03 INV-MD-28: Ready only from Building and only with its watermark (a Ready definition needs one)
        let ready = end && d.record.watermark.is_some();
        let def = if ready {
            IndexDefinition {
                state: IndexState::Ready as u32,
                definition_generation: d.record.definition_generation.saturating_add(1),
                backfill_after: Vec::new(),
                ..d.record
            }
        } else {
            IndexDefinition {
                backfill_after: resume,
                ..d.record
            }
        };
        t.put_if_revision(&dk, &def, Some(d.revision))?;
        Ok(Some(ready))
    }
    .await;
    let readied = match written {
        Ok(Some(r)) => r,
        Ok(None) => {
            let _ = t.rollback().await;
            return Ok(Backfilled::Done {
                indexed: 0,
                readied: false,
            });
        }
        Err(e) => {
            let _ = t.rollback().await;
            return Err(e);
        }
    };
    commit_index(t, bucket).await?;
    Ok(if end {
        Backfilled::Done { indexed, readied }
    } else {
        Backfilled::More { indexed }
    })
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
