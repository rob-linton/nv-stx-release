//! S6.28 step 2 (region locality): where an ObjectHead `0x10` row is stored in TiKV.
//!
//! Under metadata layout 4 ([`METADATA_LAYOUT_HEAD_GROUPED`], chosen by storage's `object_meta_head_in_group` key at
//! the store's first start and recorded, `layout.rs`) a head's row sits inside its object's group, next to the rows the
//! same PUT writes and the same permit view reads (version, order, release row, NoWriterLock key):
//!
//! - logical key (every crate, token, owner check and read lease): `ns ‖ 0x10 ‖ bucket ‖ esc(key)`, unchanged;
//! - stored key (TiKV only): `ns ‖ 0xE7 ‖ bucket ‖ esc(key) ‖ 0x10`, the group prefix with the head's family byte and an
//!   empty tail. `0x10` sorts before every grouped family, so a head is its object's first row.
//!
//! The map is a bijection, monotone within a bucket (`esc` keeps byte order and is prefix-free), applied by
//! [`PlacedTxn`] and [`PlacedSnap`] around every TiKV request: keys in are stored keys, keys out are logical keys. A
//! head range (one bucket's `0x10` range, or the family's) is read as the bucket's group range, keeping only head rows
//! inside the asked logical range, until `limit` heads or the range ends. Every other row of the group is walked and
//! dropped: that cost is not measured yet. Layout 3 maps nothing.

// The wrappers keep tikv-client's own `Result` (its error is large) so every caller's `map_client_error` is unchanged.
#![allow(clippy::result_large_err)]

use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::value_seal::{ValueSealer, as_client_error, is_sealed, open_stored};
use nv_stx_metadata::authority::FAMILY_OBJECT_HEAD;
use nv_stx_metadata::key::{DomainClass, FAMILY_OBJECT_GROUP, KEY_FORMAT_V1};
use nv_stx_metadata::records::deployment_gc::METADATA_LAYOUT_GROUPED;
use tikv_client::transaction::Mutation;
use tikv_client::{KvPair, Snapshot, Timestamp, TimestampExt, Transaction, Value};

/// The metadata layout with ObjectHead rows inside their object group (S6.28 step 2): layout 3 plus the placement this
/// module applies. Recorded once per deployment, like layout 3; a store of one layout is never served as the other.
pub const METADATA_LAYOUT_HEAD_GROUPED: u32 = 4;

/// The family byte's offset in a namespace-domain key: format, domain, tenant, namespace.
const NS_HEADER: usize = 34;
/// `bucket_id`.
const BUCKET: usize = 16;
/// The rows one group-range request reads.
const SCAN_BATCH: u32 = 256;

/// Where this deployment stores ObjectHead rows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Placement {
    heads_grouped: bool,
}

impl Placement {
    /// Layout 3: every key is stored as it is.
    pub const PLAIN: Self = Self {
        heads_grouped: false,
    };
    /// Layout 4: heads in their object group.
    pub const HEADS_GROUPED: Self = Self {
        heads_grouped: true,
    };

    /// The placement of a served layout (3 or 4); `None` for any other.
    #[must_use]
    pub fn of_layout(layout: u32) -> Option<Self> {
        match layout {
            METADATA_LAYOUT_GROUPED => Some(Self::PLAIN),
            METADATA_LAYOUT_HEAD_GROUPED => Some(Self::HEADS_GROUPED),
            _ => None,
        }
    }

    /// The layout this placement serves.
    #[must_use]
    pub fn layout(self) -> u32 {
        if self.heads_grouped {
            METADATA_LAYOUT_HEAD_GROUPED
        } else {
            METADATA_LAYOUT_GROUPED
        }
    }

    #[must_use]
    pub fn heads_grouped(self) -> bool {
        self.heads_grouped
    }

    /// The key TiKV stores for logical `key`: a complete ObjectHead key moves into its group; any other is unchanged.
    #[must_use]
    pub fn store_key(self, key: Vec<u8>) -> Vec<u8> {
        if !self.heads_grouped || !is_ns(&key) || key[NS_HEADER] != FAMILY_OBJECT_HEAD {
            return key;
        }
        let tail = NS_HEADER + 1 + BUCKET;
        if key.len() <= tail || esc_end(&key[tail..]) != Some(key.len() - tail) {
            return key;
        }
        let mut out = Vec::with_capacity(key.len() + 1);
        out.extend_from_slice(&key[..NS_HEADER]);
        out.push(FAMILY_OBJECT_GROUP);
        out.extend_from_slice(&key[NS_HEADER + 1..]);
        out.push(FAMILY_OBJECT_HEAD);
        out
    }

    /// The logical key of stored `key`: a grouped head row goes back to `0x10`; any other is unchanged.
    #[must_use]
    pub fn logical_key(self, key: Vec<u8>) -> Vec<u8> {
        match self.head_of(&key) {
            Some(k) => k,
            None => key,
        }
    }

    /// The logical key of a stored grouped head row; `None` for every other stored key.
    fn head_of(self, key: &[u8]) -> Option<Vec<u8>> {
        if !self.heads_grouped || !is_ns(key) || key[NS_HEADER] != FAMILY_OBJECT_GROUP {
            return None;
        }
        let tail = NS_HEADER + 1 + BUCKET;
        let last = key.len().checked_sub(1)?;
        if last <= tail
            || key[last] != FAMILY_OBJECT_HEAD
            || esc_end(&key[tail..last])? != last - tail
        {
            return None;
        }
        let mut out = Vec::with_capacity(key.len() - 1);
        out.extend_from_slice(&key[..NS_HEADER]);
        out.push(FAMILY_OBJECT_HEAD);
        out.extend_from_slice(&key[NS_HEADER + 1..last]);
        Some(out)
    }

    /// The stored range that holds every head of logical range `[start, end)` when that range lies in the `0x10`
    /// family of one namespace; `None` (read it as it is) otherwise. It may hold more rows than heads, and heads just
    /// outside the logical range: the reader keeps only head rows inside `[start, end)`.
    fn head_span(self, start: &[u8], end: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        if !self.heads_grouped || !is_ns(start) || start[NS_HEADER] != FAMILY_OBJECT_HEAD {
            return None;
        }
        if end.len() <= NS_HEADER || end[..NS_HEADER] != start[..NS_HEADER] {
            return None;
        }
        let mut lo = start[..NS_HEADER].to_vec();
        lo.push(FAMILY_OBJECT_GROUP);
        let from = &start[NS_HEADER + 1..];
        match from.get(BUCKET..).and_then(esc_end) {
            // a start that extends a complete key K (`K ‖ x`, "after K") skips K's whole group, so a read that resumes
            // after an object never walks that object's rows again
            Some(n) if BUCKET + n < from.len() => {
                lo.extend_from_slice(&from[..BUCKET + n]);
                lo.push(0xFF);
            }
            _ => lo.extend_from_slice(from),
        }
        let mut hi = end[..NS_HEADER].to_vec();
        match end[NS_HEADER] {
            // inside the head family: the same position in group space
            FAMILY_OBJECT_HEAD => {
                hi.push(FAMILY_OBJECT_GROUP);
                let rest = &end[NS_HEADER + 1..];
                // an end that extends a complete key K (`K ‖ x`, "up to and including K") must still cover K's head row
                // `K ‖ 0x10`, which sorts after `K ‖ x` for x < 0x10
                match rest.get(BUCKET..).and_then(esc_end) {
                    Some(n) if BUCKET + n < rest.len() => {
                        hi.extend_from_slice(&rest[..BUCKET + n]);
                        hi.extend_from_slice(&[FAMILY_OBJECT_HEAD, 0x00]);
                    }
                    _ => hi.extend_from_slice(rest),
                }
            }
            // the whole family (`strinc` of its header): every group of the namespace
            e if e == FAMILY_OBJECT_HEAD + 1 && end.len() == NS_HEADER + 1 => {
                hi.push(FAMILY_OBJECT_GROUP + 1);
            }
            _ => return None,
        }
        Some((lo, hi))
    }

    fn store_pair(self, p: KvPair) -> KvPair {
        let KvPair(k, v) = p;
        KvPair(self.logical_key(Vec::<u8>::from(k)).into(), v)
    }

    fn store_mutation(self, m: Mutation) -> Mutation {
        match m {
            Mutation::Put(k, v) => Mutation::Put(self.store_key(Vec::<u8>::from(k)).into(), v),
            Mutation::Delete(k) => Mutation::Delete(self.store_key(Vec::<u8>::from(k)).into()),
        }
    }
}

fn is_ns(key: &[u8]) -> bool {
    key.len() > NS_HEADER && key[0] == KEY_FORMAT_V1 && key[1] == DomainClass::Namespace.byte()
}

/// The length of the first complete escaped key at the start of `b` (through its `0x00 0x01` terminator); `None` when
/// `b` holds no complete one.
fn esc_end(b: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x00 {
            match b.get(i + 1)? {
                0x01 => return Some(i + 2),
                0xFF => i += 2,
                _ => return None,
            }
        } else {
            i += 1;
        }
    }
    None
}

/// A range read of stored keys: TiKV's transaction or snapshot (or, in tests, a map).
pub(crate) trait RawScan {
    fn raw_scan(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> impl std::future::Future<Output = tikv_client::Result<Vec<KvPair>>> + Send;
}

impl RawScan for Transaction {
    async fn raw_scan(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<Vec<KvPair>> {
        Ok(self.scan(range, limit).await?.collect())
    }
}

impl RawScan for Snapshot {
    async fn raw_scan(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<Vec<KvPair>> {
        Ok(self.scan(range, limit).await?.collect())
    }
}

/// The stored rows one LIST head read walks before it stops and names where to resume (S6.28 step 2, SEAM-03 INV-MD-08;
/// the co-owner's condition 1). The page charges them to its scan budget.
pub const LIST_WALK_BUDGET: u32 = 4 * SCAN_BATCH;

/// The stored rows any other head-range read may walk (`heads_after`, the DeleteBucket probe, the search's head scan):
/// past it the read fails closed (`map_client_error`'s class), never an unbounded scan.
pub const HEAD_WALK_CAP: u32 = 64 * SCAN_BATCH;

/// One bounded walk of a head range.
pub(crate) struct Walk {
    /// The heads read, logical keys, in key order.
    pub(crate) rows: Vec<KvPair>,
    /// The stored rows walked, heads included.
    pub(crate) walked: u32,
    /// `Some(logical head key of the last object walked)` when the row budget ran out before `limit` heads or the
    /// range's end: every head up to and including that object's was read.
    pub(crate) resume: Option<Vec<u8>>,
}

/// The logical range `range`, at most `limit` rows, in key order, through `place`, walking at most `budget` stored
/// rows. A range that is not a head range under `place` is one read of `limit` rows.
pub(crate) async fn walk_placed<S: RawScan>(
    s: &mut S,
    place: Placement,
    range: Range<Vec<u8>>,
    limit: u32,
    budget: u32,
) -> tikv_client::Result<Walk> {
    let Some((mut lo, hi)) = place.head_span(&range.start, &range.end) else {
        let rows: Vec<KvPair> = s
            .raw_scan(range, limit)
            .await?
            .into_iter()
            .map(|p| place.store_pair(p))
            .collect();
        let walked = u32::try_from(rows.len()).unwrap_or(u32::MAX);
        return Ok(Walk {
            rows,
            walked,
            resume: None,
        });
    };
    let mut out = Vec::new();
    let mut walked = 0u32;
    let mut last: Option<Vec<u8>> = None;
    if limit == 0 {
        return Ok(Walk {
            rows: out,
            walked,
            resume: None,
        });
    }
    loop {
        let ask = SCAN_BATCH.min(budget.saturating_sub(walked));
        if ask == 0 {
            // the budget ran out inside the range: resume after the last object walked (its head, the group's first
            // row, was walked before any of its other rows)
            let at = last.as_deref().and_then(object_head).ok_or_else(|| {
                tikv_client::Error::StringError("head walk: no position".to_owned())
            })?;
            return Ok(Walk {
                rows: out,
                walked,
                resume: Some(at),
            });
        }
        let rows = s.raw_scan(lo.clone()..hi.clone(), ask).await?;
        let n = rows.len();
        walked = walked.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        for KvPair(k, v) in rows {
            let k = Vec::<u8>::from(k);
            if let Some(l) = place.head_of(&k)
                && l >= range.start
                && l < range.end
            {
                out.push(KvPair(l.into(), v));
                if out.len() >= limit as usize {
                    return Ok(Walk {
                        rows: out,
                        walked,
                        resume: None,
                    });
                }
            }
            lo.clone_from(&k);
            lo.push(0x00);
            last = Some(k);
        }
        if n < ask as usize || lo >= hi {
            return Ok(Walk {
                rows: out,
                walked,
                resume: None,
            });
        }
    }
}

/// The logical head key of the object whose group holds stored key `k`; `None` for a key outside every group.
fn object_head(k: &[u8]) -> Option<Vec<u8>> {
    if !is_ns(k) || k[NS_HEADER] != FAMILY_OBJECT_GROUP {
        return None;
    }
    let tail = NS_HEADER + 1 + BUCKET;
    let n = esc_end(k.get(tail..)?)?;
    let mut out = Vec::with_capacity(tail + n);
    out.extend_from_slice(&k[..NS_HEADER]);
    out.push(FAMILY_OBJECT_HEAD);
    out.extend_from_slice(&k[NS_HEADER + 1..tail + n]);
    Some(out)
}

/// The logical range `range`, at most `limit` rows, through `place`: a head range walks at most [`HEAD_WALK_CAP`]
/// stored rows and fails closed past it.
pub(crate) async fn scan_placed<S: RawScan>(
    s: &mut S,
    place: Placement,
    range: Range<Vec<u8>>,
    limit: u32,
) -> tikv_client::Result<Vec<KvPair>> {
    let w = walk_placed(s, place, range, limit, HEAD_WALK_CAP).await?;
    if w.resume.is_some() {
        return Err(tikv_client::Error::StringError(
            "a head range read walked past its row cap".to_owned(),
        ));
    }
    Ok(w.rows)
}

/// S4.15 MV-c (SEAM-03 §3.22): the read choke point's opening of one stored value of logical `key`. A `0x01` value is
/// returned as is with no key call; a `0x02` value is opened into the `0x01` value it was before sealing, or refused
/// (never read as plaintext) when no sealer is wired or it fails to open.
/// Boxed, and built only for a sealed value, so a plain read's future does not grow (clippy large_futures).
fn open_one<'a>(sealer: Option<&'a ValueSealer>, key: &'a [u8], v: Value) -> Opening<'a, Value> {
    Box::pin(async move { open_stored(sealer, key, v).await.map_err(as_client_error) })
}

/// The boxed future of an open (built only when a value read is sealed).
type Opening<'a, T> =
    core::pin::Pin<Box<dyn core::future::Future<Output = tikv_client::Result<T>> + Send + 'a>>;

/// Whether any of `pairs` is sealed (the plain read's only cost).
fn any_sealed(pairs: &[KvPair]) -> bool {
    pairs.iter().any(|KvPair(_, v)| is_sealed(v))
}

/// [`open_one`] over pairs whose keys are logical.
fn open_pairs<'a>(sealer: Option<&'a ValueSealer>, pairs: Vec<KvPair>) -> Opening<'a, Vec<KvPair>> {
    Box::pin(async move {
        let mut out = Vec::with_capacity(pairs.len());
        for KvPair(k, v) in pairs {
            let key = Vec::<u8>::from(k);
            let v = open_stored(sealer, &key, v)
                .await
                .map_err(as_client_error)?;
            out.push(KvPair(key.into(), v));
        }
        Ok(out)
    })
}

/// `got` with its sealed values opened.
async fn opened_pairs(
    sealer: Option<&ValueSealer>,
    got: Vec<KvPair>,
) -> tikv_client::Result<Vec<KvPair>> {
    if any_sealed(&got) {
        open_pairs(sealer, got).await
    } else {
        Ok(got)
    }
}

/// `got` (one value of logical `key`) opened when it is sealed.
async fn opened_one(
    sealer: Option<&ValueSealer>,
    key: &[u8],
    got: Option<Value>,
) -> tikv_client::Result<Option<Value>> {
    match got {
        Some(v) if is_sealed(&v) => open_one(sealer, key, v).await.map(Some),
        other => Ok(other),
    }
}

/// TiKV's transaction with this deployment's [`Placement`]: logical keys in and out, stored keys on the wire. Every read
/// opens sealed values (S4.15 MV-c) with the authority's sealer.
pub(crate) struct PlacedTxn {
    inner: Transaction,
    place: Placement,
    /// S6.23 M6a (stall guard): a monotonic instant at or before the one the fence timestamp X was obtained (taken
    /// before the request that last raised the latest `for_update_ts`, or before the start timestamp's request).
    x_at: Instant,
    sealer: Option<Arc<ValueSealer>>,
}

impl PlacedTxn {
    pub(crate) fn new(
        inner: Transaction,
        place: Placement,
        sealer: Option<Arc<ValueSealer>>,
    ) -> Self {
        Self {
            inner,
            place,
            x_at: Instant::now(),
            sealer,
        }
    }

    /// `t`: an instant taken before the start timestamp was requested.
    pub(crate) fn with_x_at(mut self, t: Instant) -> Self {
        self.x_at = t;
        self
    }

    /// Monotonic time since the fence timestamp X was obtained (an upper bound: from `x_at`).
    pub(crate) fn x_age(&self) -> Duration {
        self.x_at.elapsed()
    }

    /// Before a locking request: the latest `for_update_ts` and the instant.
    fn x_mark(&self) -> (Option<u64>, Instant) {
        (
            self.for_update_timestamp().map(|t| t.version()),
            Instant::now(),
        )
    }

    /// After it: the request raised the latest `for_update_ts`, so X was obtained at or after `t`.
    fn x_note(&mut self, (before, t): (Option<u64>, Instant)) {
        if self.for_update_timestamp().map(|t| t.version()) != before {
            self.x_at = t;
        }
    }

    pub(crate) async fn get(&mut self, key: Vec<u8>) -> tikv_client::Result<Option<Value>> {
        let got = self.inner.get(self.place.store_key(key.clone())).await?;
        opened_one(self.sealer.as_deref(), &key, got).await
    }

    pub(crate) async fn get_for_update(
        &mut self,
        key: Vec<u8>,
    ) -> tikv_client::Result<Option<Value>> {
        let m = self.x_mark();
        let r = self
            .inner
            .get_for_update(self.place.store_key(key.clone()))
            .await;
        self.x_note(m);
        opened_one(self.sealer.as_deref(), &key, r?).await
    }

    pub(crate) async fn batch_get(
        &mut self,
        keys: Vec<Vec<u8>>,
    ) -> tikv_client::Result<std::vec::IntoIter<KvPair>> {
        let p = self.place;
        let keys: Vec<Vec<u8>> = keys.into_iter().map(|k| p.store_key(k)).collect();
        let got: Vec<KvPair> = self
            .inner
            .batch_get(keys)
            .await?
            .map(|kv| p.store_pair(kv))
            .collect();
        Ok(opened_pairs(self.sealer.as_deref(), got).await?.into_iter())
    }

    pub(crate) async fn batch_get_for_update(
        &mut self,
        keys: Vec<Vec<u8>>,
    ) -> tikv_client::Result<Vec<KvPair>> {
        let p = self.place;
        let keys: Vec<Vec<u8>> = keys.into_iter().map(|k| p.store_key(k)).collect();
        let m = self.x_mark();
        let r = self.inner.batch_get_for_update(keys).await;
        self.x_note(m);
        let got: Vec<KvPair> = r?.into_iter().map(|kv| p.store_pair(kv)).collect();
        opened_pairs(self.sealer.as_deref(), got).await
    }

    pub(crate) async fn scan(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<std::vec::IntoIter<KvPair>> {
        let got = scan_placed(&mut self.inner, self.place, range, limit).await?;
        Ok(opened_pairs(self.sealer.as_deref(), got).await?.into_iter())
    }

    /// A reverse read; never of a head range under layout 4 (no caller reads heads backwards).
    pub(crate) async fn scan_reverse(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<std::vec::IntoIter<KvPair>> {
        if self.place.head_span(&range.start, &range.end).is_some() {
            return Err(tikv_client::Error::StringError(
                "a reverse read of a grouped head range".to_owned(),
            ));
        }
        let p = self.place;
        let got: Vec<KvPair> = self
            .inner
            .scan_reverse(range, limit)
            .await?
            .map(|kv| p.store_pair(kv))
            .collect();
        Ok(opened_pairs(self.sealer.as_deref(), got).await?.into_iter())
    }

    pub(crate) async fn batch_mutate(&mut self, muts: Vec<Mutation>) -> tikv_client::Result<()> {
        let p = self.place;
        let m = self.x_mark();
        let r = self
            .inner
            .batch_mutate(
                muts.into_iter()
                    .map(|m| p.store_mutation(m))
                    .collect::<Vec<_>>(),
            )
            .await;
        self.x_note(m);
        r
    }

    pub(crate) async fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> tikv_client::Result<()> {
        let m = self.x_mark();
        let r = self.inner.put(self.place.store_key(key), value).await;
        self.x_note(m);
        r
    }

    pub(crate) async fn insert_unlocked(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> tikv_client::Result<()> {
        self.inner
            .insert_unlocked(self.place.store_key(key), value)
            .await
    }

    pub(crate) async fn commit(&mut self) -> tikv_client::Result<Option<Timestamp>> {
        self.inner.commit().await
    }

    pub(crate) async fn rollback(&mut self) -> tikv_client::Result<()> {
        self.inner.rollback().await
    }

    pub(crate) fn start_timestamp(&self) -> Timestamp {
        self.inner.start_timestamp()
    }

    /// The transaction's latest `for_update_ts` (vendored patch 0010; `None` before its first lock request).
    pub(crate) fn for_update_timestamp(&self) -> Option<Timestamp> {
        self.inner.for_update_timestamp()
    }
}

/// TiKV's snapshot with this deployment's [`Placement`]; every read opens sealed values (S4.15 MV-c).
pub(crate) struct PlacedSnap {
    inner: Snapshot,
    place: Placement,
    sealer: Option<Arc<ValueSealer>>,
}

impl PlacedSnap {
    pub(crate) fn new(inner: Snapshot, place: Placement, sealer: Option<Arc<ValueSealer>>) -> Self {
        Self {
            inner,
            place,
            sealer,
        }
    }

    pub(crate) async fn get(&mut self, key: Vec<u8>) -> tikv_client::Result<Option<Value>> {
        let got = self.inner.get(self.place.store_key(key.clone())).await?;
        opened_one(self.sealer.as_deref(), &key, got).await
    }

    pub(crate) async fn batch_get(
        &mut self,
        keys: Vec<Vec<u8>>,
    ) -> tikv_client::Result<std::vec::IntoIter<KvPair>> {
        let p = self.place;
        let keys: Vec<Vec<u8>> = keys.into_iter().map(|k| p.store_key(k)).collect();
        let got: Vec<KvPair> = self
            .inner
            .batch_get(keys)
            .await?
            .map(|kv| p.store_pair(kv))
            .collect();
        Ok(opened_pairs(self.sealer.as_deref(), got).await?.into_iter())
    }

    pub(crate) async fn scan(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<std::vec::IntoIter<KvPair>> {
        let got = scan_placed(&mut self.inner, self.place, range, limit).await?;
        Ok(opened_pairs(self.sealer.as_deref(), got).await?.into_iter())
    }

    /// One reverse read of at most `limit` rows of a range that is not a head range (S4.15 MV-c: the commit's
    /// selection read of the namespace's newest NamespaceSecurityProfile `0xC0`).
    pub(crate) async fn scan_reverse(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<Vec<KvPair>> {
        if self.place.head_span(&range.start, &range.end).is_some() {
            return Err(tikv_client::Error::StringError(
                "a reverse read of a grouped head range".to_owned(),
            ));
        }
        let p = self.place;
        let got: Vec<KvPair> = self
            .inner
            .scan_reverse(range, limit)
            .await?
            .map(|kv| p.store_pair(kv))
            .collect();
        opened_pairs(self.sealer.as_deref(), got).await
    }

    /// A LIST's head read: at most `limit` heads, walking at most [`LIST_WALK_BUDGET`] stored rows.
    pub(crate) async fn scan_heads(
        &mut self,
        range: Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<Walk> {
        let mut w =
            walk_placed(&mut self.inner, self.place, range, limit, LIST_WALK_BUDGET).await?;
        w.rows = opened_pairs(self.sealer.as_deref(), w.rows).await?;
        Ok(w)
    }
}

#[cfg(test)]
#[path = "head_place_tests.rs"]
mod tests;
