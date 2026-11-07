//! S6 B1 (D36 Stage 6; operator ruling q40 B, XO rulings of 7 November 2026): storage's version-head cache with lease
//! invalidation. A repeat GET of an unchanged object is answered from this process's memory with no TSO and no TiKV
//! read, while S3 read-after-write stays strong across storage nodes.
//!
//! **The rule (q40 B):** every writer revokes the lease inside its commit, so a cached answer never outlives a write it
//! does not show, and a cached guard decision never outlives a revocation.
//!
//! - **Lease rows** (namespace family `0x1A`, CP-019-private until SEAM-03 registers it, OD in the #1021 docs row): one
//!   row per leased record key, under that record's own namespace header, listing the holders `(node, token)`. Only
//!   the mutable and guard families a GET reads are leased ([`lease_key`]); a GET that read any other key is never
//!   cached.
//! - **Populate (holder):** one optimistic transaction reads the entry's records at its start timestamp and adds this
//!   holder to every lease row. A writer that commits one of those records after that timestamp also writes its lease
//!   row, so the populate aborts (write conflict) and nothing is cached. A writer that commits later reads the row.
//!   The holder serves until `Instant` (taken before the transaction began) + [`LEASE_TTL`], never by a TSO time.
//! - **Revoke (every writer):** `TikvTxn::apply` locks the lease row of every leased key it writes in the same locking
//!   read as the write set (no extra round trip) and deletes it in the same commit. If any listed holder is another
//!   process, `commit` returns only after [`WRITER_WAIT`] on the monotonic clock, measured after the commit returned
//!   (XO ruling (1): clock-free and fail closed; a row carries no time, so no PD clock jump can shorten the wait). This
//!   process's own entries are evicted before `commit` returns.
//! - **Renew:** a read-only check at a fresh timestamp that every row still lists the entry's token (a writer deletes
//!   the whole row). **Release:** an evicted or expired entry's token is taken out of its rows, so a long-ago read
//!   never makes a later write wait (XO ruling (1)).
//! - **Serving:** an entry holds exactly the keys (and values) the last GET of the same object, carried guard set and
//!   range read (S6.11 A's read log). The GET runs its whole read path over those values, so every §3.5, R9, guard and
//!   capability check runs as before; a key outside the entry fails the GET closed and evicts the entry, never mixing
//!   in a value read at another timestamp (SEAM-03 INV-MD-62).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::err;
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::key::{DomainClass, KEY_FORMAT_V1, read_header};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use crate::authority::{TikvAuthority, map_client_error};

/// The lease row family (namespace domain).
pub const FAMILY_READ_LEASE: u8 = 0x1A;
/// How long a holder serves an entry after the populate or renew check that began at `Instant`.
pub const LEASE_TTL: Duration = Duration::from_secs(2);
/// How long a writer that revoked another process's lease waits after its commit returned: the TTL plus 1/8 for
/// monotonic-clock rate differences between hosts, plus 50 ms.
pub const WRITER_WAIT: Duration = Duration::from_millis(2_300);
/// Holders one lease row lists at most; a populate that would exceed it caches nothing.
pub const MAX_HOLDERS: usize = 16;
/// An entry is read again from TiKV after this age even while it is renewed (bounds the age of its timestamp).
pub const ENTRY_MAX_AGE: Duration = Duration::from_secs(60);
/// The bytes all entries of one process may take (keys and values).
pub const CACHE_BUDGET_BYTES: usize = 64 << 20;
/// The keeper's tick (populates, renewals, releases).
pub const KEEPER_TICK: Duration = Duration::from_millis(100);

/// `[KEY_FORMAT_V1, domain, tenant16, namespace16]`: the family byte follows.
const NS_HEADER: usize = 34;
/// The families a GET reads and a writer revokes: BucketRecord, PolicyStripe (stripes and mirrors), PolicyDocument,
/// S3Credential, ObjectHead, ObjectVersion, ManifestPage, RecordDirectory, S3CredentialById, ProcessingState.
const LEASED: [u8; 10] = [0x03, 0x05, 0x06, 0x08, 0x10, 0x11, 0x20, 0x22, 0x45, 0x81];
const PENDING_MAX: usize = 1_024;
const ROW_VERSION: u8 = 1;
const HOLDER_LEN: usize = 24;

/// The lease row of `key`, or `None` when `key` is not a namespace key of a leased family.
#[must_use]
pub fn lease_key(key: &[u8]) -> Option<Vec<u8>> {
    if key.len() <= NS_HEADER
        || key[0] != KEY_FORMAT_V1
        || key[1] != DomainClass::Namespace.byte()
        || !LEASED.contains(&key[NS_HEADER])
    {
        return None;
    }
    let mut k = Vec::with_capacity(key.len() + 1);
    k.extend_from_slice(&key[..NS_HEADER]);
    k.push(FAMILY_READ_LEASE);
    k.extend_from_slice(&key[NS_HEADER..]);
    Some(k)
}

/// One holder of a lease row: a storage process and one of its entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Holder {
    pub(crate) node: [u8; 16],
    pub(crate) token: u64,
}

/// The row's provisional `schema_id` (SEAM-03 §3.5; reserved with nv-stx5, registered with its R-rule and fixtures in
/// B1b after the #1021 docs row).
pub const READ_LEASE_SCHEMA_ID: u16 = 0x0313;

/// A row's holders from its stored value: the standard §3.5 header (the key's domain and family, owner stamp,
/// `value_protection` none, CRC) around the body. `None` for anything malformed (which a writer treats as a foreign
/// holder: fail closed).
pub(crate) fn decode_row(row_key: &[u8], value: &[u8]) -> Option<Vec<Holder>> {
    let (kh, _) = read_header(row_key).ok()?;
    let v = decode_value(&kh, value, &[]).ok()?;
    if v.header.family != FAMILY_READ_LEASE
        || v.header.schema_id != READ_LEASE_SCHEMA_ID
        || v.header.protection != ValueProtection::None
    {
        return None;
    }
    decode_body(&v.body)
}

/// The stored value of a row listing `holders`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key that is not a namespace key.
pub(crate) fn encode_row(row_key: &[u8], holders: &[Holder]) -> Result<Vec<u8>, MdError> {
    let (kh, _) = read_header(row_key)?;
    let (Some(owner_tenant), Some(owner_namespace)) = (kh.tenant, kh.namespace) else {
        return Err(MdCodecError::ValueMalformed("a lease row outside a namespace").into());
    };
    let header = ValueHeader {
        domain: kh.domain,
        family: kh.family,
        protection: ValueProtection::None,
        schema_id: READ_LEASE_SCHEMA_ID,
        schema_version: 1,
        flags: 0,
        owner_tenant,
        owner_namespace,
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    Ok(encode_value(&kh, &header, &encode_body(holders))?)
}

fn decode_body(b: &[u8]) -> Option<Vec<Holder>> {
    let (&v, rest) = b.split_first()?;
    let (&n, rest) = rest.split_first()?;
    if v != ROW_VERSION || usize::from(n) > MAX_HOLDERS || rest.len() != usize::from(n) * HOLDER_LEN
    {
        return None;
    }
    let (chunks, tail) = rest.as_chunks::<HOLDER_LEN>();
    if !tail.is_empty() {
        return None;
    }
    chunks
        .iter()
        .map(|c| {
            let node: [u8; 16] = c[..16].try_into().ok()?;
            let token = u64::from_be_bytes(c[16..].try_into().ok()?);
            (token != 0).then_some(Holder { node, token })
        })
        .collect()
}

fn encode_body(holders: &[Holder]) -> Vec<u8> {
    let mut b = Vec::with_capacity(2 + holders.len() * HOLDER_LEN);
    b.push(ROW_VERSION);
    b.push(u8::try_from(holders.len()).unwrap_or(u8::MAX));
    for h in holders {
        b.extend_from_slice(&h.node);
        b.extend_from_slice(&h.token.to_be_bytes());
    }
    b
}

/// Whether a writer that read these lease rows (`None` = no row) must wait: any listed holder that is not `me`, or a
/// row it cannot read. Rows carry no time, so the answer never depends on a clock.
pub(crate) fn must_wait<'a>(
    rows: impl IntoIterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    me: Option<[u8; 16]>,
) -> bool {
    rows.into_iter()
        .any(|(k, v)| match v.map(|v| decode_row(k, v)) {
            None => false,
            Some(Some(hs)) => hs.iter().any(|h| Some(h.node) != me),
            Some(None) => true,
        })
}

/// Whether the lease row at `row_key` (`None` = no row: a writer deleted it) still lists `h`.
pub(crate) fn holds(row_key: &[u8], value: Option<&[u8]>, h: Holder) -> bool {
    value
        .and_then(|v| decode_row(row_key, v))
        .is_some_and(|hs| hs.contains(&h))
}

/// What a writer's commit owes the read leases of the keys it wrote (built in `apply`, settled after the commit).
#[derive(Debug, Default)]
pub(crate) struct Revoke {
    /// The leased record keys written (this process's entries holding any of them are evicted).
    pub(crate) written: Vec<Vec<u8>>,
    /// Another process may be serving one of them: wait [`WRITER_WAIT`] before `commit` returns.
    pub(crate) foreign: bool,
}

/// Settles `r` after the commit returned (whatever it returned: an ambiguous commit may have committed): evicts this
/// process's entries, then waits out a foreign holder's lease on the monotonic clock.
pub(crate) async fn settle(r: Revoke, leases: Option<&ReadLeases>, wait: Duration) {
    if let Some(l) = leases {
        l.evict_written(&r.written);
    }
    if r.foreign {
        tokio::time::sleep(wait).await;
    }
}

/// The values one entry answers with, at the timestamp its populate read them.
#[derive(Debug)]
pub struct LeasedValues {
    #[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
    pub(crate) ts: u64,
    pub(crate) map: HashMap<Vec<u8>, Option<Vec<u8>>>,
}

#[derive(Debug)]
struct Entry {
    values: Arc<LeasedValues>,
    token: u64,
    valid_until: Instant,
    born: Instant,
    hit: bool,
    bytes: usize,
}

#[derive(Debug, Default)]
struct Cache {
    entries: HashMap<Vec<u8>, Entry>,
    /// record key → the entries holding it
    by_key: HashMap<Vec<u8>, HashSet<Vec<u8>>>,
    bytes: usize,
    /// bumped by every local write's eviction: a populate that began before it inserts nothing
    epoch: u64,
    /// tokens to take out of their rows, with the rows
    dead: Vec<(u64, Vec<Vec<u8>>)>,
}

impl Cache {
    fn remove(&mut self, entry_key: &[u8]) {
        let Some(e) = self.entries.remove(entry_key) else {
            return;
        };
        self.bytes = self.bytes.saturating_sub(e.bytes);
        let mut rows = Vec::with_capacity(e.values.map.len());
        for k in e.values.map.keys() {
            if let Some(set) = self.by_key.get_mut(k) {
                set.remove(entry_key);
                if set.is_empty() {
                    self.by_key.remove(k);
                }
            }
            rows.extend(lease_key(k));
        }
        self.dead.push((e.token, rows));
    }
}

/// One storage process's read leases and cached entries.
#[derive(Debug)]
pub struct ReadLeases {
    node: [u8; 16],
    ttl: Duration,
    cache: Mutex<Cache>,
    pending: Mutex<Vec<Pending>>,
}

/// A populate a GET asked for: the entry key, its keys, and the local-write epoch when it was asked.
type Pending = (Vec<u8>, Vec<Vec<u8>>, u64);

/// The cache key of a GET: the object head key (its namespace header first, so an entry is only ever found under the
/// asking namespace) and the request's shape (carried guard set and range), length-prefixed.
#[must_use]
pub fn entry_key(head_key: &[u8], shape: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(head_key.len() + shape.len() + 4);
    k.extend_from_slice(
        &u32::try_from(head_key.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    k.extend_from_slice(head_key);
    k.extend_from_slice(shape);
    k
}

fn random_bytes<const N: usize>() -> Result<[u8; N], MdError> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build())?;
    Ok(b)
}

fn token() -> Result<u64, MdError> {
    loop {
        let t = u64::from_be_bytes(random_bytes::<8>()?);
        if t != 0 {
            return Ok(t);
        }
    }
}

impl ReadLeases {
    /// A process's leases with a fresh random node identity.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the OS RNG fails.
    pub fn new() -> Result<Self, MdError> {
        Ok(Self::with_node(random_bytes::<16>()?, LEASE_TTL))
    }

    pub(crate) fn with_node(node: [u8; 16], ttl: Duration) -> Self {
        Self {
            node,
            ttl,
            cache: Mutex::new(Cache::default()),
            pending: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn node(&self) -> [u8; 16] {
        self.node
    }

    /// The values of a live entry for `entry_key` (and marks it used, so the keeper renews it).
    pub fn lookup(&self, entry_key: &[u8]) -> Option<Arc<LeasedValues>> {
        let now = Instant::now();
        let mut c = self.cache.lock().ok()?;
        let e = c.entries.get_mut(entry_key)?;
        if now >= e.valid_until || now.duration_since(e.born) >= ENTRY_MAX_AGE {
            return None;
        }
        e.hit = true;
        Some(Arc::clone(&e.values))
    }

    /// Asks the keeper to populate `entry_key` with `keys` (the keys a GET just read), if every key is leasable.
    pub fn want(&self, entry_key: Vec<u8>, keys: Vec<Vec<u8>>) {
        if keys.is_empty() || keys.iter().any(|k| lease_key(k).is_none()) {
            return;
        }
        let Ok(epoch) = self.cache.lock().map(|c| c.epoch) else {
            return;
        };
        let Ok(mut p) = self.pending.lock() else {
            return;
        };
        if p.len() < PENDING_MAX && !p.iter().any(|(e, _, _)| *e == entry_key) {
            p.push((entry_key, keys, epoch));
        }
    }

    /// A local write committed `written`: every entry holding one of them goes, and any populate in flight inserts
    /// nothing.
    pub(crate) fn evict_written(&self, written: &[Vec<u8>]) {
        let Ok(mut c) = self.cache.lock() else {
            return;
        };
        c.epoch = c.epoch.wrapping_add(1);
        let hit: HashSet<Vec<u8>> = written
            .iter()
            .filter_map(|k| c.by_key.get(k))
            .flat_map(|s| s.iter().cloned())
            .collect();
        for e in hit {
            c.remove(&e);
        }
    }

    /// The GET read a key outside the entry: it is gone (fail closed; the next GET reads TiKV).
    pub(crate) fn evict(&self, entry_key: &[u8]) {
        if let Ok(mut c) = self.cache.lock() {
            c.remove(entry_key);
        }
    }

    fn insert(
        &self,
        entry_key: Vec<u8>,
        values: LeasedValues,
        token: u64,
        t0: Instant,
        epoch: u64,
    ) -> bool {
        let bytes = values
            .map
            .iter()
            .map(|(k, v)| k.len() + v.as_ref().map_or(0, Vec::len) + 48)
            .sum::<usize>()
            + entry_key.len()
            + 96;
        let Ok(mut c) = self.cache.lock() else {
            return false;
        };
        if c.epoch != epoch || bytes > CACHE_BUDGET_BYTES {
            c.dead.push((
                token,
                values.map.keys().filter_map(|k| lease_key(k)).collect(),
            ));
            return false;
        }
        c.remove(&entry_key);
        // bounded memory: evict arbitrary entries until the new one fits (their rows are released)
        while c.bytes + bytes > CACHE_BUDGET_BYTES {
            let Some(k) = c.entries.keys().next().cloned() else {
                break;
            };
            c.remove(&k);
        }
        for k in values.map.keys() {
            c.by_key
                .entry(k.clone())
                .or_default()
                .insert(entry_key.clone());
        }
        c.bytes += bytes;
        c.entries.insert(
            entry_key,
            Entry {
                values: Arc::new(values),
                token,
                valid_until: t0 + self.ttl,
                born: t0,
                hit: false,
                bytes,
            },
        );
        true
    }

    /// Expired or too-old entries go (their rows are released).
    fn expire(&self, now: Instant) {
        let Ok(mut c) = self.cache.lock() else {
            return;
        };
        let gone: Vec<Vec<u8>> = c
            .entries
            .iter()
            .filter(|(_, e)| now >= e.valid_until || now.duration_since(e.born) >= ENTRY_MAX_AGE)
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            c.remove(&k);
        }
    }

    /// Entries used since their last check and within half a TTL of expiry: `(entry, token, lease rows)`.
    fn due(&self, now: Instant) -> Vec<(Vec<u8>, u64, Vec<Vec<u8>>)> {
        let Ok(c) = self.cache.lock() else {
            return Vec::new();
        };
        c.entries
            .iter()
            .filter(|(_, e)| e.hit && e.valid_until.saturating_duration_since(now) <= self.ttl / 2)
            .map(|(k, e)| {
                (
                    k.clone(),
                    e.token,
                    e.values.map.keys().filter_map(|k| lease_key(k)).collect(),
                )
            })
            .collect()
    }

    fn renewed(&self, entry_key: &[u8], token: u64, still_held: bool, t1: Instant) {
        let Ok(mut c) = self.cache.lock() else {
            return;
        };
        match c.entries.get_mut(entry_key) {
            Some(e) if e.token == token && still_held => {
                e.valid_until = t1 + self.ttl;
                e.hit = false;
            }
            Some(e) if e.token == token => c.remove(entry_key),
            _ => {}
        }
    }

    fn live_tokens(&self) -> HashSet<u64> {
        self.cache
            .lock()
            .map(|c| c.entries.values().map(|e| e.token).collect())
            .unwrap_or_default()
    }

    fn take_pending(&self) -> Vec<Pending> {
        self.pending
            .lock()
            .map(|mut p| core::mem::take(&mut *p))
            .unwrap_or_default()
    }

    fn take_dead(&self) -> Vec<(u64, Vec<Vec<u8>>)> {
        self.cache
            .lock()
            .map(|mut c| core::mem::take(&mut c.dead))
            .unwrap_or_default()
    }

    /// Entries held (tests).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.cache.lock().map(|c| c.entries.len()).unwrap_or(0)
    }
}

fn optimistic() -> TransactionOptions {
    // a dropped lease transaction is logged, never a panic in the storage process
    TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn)
}

fn read_only() -> TransactionOptions {
    TransactionOptions::new_optimistic()
        .read_only()
        .drop_check(CheckLevel::Warn)
}

impl TikvAuthority {
    /// One keeper tick for `leases`: expire, populate what GETs asked for, renew used entries, release dropped ones.
    /// Every failure only means less caching; none is an error of any request.
    pub async fn keep_read_leases(&self, leases: &ReadLeases) {
        leases.expire(Instant::now());
        for (entry, keys, epoch) in leases.take_pending() {
            if leases.lookup(&entry).is_some() {
                continue;
            }
            if let Err(e) = self.populate(leases, entry, keys, epoch).await {
                tracing::debug!(code = %e.code(), "cp-019: a read-lease populate failed (nothing cached)");
            }
        }
        if let Err(e) = self.renew(leases).await {
            tracing::debug!(code = %e.code(), "cp-019: a read-lease renewal failed (entries expire)");
        }
        if let Err(e) = self.release(leases).await {
            tracing::debug!(code = %e.code(), "cp-019: a read-lease release failed (a later write may wait once)");
        }
    }

    async fn populate(
        &self,
        leases: &ReadLeases,
        entry: Vec<u8>,
        keys: Vec<Vec<u8>>,
        epoch: u64,
    ) -> Result<bool, MdError> {
        let rows: Vec<Vec<u8>> = keys.iter().filter_map(|k| lease_key(k)).collect();
        if rows.len() != keys.len() {
            return Ok(false);
        }
        let live = leases.live_tokens();
        let t0 = Instant::now();
        let mut txn = self
            .client()
            .begin_with_options(optimistic())
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let ts = txn.start_timestamp().version();
        let mut all = keys.clone();
        all.extend(rows.iter().cloned());
        let got: HashMap<Vec<u8>, Vec<u8>> = match txn.batch_get(all).await {
            Ok(it) => it
                .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
                .collect(),
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        let tok = token()?;
        let me = leases.node();
        for row in &rows {
            let mut holders = match got.get(row).map(|b| decode_row(row, b)) {
                None => Vec::new(),
                Some(Some(h)) => h,
                Some(None) => {
                    let _ = txn.rollback().await;
                    return Ok(false);
                }
            };
            // this process's tokens of entries it no longer holds are stale
            holders.retain(|h| h.node != me || live.contains(&h.token));
            if holders.len() >= MAX_HOLDERS {
                let _ = txn.rollback().await;
                return Ok(false);
            }
            holders.push(Holder {
                node: me,
                token: tok,
            });
            let value = match encode_row(row, &holders) {
                Ok(v) => v,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            if let Err(e) = txn.put(row.clone(), value).await {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        // a write committed to any of these records after `ts` wrote its lease row too: this commit then conflicts
        txn.commit().await.map_err(|e| map_client_error(&e, None))?;
        let map = keys
            .into_iter()
            .map(|k| {
                let v = got.get(&k).cloned();
                (k, v)
            })
            .collect();
        Ok(leases.insert(entry, LeasedValues { ts, map }, tok, t0, epoch))
    }

    async fn renew(&self, leases: &ReadLeases) -> Result<(), MdError> {
        let due = leases.due(Instant::now());
        if due.is_empty() {
            return Ok(());
        }
        // before the timestamp: a writer that commits after it reads the row and waits from its own later commit
        let t1 = Instant::now();
        let ts = self
            .client()
            .current_timestamp()
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let mut snap = self.client().snapshot(ts, read_only());
        let mut want: Vec<Vec<u8>> = due.iter().flat_map(|(_, _, r)| r.iter().cloned()).collect();
        want.sort();
        want.dedup();
        let rows: HashMap<Vec<u8>, Vec<u8>> = snap
            .batch_get(want)
            .await
            .map_err(|e| map_client_error(&e, None))?
            .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
            .collect();
        let me = leases.node();
        for (entry, tok, keys) in due {
            let held = keys.iter().all(|r| {
                holds(
                    r,
                    rows.get(r).map(Vec::as_slice),
                    Holder {
                        node: me,
                        token: tok,
                    },
                )
            });
            leases.renewed(&entry, tok, held, t1);
        }
        Ok(())
    }

    async fn release(&self, leases: &ReadLeases) -> Result<(), MdError> {
        let dead = leases.take_dead();
        if dead.is_empty() {
            return Ok(());
        }
        let me = leases.node();
        let tokens: HashSet<u64> = dead.iter().map(|(t, _)| *t).collect();
        let mut rows: Vec<Vec<u8>> = dead.into_iter().flat_map(|(_, r)| r).collect();
        rows.sort();
        rows.dedup();
        let mut txn = self
            .client()
            .begin_with_options(optimistic())
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let got: HashMap<Vec<u8>, Vec<u8>> = match txn.batch_get(rows).await {
            Ok(it) => it
                .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
                .collect(),
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        for (row, bytes) in got {
            let Some(mut hs) = decode_row(&row, &bytes) else {
                continue;
            };
            let n = hs.len();
            hs.retain(|h| !(h.node == me && tokens.contains(&h.token)));
            if hs.len() == n {
                continue;
            }
            let r = if hs.is_empty() {
                txn.delete(row).await
            } else {
                match encode_row(&row, &hs) {
                    Ok(v) => txn.put(row, v).await,
                    Err(_) => continue,
                }
            };
            if let Err(e) = r {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        }
        txn.commit()
            .await
            .map(|_| ())
            .map_err(|e| map_client_error(&e, None))
    }
}

#[cfg(test)]
#[path = "read_lease_tests.rs"]
mod tests;
