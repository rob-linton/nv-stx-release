//! S6 B1 (D36 Stage 6; operator ruling q40 B, XO rulings of 7 November 2026): storage's version-head cache with lease
//! invalidation. A repeat GET of an unchanged object is answered from this process's memory with no TSO and no TiKV
//! read, while S3 read-after-write stays strong across storage nodes.
//!
//! **The rule (q40 B):** every writer revokes the lease inside its commit, so a cached answer never outlives a write it
//! does not show, and a cached guard decision never outlives a revocation.
//!
//! - **Lease rows** (namespace family `0x1A`, the SEAM-03 §3.5 value header with the provisional schema
//!   [`READ_LEASE_SCHEMA_ID`]; registered in B1b with the #1021 docs row): one row per leased record key, under that
//!   record's own namespace header, listing holders `(node, token, revoked)`. A node holds one token per row, shared by
//!   all its entries that read that record. Only the families a GET reads are leased ([`lease_key`]); a GET that read
//!   any other key, or scanned, is never cached.
//! - **Populate (holder):** only after a GET succeeded, one optimistic transaction re-reads exactly the keys that GET
//!   read and caches them only if every value is the one the GET saw. A row that does not list this node's token
//!   unrevoked gets a new token, written in the same transaction: a writer that commits one of those records after the
//!   transaction's timestamp also writes its row, so the populate aborts. A row that already lists the token unrevoked
//!   at that timestamp is read, not written: any writer after it marks the token revoked and waits. The holder serves
//!   until `Instant` (taken before the transaction began) + [`LEASE_TTL`], never by a TSO time.
//! - **Revoke (every writer):** `TikvTxn::apply` locks the lease row of every leased key it writes in the same locking
//!   read as the write set (no extra round trip, the newest committed holders) and rewrites it in the same commit with
//!   every holder marked revoked ([`revoke_row`]). If any listed holder (revoked or not) is another process, `commit`
//!   returns only after [`WRITER_WAIT`] on the monotonic clock, measured after the commit returned (XO ruling (1):
//!   clock-free and fail closed; a row carries no time). A second writer during that wait still sees the revoked
//!   holder and waits too (pilot review H1). After its wait a writer removes the holders it waited out (XO ruling (1));
//!   a holder removes its own on eviction, so a long-ago read never makes a later write wait.
//! - **Renew:** a read-only check at a fresh timestamp that every row still lists the entry's token unrevoked.
//! - **Serving:** an entry holds exactly the keys and values its GET read (S6.11 A's read log), keyed by the object,
//!   carried guard set and range. The GET runs its whole read path over those values, so every §3.5, R9, guard and
//!   capability check runs as before; a key outside the entry fails the GET closed and evicts the entry, never mixing
//!   in a value read at another timestamp (SEAM-03 INV-MD-62).
//! - **This process's own writes (D36 pg profile, pp44/pp45):** a writer in this process never waits out its own
//!   holders, so its commit evicts this process's entries over the keys it wrote ([`ReadLeases::evict_attempted`]), and a
//!   populate in flight inserts nothing a write after its start touched. That check is per key: the write marks every
//!   key it attempted (its whole mutation set, whatever the commit's outcome, [`PendingRevoke`]), and a populate is
//!   refused only when a key its entry would be indexed under carries a mark newer than its start. It was one
//!   process-wide epoch before: at about 2,100 one-sync PUT commits a second, every populate overlapped one, so no GET
//!   entry was ever cached under PUT load (pp45: `refused_epoch` = every refusal; GET 64 KiB c32 5,004 → 874 MiB/s).
//!   The marks are bounded ([`MARKS_MAX`]); past the bound a floor refuses every populate that began below it (the old
//!   global rule, fail closed), and they are kept only while a populate is in flight.
//! - **A local write whose outcome is unknown** (its commit future dropped, or the commit undetermined) may still land
//!   after this process gave it up, so an epoch mark does not cover a populate that starts after the give-up and reads
//!   before the late prewrite (pilot review of #1716, MED-1). Its keys also take a sticky mark: every populate over one
//!   that begins before [`UNKNOWN_OUTCOME_HOLD`] has passed on the monotonic clock inserts nothing.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::err;
use nv_stx_metadata::authority::{MAX_MUTATIONS, MdError};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::key::{DomainClass, FAMILY_OBJECT_GROUP, KEY_FORMAT_V1, read_header};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, decode_value, encode_value};
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use crate::authority::{TikvAuthority, map_client_error};
use crate::lb_adapter::LoggedRead;

/// The lease row family (namespace domain).
pub const FAMILY_READ_LEASE: u8 = 0x1A;
/// The row's provisional `schema_id` (SEAM-03 §3.5; reserved with nv-stx5, registered with its R-rule and fixtures in
/// B1b after the #1021 docs row).
pub const READ_LEASE_SCHEMA_ID: u16 = 0x0313;
/// How long a holder serves an entry after the populate or renew check that began at `Instant`.
pub const LEASE_TTL: Duration = Duration::from_secs(2);
/// How long a writer that revoked another process's lease waits after its commit returned: the TTL plus 1/8 for
/// monotonic-clock rate differences between hosts, plus 50 ms.
pub const WRITER_WAIT: Duration = Duration::from_millis(2_300);
/// The local-write marks kept at most while populates are in flight; one more raises the floor (module doc).
pub const MARKS_MAX: usize = 65_536;
/// How long a key of a local write whose outcome is unknown refuses every populate that begins over it (module doc).
/// It covers the write's pessimistic locks: the vendored client takes them with a TTL of `MAX_TTL` (20 s) past its last
/// heartbeat, and nothing heartbeats a transaction this process gave up (a dropped commit future drops it; the commit
/// path drops it on an undetermined outcome before it settles), so the locks its prewrite needs become resolvable
/// within the hold. A prewrite that TiKV accepts later than this, over a lock nobody resolved, is not covered (qualify
/// in M0).
pub const UNKNOWN_OUTCOME_HOLD: Duration = Duration::from_secs(20);
/// Holders one lease row lists at most (revoked ones included); a populate that would exceed it caches nothing.
pub const MAX_HOLDERS: usize = 16;
/// An entry is read again from TiKV after this age even while it is renewed (bounds the age of its timestamp).
pub const ENTRY_MAX_AGE: Duration = Duration::from_secs(60);
/// The keeper renews an entry used (populated or served) within this window, so one revisited less often than the TTL
/// stays cached. An entry idle longer lapses at its TTL. Before this window, only an entry hit since its last check was
/// renewed. At x86 64 KiB GET c1 (1,024 objects at ~375 GET/s, a revisit every ~2.7 s) that held the hit rate at 59 %,
/// and each miss paid a TSO and a TiKV read (S6.18, booking #32).
pub const IDLE_RENEW: Duration = Duration::from_secs(10);
/// The bytes all entries of one process may take (keys and values).
pub const CACHE_BUDGET_BYTES: usize = 64 << 20;
/// The keeper's tick (populates, renewals, releases).
pub const KEEPER_TICK: Duration = Duration::from_millis(100);
/// The largest stored row value: the §3.5 header plus a full holder list.
pub(crate) const ROW_VALUE_MAX: usize = 512;

/// `[KEY_FORMAT_V1, domain, tenant16, namespace16]`: the family byte follows.
const NS_HEADER: usize = 34;
/// The families a GET reads and a writer revokes: BucketRecord, PolicyStripe (stripes and mirrors), PolicyDocument,
/// S3Credential, ObjectHead, ObjectVersion, ObjectTags (S4.6: every held GET reads its version's tag row, absent or
/// not, so without it no GET's reads were leasable), ManifestPage, RecordDirectory, StripeDescriptor (S4.12: a GET of
/// an erasure-coded object reads its stripe's descriptor; a plain family, written by the PUT's publication and deleted
/// with the object, each write revoking its row), S3CredentialById, ProcessingState.
const LEASED: [u8; 12] = [
    0x03, 0x05, 0x06, 0x08, 0x10, 0x11, 0x15, 0x20, 0x22, 0x25, 0x45, 0x81,
];
/// D37 K1: the leased families that live inside an object's group (ObjectGroup `0xE7`): ObjectVersion, ManifestPage,
/// RecordDirectory, ProcessingState. Their lease row is the group prefix `G` ‖ `0x1A` ‖ the logical family and its
/// remainder, so it stays inside the object's group (and its shard).
const LEASED_GROUPED: [u8; 4] = [0x11, 0x20, 0x22, 0x81];
const PENDING_MAX: usize = 1_024;
const DEAD_MAX: usize = 4_096;
/// A GET's read log waits this long for that GET to be served, then is dropped.
const CONFIRM_WINDOW: Duration = Duration::from_secs(2);
/// One tick's populates stop after this (the rest wait for the next tick), so the renewals of the following tick are
/// never starved past an entry's TTL by a long run of populates.
const POPULATE_BUDGET: Duration = Duration::from_millis(250);
/// The entries one populate transaction caches (one TSO, one batch read, one commit for all of them): one transaction
/// per entry warmed only about 20 entries a second at 64 KiB GET c32 (booking #18 counters).
const POPULATE_BATCH: usize = 64;
/// The full rows one keeper tick compacts, in one transaction (one write per row, far under INV-MD-08's 256).
const COMPACT_PER_TICK: usize = 64;
/// The full rows waiting for a compaction, at most (more are found again by a later populate).
const COMPACT_QUEUE_MAX: usize = 1_024;
const ROW_VERSION: u8 = 1;
const HOLDER_LEN: usize = 25;

/// The lease row of `key`, or `None` when `key` is not a namespace key of a leased family. A grouped key's row is
/// `G ‖ 0x1A ‖ remainder` ([`LEASED_GROUPED`]); any other key's is `header ‖ 0x1A ‖ family ‖ remainder`.
#[must_use]
pub fn lease_key(key: &[u8]) -> Option<Vec<u8>> {
    if key.len() <= NS_HEADER || key[0] != KEY_FORMAT_V1 || key[1] != DomainClass::Namespace.byte()
    {
        return None;
    }
    let at = if key[NS_HEADER] == FAMILY_OBJECT_GROUP {
        group_prefix_len(key, &LEASED_GROUPED)?
    } else if LEASED.contains(&key[NS_HEADER]) {
        NS_HEADER
    } else {
        return None;
    };
    let mut k = Vec::with_capacity(key.len() + 1);
    k.extend_from_slice(&key[..at]);
    k.push(FAMILY_READ_LEASE);
    k.extend_from_slice(&key[at..]);
    Some(k)
}

/// The length of a grouped key's prefix `G` (header, `0xE7`, `bucket_id`, `esc(key)`) when its logical family is one
/// of `families`; `None` for anything else, a malformed key included. The codec parses the key (SEAM-03 INV-MD-06).
fn group_prefix_len(key: &[u8], families: &[u8]) -> Option<usize> {
    let (h, mut r) = read_header(key).ok()?;
    if h.family != FAMILY_OBJECT_GROUP || !families.contains(&h.record_family) {
        return None;
    }
    r.id().ok()?;
    r.esc().ok()?;
    key.len().checked_sub(r.remaining().len())
}

/// One holder of a lease row: a storage process's token for the row, and whether a writer revoked it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Holder {
    pub(crate) node: [u8; 16],
    pub(crate) token: u64,
    pub(crate) revoked: bool,
}

impl Holder {
    fn is(&self, node: [u8; 16], token: u64) -> bool {
        self.node == node && self.token == token
    }
}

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

/// Bed tooling only (`examples/bed-lease-dump`): whether `key` is a lease row (a namespace key of family `0x1A`), the
/// shape [`lease_key`] builds, so the tool reads only those rows' values.
#[cfg(feature = "bed-config-source")]
#[must_use]
pub fn bed_is_lease_row(key: &[u8]) -> bool {
    key.len() > NS_HEADER + 1
        && key[0] == KEY_FORMAT_V1
        && key[1] == DomainClass::Namespace.byte()
        && (key[NS_HEADER] == FAMILY_READ_LEASE
            || group_prefix_len(key, &[FAMILY_READ_LEASE]).is_some())
}

/// Bed tooling only (`examples/bed-lease-dump`): the holders `(node, token, revoked)` of a stored lease row, through
/// [`decode_row`]; `None` for a key that is not a lease row or a malformed value. Read-only: nothing here writes.
#[cfg(feature = "bed-config-source")]
#[must_use]
pub fn bed_row_holders(row_key: &[u8], value: &[u8]) -> Option<Vec<([u8; 16], u64, bool)>> {
    if !bed_is_lease_row(row_key) {
        return None;
    }
    decode_row(row_key, value).map(|hs| {
        hs.into_iter()
            .map(|h| (h.node, h.token, h.revoked))
            .collect()
    })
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
        // a grouped row's value carries the logical family 0x1A, not the group's 0xE7 (K-6, INV-MD-38)
        family: kh.record_family,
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
            let token = u64::from_be_bytes(c[16..24].try_into().ok()?);
            let revoked = match c[24] {
                0 => false,
                1 => true,
                _ => return None,
            };
            (token != 0).then_some(Holder {
                node,
                token,
                revoked,
            })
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
        b.push(u8::from(h.revoked));
    }
    b
}

/// What a writer does to one lease row it read under its lock.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RowRevoke {
    /// The row's new value: every holder kept and marked revoked; `None` deletes the row (no holder, or unreadable).
    /// Either is a write of the row, so a populate that read before it conflicts.
    pub(crate) value: Option<Vec<u8>>,
    /// The writer must wait out a lease: a holder (revoked or not) that is not `me`, or an unreadable row.
    pub(crate) wait: bool,
    /// The other processes' holders it waits out, removed from the row after the wait.
    pub(crate) waited: Vec<Holder>,
}

/// A writer's revoke of the row at `row_key`, read as `value` (`None` = no row). Rows carry no time, so nothing here
/// reads a clock. A holder stays listed (revoked) until it is waited out or released, so a second writer during the
/// first one's wait still waits.
pub(crate) fn revoke_row(row_key: &[u8], value: Option<&[u8]>, me: Option<[u8; 16]>) -> RowRevoke {
    let Some(v) = value else {
        return RowRevoke {
            value: None,
            wait: false,
            waited: Vec::new(),
        };
    };
    let Some(holders) = decode_row(row_key, v) else {
        // fail closed: an unreadable row may list anyone; it is rewritten as no row
        return RowRevoke {
            value: None,
            wait: true,
            waited: Vec::new(),
        };
    };
    let waited: Vec<Holder> = holders
        .iter()
        .copied()
        .filter(|h| Some(h.node) != me)
        .collect();
    let revoked: Vec<Holder> = holders
        .iter()
        .map(|h| Holder {
            revoked: true,
            ..*h
        })
        .collect();
    let value = if revoked.is_empty() {
        None
    } else {
        encode_row(row_key, &revoked).ok()
    };
    RowRevoke {
        // a row that cannot be re-encoded is deleted, and the wait still covers its holders
        wait: !waited.is_empty() || (value.is_none() && !revoked.is_empty()),
        value,
        waited,
    }
}

/// Whether a populate must refuse a row listing `holders`: full ([`MAX_HOLDERS`]) without this process's token `mine`
/// listed unrevoked (with it, the populate reads that token and adds no holder).
pub(crate) fn row_full(holders: &[Holder], me: [u8; 16], mine: Option<u64>) -> bool {
    let mine_listed = mine.is_some_and(|t| holders.iter().any(|h| h.is(me, t) && !h.revoked));
    !mine_listed && holders.len() >= MAX_HOLDERS
}

/// A keeper's compaction of a full row, the way a writer revokes (`revoke_row`): every holder except this process's
/// token `keep` is marked revoked, so no renewal accepts it and its process's entries lapse within their TTL; it stays
/// listed until the compaction's [`WRITER_WAIT`] has passed, so a writer meanwhile still waits for it. Without this,
/// the holders of exited processes on a row no writer touches (a policy stripe every GET reads) were never removed, and
/// after [`MAX_HOLDERS`] process lifetimes no entry over that row could be cached again (nv-stx7, booking #28). Returns
/// the holders to remove once the wait has passed.
pub(crate) fn compact_holders(
    holders: &mut [Holder],
    me: [u8; 16],
    keep: Option<u64>,
) -> Vec<Holder> {
    let mut waited = Vec::new();
    for h in holders.iter_mut() {
        if keep.is_some_and(|t| h.is(me, t)) {
            continue;
        }
        h.revoked = true;
        waited.push(*h);
    }
    waited
}

/// Removes exactly the `waited` holders still listed revoked: after a writer's or a compaction's wait their leases
/// ran out, and no renewal accepts a revoked holder.
pub(crate) fn drop_waited(holders: &mut Vec<Holder>, waited: &[Holder]) {
    holders.retain(|h| !(h.revoked && waited.iter().any(|x| h.is(x.node, x.token))));
}

/// Whether the row at `row_key` (`None` = no row) lists `node`'s `token` unrevoked.
pub(crate) fn holds(row_key: &[u8], value: Option<&[u8]>, node: [u8; 16], token: u64) -> bool {
    value
        .and_then(|v| decode_row(row_key, v))
        .is_some_and(|hs| hs.iter().any(|h| h.is(node, token) && !h.revoked))
}

/// What a writer's commit owes the read leases of the keys it wrote (built in `apply`, settled after the commit).
#[derive(Debug, Default)]
pub(crate) struct Revoke {
    /// Every record key the commit attempted, leased or not (nv-stx5: the marks follow the whole mutation set, never a
    /// lease filter): this process's entries holding any of them are evicted, and populates in flight over them refused.
    pub(crate) written: Vec<Vec<u8>>,
    /// Another process may be serving one of them: wait [`WRITER_WAIT`] before `commit` returns.
    pub(crate) wait: bool,
    /// The rows and the other processes' holders waited out, removed after the wait.
    pub(crate) waited: Vec<(Vec<u8>, Vec<Holder>)>,
    /// The commit's outcome is unknown (undetermined): `written` also takes the sticky mark (module doc).
    pub(crate) unknown: bool,
}

/// Settles `r` after the commit returned (whatever it returned: an ambiguous commit may have committed): evicts this
/// process's entries, waits out another process's lease on the monotonic clock, then removes the holders it waited
/// out (best effort: a failure only makes a later write wait once more).
pub(crate) async fn settle(r: Revoke, authority: Option<&TikvAuthority>, wait: Duration) {
    if let Some(l) = authority.and_then(TikvAuthority::read_leases) {
        l.evict_attempted(&r.written, r.unknown);
    }
    wait_out(r, authority, wait).await;
}

/// Whether a commit that returned `outcome` may still land later: TiKV answered `UndeterminedError` (the client's
/// commit point classification: an async-commit or 1PC prewrite, or a primary commit, whose result it never learned).
pub(crate) fn outcome_unknown<T>(outcome: &Result<T, tikv_client::Error>) -> bool {
    matches!(outcome, Err(tikv_client::Error::UndeterminedError(_)))
}

/// [`settle`]'s wait: another process's lease waited out on the monotonic clock, then its holders removed.
async fn wait_out(r: Revoke, authority: Option<&TikvAuthority>, wait: Duration) {
    if r.wait {
        tokio::time::sleep(wait).await;
        if let Some(a) = authority
            && !r.waited.is_empty()
            && let Err(e) = a.remove_waited(r.waited).await
        {
            tracing::debug!(code = %e.code(), "cp-019: waited-out lease holders not removed (a later write may wait once)");
        }
    }
}

/// A commit's [`Revoke`] while the commit is in flight. [`settle`] takes it on every outcome the commit returns; if the
/// commit is dropped before that (its future cancelled while TiKV may still commit it), the drop marks and evicts the
/// attempted keys anyway (XO condition 3: the marks follow the attempted key set, never only confirmed commits).
#[derive(Debug)]
pub(crate) struct PendingRevoke<'a> {
    leases: Option<&'a ReadLeases>,
    revoke: Option<Revoke>,
}

impl<'a> PendingRevoke<'a> {
    pub(crate) fn new(leases: Option<&'a ReadLeases>, revoke: Option<Revoke>) -> Self {
        Self { leases, revoke }
    }

    /// The revoke, for [`settle`] (the drop then owes nothing).
    pub(crate) fn take(&mut self) -> Option<Revoke> {
        self.revoke.take()
    }

    /// Settles the revoke after the commit returned `outcome` ([`settle`], on every outcome): an unknown one
    /// ([`outcome_unknown`]) also sticky-marks the attempted keys (MED-1 of #1716). The caller drops the commit's
    /// transaction first on an unknown outcome, so no heartbeat of its locks outlives the hold.
    pub(crate) async fn settle_after<T>(
        mut self,
        outcome: &Result<T, tikv_client::Error>,
        authority: Option<&TikvAuthority>,
        wait: Duration,
    ) {
        let Some(mut r) = self.revoke.take() else {
            return;
        };
        r.unknown = outcome_unknown(outcome);
        if let Some(l) = self.leases {
            l.evict_attempted(&r.written, r.unknown);
        }
        wait_out(r, authority, wait).await;
    }
}

impl Drop for PendingRevoke<'_> {
    fn drop(&mut self) {
        // dropped before it settled: TiKV may still commit it, so its outcome is unknown (the sticky mark too)
        if let (Some(l), Some(r)) = (self.leases, self.revoke.take()) {
            l.evict_attempted(&r.written, true);
        }
    }
}

/// A populate in flight, begun at `start` ([`ReadLeases::populate_start`]) and at `at` on the monotonic clock. Its drop
/// takes it out of the in-flight set and drops the marks no populate still in flight can need.
#[derive(Debug)]
struct PopulateStart<'a> {
    leases: &'a ReadLeases,
    start: u64,
    at: Instant,
}

impl Drop for PopulateStart<'_> {
    fn drop(&mut self) {
        let Ok(mut c) = self.leases.cache.lock() else {
            return;
        };
        if let Some(i) = c.inflight.iter().position(|s| *s == (self.start, self.at)) {
            c.inflight.swap_remove(i);
        }
        // a mark at or below every remaining start is older than each of them: none refuses on it (nv-stx5's step 5)
        match c.inflight.iter().map(|s| s.0).min() {
            None => c.marks.clear(),
            Some(min) => c.marks.retain(|_, m| *m > min),
        }
        c.prune_sticky(Instant::now());
    }
}

/// The values one entry answers with, at the timestamp its populate read them.
#[derive(Debug)]
pub struct LeasedValues {
    pub(crate) ts: u64,
    pub(crate) map: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// R2b: the records decoded from `map`, by key and record type. Each is `decode_record::<R>(key, bytes)` of this
    /// entry's own bytes, a pure function of them, so it lives and is revoked with the entry (the lease over every key it
    /// read) and never outlives a write. Only successful decodes are kept: a refused one runs again on every GET.
    memo: Mutex<HashMap<Vec<u8>, Vec<Decoded>>>,
}

/// One decoded record of a [`LeasedValues`] entry: its type and its `Versioned<R>`.
type Decoded = (std::any::TypeId, Arc<dyn std::any::Any + Send + Sync>);

impl LeasedValues {
    /// The values a populate read at `ts`, with nothing decoded yet.
    pub(crate) fn new(ts: u64, map: HashMap<Vec<u8>, Option<Vec<u8>>>) -> Self {
        Self {
            ts,
            map,
            memo: Mutex::new(HashMap::new()),
        }
    }

    /// `key`'s record as an `R`, decoded once per entry: `None` when the entry does not hold `key` (a gap), else what
    /// `decode_record::<R>` answers for the held bytes (`Ok(None)` for a held absence). Every §3.5 check ran on the
    /// first decode of these exact bytes; the caller's own checks (R9, guards, capability) still run on every GET.
    pub(crate) fn decoded<R: nv_stx_metadata::authority::Record + Clone + 'static>(
        &self,
        key: &[u8],
    ) -> Option<Result<Option<nv_stx_metadata::authority::Versioned<R>>, MdError>> {
        type V<R> = nv_stx_metadata::authority::Versioned<R>;
        let Some(bytes) = self.map.get(key)?.as_deref() else {
            return Some(Ok(None));
        };
        let ty = std::any::TypeId::of::<R>();
        if let Ok(memo) = self.memo.lock()
            && let Some(v) = memo
                .get(key)
                .and_then(|ds| ds.iter().find(|(t, _)| *t == ty))
                .and_then(|(_, v)| v.downcast_ref::<V<R>>())
        {
            return Some(Ok(Some(v.clone())));
        }
        let v = match crate::authority::decode_record::<R>(key, bytes) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if let Ok(mut memo) = self.memo.lock() {
            let ds = memo.entry(key.to_vec()).or_default();
            if !ds.iter().any(|(t, _)| *t == ty) {
                ds.push((ty, Arc::new(v.clone())));
            }
        }
        Some(Ok(Some(v)))
    }

    /// How many records this entry has decoded (tests).
    #[cfg(test)]
    pub(crate) fn decoded_count(&self) -> usize {
        self.memo
            .lock()
            .map(|m| m.values().map(Vec::len).sum())
            .unwrap_or(0)
    }
}

#[derive(Debug)]
struct Entry {
    values: Arc<LeasedValues>,
    /// the `(row, token)` pairs this entry is held under
    rows: Vec<(Vec<u8>, u64)>,
    valid_until: Instant,
    born: Instant,
    /// the last time a GET used the entry (its populate or a lookup); the keeper renews it within [`IDLE_RENEW`] of this
    used: Instant,
    bytes: usize,
}

/// A lease row and one of this node's tokens on it.
type RowToken = (Vec<u8>, u64);

/// This node's token on one row and the entries that hold it.
#[derive(Debug)]
struct RowHold {
    token: u64,
    refs: usize,
}

#[derive(Debug, Default)]
struct Cache {
    entries: HashMap<Vec<u8>, Entry>,
    /// record key → the entries holding it
    by_key: HashMap<Vec<u8>, HashSet<Vec<u8>>>,
    /// row → this node's current token on it
    rows: HashMap<Vec<u8>, RowHold>,
    bytes: usize,
    /// bumped by every local write's eviction; a populate's start is its value when the populate began
    epoch: u64,
    /// key → the `epoch` of the last local write that attempted it, kept only while a populate is in flight (a
    /// populate that began later has a start at or above every mark, so it never needs one)
    marks: HashMap<Vec<u8>, u64>,
    /// the starts of the populates in flight, epoch and monotonic instant (one per [`PopulateStart`])
    inflight: Vec<(u64, Instant)>,
    /// a populate that began below this inserts nothing: the marks overflowed [`MARKS_MAX`] and were dropped
    floor: u64,
    /// key → until when a populate that begins over it inserts nothing: a local write whose outcome is unknown
    /// attempted it ([`UNKNOWN_OUTCOME_HOLD`]); kept while a populate could still begin, or has begun, before then
    sticky: HashMap<Vec<u8>, Instant>,
    /// every populate that begins before this inserts nothing: the sticky marks overflowed [`MARKS_MAX`]
    sticky_all: Option<Instant>,
    /// `(row, token)` holders of this node to take out of their rows
    dead: Vec<(Vec<u8>, u64)>,
}

impl Cache {
    /// Drops the sticky marks no populate can need any more: past their deadline, with no populate in flight that began
    /// before it.
    fn prune_sticky(&mut self, now: Instant) {
        let oldest = self.inflight.iter().map(|s| s.1).min();
        let needed = |d: Instant| d > now || oldest.is_some_and(|o| o < d);
        self.sticky.retain(|_, d| needed(*d));
        if self.sticky_all.is_some_and(|d| !needed(d)) {
            self.sticky_all = None;
        }
    }

    /// Sticky-marks `written` until `until` (an unknown-outcome write); past [`MARKS_MAX`] marks, every populate that
    /// begins before `until` is refused over any key instead (never dropped silently).
    fn stick(&mut self, written: &[Vec<u8>], until: Instant) {
        if self.sticky.len().saturating_add(written.len()) > MARKS_MAX {
            self.sticky_all = Some(self.sticky_all.map_or(until, |d| d.max(until)));
            self.sticky.clear();
        } else {
            for k in written {
                let d = self.sticky.entry(k.clone()).or_insert(until);
                *d = (*d).max(until);
            }
        }
    }

    /// Whether a populate that began at `t0` inserts nothing over `keys` because of an unknown-outcome write.
    fn sticky_refuses<'k>(&self, mut keys: impl Iterator<Item = &'k Vec<u8>>, t0: Instant) -> bool {
        self.sticky_all.is_some_and(|d| d > t0)
            || keys.any(|k| self.sticky.get(k).is_some_and(|d| *d > t0))
    }

    fn remove(&mut self, entry_key: &[u8]) {
        let Some(e) = self.entries.remove(entry_key) else {
            return;
        };
        self.bytes = self.bytes.saturating_sub(e.bytes);
        for k in e.values.map.keys() {
            if let Some(set) = self.by_key.get_mut(k) {
                set.remove(entry_key);
                if set.is_empty() {
                    self.by_key.remove(k);
                }
            }
        }
        for (row, tok) in e.rows {
            let gone = match self.rows.get_mut(&row) {
                Some(h) if h.token == tok => {
                    h.refs = h.refs.saturating_sub(1);
                    h.refs == 0
                }
                _ => false,
            };
            if gone {
                self.rows.remove(&row);
                self.push_dead(row, tok);
            }
        }
    }

    /// `(row, tok)` is no longer valid (revoked or gone): every entry held under it goes, and the holder is released.
    fn forget(&mut self, row: &[u8], tok: u64) {
        let users: Vec<Vec<u8>> = self
            .entries
            .iter()
            .filter(|(_, e)| e.rows.iter().any(|(r, t)| r == row && *t == tok))
            .map(|(k, _)| k.clone())
            .collect();
        for k in users {
            self.remove(&k);
        }
        if self.rows.get(row).is_some_and(|h| h.token == tok) {
            self.rows.remove(row);
            self.push_dead(row.to_vec(), tok);
        }
    }

    fn push_dead(&mut self, row: Vec<u8>, tok: u64) {
        if self.dead.len() < DEAD_MAX {
            self.dead.push((row, tok));
        }
    }
}

/// A GET's own success flag: set once that GET has sent every byte. Its read log carries it, so a GET's success can
/// only ever confirm that GET's own reads (never another GET's of the same entry key).
pub type Served = Arc<std::sync::atomic::AtomicBool>;

/// A populate a GET asked for.
#[derive(Debug)]
struct Pending {
    entry: Vec<u8>,
    reads: Vec<LoggedRead>,
    served: Served,
    at: Instant,
}

impl Pending {
    fn is_served(&self) -> bool {
        self.served.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[derive(Debug, Default)]
struct Queue {
    pending: Vec<Pending>,
}

/// Full rows a populate refused, and the holders a compaction revoked, each waiting out its due time.
#[derive(Debug, Default)]
struct Compact {
    full: std::collections::BTreeSet<Vec<u8>>,
    waiting: Vec<(Instant, Vec<u8>, Vec<Holder>)>,
}

/// Where GETs and populates went (diagnostics: the keeper logs them while they move).
#[derive(Clone, Copy)]
pub(crate) enum Stat {
    Hit,
    MissAbsent,
    MissLapsed,
    // counted on storage's held GET path (exec_reads)
    Skipped,
    LogDropped,
    Want,
    WantUnleasable,
    WantFull,
    Served,
    PendingExpired,
    Cached,
    RefusedValues,
    RefusedRow,
    RefusedHolders,
    RefusedInsert,
    /// of `RefusedInsert`: a local write after the populate began attempted one of the entry's keys
    RefusedWritten,
    /// of `RefusedInsert`: the populate began below the floor (the marks overflowed)
    RefusedFloor,
    /// of `RefusedInsert`: the entry is over the cache budget
    RefusedBudget,
    /// of `RefusedInsert`: a row the entry reuses no longer holds this node's token
    RefusedStaleRow,
    /// of `RefusedInsert`: a local write whose outcome is unknown attempted one of the entry's keys within
    /// [`UNKNOWN_OUTCOME_HOLD`] before the populate began
    RefusedUnknown,
    Failed,
    /// a full row's holders revoked by a compaction
    Compacted,
    /// a compacted row's waited-out holders removed
    CompactRemoved,
    CommitFailed,
}

/// One counter per [`Stat`] (the last variant's index + 1, so a new variant cannot index past the array).
const N_STATS: usize = Stat::CommitFailed as usize + 1;

const STAT_NAMES: [&str; N_STATS] = [
    "hit",
    "miss_absent",
    "miss_lapsed",
    "skipped",
    "log_dropped",
    "want",
    "want_unleasable",
    "want_full",
    "served",
    "pending_expired",
    "cached",
    "refused_values",
    "refused_row",
    "refused_holders",
    "refused_insert",
    "refused_written",
    "refused_floor",
    "refused_budget",
    "refused_stale_row",
    "refused_unknown",
    "failed",
    "compacted",
    "compact_removed",
    "commit_failed",
];

#[derive(Debug, Default)]
struct Stats {
    n: [std::sync::atomic::AtomicU64; N_STATS],
    last: Mutex<Option<Instant>>,
}

/// One storage process's read leases and cached entries.
#[derive(Debug)]
pub struct ReadLeases {
    node: [u8; 16],
    ttl: Duration,
    /// [`IDLE_RENEW`] (a test may shorten it)
    idle: Duration,
    /// [`UNKNOWN_OUTCOME_HOLD`] (a test may shorten it)
    unknown_hold: Duration,
    cache: Mutex<Cache>,
    queue: Mutex<Queue>,
    compact: Mutex<Compact>,
    stats: Stats,
}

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
        Self::with_windows(node, ttl, IDLE_RENEW)
    }

    pub(crate) fn with_windows(node: [u8; 16], ttl: Duration, idle: Duration) -> Self {
        Self {
            node,
            ttl,
            idle,
            unknown_hold: UNKNOWN_OUTCOME_HOLD,
            cache: Mutex::new(Cache::default()),
            queue: Mutex::new(Queue::default()),
            compact: Mutex::new(Compact::default()),
            stats: Stats::default(),
        }
    }

    /// These leases with an unknown-outcome hold of `hold` instead of [`UNKNOWN_OUTCOME_HOLD`] (tests).
    #[cfg(test)]
    pub(crate) fn with_unknown_hold(mut self, hold: Duration) -> Self {
        self.unknown_hold = hold;
        self
    }

    /// Queues `row`, which a populate refused full, for a compaction (unless it is already waiting one out).
    pub(crate) fn note_full(&self, row: &[u8]) {
        if let Ok(mut c) = self.compact.lock()
            && c.full.len() < COMPACT_QUEUE_MAX
            && !c.waiting.iter().any(|(_, r, _)| r == row)
        {
            c.full.insert(row.to_vec());
        }
    }

    /// Up to `max` full rows to compact now.
    pub(crate) fn take_full(&self, max: usize) -> Vec<Vec<u8>> {
        let Ok(mut c) = self.compact.lock() else {
            return Vec::new();
        };
        let rows: Vec<Vec<u8>> = c.full.iter().take(max).cloned().collect();
        for r in &rows {
            c.full.remove(r);
        }
        rows
    }

    /// Records the holders a compaction revoked, to be removed at `due` (its commit's return plus the wait).
    pub(crate) fn waiting_out(&self, due: Instant, revoked: Vec<(Vec<u8>, Vec<Holder>)>) {
        if let Ok(mut c) = self.compact.lock() {
            c.waiting
                .extend(revoked.into_iter().map(|(r, hs)| (due, r, hs)));
        }
    }

    /// At most `max` rows of revoked holders whose wait has passed at `now` (the rest stay for a later tick, so one
    /// removal transaction stays within INV-MD-08's mutation bound however many removals failed before).
    pub(crate) fn take_due(&self, now: Instant, max: usize) -> Vec<(Vec<u8>, Vec<Holder>)> {
        let Ok(mut c) = self.compact.lock() else {
            return Vec::new();
        };
        let mut due = Vec::new();
        c.waiting.retain(|(at, r, hs)| {
            if *at <= now && due.len() < max {
                due.push((r.clone(), hs.clone()));
                false
            } else {
                true
            }
        });
        due
    }

    pub(crate) fn note(&self, s: Stat) {
        self.note_n(s, 1);
    }

    pub(crate) fn note_n(&self, s: Stat, n: usize) {
        let n = u64::try_from(n).unwrap_or(u64::MAX);
        self.stats.n[s as usize].fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Every 5 s while they move: the counters since the last line (and resets them).
    fn log_stats(&self) {
        let now = Instant::now();
        let Ok(mut last) = self.stats.last.lock() else {
            return;
        };
        if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(5)) {
            return;
        }
        *last = Some(now);
        let v: Vec<u64> = self
            .stats
            .n
            .iter()
            .map(|a| a.swap(0, std::sync::atomic::Ordering::Relaxed))
            .collect();
        if v.iter().all(|n| *n == 0) {
            return;
        }
        let entries = self.cache.lock().map(|c| c.entries.len()).unwrap_or(0);
        let pending = self.queue.lock().map(|q| q.pending.len()).unwrap_or(0);
        let counts: String = STAT_NAMES
            .iter()
            .zip(&v)
            .filter(|(_, n)| **n != 0)
            .map(|(k, n)| format!("{k}={n} "))
            .collect();
        tracing::info!(entries, pending, counts = %counts.trim_end(), "cp-019: read-lease counters (5 s)");
    }

    pub(crate) fn node(&self) -> [u8; 16] {
        self.node
    }

    fn live(e: &Entry, now: Instant) -> bool {
        now < e.valid_until && now.duration_since(e.born) < ENTRY_MAX_AGE
    }

    /// The values of a live entry for `entry_key` (and marks it used, so the keeper renews it).
    pub fn lookup(&self, entry_key: &[u8]) -> Option<Arc<LeasedValues>> {
        let now = Instant::now();
        let mut c = self.cache.lock().ok()?;
        let Some(e) = c.entries.get_mut(entry_key) else {
            self.note(Stat::MissAbsent);
            return None;
        };
        if !Self::live(e, now) {
            self.note(Stat::MissLapsed);
            return None;
        }
        e.used = now;
        self.note(Stat::Hit);
        Some(Arc::clone(&e.values))
    }

    fn contains_live(&self, entry_key: &[u8]) -> bool {
        let now = Instant::now();
        self.cache
            .lock()
            .is_ok_and(|c| c.entries.get(entry_key).is_some_and(|e| Self::live(e, now)))
    }

    /// A GET read `reads` for `entry_key`; the keeper populates the entry only once that same GET's `served` is set
    /// (pilot review M2: a refused or failed GET never leaves a partial entry, and another GET's success never confirms
    /// its reads). Every key must be leasable. A queued populate of the entry that is not served yet gives way to this
    /// one; a served one stays.
    pub fn want(&self, entry_key: Vec<u8>, reads: Vec<LoggedRead>, served: Served) {
        if reads.is_empty() || reads.iter().any(|(k, _)| lease_key(k).is_none()) {
            self.note(Stat::WantUnleasable);
            return;
        }
        self.note(Stat::Want);
        let Ok(mut q) = self.queue.lock() else {
            return;
        };
        let p = Pending {
            entry: entry_key,
            reads,
            served,
            at: Instant::now(),
        };
        let full = q.pending.len() >= PENDING_MAX;
        match q.pending.iter_mut().find(|w| w.entry == p.entry) {
            Some(w) if w.is_served() => {}
            Some(w) => *w = p,
            None if !full => q.pending.push(p),
            None => self.note(Stat::WantFull),
        }
    }

    /// A local write attempted `written` (its whole mutation set, on every outcome of its commit): every entry holding
    /// one of them goes, and a populate in flight inserts no entry over one of them (module doc). The product path is
    /// [`Self::evict_attempted`], which knows whether the outcome is known.
    #[cfg(test)]
    pub(crate) fn evict_written(&self, written: &[Vec<u8>]) {
        self.evict_attempted(written, false);
    }

    /// A local write attempted `written` (its whole mutation set, on every outcome of its commit): every entry holding
    /// one of them goes, and a populate in flight inserts no entry over one of them (module doc). With `unknown` (the
    /// write's outcome is unknown: it may still land), a populate over one of them that begins within
    /// [`UNKNOWN_OUTCOME_HOLD`] from now inserts nothing either (MED-1 of #1716).
    pub(crate) fn evict_attempted(&self, written: &[Vec<u8>], unknown: bool) {
        let now = Instant::now();
        let Ok(mut c) = self.cache.lock() else {
            return;
        };
        if unknown {
            c.prune_sticky(now);
            match now.checked_add(self.unknown_hold) {
                // never reached in practice; fail closed: the cache inserts nothing again (`insert`)
                None => c.floor = u64::MAX,
                Some(until) => c.stick(written, until),
            }
        }
        // the mark and the removal under one lock, so no insert falls between them (nv-stx5's condition 3)
        if c.epoch == u64::MAX {
            // never reached in practice; fail closed: no populate begun so far inserts again
            c.floor = u64::MAX;
        } else {
            c.epoch += 1;
        }
        if !c.inflight.is_empty() {
            if c.marks.len().saturating_add(written.len()) > MARKS_MAX {
                // XO condition 1: never drop marks silently; every populate that began before now is refused
                c.floor = c.epoch;
                c.marks.clear();
            } else {
                let at = c.epoch;
                for k in written {
                    c.marks.insert(k.clone(), at);
                }
            }
        }
        let hit: HashSet<Vec<u8>> = written
            .iter()
            .filter_map(|k| c.by_key.get(k))
            .flat_map(|s| s.iter().cloned())
            .collect();
        for e in hit {
            c.remove(&e);
        }
    }

    /// A populate begins: its start is the current `epoch`, and it stays in flight (its marks kept) until the returned
    /// guard drops. Take it before the populate's transaction asks for its timestamp (`populate`).
    fn populate_start(&self) -> PopulateStart<'_> {
        let at = Instant::now();
        let start = self
            .cache
            .lock()
            .map(|mut c| {
                let s = c.epoch;
                c.inflight.push((s, at));
                s
            })
            // a poisoned cache inserts nothing anyway (`insert`)
            .unwrap_or(u64::MAX);
        PopulateStart {
            leases: self,
            start,
            at,
        }
    }

    /// The GET read a key outside the entry: it is gone (fail closed; the next GET reads TiKV).
    pub(crate) fn evict(&self, entry_key: &[u8]) {
        if let Ok(mut c) = self.cache.lock() {
            c.remove(entry_key);
        }
    }

    /// This node's current token on each of `rows` (none where it holds none).
    fn tokens(&self, rows: &[Vec<u8>]) -> HashMap<Vec<u8>, u64> {
        self.cache
            .lock()
            .map(|c| {
                rows.iter()
                    .filter_map(|r| c.rows.get(r).map(|h| (r.clone(), h.token)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Inserts a populated entry held under `held` (`(row, token)`), of which `fresh` were written by this populate,
    /// which began at `start` ([`ReadLeases::populate_start`]).
    fn insert(
        &self,
        entry_key: Vec<u8>,
        values: LeasedValues,
        held: Vec<(Vec<u8>, u64)>,
        fresh: &[(Vec<u8>, u64)],
        t0: Instant,
        start: u64,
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
        let reused_current = held
            .iter()
            .filter(|p| !fresh.contains(p))
            .all(|(r, t)| c.rows.get(r).is_some_and(|h| h.token == *t));
        // the keys checked are exactly the keys the entry is indexed under below (`values.map`), so a write to any key
        // the entry depends on (head, version, bucket record, policy stripe, tags) refuses it (nv-stx5's condition 1)
        let refused = if start < c.floor || c.floor == u64::MAX {
            Some(Stat::RefusedFloor)
        } else if c.sticky_refuses(values.map.keys(), t0) {
            // MED-1 of #1716: a write whose outcome is unknown may land after this populate read, whenever it began
            Some(Stat::RefusedUnknown)
        } else if values
            .map
            .keys()
            .any(|k| c.marks.get(k).is_some_and(|m| *m > start))
        {
            Some(Stat::RefusedWritten)
        } else if bytes > CACHE_BUDGET_BYTES {
            Some(Stat::RefusedBudget)
        } else if !reused_current {
            Some(Stat::RefusedStaleRow)
        } else {
            None
        };
        if let Some(s) = refused {
            for (r, t) in fresh {
                c.push_dead(r.clone(), *t);
            }
            drop(c);
            self.note(s);
            return false;
        }
        // this entry's references first (pilot review of B1c, MED 1): nothing below (a forgotten old token, the entry
        // this one replaces, or an eviction) may release a row the new entry holds, or the entry would be served under
        // a token no longer listed, and a writer on another node would not wait for it
        for (r, _) in held.iter().filter(|p| !fresh.contains(p)) {
            if let Some(h) = c.rows.get_mut(r) {
                h.refs += 1;
            }
        }
        for (r, t) in fresh {
            // the row no longer listed this node's old token unrevoked: entries held under it go
            if let Some(old) = c.rows.get(r).map(|h| h.token) {
                c.forget(r, old);
            }
            c.rows.insert(r.clone(), RowHold { token: *t, refs: 1 });
        }
        c.remove(&entry_key);
        // bounded memory: evict arbitrary entries until the new one fits (their holders are released)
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
                rows: held,
                valid_until: t0 + self.ttl,
                born: t0,
                // the populating GET used it
                used: t0,
                bytes,
            },
        );
        true
    }

    /// Expired or too-old entries go (their holders are released when no entry holds them).
    fn expire(&self, now: Instant) {
        let Ok(mut c) = self.cache.lock() else {
            return;
        };
        let gone: Vec<Vec<u8>> = c
            .entries
            .iter()
            .filter(|(_, e)| !Self::live(e, now))
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            c.remove(&k);
        }
    }

    /// Entries used within the idle window and within half a TTL of expiry, and the `(row, token)` pairs they need. A
    /// renewal is only a check that each row still lists this node's token: a writer's revocation removes the token,
    /// so the check finds it lost and the entry goes (`renewed`), however recently it was used.
    fn due(&self, now: Instant) -> (Vec<Vec<u8>>, Vec<RowToken>) {
        let Ok(c) = self.cache.lock() else {
            return (Vec::new(), Vec::new());
        };
        let due: Vec<(&Vec<u8>, &Entry)> = c
            .entries
            .iter()
            .filter(|(_, e)| {
                now.saturating_duration_since(e.used) <= self.idle
                    && e.valid_until.saturating_duration_since(now) <= self.ttl / 2
            })
            .collect();
        let mut pairs: Vec<(Vec<u8>, u64)> = due
            .iter()
            .flat_map(|(_, e)| e.rows.iter().cloned())
            .collect();
        pairs.sort();
        pairs.dedup();
        (due.into_iter().map(|(k, _)| k.clone()).collect(), pairs)
    }

    /// The renew check at `t1` found `lost` no longer held: their entries go; the rest of `due` are renewed.
    fn renewed(&self, due: &[Vec<u8>], lost: &[(Vec<u8>, u64)], t1: Instant) {
        let Ok(mut c) = self.cache.lock() else {
            return;
        };
        for (r, t) in lost {
            c.forget(r, *t);
        }
        for k in due {
            if let Some(e) = c.entries.get_mut(k) {
                e.valid_until = t1 + self.ttl;
            }
        }
    }

    /// The populates ready to run (their GET was served); logs whose GET was not served within the window are dropped.
    fn take_pending(&self) -> Vec<Pending> {
        let now = Instant::now();
        let Ok(mut q) = self.queue.lock() else {
            return Vec::new();
        };
        let (ready, wait): (Vec<Pending>, Vec<Pending>) = core::mem::take(&mut q.pending)
            .into_iter()
            .partition(Pending::is_served);
        for _ in &ready {
            self.note(Stat::Served);
        }
        let n = wait.len();
        q.pending = wait
            .into_iter()
            .filter(|p| now.duration_since(p.at) < CONFIRM_WINDOW)
            .collect();
        for _ in q.pending.len()..n {
            self.note(Stat::PendingExpired);
        }
        ready
    }

    /// The next populate batch from the front of `ready`: at most [`POPULATE_BATCH`] entries, with no more distinct lease
    /// rows this node holds no token on (each one a put) than SEAM-03 INV-MD-08's `MAX_MUTATIONS`, so a cold batch is
    /// split; always at least one entry (a GET reads at most `HINT_MAX_KEYS` keys).
    fn next_batch(&self, ready: &mut Vec<Pending>) -> Vec<Pending> {
        let mut n = 0;
        if let Ok(c) = self.cache.lock() {
            let mut writes: HashSet<Vec<u8>> = HashSet::new();
            for p in ready.iter().take(POPULATE_BATCH) {
                let new: Vec<Vec<u8>> = p
                    .reads
                    .iter()
                    .filter_map(|(k, _)| lease_key(k))
                    .filter(|r| !c.rows.contains_key(r) && !writes.contains(r))
                    .collect();
                if n > 0 && writes.len() + new.len() > usize::from(MAX_MUTATIONS) {
                    break;
                }
                writes.extend(new);
                n += 1;
            }
        }
        ready.drain(..n.max(1).min(ready.len())).collect()
    }

    /// Confirmed populates a tick had no time for: they run first next tick (their values are re-read and compared then).
    fn defer(&self, rest: Vec<Pending>) {
        if rest.is_empty() {
            return;
        }
        let Ok(mut q) = self.queue.lock() else {
            return;
        };
        let mut ahead = rest;
        ahead.truncate(PENDING_MAX);
        let queued: Vec<Pending> = core::mem::take(&mut q.pending)
            .into_iter()
            .filter(|w| !ahead.iter().any(|p| p.entry == w.entry))
            .take(PENDING_MAX - ahead.len())
            .collect();
        ahead.extend(queued);
        q.pending = ahead;
    }

    fn take_dead(&self) -> Vec<(Vec<u8>, u64)> {
        self.cache
            .lock()
            .map(|mut c| core::mem::take(&mut c.dead))
            .unwrap_or_default()
    }

    fn requeue_dead(&self, dead: Vec<(Vec<u8>, u64)>) {
        if let Ok(mut c) = self.cache.lock() {
            for (r, t) in dead {
                c.push_dead(r, t);
            }
        }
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

/// Rewrites each row of `rows` with `edit` applied to its holders (an emptied row is deleted), in one optimistic
/// transaction.
async fn edit_rows(
    authority: &TikvAuthority,
    rows: Vec<Vec<u8>>,
    edit: impl Fn(&[u8], &mut Vec<Holder>),
) -> Result<(), MdError> {
    // SEAM-03 INV-MD-21: inside the broker lease's active set before the start timestamp (§3.14)
    let active = authority.gc_enter()?;
    let mut txn = authority
        .client()
        .begin_with_options(optimistic())
        .await
        .map_err(|e| map_client_error(&e, None))?;
    if let Some(a) = &active {
        a.started(txn.start_timestamp().version());
    }
    let got: Vec<(Vec<u8>, Vec<u8>)> = match txn.batch_get(rows).await {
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
        let n = hs.clone();
        edit(&row, &mut hs);
        if hs == n {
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

impl TikvAuthority {
    /// One keeper tick for this authority's read leases: expire, populate confirmed GETs, renew used entries, release
    /// dropped holders. Every failure only means less caching; none is an error of any request.
    pub async fn keep_read_leases(&self) {
        let Some(leases) = self.read_leases() else {
            return;
        };
        let start = Instant::now();
        leases.expire(start);
        // renewals first: a long run of populates never lets a used entry lapse
        let (renewed, lost) = match self.renew(leases).await {
            Ok(n) => n,
            Err(e) => {
                tracing::debug!(code = %e.code(), "cp-019: a read-lease renewal failed (entries expire)");
                (0, 0)
            }
        };
        let mut ready: Vec<Pending> = leases
            .take_pending()
            .into_iter()
            .filter(|p| !leases.contains_live(&p.entry))
            .collect();
        let n_ready = ready.len();
        let (mut cached, mut failed) = (0usize, 0usize);
        let mut rest = Vec::new();
        while !ready.is_empty() {
            let batch = leases.next_batch(&mut ready);
            if start.elapsed() >= POPULATE_BUDGET {
                rest.extend(batch);
                continue;
            }
            match self.populate(leases, batch).await {
                Ok(n) => cached += n,
                Err(e) => {
                    failed += 1;
                    leases.note(Stat::Failed);
                    tracing::debug!(code = %e.code(), "cp-019: a read-lease populate failed (nothing cached)");
                }
            }
        }
        let deferred = rest.len();
        leases.defer(rest);
        leases.log_stats();
        let took = start.elapsed();
        if took >= LEASE_TTL / 4 {
            tracing::warn!(
                took_ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
                renewed,
                lost,
                ready = n_ready,
                cached,
                failed,
                deferred,
                "cp-019: a slow read-lease keeper tick (entries may lapse before renewal)"
            );
        }
        let dead = leases.take_dead();
        if !dead.is_empty() {
            let me = leases.node();
            let mut rows: Vec<Vec<u8>> = dead.iter().map(|(r, _)| r.clone()).collect();
            rows.sort();
            rows.dedup();
            let gone = dead.clone();
            let r = edit_rows(self, rows, |row, hs| {
                hs.retain(|h| !gone.iter().any(|(r, t)| r == row && h.is(me, *t)));
            })
            .await;
            if let Err(e) = r {
                // pilot review M3: a conflicted release is retried next tick, never lost
                leases.requeue_dead(dead);
                tracing::debug!(code = %e.code(), "cp-019: a read-lease release failed (retried)");
            }
        }
        self.compact_full_rows(leases).await;
    }

    /// Removes, after a writer's wait, the other processes' holders it waited out (exactly those, and only while still
    /// revoked: their leases ran out before the wait did, and no renewal accepts a revoked holder).
    pub(crate) async fn remove_waited(
        &self,
        waited: Vec<(Vec<u8>, Vec<Holder>)>,
    ) -> Result<(), MdError> {
        let rows: Vec<Vec<u8>> = waited.iter().map(|(r, _)| r.clone()).collect();
        edit_rows(self, rows, |row, hs| {
            if let Some((_, w)) = waited.iter().find(|(r, _)| r == row) {
                drop_waited(hs, w);
            }
        })
        .await
    }

    /// One keeper tick's compactions: first removes the holders whose wait has passed, then revokes every holder but
    /// this process's own on up to [`COMPACT_PER_TICK`] rows a populate found full, in one transaction, and starts their
    /// wait ([`compact_holders`]). A row that is no longer full under the transaction is left alone. Failures only
    /// delay: the rows are queued again.
    async fn compact_full_rows(&self, leases: &ReadLeases) {
        // pilot review M1: one removal transaction writes at most COMPACT_PER_TICK rows (SEAM-03 INV-MD-08)
        let due = leases.take_due(Instant::now(), COMPACT_PER_TICK);
        if !due.is_empty() {
            let n = due.iter().map(|(_, hs)| hs.len()).sum::<usize>();
            match self.remove_waited(due.clone()).await {
                Ok(()) => leases.note_n(Stat::CompactRemoved, n),
                Err(e) => {
                    leases.waiting_out(Instant::now(), due);
                    tracing::debug!(code = %e.code(), "cp-019: a compacted row's holders not removed (retried)");
                }
            }
        }
        let rows = leases.take_full(COMPACT_PER_TICK);
        if rows.is_empty() {
            return;
        }
        let me = leases.node();
        let mine = leases.tokens(&rows);
        let revoked: Mutex<Vec<(Vec<u8>, Vec<Holder>)>> = Mutex::new(Vec::new());
        let r = edit_rows(self, rows.clone(), |row, hs| {
            let keep = mine.get(row).copied();
            if !row_full(hs, me, keep) {
                return;
            }
            let w = compact_holders(hs, me, keep);
            if let Ok(mut v) = revoked.lock() {
                v.push((row.to_vec(), w));
            }
        })
        .await;
        match r {
            Ok(()) => {
                let revoked = revoked.into_inner().unwrap_or_default();
                leases.note_n(
                    Stat::Compacted,
                    revoked.iter().map(|(_, hs)| hs.len()).sum(),
                );
                // the wait is measured after the commit returned, like a writer's (module doc, XO ruling (1)); with
                // no representable due time the holders stay listed revoked (never removed early), for a writer to clear
                if let Some(due) = Instant::now().checked_add(self.lease_wait()) {
                    leases.waiting_out(due, revoked);
                }
            }
            Err(e) => {
                for row in &rows {
                    leases.note_full(row);
                }
                tracing::debug!(code = %e.code(), "cp-019: a full-row compaction failed (retried)");
            }
        }
    }

    /// Populates `batch` (served GETs, at most [`POPULATE_BATCH`]) in one optimistic transaction: one TSO, one batch
    /// read of every entry's keys and lease rows, one commit. Returns how many entries were cached.
    async fn populate(&self, leases: &ReadLeases, batch: Vec<Pending>) -> Result<usize, MdError> {
        let mut items: Vec<(Pending, Vec<Vec<u8>>)> = Vec::with_capacity(batch.len());
        for p in batch {
            let rows: Vec<Vec<u8>> = p.reads.iter().filter_map(|(k, _)| lease_key(k)).collect();
            if rows.len() == p.reads.len() {
                items.push((p, rows));
            } else {
                leases.note(Stat::RefusedRow);
            }
        }
        if items.is_empty() {
            return Ok(0);
        }
        let mut all_rows: Vec<Vec<u8>> =
            items.iter().flat_map(|(_, r)| r.iter().cloned()).collect();
        all_rows.sort();
        all_rows.dedup();
        let mine = leases.tokens(&all_rows);
        let me = leases.node();
        // The populate's start, taken under the cache lock BEFORE its transaction asks for a timestamp `ts`. Soundness
        // (nv-stx5's review of the key-level check; XO conditions 2 and 3):
        // - A write of THIS process to a key the entry reads, whose commit_ts ≤ ts, is visible to the batch_get at
        //   `ts`: the value differs from what the GET read, and the entry is refused (`RefusedValues`).
        // - One whose commit_ts > ts committed after `ts` was issued, so after this start (with async commit and 1PC
        //   too: commit_ts comes from TiKV's max_ts, which the read at `ts` raised, so its prewrite reached TiKV after
        //   that read). Its `evict_attempted` runs after its commit returned, or when its commit is dropped
        //   (`PendingRevoke`), on every outcome, so its mark is above this start, and `insert` refuses the entry. If its
        //   eviction runs after the insert, `by_key` evicts the entry instead.
        // - A commit whose outcome this process never learns (dropped, or undetermined with a prewrite still in flight)
        //   is marked when it is given up, and a populate that STARTS after that mark could still read the old value if
        //   the prewrite lands later (pilot review MED-1 of #1716). Its keys therefore also take a sticky mark: a
        //   populate over one that begins within `UNKNOWN_OUTCOME_HOLD` of the give-up inserts nothing
        //   (`RefusedUnknown`). The hold covers the write's pessimistic locks (20 s TTL past its last heartbeat), which
        //   its prewrite needs; a prewrite RPC that TiKV executes later still is the residual (qualify in M0), and then
        //   the next renewal evicts the entry, at most `LEASE_TTL` past the write, because that write revoked this
        //   node's token.
        // - A write of ANOTHER process or node is not covered by the marks. It rewrites the lease row of every leased
        //   key it writes in its own commit (`TikvTxn::apply`): a fresh token this populate puts conflicts with it (the
        //   populate's commit fails), and a token this populate only read is revoked, so the writer waits out
        //   `WRITER_WAIT` before its commit returns and the next renewal evicts the entry. Writers that do not go
        //   through `apply` (the layout check, the GC coordinator) write no namespace key a GET reads. The bed seed
        //   tools write insert-if-absent rows a served GET never read as absent, so they change no cached value.
        let started = leases.populate_start();
        let t0 = Instant::now();
        // SEAM-03 INV-MD-21: inside the broker lease's active set before the start timestamp (§3.14)
        let active = self.gc_enter()?;
        let txn = self
            .client()
            .begin_with_options(optimistic())
            .await
            .map_err(|e| map_client_error(&e, None))?;
        // S6.28 step 2: the populate re-reads the GET's own keys (a head among them) through the head placement
        // S4.15 MV-c: sealed values are opened before they are cached (the entry serves `0x01` values only)
        let mut txn = crate::head_place::PlacedTxn::new(txn, self.placement(), self.sealer());
        let ts = txn.start_timestamp().version();
        if let Some(a) = &active {
            a.started(ts);
        }
        let mut keys: Vec<Vec<u8>> = items
            .iter()
            .flat_map(|(p, _)| p.reads.iter().map(|(k, _)| k.clone()))
            .chain(all_rows.iter().cloned())
            .collect();
        keys.sort();
        keys.dedup();
        let got: HashMap<Vec<u8>, Vec<u8>> = match txn.batch_get(keys).await {
            Ok(it) => it
                .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
                .collect(),
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        // pilot review M2: cache only what each GET itself read (the object may have changed since)
        items.retain(|(p, _)| {
            let same = p.reads.iter().all(|(k, v)| got.get(k) == v.as_ref());
            if !same {
                leases.note(Stat::RefusedValues);
            }
            same
        });
        // each row once: its holders, or unusable (malformed, or full with no token of this node to read)
        let mut unusable: HashSet<Vec<u8>> = HashSet::new();
        let mut listed: HashMap<Vec<u8>, Vec<Holder>> = HashMap::new();
        for row in &all_rows {
            let holders = match got.get(row).map(|b| decode_row(row, b)) {
                None => Vec::new(),
                Some(Some(h)) => h,
                Some(None) => {
                    leases.note(Stat::RefusedRow);
                    unusable.insert(row.clone());
                    continue;
                }
            };
            if row_full(&holders, me, mine.get(row).copied()) {
                leases.note(Stat::RefusedHolders);
                // a later keeper tick compacts it (its exited processes' holders are otherwise never removed)
                leases.note_full(row);
                unusable.insert(row.clone());
                continue;
            }
            listed.insert(row.clone(), holders);
        }
        items.retain(|(_, rows)| !rows.iter().any(|r| unusable.contains(r)));
        // pilot review M3: this node's one token per row, read (not written) while it is listed unrevoked; else one new
        // token per row for the whole batch, written once
        let mut token_of: HashMap<Vec<u8>, (u64, bool)> = HashMap::new();
        let mut fresh_all: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut needed: Vec<&Vec<u8>> = items.iter().flat_map(|(_, r)| r.iter()).collect();
        needed.sort();
        needed.dedup();
        for row in needed {
            let Some(mut holders) = listed.remove(row) else {
                continue;
            };
            if let Some(t) = mine.get(row)
                && holders.iter().any(|h| h.is(me, *t) && !h.revoked)
            {
                token_of.insert(row.clone(), (*t, false));
                continue;
            }
            // SEAM-03 INV-MD-08: never more puts than the transaction bound (a token found revoked needs a put
            // `next_batch` could not plan for); the entries needing more rows wait for a later batch
            if fresh_all.len() >= usize::from(MAX_MUTATIONS) {
                unusable.insert(row.clone());
                continue;
            }
            let t = match token() {
                Ok(t) => t,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            holders.push(Holder {
                node: me,
                token: t,
                revoked: false,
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
            token_of.insert(row.clone(), (t, true));
            fresh_all.push((row.clone(), t));
        }
        if items.is_empty() {
            let _ = txn.rollback().await;
            return Ok(0);
        }
        // a write committed to any of these records after `ts` wrote its row too: a fresh token's put then conflicts,
        // and a read-only row's token is revoked by it (and the writer waits)
        if let Err(e) = txn.commit().await {
            leases.note(Stat::CommitFailed);
            leases.requeue_dead(fresh_all);
            return Err(map_client_error(&e, None));
        }
        // a fresh row is installed by the first entry that holds it; the rest hold it as already current, so an entry
        // refused after that (or before: then no later one finds the token current) never orphans or forgets a token
        let mut installed: HashSet<Vec<u8>> = HashSet::new();
        let mut cached = 0;
        for (p, rows) in items {
            let held: Vec<(Vec<u8>, u64)> = rows
                .iter()
                .filter_map(|r| token_of.get(r).map(|(t, _)| (r.clone(), *t)))
                .collect();
            if held.len() != rows.len() {
                leases.note(Stat::RefusedInsert);
                continue;
            }
            let fresh: Vec<(Vec<u8>, u64)> = held
                .iter()
                .filter(|(r, _)| {
                    token_of.get(r).is_some_and(|(_, f)| *f) && installed.insert(r.clone())
                })
                .cloned()
                .collect();
            let map = p.reads.into_iter().collect();
            if leases.insert(
                p.entry,
                LeasedValues::new(ts, map),
                held,
                &fresh,
                t0,
                started.start,
            ) {
                cached += 1;
                leases.note(Stat::Cached);
            } else {
                leases.note(Stat::RefusedInsert);
            }
        }
        // a fresh token no entry took (every entry holding it refused before installing it) is released
        let orphans: Vec<(Vec<u8>, u64)> = fresh_all
            .into_iter()
            .filter(|(r, _)| !installed.contains(r))
            .collect();
        leases.requeue_dead(orphans);
        Ok(cached)
    }

    /// Renews the entries used within the idle window and near expiry; returns how many were due and how many
    /// `(row, token)` pairs were lost.
    async fn renew(&self, leases: &ReadLeases) -> Result<(usize, usize), MdError> {
        let (due, pairs) = leases.due(Instant::now());
        if due.is_empty() {
            return Ok((0, 0));
        }
        // before the timestamp: a writer that commits after it reads the row and waits from its own later commit
        let t1 = Instant::now();
        let (ts, _active) = self.gc_tso().await?;
        let mut snap = self.client().snapshot(ts, read_only());
        let mut want: Vec<Vec<u8>> = pairs.iter().map(|(r, _)| r.clone()).collect();
        want.dedup();
        let rows: HashMap<Vec<u8>, Vec<u8>> = snap
            .batch_get(want)
            .await
            .map_err(|e| map_client_error(&e, None))?
            .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
            .collect();
        let me = leases.node();
        let lost: Vec<(Vec<u8>, u64)> = pairs
            .into_iter()
            .filter(|(r, t)| !holds(r, rows.get(r).map(Vec::as_slice), me, *t))
            .collect();
        leases.renewed(&due, &lost, t1);
        Ok((due.len(), lost.len()))
    }
}

#[cfg(test)]
#[path = "read_lease_tests.rs"]
mod tests;
