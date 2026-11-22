//! S4.18 T2-1b: a checkpoint's reads at its barrier timestamp `T` (SEAM-24 §3.7.4, §3.8 A13; SEAM-03 §3.14), and the
//! raw-snapshot walks the ticket's open shares (`crate::backup_ticket`).
//!
//! - **Scope.** Only a [`ScopePurpose::BackupTicket`] scope, and only its own namespace: every range starts with the
//!   scope's own header, and a resume key outside it is `MD_SCOPE_VIOLATION`.
//! - **The ticket.** Each call reads the policy's BackupState `0xB0` kind `0x03` in one fresh snapshot. Its open
//!   ticket must be the caller's checkpoint; anything else (closed, another checkpoint) is `MD_LEASE_FENCED`. `T` is
//!   the ticket's `barrier_ts` and its snapshot lease must still protect exactly `T` (`count_versions::leased_ts`:
//!   the namespace's own `Active` lease, above the SafePoint). The same check runs again after the reads, so a lease
//!   fenced mid-read fails the call, never a short page or count (TiKV answers EMPTY below its GC safe point).
//! - **The page** ([`backup_snapshot_page`]) walks the namespace's families in key order, at `T`, and keeps the rows
//!   SEAM-24 §3.7.4 carries (`nv_stx_backup::families::in_snapshot`, and of `0xB0` only the listed kinds), their MD
//!   key and value bytes verbatim. Every kept row passes the owner check (its header names this tenant and
//!   namespace). The page ends at `limit` rows or `max_bytes`, a hard bound on its key and value bytes: a row that
//!   would pass it ends the page before it (`next` is then the last carried row's stored key), and a single row that
//!   passes it alone is `ERR_LIMIT_EXCEEDED`, never sent (S4.18 T2-1d L3); otherwise its `next` is the last examined
//!   row's STORED key (layout 4 answers a grouped head under its logical key, `count_versions` module doc), which the
//!   caller passes back as `after`.
//!   (S4.18 T2-1e, the SEAM-24 owner's ruling R-e6) A RecordDirectory `0x22` row, top level or in an object group, is
//!   carried without its placements and stripe (`RecordDirectoryEntry::snapshot_body` under the stored value header),
//!   a `Retired` one not at all, and the page names each carried one in `records` (its ID, `stored_length` and stored
//!   key), which storage tags into a `FetchRecords` reference.
//! - **The recount** ([`backup_recount`], A13): the live RecordDirectory `0x22` rows at `T` (every state but
//!   `Retired`), counted and their `stored_length` summed, through the owner check.
//! - **One record at `T`** ([`backup_record_at`], S4.18 T2-1e): the `0x22` row at one stored key of the scope's own
//!   namespace, read at `T` with the lease checked before and after, placements included, answered to the storage
//!   kernel's record read only (never framed into a page).

use nv_stx_backup::barrier::BarrierVector;
use nv_stx_backup::families::{self, Coverage};
use nv_stx_backup::proposal::Recount;
use nv_stx_errors::{Deadline, NvStxError, err, md};
use nv_stx_metadata::authority::{
    BackupStateKey, FAMILY_NAMESPACE_SECURITY_PROFILE, FAMILY_OUTBOX_PARTITION_HEAD,
    FAMILY_RECORD_DIRECTORY, MdError, MetadataScope, OUTBOX_PARTITIONS, RecordKey, ScopePurpose,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{FAMILY_OBJECT_GROUP, ScopeHeader, read_header, strinc};
use nv_stx_metadata::records::backup_state::{BackupState, TicketBody};
use nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile;
use nv_stx_metadata::records::outbox::OutboxPartitionHead;
use nv_stx_metadata::records::record_directory::{ProtectionState, RecordDirectoryEntry};
use nv_stx_metadata::value::{decode_value, encode_value};
use nv_stx_types::id::{BackupPolicyId, CheckpointId, MvccLeaseId, NamespaceId, TenantId};

use crate::authority::{KNOWN_CAPS, TikvAuthority, decode_record};
use crate::count_versions::{COUNT_SCAN_BATCH, leased_ts, within};
use crate::head_place::Placement;
use crate::lb_adapter::PolicySnapshot;
use crate::read_snapshot::SnapshotSource;

/// The family of BucketEncryptionProfile rows (SEAM-03 key layout `0xC1`; carried verbatim here, codec in
/// `nv_stx_metadata::authority` since S4.10a).
pub const FAMILY_BUCKET_ENCRYPTION_PROFILE: u8 = 0xC1;

/// The family of SupersedingEnvelope rows (SEAM-03 key layout `0x26`; no value codec yet).
pub const FAMILY_SUPERSEDING_ENVELOPE: u8 = 0x26;

/// The most rows one [`backup_snapshot_page`] answers.
pub const SNAPSHOT_PAGE_MAX_ROWS: u32 = 1_000;

/// The most key and value bytes one [`backup_snapshot_page`] answers (a hard bound, module docs).
pub const SNAPSHOT_PAGE_MAX_BYTES: usize = 4 << 20;

/// What a record row's `SnapshotRecord` adds to a page beyond its key (T2-1e review M1): the record ID (16), the
/// reference's record ID (16) and 32-byte tag, `stored_length` (a varint, at most 10) and the protobuf field framing,
/// rounded up. It is counted against `max_bytes` with the row's key and value.
pub const RECORD_ENTRY_OVERHEAD: usize = 96;

/// One page of a checkpoint's metadata snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPage {
    /// `T`, the one timestamp every row was read at.
    pub barrier_ts: u64,
    /// The carried rows, MD key and value bytes verbatim, in key order.
    pub rows: Vec<(Vec<u8>, Vec<u8>)>,
    /// Where the next page starts (`after`); `None`: the snapshot is complete.
    pub next: Option<Vec<u8>>,
    /// (S4.18 T2-1e) The live RecordDirectory rows among `rows`, in row order.
    pub records: Vec<SnapshotRecord>,
}

/// (S4.18 T2-1e) One live RecordDirectory row a page carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRecord {
    /// The record.
    pub record_id: [u8; 16],
    /// Its `stored_length`.
    pub stored_length: u64,
    /// The row's stored key ([`backup_record_at`] reads it).
    pub key: Vec<u8>,
}

/// (S4.18 T2-1e, R-e6) A `0x22` row as a snapshot carries it: `None` for a `Retired` row (not carried); otherwise the
/// value re-encoded under its own header with the snapshot body (no placements, no stripe) and the record it names. The
/// row passes the §3.5 owner check and every body rule first.
fn carried_record(k: &[u8], v: &[u8]) -> Result<Option<(Vec<u8>, SnapshotRecord)>, MdError> {
    // SEAM-03 INV-MD-05: decode_record refuses a value whose owner stamp is not its key's
    let e = decode_record::<RecordDirectoryEntry>(k, v)?.record;
    if e.state()? == ProtectionState::Retired {
        return Ok(None);
    }
    let (kh, _) = validate_key(k)?;
    let header = decode_value(&kh, v, KNOWN_CAPS)?.header;
    let value = encode_value(&kh, &header, &e.snapshot_body())?;
    let record_id = <[u8; 16]>::try_from(e.record_id.as_slice()).map_err(|_| malformed())?;
    Ok(Some((
        value,
        SnapshotRecord {
            record_id,
            stored_length: e.stored_length,
            key: Placement::HEADS_GROUPED.store_key(k.to_vec()),
        },
    )))
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn fenced() -> MdError {
    NvStxError::builder(md::MD_LEASE_FENCED).build()
}

fn malformed() -> MdError {
    NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

/// The namespace of a `BackupTicket` scope; any other purpose, or a scope without a namespace, is refused.
pub(crate) fn ticket_ns(scope: &MetadataScope) -> Result<(TenantId, NamespaceId), MdError> {
    // SEAM-03 INV-MD-02: checkpoint reads only under the ticket purpose, in the scope's own namespace
    if scope.purpose() != ScopePurpose::BackupTicket {
        return Err(violation());
    }
    match (scope.tenant_id(), scope.namespace_id()) {
        (Some(t), Some(n)) => Ok((t, n)),
        _ => Err(violation()),
    }
}

/// Walks `[start, end)` of `snap` in reads of [`COUNT_SCAN_BATCH`], each resumed after the previous read's last
/// STORED key. `f` sees every row (as answered) and returns `false` to stop after it; the answer is then that row's
/// stored key, or `None` once the range is exhausted.
pub(crate) async fn walk<P, F>(
    snap: &mut P,
    start: Vec<u8>,
    end: Vec<u8>,
    deadline: Deadline,
    mut f: F,
) -> Result<Option<Vec<u8>>, MdError>
where
    P: PolicySnapshot,
    F: FnMut(&[u8], &[u8]) -> Result<bool, MdError>,
{
    let lo = start.clone();
    let mut from = start;
    let want = usize::try_from(COUNT_SCAN_BATCH).unwrap_or(usize::MAX);
    loop {
        within(deadline)?;
        let rows = snap
            .scan(from.clone(), end.clone(), COUNT_SCAN_BATCH)
            .await?;
        let mut last = None;
        for (key, value) in &rows {
            let stored = Placement::HEADS_GROUPED.store_key(key.clone());
            // SEAM-03 INV-MD-07: a row outside the asked range is a store fault, never kept
            if stored.as_slice() < lo.as_slice() || stored.as_slice() >= end.as_slice() {
                return Err(malformed());
            }
            if !f(key, value)? {
                return Ok(Some(stored));
            }
            last = Some(stored);
        }
        if rows.len() < want {
            return Ok(None);
        }
        let Some(mut next) = last else {
            return Ok(None);
        };
        next.push(0x00);
        from = next;
    }
}

/// `[H(f), strinc(H(f)))` of family `f` in the scope header `h`.
fn family_range(h: &ScopeHeader, f: u8) -> Result<(Vec<u8>, Vec<u8>), MdError> {
    let lo = h.family(f);
    let hi = strinc(&lo)?;
    Ok((lo, hi))
}

/// What the ticket's open reads at `T` besides the barrier: whether XO R6 refuses the namespace, and its current
/// NamespaceSecurityProfile version (0: none recorded).
pub(crate) struct Probe {
    /// A live striped `0x22` row or any SupersedingEnvelope `0x26` row exists at `T`.
    pub planned: bool,
    /// The highest `0xC0` version at `T`.
    pub profile_version: u64,
}

/// XO R6 at `T`, narrowed by S4.18 T2-1e-2b (the SEAM-24 and SEAM-03 owner's rulings of 17 November 2026): backups
/// cover every namespace as a Full, encrypted and keyed records included (copied as ciphertext, their key versions
/// kept). Refused until their codecs exist: a live striped RecordDirectory `0x22` row ([`unservable`]), top level or in
/// an object group, and any SupersedingEnvelope `0x26` row (no value codec: its envelope's key version could not be
/// listed, SEAM-15 P2). `0xC0` and `0xC1` rows no longer refuse: the snapshot carries them verbatim.
pub(crate) async fn probe<P: PolicySnapshot>(
    snap: &mut P,
    t: &TenantId,
    n: &NamespaceId,
    deadline: Deadline,
) -> Result<Probe, MdError> {
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    // SEAM-24 INV-BAK-28: (the SEAM-03 owner's ruling) any 0x26 is refused at open, before anything is written: a
    // superseding envelope's key version would be needed and cannot be read without its codec
    let superseded = superseding_envelope(snap, &h, deadline).await?;
    if superseded || striped_record(snap, &h, deadline).await? {
        return Ok(Probe {
            planned: true,
            profile_version: 0,
        });
    }
    Ok(Probe {
        planned: false,
        profile_version: profile_version_of(snap, &h, deadline).await?,
    })
}

/// The highest `0xC0` version of namespace header `h` (0: none recorded).
async fn profile_version_of<P: PolicySnapshot>(
    snap: &mut P,
    h: &ScopeHeader,
    deadline: Deadline,
) -> Result<u64, MdError> {
    let (lo, hi) = family_range(h, FAMILY_NAMESPACE_SECURITY_PROFILE)?;
    let mut version = 0u64;
    walk(snap, lo, hi, deadline, |k, v| {
        let p = decode_record::<NamespaceSecurityProfile>(k, v)?.record;
        version = version.max(p.profile_version);
        Ok(true)
    })
    .await?;
    Ok(version)
}

/// (T2-1b-3, A3) The namespace's NamespaceSecurityProfile version at `at` (0: none recorded): the highest of every
/// `0xC0` row, so a version added after the ticket's `T` is read.
pub(crate) async fn profile_version_at<S: SnapshotSource>(
    src: &S,
    t: &TenantId,
    n: &NamespaceId,
    at: u64,
    deadline: Deadline,
) -> Result<u64, MdError> {
    let (_, mut snap) = src.raw_snapshot(Some(at)).await?;
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    profile_version_of(&mut snap, &h, deadline).await
}

/// What A13 reads at `T` (module docs "The recount"): the live records' count and bytes, and (S4.18 T2-1e-2b) the
/// non-empty `key_ref` of each, sorted and without duplicates, verbatim (the kernel parses them, `MdReads::key_refs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiveRecords {
    pub recount: Recount,
    pub key_refs: Vec<Vec<u8>>,
}

/// (T2-1b-3, A13) The recount at `ticket`'s `T`, its lease checked to protect `T` before and after the reads
/// (`MD_LEASE_FENCED` otherwise). `T` is fixed, so the count is the same whenever it is taken under the lease.
pub(crate) async fn recount_at<S: SnapshotSource>(
    src: &S,
    t: &TenantId,
    n: &NamespaceId,
    ticket: &TicketBody,
    deadline: Deadline,
) -> Result<LiveRecords, MdError> {
    let (at, lease) = leased(src, t, n, ticket).await?;
    let (_, mut snap) = src.raw_snapshot(Some(at)).await?;
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    let r = live_records(&mut snap, &h, deadline).await?;
    if leased_ts(src, t, n, &lease).await? != at {
        return Err(fenced());
    }
    Ok(r)
}

/// The live RecordDirectory `0x22` rows of namespace header `h` (top level and in object groups), counted, their
/// `stored_length` summed and their non-empty `key_ref`s collected.
async fn live_records<P: PolicySnapshot>(
    snap: &mut P,
    h: &ScopeHeader,
    deadline: Deadline,
) -> Result<LiveRecords, MdError> {
    let mut r = Recount {
        records: 0,
        stored_bytes: 0,
    };
    let mut key_refs = Vec::new();
    each_live_record(snap, h, deadline, |e| {
        r.records = r.records.checked_add(1).ok_or_else(malformed)?;
        r.stored_bytes = r
            .stored_bytes
            .checked_add(e.stored_length)
            .ok_or_else(malformed)?;
        // SEAM-24 INV-BAK-28: (T2-1e-2b) every key version a live row names must be listed; never dropped here
        if !e.key_ref.is_empty() {
            key_refs.push(e.key_ref.clone());
        }
        Ok(true)
    })
    .await?;
    key_refs.sort_unstable();
    key_refs.dedup();
    Ok(LiveRecords {
        recount: r,
        key_refs,
    })
}

/// (S4.18 T2-1e-2b) A live `0x22` row no backup can carry yet: a striped one (no EC codec in the backup path).
/// Storage's `FetchRecords` refuses the same rows (`ERR_FEATURE_PLANNED`). An encrypted or keyed row is servable:
/// storage reads its sealed header and serves it as ciphertext with its envelope and key version.
fn unservable(e: &RecordDirectoryEntry) -> bool {
    e.stripe.is_some()
}

/// Whether namespace header `h` has a live [`unservable`] `0x22` row (top level or in an object group); the walk stops
/// at the first.
async fn striped_record<P: PolicySnapshot>(
    snap: &mut P,
    h: &ScopeHeader,
    deadline: Deadline,
) -> Result<bool, MdError> {
    let mut found = false;
    each_live_record(snap, h, deadline, |e| {
        // SEAM-24 INV-BAK-08: a striped record is refused at open, before anything is written
        found = unservable(e);
        Ok(!found)
    })
    .await?;
    Ok(found)
}

/// Whether namespace header `h` has any SupersedingEnvelope `0x26` row at `snap`'s timestamp; the walk stops at the
/// first.
async fn superseding_envelope<P: PolicySnapshot>(
    snap: &mut P,
    h: &ScopeHeader,
    deadline: Deadline,
) -> Result<bool, MdError> {
    let (lo, hi) = family_range(h, FAMILY_SUPERSEDING_ENVELOPE)?;
    Ok(walk(snap, lo, hi, deadline, |_, _| Ok(false))
        .await?
        .is_some())
}

/// (S4.18 T5-1b) Whether namespace `n` has a SupersedingEnvelope `0x26` row at `snap`'s timestamp (a re-wrapped, so
/// encrypted, record).
pub(crate) async fn has_superseding_envelope<P: PolicySnapshot>(
    snap: &mut P,
    t: &TenantId,
    n: &NamespaceId,
    deadline: Deadline,
) -> Result<bool, MdError> {
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    superseding_envelope(snap, &h, deadline).await
}

/// (S4.18 T5-1b) A live `0x22` row a namespace export cannot read yet (until T5-1c): an encrypted one, whose
/// representation names an encryption other than SEAM-02's explicit `none`, or that names a key version. A row with
/// no representation or no encryption tag is counted encrypted (never read as none, SEAM-24 INV-BAK-09).
fn encrypted(e: &RecordDirectoryEntry) -> bool {
    let none = u32::from(nv_stx_types::repr::ENCRYPTION_NONE);
    let tag = e
        .representation
        .as_ref()
        .and_then(|r| r.encryption.as_ref());
    !e.key_ref.is_empty() || tag.is_none_or(|t| t.code != none)
}

/// (S4.18 T5-1b) Whether namespace `n` has a live [`encrypted`] RecordDirectory `0x22` row (top level or in an object
/// group) at `snap`'s timestamp; the walk stops at the first. A namespace export reads unencrypted namespaces only
/// (XO R6 as narrowed by T5-1b: unencrypted pool records, replica and erasure-coded, are read through the GET engine),
/// which e-2's narrowing of [`probe`] no longer enforces.
pub(crate) async fn has_encrypted_record<P: PolicySnapshot>(
    snap: &mut P,
    t: &TenantId,
    n: &NamespaceId,
    deadline: Deadline,
) -> Result<bool, MdError> {
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    let mut found = false;
    each_live_record(snap, &h, deadline, |e| {
        // SEAM-24 INV-BAK-08: an encrypted record is refused at the export's open, before anything is written
        found = encrypted(e);
        Ok(!found)
    })
    .await?;
    Ok(found)
}

/// Calls `f` on each live (not `Retired`) RecordDirectory `0x22` row of namespace header `h`, top level then in object
/// groups, until it returns `false`.
async fn each_live_record<P, F>(
    snap: &mut P,
    h: &ScopeHeader,
    deadline: Deadline,
    mut f: F,
) -> Result<(), MdError>
where
    P: PolicySnapshot,
    F: FnMut(&RecordDirectoryEntry) -> Result<bool, MdError>,
{
    for fam in [FAMILY_RECORD_DIRECTORY, FAMILY_OBJECT_GROUP] {
        let (lo, hi) = family_range(h, fam)?;
        let stopped = walk(snap, lo, hi, deadline, |k, v| {
            if read_header(k)?.0.record_family != FAMILY_RECORD_DIRECTORY {
                return Ok(true);
            }
            // SEAM-03 INV-MD-05: every counted row passes the §3.5 owner check
            let e = decode_record::<RecordDirectoryEntry>(k, v)?.record;
            if e.state()? == ProtectionState::Retired {
                return Ok(true);
            }
            f(&e)
        })
        .await?;
        if stopped.is_some() {
            break;
        }
    }
    Ok(())
}

/// The barrier vector at `T` (SEAM-24 §3.7.2): for each of the [`OUTBOX_PARTITIONS`] partitions, the last committed
/// order of its OutboxPartitionHead `0x71` (`next_order - 1`; 0 for a partition with no head).
pub(crate) async fn barrier_at<P: PolicySnapshot>(
    snap: &mut P,
    t: &TenantId,
    n: &NamespaceId,
    at: u64,
    deadline: Deadline,
) -> Result<BarrierVector, MdError> {
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    let (lo, hi) = family_range(&h, FAMILY_OUTBOX_PARTITION_HEAD)?;
    let mut last = vec![0u64; usize::from(OUTBOX_PARTITIONS)];
    walk(snap, lo.clone(), hi, deadline, |k, v| {
        let head = decode_record::<OutboxPartitionHead>(k, v)?.record;
        // the key is H(0x71) ‖ partition:u16, nothing after it
        let tail = k.get(lo.len()..).ok_or_else(malformed)?;
        let p = <[u8; 2]>::try_from(tail).map_err(|_| malformed())?;
        let slot = last
            .get_mut(usize::from(u16::from_be_bytes(p)))
            .ok_or_else(malformed)?;
        *slot = head.next_order.saturating_sub(1);
        Ok(true)
    })
    .await?;
    Ok(BarrierVector {
        barrier_ts: at,
        partitions: OUTBOX_PARTITIONS,
        last_order: last,
    })
}

/// (S4.18 T2-1c-2) `policy`'s open ticket now, as the kernel's view, read in one fresh snapshot under a `BackupTicket`
/// scope (its own namespace only); `None` when the policy has no BackupState row or no open ticket. Read-only: the
/// adopt of `OpenCheckpoint` writes nothing.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another purpose; `MD_VALUE_MALFORMED` for a stored ticket the kernel view refuses;
/// `MD_DEADLINE`; the store's class.
pub(crate) async fn policy_open_ticket<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    policy: BackupPolicyId,
) -> Result<Option<nv_stx_backup::proposal::CheckpointTicket>, MdError> {
    let (t, n) = ticket_ns(scope)?;
    within(scope.deadline())?;
    let (_, mut snap) = src.raw_snapshot(None).await?;
    let key = BackupStateKey { policy }.encode(scope)?;
    let Some(v) = snap.get(key.clone()).await? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-05: the row decodes under the scope's own key, so its owner is this tenant and namespace
    decode_record::<BackupState>(&key, &v)?
        .record
        .open
        .as_ref()
        .map(|o| crate::backup_accept::ticket_view(&t, &n, policy, o))
        .transpose()
}

/// The open ticket of `policy`, read in one fresh snapshot: it must be `checkpoint`'s (module docs "The ticket").
pub(crate) async fn open_ticket<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    policy: BackupPolicyId,
    checkpoint: CheckpointId,
) -> Result<TicketBody, MdError> {
    let (_, mut snap) = src.raw_snapshot(None).await?;
    let key = BackupStateKey { policy }.encode(scope)?;
    let Some(v) = snap.get(key.clone()).await? else {
        return Err(fenced());
    };
    match decode_record::<BackupState>(&key, &v)?.record.open {
        Some(t) if t.checkpoint_id.as_slice() == checkpoint.as_bytes() => Ok(t),
        _ => Err(fenced()),
    }
}

/// The ticket's `T` and snapshot lease, the lease checked to protect exactly `T`.
async fn leased<S: SnapshotSource>(
    src: &S,
    t: &TenantId,
    n: &NamespaceId,
    ticket: &TicketBody,
) -> Result<(u64, MvccLeaseId), MdError> {
    let at = ticket.barrier.as_ref().ok_or_else(malformed)?.barrier_ts;
    let id = <[u8; 16]>::try_from(ticket.snapshot_lease.as_slice()).map_err(|_| malformed())?;
    let lease = MvccLeaseId::from_bytes(id).map_err(|_| malformed())?;
    // SEAM-03 OD-MD-35: the lease still protects T, or nothing read at T is trusted
    if leased_ts(src, t, n, &lease).await? != at {
        return Err(fenced());
    }
    Ok((at, lease))
}

/// Whether a stored row of physical family `f` is in the snapshot (§3.7.4; `0xB0` by kind).
fn carried(key: &[u8], kind_at: usize) -> Result<bool, MdError> {
    let f = read_header(key)?.0.record_family;
    if !families::in_snapshot(f) {
        return Ok(false);
    }
    if let Coverage::Kinds(kinds) = families::coverage(f) {
        return Ok(key.get(kind_at).is_some_and(|k| kinds.contains(k)));
    }
    Ok(true)
}

/// The physical families a snapshot walks, ascending: the carried ones and the object groups.
fn walked_families() -> Vec<u8> {
    let mut f = families::snapshot_families();
    f.push(FAMILY_OBJECT_GROUP);
    f.sort_unstable();
    f.dedup();
    f
}

/// One page of `checkpoint`'s metadata snapshot after `after` (module docs).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another purpose, or an `after` outside the scope's namespace; `MD_LEASE_FENCED` for a
/// ticket that is not open or a lease that no longer protects `T`, before or after the reads; `MD_VALUE_MALFORMED`
/// for a row that fails the owner check; `MD_DEADLINE`; the store's class.
pub(crate) async fn backup_snapshot_page<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    policy: BackupPolicyId,
    checkpoint: CheckpointId,
    after: Option<&[u8]>,
    limit: u32,
    max_bytes: usize,
) -> Result<SnapshotPage, MdError> {
    let (t, n) = ticket_ns(scope)?;
    let deadline = scope.deadline();
    within(deadline)?;
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    // SEAM-03 INV-MD-07: a resume point outside the scope's own namespace is refused before the store is asked
    let resume = match after {
        Some(a) if a.starts_with(h.as_bytes()) && a.len() > h.as_bytes().len() => {
            Some([a, &[0x00]].concat())
        }
        Some(_) => return Err(violation()),
        None => None,
    };
    let limit = usize::try_from(limit.clamp(1, SNAPSHOT_PAGE_MAX_ROWS)).unwrap_or(1);
    let max_bytes = max_bytes.clamp(1, SNAPSHOT_PAGE_MAX_BYTES);
    let ticket = open_ticket(src, scope, policy, checkpoint).await?;
    let (at, lease) = leased(src, &t, &n, &ticket).await?;
    let (_, mut snap) = src.raw_snapshot(Some(at)).await?;
    let kind_at = h.as_bytes().len().saturating_add(1);
    let (mut rows, mut bytes, mut next) = (Vec::new(), 0usize, None);
    let mut records = Vec::new();
    let mut before = false;
    for f in walked_families() {
        let (lo, hi) = family_range(&h, f)?;
        let start = match &resume {
            Some(r) if r.as_slice() >= hi.as_slice() => continue,
            Some(r) if r.as_slice() > lo.as_slice() => r.clone(),
            _ => lo,
        };
        let stopped = walk(&mut snap, start, hi, deadline, |k, v| {
            if !carried(k, kind_at)? {
                return Ok(true);
            }
            // SEAM-03 INV-MD-05: a carried row names this tenant and namespace, or the page fails; (F6) decoded with
            // the capabilities this build knows, as every other read here
            let (kh, _) = validate_key(k)?;
            let header = decode_value(&kh, v, KNOWN_CAPS)?.header;
            if header.owner_tenant != *t.as_bytes() || header.owner_namespace != *n.as_bytes() {
                return Err(malformed());
            }
            // SEAM-24 INV-BAK-29: (T2-1e, R-e6) a record row keeps its RecordId and identity but never its placements;
            // a Retired row is not in the snapshot (SEAM-04 §3.18: its bytes may already be reclaimed)
            let (v, record) = if read_header(k)?.0.record_family == FAMILY_RECORD_DIRECTORY {
                match carried_record(k, v)? {
                    Some((value, r)) => (std::borrow::Cow::Owned(value), Some(r)),
                    None => return Ok(true),
                }
            } else {
                (std::borrow::Cow::Borrowed(v), None)
            };
            // (T2-1e review M1) a record row also costs its `records[]` entry on the wire: its key again (inside the
            // reference) and RECORD_ENTRY_OVERHEAD, so the answer stays under the session's max_body
            let entry = if record.is_some() {
                k.len().saturating_add(RECORD_ENTRY_OVERHEAD)
            } else {
                0
            };
            let size = k.len().saturating_add(v.len()).saturating_add(entry);
            // SEAM-03 INV-MD-08: (S4.18 T2-1d L3) a page never passes `max_bytes`: a row that would push it past ends
            // the page before it (it starts the next one), and a row that alone passes it can never be sent
            if bytes.saturating_add(size) > max_bytes {
                if rows.is_empty() {
                    return Err(NvStxError::builder(err::ERR_LIMIT_EXCEEDED).build());
                }
                before = true;
                return Ok(false);
            }
            bytes = bytes.saturating_add(size);
            rows.push((k.to_vec(), v.into_owned()));
            records.extend(record);
            Ok(rows.len() < limit && bytes < max_bytes)
        })
        .await?;
        if before {
            // resume after the last row carried: the refused row is examined again, first, on the next page
            next = rows
                .last()
                .map(|(k, _)| Placement::HEADS_GROUPED.store_key(k.clone()));
            break;
        }
        if stopped.is_some() {
            next = stopped;
            break;
        }
    }
    // the lease protected T for the whole page: a fence mid-read is MD_LEASE_FENCED, never a short page
    if leased_ts(src, &t, &n, &lease).await? != at {
        return Err(fenced());
    }
    within(deadline)?;
    Ok(SnapshotPage {
        barrier_ts: at,
        rows,
        next,
        records,
    })
}

/// (S4.18 T2-1e) The RecordDirectory `0x22` row at stored key `key` of `checkpoint`'s snapshot, read at its `T`,
/// placements included (module docs): the storage kernel's `FetchRecords` read of one record, never a page row. `None`
/// when no row is stored there at `T`.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another purpose, a key outside the scope's namespace or of another family;
/// `MD_LEASE_FENCED` for a ticket that is not open or a lease that no longer protects `T`, before or after the read;
/// `MD_VALUE_MALFORMED` (or `MD_OWNERSHIP_MISMATCH`) for a row that fails the owner check or a body rule;
/// `MD_DEADLINE`; the store's class.
pub(crate) async fn backup_record_at<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    policy: BackupPolicyId,
    checkpoint: CheckpointId,
    key: &[u8],
) -> Result<Option<RecordDirectoryEntry>, MdError> {
    let (t, n) = ticket_ns(scope)?;
    let deadline = scope.deadline();
    within(deadline)?;
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    // SEAM-03 INV-MD-07: only a record row of the scope's own namespace, refused before the store is asked
    if !key.starts_with(h.as_bytes())
        || key.len() <= h.as_bytes().len()
        || read_header(key)?.0.record_family != FAMILY_RECORD_DIRECTORY
    {
        return Err(violation());
    }
    let ticket = open_ticket(src, scope, policy, checkpoint).await?;
    let (at, lease) = leased(src, &t, &n, &ticket).await?;
    let (_, mut snap) = src.raw_snapshot(Some(at)).await?;
    let entry = match snap.get(key.to_vec()).await? {
        None => None,
        Some(v) => {
            // SEAM-03 INV-MD-05: the row's owner stamp in key AND value is this tenant and namespace
            let (kh, _) = validate_key(key)?;
            let header = decode_value(&kh, &v, KNOWN_CAPS)?.header;
            if header.owner_tenant != *t.as_bytes() || header.owner_namespace != *n.as_bytes() {
                return Err(malformed());
            }
            Some(decode_record::<RecordDirectoryEntry>(key, &v)?.record)
        }
    };
    // SEAM-24 INV-BAK-05: the lease protected T for the whole read, or nothing read at T is answered
    if leased_ts(src, &t, &n, &lease).await? != at {
        return Err(fenced());
    }
    within(deadline)?;
    Ok(entry)
}

/// A13's recount at `checkpoint`'s `T` (module docs).
///
/// # Errors
/// As [`backup_snapshot_page`].
pub(crate) async fn backup_recount<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    policy: BackupPolicyId,
    checkpoint: CheckpointId,
) -> Result<Recount, MdError> {
    let (t, n) = ticket_ns(scope)?;
    let deadline = scope.deadline();
    within(deadline)?;
    let ticket = open_ticket(src, scope, policy, checkpoint).await?;
    let r = recount_at(src, &t, &n, &ticket, deadline).await?;
    within(deadline)?;
    Ok(r.recount)
}

impl TikvAuthority {
    /// One page of `checkpoint`'s metadata snapshot at its barrier timestamp (module docs).
    ///
    /// # Errors
    /// As [`backup_snapshot_page`].
    pub async fn backup_snapshot_page(
        &self,
        scope: &MetadataScope,
        policy: BackupPolicyId,
        checkpoint: CheckpointId,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<SnapshotPage, MdError> {
        backup_snapshot_page(self, scope, policy, checkpoint, after, limit, max_bytes).await
    }

    /// (S4.18 T2-1e) The RecordDirectory row at stored key `key` of `checkpoint`'s snapshot at its barrier timestamp,
    /// placements included, for the storage kernel's record read only ([`backup_record_at`]).
    ///
    /// # Errors
    /// As [`backup_record_at`].
    pub async fn backup_record_at(
        &self,
        scope: &MetadataScope,
        policy: BackupPolicyId,
        checkpoint: CheckpointId,
        key: &[u8],
    ) -> Result<Option<RecordDirectoryEntry>, MdError> {
        backup_record_at(self, scope, policy, checkpoint, key).await
    }

    /// A13's recount at `checkpoint`'s barrier timestamp (module docs).
    ///
    /// # Errors
    /// As [`backup_snapshot_page`].
    pub async fn backup_recount(
        &self,
        scope: &MetadataScope,
        policy: BackupPolicyId,
        checkpoint: CheckpointId,
    ) -> Result<Recount, MdError> {
        backup_recount(self, scope, policy, checkpoint).await
    }

    /// (S4.18 T2-1c-2) `policy`'s open ticket now ([`policy_open_ticket`]).
    ///
    /// # Errors
    /// As [`policy_open_ticket`].
    pub async fn backup_open_ticket(
        &self,
        scope: &MetadataScope,
        policy: BackupPolicyId,
    ) -> Result<Option<nv_stx_backup::proposal::CheckpointTicket>, MdError> {
        policy_open_ticket(self, scope, policy).await
    }
}
