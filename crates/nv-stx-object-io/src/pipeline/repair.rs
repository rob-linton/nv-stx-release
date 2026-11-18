//! S4.12b R1a (cargo feature `ec-provisional`): the repair of a lost or corrupt erasure-coded DATA member, on demand.
//!
//! A GET that rebuilds a data member because the member's own read failed (a store refusal, a CRC or window mismatch;
//! never a pool that is merely not open here, which is R1d's) offers a [`RepairIntent`] to the host's bounded
//! [`RepairQueue`]: the rebuilt fragment, checked by the rebuild against its descriptor CRC32C, and the non-physical
//! header fields of a verified sibling data member of the same stripe (one PUT wrote them all with the same kind,
//! representation, staging lease and TLVs). The host's maintenance pass drains it into [`repair_member`]:
//!
//! 1. the fragment's CRC32C must be the descriptor's (nothing written otherwise);
//! 2. the store rewrites the record under the SAME record ID into a fresh compaction segment of the member's own
//!    allocation, refusing unless the copy at the old locator is lost (SEAM-04 `rewrite_record`, INV-PF-20; R1-S);
//! 3. ONE pessimistic transaction locks the record's RecordOwner `0x2B` and RecordDirectory `0x22` rows, requires
//!    `Protected`, the same stripe and member index and the old placement byte-equal, re-reads the new copy under the
//!    lock (store read and CRC: a sweep may have taken it, SEAM-04 owner's HIGH of 14 November 2026), and switches the
//!    placement with `put_if_revision`, under a Committed PublicationMarker, as compaction does (SEAM-05 INV-IO-35: the
//!    new protection is verified and committed before the old location is released; the old segment is the sweep's,
//!    after the grace). The placement's `placement_generation` is kept (INV-IO-35 reading of 16 November 2026).
//!
//! R1b: a PARITY member a rebuild found unreadable is offered the same way, its fragment re-encoded from the `k` data
//! fragments by the stripe's coder (the PUT's) and checked against its descriptor CRC32C before it is queued; the same
//! repair writes it (the PUT wrote parity records with the data records' kind, representation, lease and TLVs). A
//! parity member is read only by a rebuild, so a parity loss with every data member readable is not found by a GET
//! (residual: no scrub reads parity yet).
//!
//! R1h (XO MAJOR, 17 November 2026): a sealed (encrypted) stripe's parity is raw and computed over the data members'
//! stored ciphertext, so a lost parity member is re-encoded with no key and checked against its descriptor CRC32C the
//! same way. Its record is kind 3, and its header is a verified sibling parity record's (kind, raw representation,
//! staging lease, PROFILE_CONTEXT and the EC_ESCROW bytes as stored), with only EC_FRAGMENT's index its own; it is
//! offered by a GET's rebuild and by the scrub, and written by the same repair.
//!
//! R1c: a record stored as COPIES on several pools (Rob q125) whose copy a GET found unreadable, and which the GET
//! then read from another copy, is offered as a [`CopyIntent`]: no bytes, only the lost and the verified locators. The
//! host reads the verified copy whole and rewrites the lost one from its stored bytes and its own header
//! ([`repair_copy`]), then switches that one placement under the same transaction rules.
//!
//! A lost pool with no spare (R1d) is not repaired here.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use nv_stx_encoded_store::store::{
    EncodedStore, ReadRequest, Representation, RewriteRecord, StoreScope,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::{RecordLocatorV1, encode_locator};
use nv_stx_format::record::{RecordKind, Tlv};
use nv_stx_metadata::authority::{
    GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_metadata::records::record_directory::{ProtectionState, RecordDirectoryEntry};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, EcGroupId, RecordId, SecurityDomainId, StagingLeaseId};
use nv_stx_types::name::ObjectKey;

use super::reclaim::owned_entry_keyed;

const ORIGIN: &str = "io.repair";

/// The intents a [`RepairQueue`] holds at most: each carries one fragment (at most a record's size), so the queue's
/// memory stays bounded; an intent over the bound is dropped (logged) and offered again by the next degraded GET.
pub const REPAIR_QUEUE_CAP: usize = 8;

/// One data member to repair, as a degraded GET found and rebuilt it.
#[derive(Clone, Debug)]
pub struct RepairIntent {
    /// The context of the GET that found the member lost (its tenant and namespace checked against the stripe): the
    /// host lends it the namespace only, for the repair's maintenance scope, as the start's replay does (never an actor).
    pub ctx: Arc<RequestContext>,
    /// The scoped capability of the lost member's READ scope, under which the host mints the repair's store scopes.
    pub capability: [u8; 16],
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub stripe: EcGroupId,
    pub member_index: u32,
    pub record_id: RecordId,
    pub security_domain: SecurityDomainId,
    /// The lost copy's locator, as the GET's snapshot named it.
    pub replaces: RecordLocatorV1,
    /// The descriptor's CRC32C of the fragment as written.
    pub crc: u32,
    /// The rebuilt fragment (unpadded: the member's span).
    pub payload: Vec<u8>,
    /// A verified sibling data member's non-physical header fields (the same PUT wrote every data member with them).
    pub kind: RecordKind,
    pub representation: Representation,
    pub staging_lease: StagingLeaseId,
    pub tlvs: Vec<Tlv>,
    /// S4.4 task 5a: the stripe's width, `k + m` (the repair priority's remaining good members).
    pub group_width: u32,
}

/// S4.12b R1c: one lost or corrupt COPY of a record stored as copies on several pools (Rob q125), as a GET found it:
/// its read failed or did not verify, and the GET then read and verified another copy of the same record (`source`),
/// which the host reads whole to rewrite this one from ([`repair_copy`]). It carries no bytes.
#[derive(Clone, Debug)]
pub struct CopyIntent {
    /// As [`RepairIntent::ctx`]: the GET's context, lent for its namespace only.
    pub ctx: Arc<RequestContext>,
    /// The scoped capability of the GET's READ scope.
    pub capability: [u8; 16],
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub record_id: RecordId,
    pub security_domain: SecurityDomainId,
    /// The copy that failed, as the GET's snapshot named it.
    pub replaces: RecordLocatorV1,
    /// The copy the GET read and verified after it.
    pub source: RecordLocatorV1,
    /// The directory's CRC-32C of the whole stored payload.
    pub crc: u32,
    /// The directory's stored length.
    pub stored_length: u64,
    /// S4.4 task 5a: how many copies the record has (the repair priority's remaining good members).
    pub group_width: u32,
}

/// S4.4 task 5a: the most evicted intents a [`RepairQueue`] keeps for the host to take back
/// ([`RepairQueue::take_evicted`]); at the bound a full queue refuses a newcomer instead of evicting (review M2:
/// nothing evicted is ever dropped).
pub const REPAIR_EVICTED_CAP: usize = 64;

/// S4.4 task 5a (WP-D3-04 task 5; SEAM-05 §3.26 MT1, least protected first): what [`RepairQueue::admit`] and
/// [`RepairQueue::admit_copy`] did with an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Queued (possibly evicting a less urgent intent of another group, which [`RepairQueue::take_evicted`] returns).
    Queued,
    /// The same member or copy is already queued.
    Duplicate,
    /// The queue is full of intents at least as urgent.
    Refused,
}

/// S4.4 task 5a: an intent's urgency: more of its protection group lost first, then the fewest good members left
/// (`width - lost`). A higher key is more urgent.
fn urgency(lost: usize, width: u32) -> (usize, core::cmp::Reverse<u32>) {
    let lost32 = u32::try_from(lost).unwrap_or(u32::MAX);
    (lost, core::cmp::Reverse(width.saturating_sub(lost32)))
}

/// A queued intent's position, for an eviction.
#[derive(Clone, Copy, Debug)]
enum QueuedAt {
    Member(usize),
    Copy(usize),
}

#[derive(Debug, Default)]
struct Queued {
    members: VecDeque<RepairIntent>,
    copies: VecDeque<CopyIntent>,
    /// S4.4 task 5a: the (lost copy's allocation, record) of each intent evicted for a more urgent one.
    evicted: Vec<([u8; 16], RecordId)>,
}

impl Queued {
    fn is_full(&self) -> bool {
        self.members.len().saturating_add(self.copies.len()) >= REPAIR_QUEUE_CAP
    }

    /// Queued members of `stripe`.
    fn lost_members(&self, stripe: EcGroupId) -> usize {
        self.members.iter().filter(|x| x.stripe == stripe).count()
    }

    /// Queued copies of `record`.
    fn lost_copies(&self, record: RecordId) -> usize {
        self.copies.iter().filter(|x| x.record_id == record).count()
    }

    /// The least urgent queued intent outside the newcomer's own group (`stripe` or `record`), the newest of equals;
    /// never a sibling of the newcomer, which would only lower its group's count.
    fn least_urgent(
        &self,
        stripe: Option<EcGroupId>,
        record: Option<RecordId>,
    ) -> Option<(QueuedAt, (usize, core::cmp::Reverse<u32>))> {
        let members = self
            .members
            .iter()
            .enumerate()
            .filter(|(_, x)| Some(x.stripe) != stripe)
            .map(|(i, x)| {
                (
                    QueuedAt::Member(i),
                    urgency(self.lost_members(x.stripe), x.group_width),
                )
            });
        let copies = self
            .copies
            .iter()
            .enumerate()
            .filter(|(_, x)| Some(x.record_id) != record)
            .map(|(i, x)| {
                (
                    QueuedAt::Copy(i),
                    urgency(self.lost_copies(x.record_id), x.group_width),
                )
            });
        // `<=` keeps the later of equals: the newest is evicted first
        members
            .chain(copies)
            .fold(None, |best, (slot, k)| match best {
                Some((_, b)) if k > b => best,
                _ => Some((slot, k)),
            })
    }

    /// Evicts `slot`, keeping its record for the host to route again.
    fn evict(&mut self, slot: QueuedAt) {
        let taken = match slot {
            QueuedAt::Member(i) => self
                .members
                .remove(i)
                .map(|x| (x.replaces.allocation_id, x.record_id)),
            QueuedAt::Copy(i) => self
                .copies
                .remove(i)
                .map(|x| (x.replaces.allocation_id, x.record_id)),
        };
        let Some((allocation, record)) = taken else {
            return;
        };
        tracing::warn!(
            record = ?record,
            origin = ORIGIN,
            "io.repair: the repair queue is full; a less urgent intent is evicted for a more urgent one and handed back to the host"
        );
        self.evicted.push((allocation, record));
    }

    fn refused(what: &'static str, record: RecordId) {
        tracing::warn!(
            record = ?record,
            what,
            origin = ORIGIN,
            "io.repair: the repair queue is full of intents at least as urgent; the record is offered again later"
        );
    }
}

/// Sorts `v` most urgent first (stable: equals keep their arrival order), each intent's urgency counted over `v`.
fn by_urgency<T>(v: &mut [T], group: impl Fn(&T) -> [u8; 16], width: impl Fn(&T) -> u32) {
    let mut lost: std::collections::HashMap<[u8; 16], usize> = std::collections::HashMap::new();
    for x in v.iter() {
        *lost.entry(group(x)).or_default() += 1;
    }
    v.sort_by_key(|x| {
        core::cmp::Reverse(urgency(lost.get(&group(x)).copied().unwrap_or(1), width(x)))
    });
}

/// The host's bounded, de-duplicated queue of [`RepairIntent`]s and [`CopyIntent`]s, [`REPAIR_QUEUE_CAP`] together
/// (in memory only: a restart loses it, and the next GET that finds the record lost offers it again).
#[derive(Debug, Default)]
pub struct RepairQueue {
    q: Mutex<Queued>,
}

impl RepairQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues `i` unless the same stripe member is already queued; whether it was queued ([`Self::admit`]).
    pub fn offer(&self, i: RepairIntent) -> bool {
        self.admit(i) == Admit::Queued
    }

    /// S4.12b R1c: queues `c` unless the same copy is already queued; whether it was queued ([`Self::admit_copy`]).
    pub fn offer_copy(&self, c: CopyIntent) -> bool {
        self.admit_copy(c) == Admit::Queued
    }

    /// S4.4 task 5a (WP-D3-04 task 5; SEAM-05 §3.26 MT1: least protected first): queues `i` unless the same stripe
    /// member is already queued. A full queue admits it only if it is more urgent than the least urgent queued intent of
    /// another group (its stripe's queued members plus itself, then the fewest good members left), which is then
    /// evicted and handed back to the host ([`Self::take_evicted`]); otherwise it is refused.
    pub fn admit(&self, i: RepairIntent) -> Admit {
        let Ok(mut q) = self.q.lock() else {
            return Admit::Refused;
        };
        if q.members
            .iter()
            .any(|x| x.stripe == i.stripe && x.member_index == i.member_index)
        {
            return Admit::Duplicate;
        }
        if q.is_full() {
            let new = urgency(q.lost_members(i.stripe).saturating_add(1), i.group_width);
            match q.least_urgent(Some(i.stripe), None) {
                // review M2: never evict past the hand-back list's bound; the newcomer is refused instead
                Some((slot, least)) if new > least && q.evicted.len() < REPAIR_EVICTED_CAP => {
                    q.evict(slot);
                }
                _ => {
                    Queued::refused("member", i.record_id);
                    return Admit::Refused;
                }
            }
        }
        q.members.push_back(i);
        Admit::Queued
    }

    /// S4.4 task 5a: [`Self::admit`] for a copy intent (its group: the queued copies of the same record).
    pub fn admit_copy(&self, c: CopyIntent) -> Admit {
        let Ok(mut q) = self.q.lock() else {
            return Admit::Refused;
        };
        if q.copies
            .iter()
            .any(|x| x.record_id == c.record_id && x.replaces == c.replaces)
        {
            return Admit::Duplicate;
        }
        if q.is_full() {
            let new = urgency(q.lost_copies(c.record_id).saturating_add(1), c.group_width);
            match q.least_urgent(None, Some(c.record_id)) {
                // review M2: never evict past the hand-back list's bound; the newcomer is refused instead
                Some((slot, least)) if new > least && q.evicted.len() < REPAIR_EVICTED_CAP => {
                    q.evict(slot);
                }
                _ => {
                    Queued::refused("copy", c.record_id);
                    return Admit::Refused;
                }
            }
        }
        q.copies.push_back(c);
        Admit::Queued
    }

    /// S4.4 task 5a: whether member `member_index` of `stripe` is queued.
    pub fn holds_member(&self, stripe: EcGroupId, member_index: u32) -> bool {
        self.q
            .lock()
            .map(|q| {
                q.members
                    .iter()
                    .any(|x| x.stripe == stripe && x.member_index == member_index)
            })
            .unwrap_or(false)
    }

    /// S4.4 task 5a (XO condition, 17 November 2026): takes the (lost copy's allocation, record) of every intent
    /// evicted for a more urgent one, for the host to route again (storage's suspect map); never left to a scrub that
    /// skips held segments.
    pub fn take_evicted(&self) -> Vec<([u8; 16], RecordId)> {
        self.q
            .lock()
            .map(|mut q| core::mem::take(&mut q.evicted))
            .unwrap_or_default()
    }

    /// Takes every queued member intent, whatever its namespace (XO MAJOR, 16 November 2026: a namespace that only
    /// serves GETs is never noted by the host's pass, so an intent held for it would wedge the queue for good). S4.4
    /// task 5a: most urgent first.
    pub fn take_all(&self) -> Vec<RepairIntent> {
        let mut v: Vec<RepairIntent> = self
            .q
            .lock()
            .map(|mut q| q.members.drain(..).collect())
            .unwrap_or_default();
        by_urgency(&mut v, |x| *x.stripe.as_bytes(), |x| x.group_width);
        v
    }

    /// S4.12b R1c: takes every queued copy intent, whatever its namespace (as [`Self::take_all`]), most urgent first.
    pub fn take_copies(&self) -> Vec<CopyIntent> {
        let mut v: Vec<CopyIntent> = self
            .q
            .lock()
            .map(|mut q| q.copies.drain(..).collect())
            .unwrap_or_default();
        by_urgency(&mut v, |x| *x.record_id.as_bytes(), |x| x.group_width);
        v
    }

    /// The intents queued, members and copies.
    pub fn len(&self) -> usize {
        self.q
            .lock()
            .map(|q| q.members.len().saturating_add(q.copies.len()))
            .unwrap_or(0)
    }

    /// Whether nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The outcome of one [`repair_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repaired {
    /// The row now names the new copy.
    Switched,
    /// Nothing changed: the rebuilt bytes did not check out, the store refused the rewrite (the copy still reads, or
    /// a scope or ownership refusal), the row moved on, or the new copy did not read back under the lock.
    NotSwitched,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

fn skip(why: &'static str, record: RecordId) -> Repaired {
    tracing::info!(
        record = ?record,
        why,
        origin = ORIGIN,
        "io.repair: a lost copy of a record was not repaired"
    );
    Repaired::NotSwitched
}

/// Which placement of the row the repair switches, and what the row must still be for it to.
#[derive(Clone, Copy, Debug)]
enum Slot {
    /// R1a/R1b: the row of this stripe member, whose one placement is the lost copy.
    Member {
        stripe: EcGroupId,
        member_index: u32,
    },
    /// R1c: a row with no stripe, one of whose placements is the lost copy.
    Copy,
}

/// Repairs the data member `i` names under the metadata `scope` (the namespace's maintenance scope) and the kernel's
/// store scope `write` for the member's allocation (READ, WRITE and RELOCATE): see the module comment.
///
/// # Errors
/// Metadata store errors; a commit identity `mint` refuses.
pub async fn repair_member<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    write: &StoreScope,
    i: &RepairIntent,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Repaired, NvStxError> {
    // SEAM-04 INV-PF-20: the same record ID only ever holds the bytes the PUT wrote
    if crc32c(&i.payload) != i.crc {
        return Ok(skip(
            "the rebuilt fragment's CRC32C is not the descriptor's",
            i.record_id,
        ));
    }
    let logical_length = u64::try_from(i.payload.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let rw = RewriteRecord {
        record_id: i.record_id,
        kind: i.kind,
        security_domain: i.security_domain,
        representation: i.representation,
        logical_length,
        payload: &i.payload,
        tlvs: &i.tlvs,
        staging_lease: i.staging_lease,
        replaces: i.replaces,
        expected_payload_crc32c: i.crc,
        media: MediaClass::Nvme,
    };
    let slot = Slot::Member {
        stripe: i.stripe,
        member_index: i.member_index,
    };
    rewrite_and_switch(md, store, scope, write, rw, i.bucket, &i.key, slot, mint).await
}

/// S4.12b R1c: repairs the lost copy `c` names from the copy the GET verified after it. That copy is read whole under
/// `read` (the kernel's READ scope for its allocation) and must be the directory's record (its ID, stored length and
/// CRC-32C); its own header (kind, representation, logical length, lease and TLVs, as the PUT wrote them) and its
/// stored bytes, never decoded, are rewritten under the same record ID into the lost copy's allocation under `write`,
/// then switched as a member's is (the row must have no stripe and still name the lost copy among its placements;
/// only that placement changes).
///
/// # Errors
/// Metadata store errors; a commit identity `mint` refuses.
pub async fn repair_copy<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    read: &StoreScope,
    write: &StoreScope,
    c: &CopyIntent,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Repaired, NvStxError> {
    let len = usize::try_from(c.stored_length).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let mut buf = vec![0u8; len];
    let rec = match store
        .read_record(
            read,
            ReadRequest {
                record_id: c.record_id,
                security_domain: c.security_domain,
                locator: c.source,
                range: None,
            },
            &mut buf,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::info!(
                code = %e.code(),
                record = ?c.record_id,
                origin = ORIGIN,
                "io.repair: the verified copy did not read whole; the lost copy is not repaired"
            );
            return Ok(Repaired::NotSwitched);
        }
    };
    let h = &rec.header;
    // SEAM-04 INV-PF-20: the source must be the directory's record, byte for byte
    if h.record_id != *c.record_id.as_bytes()
        || rec.payload.len() != len
        || crc32c(rec.payload) != c.crc
    {
        return Ok(skip(
            "the verified copy is not the directory's record",
            c.record_id,
        ));
    }
    let Ok(staging_lease) = StagingLeaseId::from_bytes(h.staging_lease_id) else {
        return Ok(skip(
            "the verified copy's staging lease is not an ID",
            c.record_id,
        ));
    };
    let rw = RewriteRecord {
        record_id: c.record_id,
        kind: h.kind,
        security_domain: c.security_domain,
        representation: Representation::of(h),
        logical_length: h.logical_length,
        payload: rec.payload,
        tlvs: &h.tlvs,
        staging_lease,
        replaces: c.replaces,
        expected_payload_crc32c: c.crc,
        media: MediaClass::Nvme,
    };
    rewrite_and_switch(
        md,
        store,
        scope,
        write,
        rw,
        c.bucket,
        &c.key,
        Slot::Copy,
        mint,
    )
    .await
}

/// The store's rewrite of `rw` and the pessimistic switch of the row's `slot` placement to it (the module comment's
/// steps 2 and 3).
#[allow(clippy::too_many_arguments)]
async fn rewrite_and_switch<M: MetadataAuthority, S: EncodedStore>(
    md: &M,
    store: &S,
    scope: &MetadataScope,
    write: &StoreScope,
    rw: RewriteRecord<'_>,
    bucket: BucketId,
    object: &ObjectKey,
    slot: Slot,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Repaired, NvStxError> {
    let (record_id, security_domain, replaces, crc, len) = (
        rw.record_id,
        rw.security_domain,
        rw.replaces,
        rw.expected_payload_crc32c,
        rw.payload.len(),
    );
    let copy = match store.rewrite_record(write, rw).await {
        Ok(c) if c.record_id == record_id && c.from == replaces => c,
        Ok(_) => return Ok(skip("the store's receipt names another record", record_id)),
        Err(e) => {
            tracing::info!(
                code = %e.code(),
                record = ?record_id,
                slot = ?slot,
                origin = ORIGIN,
                "io.repair: the store did not rewrite a lost copy"
            );
            return Ok(Repaired::NotSwitched);
        }
    };
    let old = encode_locator(&replaces).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let new = encode_locator(&copy.copy.locator).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let switched = async {
        // SEAM-05 INV-IO-33: the row is locked (0x2B, then 0x22) and rechecked in the transaction that switches it
        let Some((key, row)) = owned_entry_keyed(&mut txn, record_id, true).await? else {
            return Ok::<_, NvStxError>(Err("the record has no directory entry"));
        };
        if key.bucket != bucket || key.key != *object {
            return Ok(Err("the record's entry is another object's"));
        }
        let e: &RecordDirectoryEntry = &row.record;
        let at = match slot {
            Slot::Member {
                stripe,
                member_index,
            } => {
                let same_stripe = e.stripe.as_ref().is_some_and(|s| {
                    s.stripe_id.as_slice() == stripe.as_bytes().as_slice()
                        && s.member_index == member_index
                });
                (same_stripe
                    && e.placements.len() == 1
                    && e.placements.first().map(|p| p.locator.as_slice()) == Some(old.as_slice()))
                .then_some(0)
            }
            Slot::Copy if e.stripe.is_none() => e
                .placements
                .iter()
                .position(|p| p.locator.as_slice() == old.as_slice()),
            Slot::Copy => None,
        };
        // S4.12b R1d-2 (SEAM-03 ruling, nv-stx5, 16 November 2026, rule 2): a repair takes a Protected or an
        // UnderProtected row, and its switch (with a durable new copy) is the only writer of UnderProtected -> Protected
        let Some(at) = at.filter(|_| {
            e.protection_state == ProtectionState::Protected as i32
                || e.protection_state == ProtectionState::UnderProtected as i32
        }) else {
            return Ok(Err("the record's row changed since the GET"));
        };
        // the new copy must still read and verify NOW, under the lock: a sweep that took its segment aborts the switch
        let mut buf = vec![0u8; len];
        let back = store
            .read_record(
                write,
                ReadRequest {
                    record_id,
                    security_domain,
                    locator: copy.copy.locator,
                    range: None,
                },
                &mut buf,
            )
            .await;
        match back {
            Ok(r) if crc32c(r.payload) == crc => {}
            _ => return Ok(Err("the new copy does not read back under the lock")),
        }
        let mut placements = e.placements.clone();
        let Some(p) = placements.get_mut(at) else {
            return Ok(Err("the record has no placement"));
        };
        // SEAM-04 INV-PF-19: only where the copy lives (and its receipt's physical facts) change; the placement
        // generation is kept (SEAM-05 INV-IO-35 reading of 16 November 2026)
        p.node_id = copy.copy.node.as_bytes().to_vec();
        p.pool_id = copy.copy.locator.pool_id.to_vec();
        p.locator = new.to_vec();
        p.allocation_generation = copy.copy.allocation_generation;
        p.flush_profile = u32::from(copy.copy.flush_profile.code());
        p.qualification = u32::from(copy.copy.qualification.code());
        p.writer_epoch = copy.copy.writer_epoch;
        let next = RecordDirectoryEntry {
            placements,
            protection_state: ProtectionState::Protected as i32,
            ..row.record.clone()
        };
        txn.put_if_revision(&key, &next, Some(row.revision))?;
        Ok(Ok(key.bucket))
    }
    .await;
    let bucket = match switched {
        Ok(Ok(b)) => b,
        Ok(Err(why)) => {
            let _ = txn.rollback().await;
            return Ok(skip(why, record_id));
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let id = match mint() {
        Ok(id) => id,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let marker = PublicationMarker {
        commit_id: id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: Vec::new(),
        generation: id.as_bytes().to_vec(),
        expires_after_ns: 0,
    };
    // as compaction's: a repair publishes no object, so its marker stays at `0x16 commit_id` (D37 K1)
    commit_placed(txn, MarkerPut::standalone, marker).await?;
    tracing::warn!(
        record = ?record_id,
        slot = ?slot,
        origin = ORIGIN,
        "io.repair: a lost copy of a record was rewritten and its row switched to the new copy"
    );
    Ok(Repaired::Switched)
}

/// What [`mark_under_protected`] did with a lost member's row (S4.12b R1d-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marked {
    /// The row now says `UnderProtected`. `lost` members of its stripe are `UnderProtected` (this one included); the
    /// stripe has `m` parity members, so `lost > m` means it can no longer be rebuilt.
    Marked { lost: usize, m: usize },
    /// The row already said `UnderProtected`: nothing written.
    Already { lost: usize, m: usize },
    /// The row is retiring, gone, or no longer names the lost copy: nothing written.
    Gone,
}

/// S4.12b R1d-2 (SEAM-03 ruling, nv-stx5, 16 November 2026, rules 1 and (b)): marks the lost member of `i` (its pool not
/// open, no spare) `UnderProtected` in one pessimistic transaction under `scope` (the reclaimer's `GcPlanning`): the
/// row is locked (0x2B, then 0x22), and only a `Protected` row of the same stripe member still naming the lost copy is
/// marked, revision-checked, with a standalone marker. Its StripeDescriptor `0x25` is untouched. An `UnderProtected`
/// row is a no-op; a `Retiring`, gone or moved row stops with no write. `lost` counts the stripe's members (from its
/// descriptor's member list) that are `UnderProtected` after the mark.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` under a scrub context's scope ([`super::reclaim::refuse_scrub`]); the metadata store's; a
/// descriptor that does not decode is `ERR_INTERNAL`.
pub async fn mark_under_protected<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    i: &RepairIntent,
    mint: &mut impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<Marked, NvStxError> {
    use nv_stx_format::stripe::decode_stripe_descriptor;
    use nv_stx_metadata::authority::{RecordDirectoryKey, StripeDescriptorKey};
    use nv_stx_metadata::records::record_directory::StripeDescriptorBody;

    // SEAM-03 INV-MD-02: (S4.12b R1d-2, the SEAM-14 rule of #2670, nv-stx7) a GC writer refuses the scrub scope at entry;
    // the mark is the reclaimer's, under GcPlanning only (SEAM-03 ruling (c))
    super::reclaim::refuse_scrub(scope)?;
    let old = encode_locator(&i.replaces).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let step = async {
        // SEAM-05 INV-IO-33: the row is locked (0x2B, then 0x22) and rechecked in the transaction that marks it
        let Some((key, row)) = owned_entry_keyed(&mut txn, i.record_id, true).await? else {
            return Ok::<_, NvStxError>(None);
        };
        let e = &row.record;
        let same = key.bucket == i.bucket
            && key.key == i.key
            && e.stripe.as_ref().is_some_and(|s| {
                s.stripe_id.as_slice() == i.stripe.as_bytes().as_slice()
                    && s.member_index == i.member_index
            })
            && e.placements.len() == 1
            && e.placements.first().map(|p| p.locator.as_slice()) == Some(old.as_slice());
        let already = e.protection_state == ProtectionState::UnderProtected as i32;
        if !same || !(already || e.protection_state == ProtectionState::Protected as i32) {
            return Ok(None);
        }
        // (b): the stripe's members already UnderProtected, through its descriptor's member list
        let Some(body) = txn
            .get::<StripeDescriptorBody>(&StripeDescriptorKey { stripe: i.stripe })
            .await?
        else {
            return Ok(None);
        };
        let d = decode_stripe_descriptor(body.record.as_bytes())
            .map_err(|_| refuse(err::ERR_INTERNAL))?;
        let mut lost = 1usize;
        for m in &d.members {
            if m.record_id == *i.record_id.as_bytes() {
                continue;
            }
            let Ok(record) = RecordId::from_bytes(m.record_id) else {
                continue;
            };
            let other = txn
                .get::<RecordDirectoryEntry>(&RecordDirectoryKey {
                    bucket: key.bucket,
                    key: key.key.clone(),
                    record,
                })
                .await?;
            if other.is_some_and(|o| {
                o.record.protection_state == ProtectionState::UnderProtected as i32
            }) {
                lost += 1;
            }
        }
        let m = usize::from(d.m);
        if already {
            return Ok(Some(Marked::Already { lost, m }));
        }
        let next = RecordDirectoryEntry {
            protection_state: ProtectionState::UnderProtected as i32,
            ..row.record.clone()
        };
        txn.put_if_revision(&key, &next, Some(row.revision))?;
        Ok(Some(Marked::Marked { lost, m }))
    }
    .await;
    let marked = match step {
        Ok(Some(Marked::Marked { lost, m })) => Marked::Marked { lost, m },
        Ok(other) => {
            let _ = txn.rollback().await;
            return Ok(other.unwrap_or(Marked::Gone));
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let id = match mint() {
        Ok(id) => id,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let marker = PublicationMarker {
        commit_id: id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: i.bucket.as_bytes().to_vec(),
        key: Vec::new(),
        generation: id.as_bytes().to_vec(),
        expires_after_ns: 0,
    };
    // as a repair's: no object is published, so the marker stays at `0x16 commit_id` (D37 K1)
    commit_placed(txn, MarkerPut::standalone, marker).await?;
    Ok(marked)
}

/// S4.4 slice 3 (WP-D3-04 task 1): what the host can do with a record CP-016's segment scrub found corrupt in one
/// allocation ([`suspects`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suspect {
    /// A member of an erasure-coded stripe: the host scrubs that stripe (`get::scrub_stripe`), which reads every member
    /// and queues each unreadable one as a GET's rebuild does (R1e-2).
    Stripe(super::reclaim::ScrubTarget),
    /// A copy of a record stored as copies on several pools (R1c): the host offers it as a [`CopyIntent`] from the
    /// first of `sources` it can read. [`repair_copy`] checks the source against the row's CRC-32C and length, and the
    /// store rewrites only a copy that is lost, so a source or copy that turns out fine writes nothing.
    Copy {
        bucket: BucketId,
        key: ObjectKey,
        security_domain: SecurityDomainId,
        /// The row's placement in the scrubbed allocation (the corrupt copy).
        replaces: RecordLocatorV1,
        /// The row's other placements, in its order.
        sources: Vec<RecordLocatorV1>,
        crc: u32,
        stored_length: u64,
    },
    /// The record's only copy (or a row that does not name this allocation): nothing to repair from. Its segment stays
    /// held and the record reported, as before.
    Single,
}

/// S4.4 slice 3 (WP-D3-04 task 1, XO order of 17 November 2026): classifies each of `records` that CP-016's scrub found
/// corrupt in `allocation`, from its RecordDirectory row read under `scope` (one read-only transaction, rolled back).
/// A record with no row under `scope` (another namespace's, an orphan, a retired one) is left out: the scope's own rows
/// only (SEAM-03 INV-MD-02).
///
/// # Errors
/// Metadata store errors; a row whose owner does not decode is `ERR_INTERNAL`.
pub async fn suspects<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    allocation: [u8; 16],
    records: &[RecordId],
) -> Result<Vec<(RecordId, Suspect)>, NvStxError> {
    use nv_stx_format::locator::decode_locator;

    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let mut out = Vec::new();
    for &record in records {
        let found = match owned_entry_keyed(&mut txn, record, false).await {
            Ok(f) => f,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let Some((key, row)) = found else {
            continue;
        };
        let row = &row.record;
        let stripe = row
            .stripe
            .as_ref()
            .and_then(|s| <[u8; 16]>::try_from(s.stripe_id.as_slice()).ok())
            .and_then(|b| EcGroupId::from_bytes(b).ok());
        if let Some(stripe) = stripe {
            out.push((
                record,
                Suspect::Stripe(super::reclaim::ScrubTarget {
                    bucket: key.bucket,
                    key: key.key,
                    stripe,
                }),
            ));
            continue;
        }
        let locators: Vec<RecordLocatorV1> = row
            .placements
            .iter()
            .filter_map(|p| decode_locator(&p.locator).ok())
            .collect();
        let replaces = locators
            .iter()
            .copied()
            .find(|l| l.allocation_id == allocation);
        let sources: Vec<RecordLocatorV1> = locators
            .iter()
            .copied()
            .filter(|l| l.allocation_id != allocation)
            .collect();
        let domain = <[u8; 16]>::try_from(row.security_domain.as_slice())
            .ok()
            .and_then(|b| SecurityDomainId::from_bytes(b).ok());
        let suspect = match (replaces, domain) {
            (Some(replaces), Some(security_domain)) if !sources.is_empty() => Suspect::Copy {
                bucket: key.bucket,
                key: key.key,
                security_domain,
                replaces,
                sources,
                crc: row.payload_crc32c,
                stored_length: row.stored_length,
            },
            _ => Suspect::Single,
        };
        out.push((record, suspect));
    }
    // read-only: nothing was locked or written
    let _ = txn.rollback().await;
    Ok(out)
}
