//! S4.12 slice 1 (WP-D3-12, XO approval of 12 November 2026, option (a)): erasure coding of a one-stripe PUT.
//!
//! With the storage key `ec_layout = "k+m"`, a whole-object PUT whose body cuts into exactly `k` records of
//! `rs = ceil(len / k)` bytes (`rs` at most the engine's record size, which is the GET slot) is written as `k` ordinary
//! data records on `k` distinct pools plus `m` parity records of `rs` bytes on `m` further pools ([`EcPlan`]). The code
//! is systematic, so a healthy GET reads the data records exactly as before; a GET whose data record is lost or
//! corrupt rebuilds it from any `k` of the stripe's fragments (`get`'s degraded read). The stripe's layout is the
//! SEAM-04 §3.12 descriptor, stored in SEAM-03's StripeDescriptor `0x25` row; every member's RecordDirectory `0x22` row
//! names it (`stripe`), and every parity record has its RecordOwner `0x2B` row like a data record's. All of them commit
//! in the PUT's one publication transaction ([`super::publication::PublishRequest::ec`]).
//!
//! The parity arithmetic is CP-012's, which this crate never links (SEAM-01 INV-WS-60: the core names no EC library):
//! it reaches the engine as a [`ParityCoder`] the host injects. The one coding scheme is 0x8001, software Cauchy over
//! GF(2^8)/0x11D, `OD-PF-14 provisional`: generic-host only, written and read only with the key on, replaceable at M2.
//!
//! S4.12b A1: a body of several stripes within one page (at most `max_inline_records` records, so 64 MiB at k = 4 and
//! 4 MiB records) is coded as several stripes, each its own descriptor, `0x25` row, parity and `group_sha256` (zero
//! for a raw stripe, R-F)
//! ([`ec_limits`]' even cut, [`EcRows::stripes`]). S4.12b A2: so is a body over one page (the stream lane, published in
//! chunks of 16 records): each stripe's rows commit in the transaction of the chunk that holds its last data record.
//!
//! Rob q125 (14 November 2026): anything this slice does not code (a body of more records than its publication holds,
//! one that cuts into fewer than `k` records, an inline-sized body PD does not keep `m + 1` replicas of, a sealed
//! session, a multipart part of at most the inline size, a node without `m + 2` write pools) is never written as one
//! copy: it is
//! written as `m + 1` full copies on `m + 1` distinct pools ([`CopyPlan`], [`CopyRows`]), logged at debug with its
//! [`EcPlain`] reason, or refused with fewer than `m + 1` pools.
//!
//! S4.12 D1: the plan's `k` is the stripe's own. With fewer write pools than the layout's `k + m` (but at least `m +
//! 2`), the host plans a narrower `k' = n - m` stripe that keeps all `m` parity; every size rule here ([`ec_limits`]
//! and its even cut, the session's cut, every stripe's descriptor, publication, the GET rebuild and reclaim) takes `k`
//! from the plan or the descriptor, never from the layout, so every stripe of a multi-stripe body has the same `k'`.
//!
//! S4.12 B1, S4.12b B2: an UploadPart is coded as a whole PUT is, in one stripe or several ([`ec_limits`]' even cut,
//! over one page too); its stripe rows (the data entries' stripes, the parity entries and owners, one StripeDescriptor
//! `0x25` per stripe) commit with its part (`super::multipart::commit_part`), or, for a part over one page, each
//! stripe's with the leaf page of its last data record (as a chunked PUT's chunks do), and Complete references its
//! manifest unchanged.

use std::sync::Arc;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::StoreScope;
use nv_stx_errors::NvStxError;
use nv_stx_types::id::{AllocationId, EcGroupId, NodeId};

use super::drive_io::{DriveId, DynDriveIo, OwnedRecord};
use super::engine::{EngineLimits, MAX_CHUNKED_RECORDS, MAX_INLINE_RECORDS};

/// Buffers a PUT or GET lends to one [`ParityCoder`] call and gets back with its result: the fragments the coder reads
/// (`inputs`) and the ones it writes (`outputs`), each its own allocation. Lent, never borrowed, so a coder behind the
/// provider C ABI works on them in place with no staging copy (S4.12 slice 2; SEAM-16 0.20 §3.19.4). Its `Debug` shows
/// counts and byte totals, never a payload byte (SEAM-18 INV-TEL-07).
#[derive(Default)]
pub struct CoderBufs {
    /// The fragments the coder reads.
    pub inputs: Vec<Box<[u8]>>,
    /// The fragments the coder writes.
    pub outputs: Vec<Box<[u8]>>,
}

impl core::fmt::Debug for CoderBufs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let total = |b: &[Box<[u8]>]| b.iter().map(|x| x.len() as u64).sum::<u64>();
        write!(
            f,
            "CoderBufs {{ inputs: {} / {} bytes, outputs: {} / {} bytes }}",
            self.inputs.len(),
            total(&self.inputs),
            self.outputs.len(),
            total(&self.outputs)
        )
    }
}

/// The parity arithmetic of one coding scheme, injected by the host (CP-012 loaded through the provider C ABI in a
/// product build; a test's own coder in tests). Every call is checked by its implementation and fails explicitly, never
/// with guessed bytes (SEAM-16 INV-EXT-39). The buffers are moved in and come back on success; on a failure they may be
/// gone (a C ABI provider that fail-stops keeps them, SEAM-16 §3.19.4), and the caller fails the request.
pub trait ParityCoder: Send + Sync {
    /// `(coding_scheme, coding_matrix_version)` this coder computes, as the SEAM-04 §3.12 descriptor records them.
    fn scheme(&self) -> (u16, u16);

    /// The `m` parity fragments of exactly `k` equal-length data fragments (`bufs.inputs`), written into
    /// `bufs.outputs` (`m` buffers of that length).
    ///
    /// # Errors
    /// The coder's refusal of a shape or length it does not take, or its failure.
    fn encode(&self, k: u8, m: u8, bufs: CoderBufs) -> Result<CoderBufs, NvStxError>;

    /// The `k` data fragments rebuilt from `bufs.inputs`, the members `present` names (bit `i` = member `i`: data
    /// `0..k`, parity `k..k + m`; ascending, at least `k`), written into `bufs.outputs` (`k` buffers of the fragment
    /// length).
    ///
    /// # Errors
    /// The coder's refusal: too few fragments, unequal lengths, a singular system; or its failure.
    fn reconstruct(
        &self,
        k: u8,
        m: u8,
        present: u64,
        bufs: CoderBufs,
    ) -> Result<CoderBufs, NvStxError>;
}

/// S4.32 S4e: where one member of a stripe is written.
#[derive(Clone)]
pub enum EcMember {
    /// One of this node's pools, under its kernel-minted WRITE scope (written on the pool's own writer threads, as every
    /// member of an S4.12 stripe is).
    Local { pool: DriveId, scope: StoreScope },
    /// A peer storage node's allocation of the namespace: the member is staged there over SEAM-08 C4 `PEER` (role
    /// Fragment) by the host's [`PeerPieces`], which answers its durable receipt.
    Peer {
        node: NodeId,
        allocation: AllocationId,
    },
}

impl core::fmt::Debug for EcMember {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Local { pool, .. } => f.debug_tuple("Local").field(pool).finish(),
            Self::Peer { node, allocation } => {
                f.debug_tuple("Peer").field(node).field(allocation).finish()
            }
        }
    }
}

/// S4.32 S4e: one peer member of a stripe as the session hands it to the host: its index in the stripe, its target
/// (node and that node's allocation) and its record, framed exactly as a local member's.
#[derive(Debug)]
pub struct PeerPiece {
    /// The member's index in the stripe (data `0..k`, parity `k..k + m`).
    pub member: u8,
    pub node: NodeId,
    pub allocation: AllocationId,
    pub record: OwnedRecord,
}

/// S4.32 S4e: a peer member made durable: the node that holds it (the planned one, or the one the host re-placed it on
/// within the layout's caps) and the SEAM-04 receipt that node issued after its `fdatasync` (INV-PF-11), already
/// checked by the host against the session's verified peer and the digest of the bytes it sent.
#[derive(Clone, Debug)]
pub struct PeerDurable {
    pub node: NodeId,
    pub receipt: DurabilityReceipt,
    /// Microseconds from the stage's send to its receipt (logged at debug per piece, S4.32 S5k).
    pub durable_us: u64,
}

/// S4.32 S4e: the host's C4 coordinator for a stripe's peer members, injected like [`ParityCoder`] (this crate never
/// links the RPC crate). Blocks its thread for at most `budget_ms`.
pub trait PeerPieces: Send + Sync {
    /// Stages each of `pieces` (one stripe's peer members) on its node as an EC fragment, re-placing a failed piece at
    /// most once on an eligible target that keeps the layout's caps (at most `max_slots_per_domain` members per server,
    /// distinct pools), and answers one result per piece, in order. A piece with no receipt answers its error (a
    /// retryable `IO_ADMISSION_REJECTED` when no target was left): the session then fails the stripe, and nothing of
    /// the PUT is ever acknowledged (SEAM-05 INV-IO-01).
    fn stage(&self, pieces: Vec<PeerPiece>, budget_ms: u64)
    -> Vec<Result<PeerDurable, NvStxError>>;
}

/// The node's EC layout for one PUT ([`super::put::PutSession::set_ec`]): `k` data and `m` parity fragments (S4.12 D1:
/// `k` is this stripe's own, narrower than the layout's on a node with fewer write pools; `m` never is), the injected
/// coder, and `k + m` members (member `i` on `members[i]`). S4.12's node-local plan has every member
/// [`EcMember::Local`], on `k + m` distinct pools with each its kernel-minted WRITE scope; S4.32 S4e's cross-server plan
/// has [`EcMember::Peer`] members too, staged through `peers`.
pub struct EcPlan<'s> {
    pub k: u8,
    pub m: u8,
    pub coder: Arc<dyn ParityCoder>,
    pub drives: &'s dyn DynDriveIo,
    /// Members `0..k + m`: the local ones on distinct pools open in `drives`, the peer ones on distinct targets.
    pub members: Vec<EcMember>,
    /// S4.32 S4e: the host's coordinator for the `Peer` members; required when any member is one, else unused.
    pub peers: Option<&'s dyn PeerPieces>,
    /// The topology (placement) generation the stripe is written under (SEAM-11); never 0.
    pub topology_generation: u64,
}

impl core::fmt::Debug for EcPlan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcPlan")
            .field("k", &self.k)
            .field("m", &self.m)
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

/// Why a PUT under an EC layout is not erasure-coded (logged at debug as `ec.plain` or `ec.copies`); Rob q125: such a
/// PUT is written as `m + 1` full copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcPlain {
    /// The body is empty or cuts into fewer than `k` records.
    TooSmall,
    /// The body is carried inline in its version (B4).
    Inline,
    /// The body's stripes take more records than its publication can hold: more than one page under a configuration
    /// narrower than the full page width (which never chunks), or more than [`MAX_CHUNKED_RECORDS`]. A body of several
    /// stripes within one page (S4.12b A1), or over one page in chunks (A2, the stream lane), is coded ([`ec_limits`]).
    MultiStripe,
    /// The session is not a fresh whole-object body written as records on the shared lane (held, striped, a stream
    /// lane, already fed).
    Session,
    /// The target is neither a whole-object PUT nor (S4.12 B1) an UploadPart, or the bench path's early answer would
    /// publish without the stripe.
    NotWholeObject,
    /// Fewer pools take the namespace's writes than `m + 2` (S4.12 D1: with `m + 2 ..= k + m - 1` the host plans a
    /// narrower `k' = n - m` stripe), or the placement generation is 0.
    Pools,
}

/// The engine limits of a PUT of `len` bytes written as `n` stripes of `k` data records each (S4.12b A1), or why it is
/// written plain under `limits`.
///
/// The cut rule (the even cut): with `slot` = the record size (the GET slot, at most SEAM-04's record payload bound),
/// `n = ceil(len / (k × slot))` stripes and `n × k` records of one size `rs = ceil(len / (n × k))`, so `rs <= slot`. The
/// engine cuts every record `rs` long but the last (one record size per object, [`super::engine::PutPlan`]), so each
/// stripe's `k` members are non-empty, all `rs` long but the object's last record, which is the last member of the
/// last stripe: exactly SEAM-04 §3.12's group cut (`stripe.rs`: every data member but the last is one whole fragment,
/// the last is 1..=fragment_length). A tail is never left as a stripe of fewer than `k` bytes (review M-1: 16 MiB + 1
/// at k = 4 cut as 4 MiB records leaves a 1-byte fifth record): every stripe is rebalanced to the same fragment length.
/// Examples at k = 4 and 4 MiB records: 16 MiB + 1 is 2 stripes of 8 records of 2 MiB + 1 (the last 2 MiB - 6); 20 MiB
/// is 2 stripes of 8 records of 2.5 MiB; 64 MiB is 4 stripes of 16 records of 4 MiB. With `n = 1` this is the one-stripe
/// rule `rs = ceil(len / k)` unchanged.
///
/// S4.12b A2: the cut is the same across pages. A body of more records than one page holds (64 MiB + 1 at k = 4: 5
/// stripes, 20 records of 3355444 bytes) takes the stream lane and is published in chunks of 16 records; each stripe's
/// rows commit in the chunk of its last data record, so a stripe of a `k` that does not divide 16 spans two chunks
/// (1 GiB at k = 5: 52 stripes, 260 records). Only the full page width chunks, and one ASSEMBLY root holds at most
/// [`MAX_CHUNKED_RECORDS`] records: past either, [`EcPlain::MultiStripe`].
///
/// # Errors
/// The [`EcPlain`] reason.
pub fn ec_limits(len: u64, k: u8, limits: &EngineLimits) -> Result<EngineLimits, EcPlain> {
    let k64 = u64::from(k);
    if k == 0 || len == 0 {
        return Err(EcPlain::TooSmall);
    }
    if len <= limits.inline_max {
        return Err(EcPlain::Inline);
    }
    if u32::from(k) > limits.max_inline_records {
        return Err(EcPlain::TooSmall);
    }
    // SEAM-05 INV-IO-40: checked u64 arithmetic throughout
    let slot = limits
        .record_size
        .min(nv_stx_format::record::MAX_RECORD_PAYLOAD);
    let stripe_bytes = k64.checked_mul(slot).ok_or(EcPlain::MultiStripe)?;
    if stripe_bytes == 0 {
        return Err(EcPlain::TooSmall);
    }
    let records = len
        .div_ceil(stripe_bytes)
        .checked_mul(k64)
        .ok_or(EcPlain::MultiStripe)?;
    // S4.12b A2: more records than one manifest page holds are published in chunks of MAX_INLINE_RECORDS (the stream
    // lane), each stripe's rows in the chunk of its last data record; only the full page width chunks (`plan_put`), and
    // one ASSEMBLY root holds at most MAX_CHUNKED_RECORDS
    if records > u64::from(limits.max_inline_records)
        && (limits.max_inline_records != MAX_INLINE_RECORDS || records > MAX_CHUNKED_RECORDS)
    {
        return Err(EcPlain::MultiStripe);
    }
    let rs = len.div_ceil(records);
    // the records `rs` cuts the body into: n x k exactly, or the body is too small for its fragments (5 bytes in 4)
    if len.div_ceil(rs) != records {
        return Err(EcPlain::TooSmall);
    }
    Ok(EngineLimits {
        record_size: rs,
        // EC data and parity fragments keep the pool's write path (SEAM-04 owner's condition 3)
        direct_min_object_bytes: 0,
        ..*limits
    })
}

/// What a finished EC PUT publishes beside its data records ([`super::put::PutReady::ec`]): its shape and its stripes
/// in object order (S4.12b A1: one per `k` data records, data records `j × k..(j + 1) × k` in stripe `j`). Built only by
/// the session that wrote them.
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "ec-provisional"), allow(dead_code))]
pub struct EcRows {
    pub(crate) k: u8,
    pub(crate) m: u8,
    pub(crate) stripes: Vec<EcStripeRows>,
}

impl EcRows {
    /// The stripes, in object order (never empty).
    pub fn stripes(&self) -> &[EcStripeRows] {
        &self.stripes
    }
}

/// One stripe of an EC PUT: its ID, the SEAM-04 §3.12 descriptor bytes and its parity records' receipts.
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "ec-provisional"), allow(dead_code))]
pub struct EcStripeRows {
    pub(crate) stripe_id: EcGroupId,
    pub(crate) descriptor: Vec<u8>,
    pub(crate) parity: Vec<DurabilityReceipt>,
}

impl EcStripeRows {
    /// The stripe's ID (SEAM-02 `EcGroupId`).
    pub fn stripe_id(&self) -> EcGroupId {
        self.stripe_id
    }
    /// The parity records' receipts, members `k..k + m`.
    pub fn parity(&self) -> &[DurabilityReceipt] {
        &self.parity
    }
    /// The SEAM-04 §3.12 descriptor bytes.
    pub fn descriptor(&self) -> &[u8] {
        &self.descriptor
    }
}

/// Rob q125 (14 November 2026): under an EC layout, a body that is not erasure-coded is written as `m + 1` full copies
/// on `m + 1` distinct pools ([`super::put::PutSession::set_copies`]), so it survives the loss of `m` pools as a coded
/// stripe does. Member 0 is the session's home pool (its own scope); each pool's scope is kernel-minted for WRITE.
pub struct CopyPlan<'s> {
    pub drives: &'s dyn DynDriveIo,
    /// `(pool, scope)` of copies `0..m + 1`, all distinct and open in `drives`; copy 0 is the session's home pool.
    pub pools: Vec<(DriveId, StoreScope)>,
}

impl core::fmt::Debug for CopyPlan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CopyPlan")
            .field("copies", &self.pools.len())
            .finish_non_exhaustive()
    }
}

/// What a finished copied PUT publishes beside its records' receipts ([`super::put::PutReady::copies`]): for each
/// record, in object order, the receipts of its copies on the plan's pools `1..`, each the same record (ID,
/// representation, lengths, CRC) durable on another pool. Built only by the session that wrote them; publication puts
/// each copy into its record's RecordDirectory entry as one more `Placement` (SEAM-03 `repeated Placement`, 1..=8).
#[derive(Clone, Debug)]
pub struct CopyRows {
    /// `extra[i]`: the copies of record `i` beyond its receipt in [`super::put::PutReady::receipts`].
    pub(crate) extra: Vec<Vec<DurabilityReceipt>>,
    /// Record ID to its index in `extra`.
    pub(crate) index: std::collections::HashMap<[u8; 16], usize>,
}

impl CopyRows {
    /// The rows of `extra` (record `i`'s copies beyond its receipt), indexed by record ID.
    #[cfg_attr(not(feature = "ec-provisional"), allow(dead_code))]
    pub(crate) fn new(extra: Vec<Vec<DurabilityReceipt>>) -> Self {
        let index = extra
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.first().map(|r| (*r.record_id.as_bytes(), i)))
            .collect();
        Self { extra, index }
    }

    /// The copies of `record` beyond its own receipt; empty for a record this PUT did not copy.
    pub fn of(&self, record: &nv_stx_types::id::RecordId) -> &[DurabilityReceipt] {
        self.index
            .get(record.as_bytes())
            .and_then(|&i| self.extra.get(i))
            .map_or(&[], Vec::as_slice)
    }

    /// Every record's copies, in object order.
    pub fn extra(&self) -> &[Vec<DurabilityReceipt>] {
        &self.extra
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// DENY/ALLOW of the stripe sizing: exactly k records of ceil(len / k), else plain with its reason.
    #[test]
    fn ec_limits_cut_one_stripe_or_say_why_not() {
        let l = EngineLimits::DEFAULT;
        let len = (10 << 20) + 12345;
        let got = ec_limits(len, 4, &l).unwrap();
        assert_eq!(got.record_size, len.div_ceil(4));
        assert_eq!(got.max_inline_records, l.max_inline_records);
        assert_eq!(ec_limits(0, 4, &l), Err(EcPlain::TooSmall));
        assert_eq!(ec_limits(1000, 4, &l), Err(EcPlain::Inline));
        assert!(ec_limits(16 << 20, 4, &l).is_ok());
        // S4.12b A2: more than one page of stripes (20 records at k = 4, 20 at k = 5) is coded in chunks
        assert_eq!(
            ec_limits((64 << 20) + 1, 4, &l).unwrap().record_size,
            ((64u64 << 20) + 1).div_ceil(20)
        );
        assert!(ec_limits(60 << 20, 5, &l).is_ok());
        assert_eq!(
            ec_limits((60 << 20) + 1, 5, &l).unwrap().record_size,
            ((60u64 << 20) + 1).div_ceil(20)
        );
        // 1 GiB at k = 5 (5 does not divide 16): 52 stripes, 260 records of 4129777, the last one short
        let g = ec_limits(1 << 30, 5, &l).unwrap().record_size;
        assert_eq!((g, (1u64 << 30).div_ceil(g)), (4_129_777, 260));
        // ... but only at the full page width (a narrower page never chunks), and within one ASSEMBLY root
        let narrow = EngineLimits {
            max_inline_records: 8,
            ..l
        };
        assert!(ec_limits(32 << 20, 4, &narrow).is_ok());
        assert_eq!(
            ec_limits((32 << 20) + 1, 4, &narrow),
            Err(EcPlain::MultiStripe)
        );
        let tiny_records = EngineLimits {
            record_size: 1,
            inline_max: 0,
            ..l
        };
        assert!(ec_limits(MAX_CHUNKED_RECORDS, 4, &tiny_records).is_ok());
        assert_eq!(
            ec_limits(MAX_CHUNKED_RECORDS + 1, 4, &tiny_records),
            Err(EcPlain::MultiStripe)
        );
        // 5 bytes in 4 records of 2: only 3 records, not a stripe of 4
        let tiny = EngineLimits { inline_max: 0, ..l };
        assert_eq!(ec_limits(5, 4, &tiny), Err(EcPlain::TooSmall));
        assert_eq!(ec_limits(8, 4, &tiny).unwrap().record_size, 2);
    }

    /// S4.12b A1, the even cut (review M-1): a body of several stripes within one page cuts into `n × k` records of
    /// one size, every stripe's `k` members non-empty and whole but the object's last; a tail is never a stripe of
    /// fewer than `k` bytes. Checked against SEAM-04 §3.12's member rules for every stripe of each length.
    #[test]
    fn ec_limits_cut_several_stripes_evenly_with_no_short_stripe() {
        let l = EngineLimits::DEFAULT;
        let mib = 1u64 << 20;
        for (len, stripes, rs) in [
            (16 * mib + 1, 2u64, 2 * mib + 1),
            (20 * mib, 2, 5 * mib / 2),
            (32 * mib, 2, 4 * mib),
            (33 * mib, 3, (33 * mib).div_ceil(12)),
            (64 * mib - 1, 4, 4 * mib),
            (64 * mib, 4, 4 * mib),
            // S4.12b A2: over one page, the same cut (published in chunks of 16 records)
            (64 * mib + 1, 5, (64 * mib + 1).div_ceil(20)),
            (96 * mib + 1, 7, (96 * mib + 1).div_ceil(28)),
            (1024 * mib, 64, 4 * mib),
        ] {
            let got = ec_limits(len, 4, &l).unwrap();
            assert_eq!(got.record_size, rs, "{len}");
            let records = len.div_ceil(rs);
            assert_eq!(records, stripes * 4, "{len}: n x k records");
            let last = len - (records - 1) * rs;
            // per stripe (SEAM-04 §3.12): members 0..k-1 whole, the last 1..=rs; only the object's last record is short
            assert!(last >= 1 && last <= rs, "{len}: last record {last}");
            for j in 0..stripes {
                let data: u64 = (0..4)
                    .map(|i| if j * 4 + i + 1 == records { last } else { rs })
                    .sum();
                assert!(
                    data > 3 * rs && data <= 4 * rs,
                    "{len}: stripe {j} holds {data}"
                );
            }
        }
    }
}
