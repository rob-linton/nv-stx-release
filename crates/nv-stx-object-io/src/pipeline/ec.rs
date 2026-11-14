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
//! Anything this slice does not cover is written plain, exactly as with the key off, and logged at debug (`ec.plain`
//! with its reason): a body larger than `k` records of the record size (multi-stripe is the next slice), one that cuts
//! into fewer than `k` records, an inline body, a held (one-sync) record, a stream lane, a multipart part.

use std::sync::Arc;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::StoreScope;
use nv_stx_errors::NvStxError;
use nv_stx_types::id::EcGroupId;

use super::drive_io::{DriveId, DynDriveIo};
use super::engine::EngineLimits;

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

/// The node's EC layout for one PUT ([`super::put::PutSession::set_ec`]): `k` data and `m` parity fragments, the
/// injected coder, and `k + m` distinct pools with each its kernel-minted WRITE scope (member `i` on `pools[i]`).
pub struct EcPlan<'s> {
    pub k: u8,
    pub m: u8,
    pub coder: Arc<dyn ParityCoder>,
    pub drives: &'s dyn DynDriveIo,
    /// `(pool, scope)` of members `0..k + m`, all distinct and open in `drives`.
    pub pools: Vec<(DriveId, StoreScope)>,
    /// The topology (placement) generation the stripe is written under (SEAM-11); never 0.
    pub topology_generation: u64,
}

impl core::fmt::Debug for EcPlan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcPlan")
            .field("k", &self.k)
            .field("m", &self.m)
            .field("pools", &self.pools.len())
            .finish_non_exhaustive()
    }
}

/// Why a PUT under an EC layout is written plain (logged at debug as `ec.plain`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcPlain {
    /// The body is empty or cuts into fewer than `k` records.
    TooSmall,
    /// The body is carried inline in its version (B4).
    Inline,
    /// `ceil(len / k)` exceeds the record size (the GET slot) or SEAM-04's record payload bound: more than one stripe,
    /// which is the next slice.
    MultiStripe,
    /// The session is not a fresh whole-object body written as records on the shared lane (held, striped, a stream
    /// lane, already fed).
    Session,
    /// The PUT is a multipart part, or the bench path's early answer would publish without the stripe.
    NotWholeObject,
    /// No gather budget for the stripe's buffers.
    NoBudget,
}

/// The engine limits of a PUT of `len` bytes written as one stripe of `k` data records: record size
/// `rs = ceil(len / k)`, so the body cuts into exactly `k` records; or why it is written plain under `limits`.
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
    let rs = len.div_ceil(k64);
    if rs > limits.record_size || rs > nv_stx_format::record::MAX_RECORD_PAYLOAD {
        return Err(EcPlain::MultiStripe);
    }
    // the records `rs` cuts the body into: k exactly, or the body is too small for k fragments (e.g. 5 bytes in 4)
    if len.div_ceil(rs) != k64 || u32::from(k) > limits.max_inline_records {
        return Err(EcPlain::TooSmall);
    }
    Ok(EngineLimits {
        record_size: rs,
        // EC data and parity fragments keep the pool's write path (SEAM-04 owner's condition 3)
        direct_min_object_bytes: 0,
        ..*limits
    })
}

/// What a finished EC PUT publishes beside its data records ([`super::put::PutReady::ec`]): the stripe's ID, its shape,
/// the SEAM-04 §3.12 descriptor bytes and the parity records' receipts. Built only by the session that wrote them.
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "ec-provisional"), allow(dead_code))]
pub struct EcRows {
    pub(crate) stripe_id: EcGroupId,
    pub(crate) k: u8,
    pub(crate) m: u8,
    pub(crate) descriptor: Vec<u8>,
    pub(crate) parity: Vec<DurabilityReceipt>,
}

impl EcRows {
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
        assert_eq!(ec_limits((16 << 20) + 1, 4, &l), Err(EcPlain::MultiStripe));
        assert!(ec_limits(16 << 20, 4, &l).is_ok());
        // 5 bytes in 4 records of 2: only 3 records, not a stripe of 4
        let tiny = EngineLimits { inline_max: 0, ..l };
        assert_eq!(ec_limits(5, 4, &tiny), Err(EcPlain::TooSmall));
        assert_eq!(ec_limits(8, 4, &tiny).unwrap().record_size, 2);
    }
}
