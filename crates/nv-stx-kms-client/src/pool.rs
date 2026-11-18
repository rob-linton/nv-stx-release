//! Pool-mode DEKs (SEAM-15 §3.6 mode 2 `prewrapped-pool`, §3.13 `IssueDekBatch` / `UnwrapDeks`; WP-M0-20 task 4c
//! slice 2a): what the session hands storage once the DEKs sit in the client's locked arena.
//!
//! A [`DekBatch`] is one pool lease and its single-use DEKs, each with the SEAM-04 envelope values the record must
//! carry (KEY_CONTEXT and WRAPPED_DEK). [`DekBatch::next_write_key`] hands out one [`WriteKey`] at a time while the
//! lease's `local_deadline` has not passed; once it has, every DEK left is wiped and none is handed out (SEAM-15 §3.8
//! "an unused pooled DEK is zeroized at lease end and never returned to the pool"). An [`UnwrapRequest`] is one record's
//! envelope for `UnwrapDeks`; its answer is a [`Dek`] or the item's `KeyStatus`.

use std::collections::VecDeque;

use nv_stx_kms_proto::envelope::KEY_CONTEXT_LEN;
use nv_stx_kms_proto::registry::KeyStatus;
use nv_stx_locks::MonotonicClock;
use nv_stx_types::id::{BucketEncryptionProfileId, RecordId};

use crate::KeyError;
use crate::lease::Lease;
use crate::secret::{Dek, SecretSlot, SingleUseDek};

// The domain a pool caller names (storage's CP-011 sealer, slice 2b), so it needs no edge to nv-stx-kms-proto.
pub use nv_stx_kms_proto::keyref::KeyDomain;
// (S4.3 PR-B) The version a rewrap names (storage's `rewrap_object`), for the same reason.
pub use nv_stx_kms_proto::keyref::KeyVersion;
// (S4.3 PR-C C1) The exact key a retirement census counts and the census it reports (storage's `retire_census`, the
// `RetireKeyBody.census` it signs), for the same reason.
pub use nv_stx_kms_proto::admin::RewrapCensus;
pub use nv_stx_kms_proto::keyref::KeyRef;

/// (S4.3 PR-B) The SEAM-15 `KeyRef v1` (96 bytes) of the key `wrapped_dek_value` is wrapped under, in `domain`: the
/// authority from the record's KEY_CONTEXT (`key_provider`), the key ID and version from the WRAPPED_DEK value itself
/// (SEAM-15 §3.7.1, §3.7.4). A rewrap's SupersedingEnvelope row names this key, so it is the key of the envelope the
/// KMS returned, never one the caller assumed. `None` when either value does not decode.
#[must_use]
pub fn envelope_key_ref(
    domain: KeyDomain,
    key_context: &[u8],
    wrapped_dek_value: &[u8],
) -> Option<(KeyVersion, [u8; nv_stx_kms_proto::keyref::KEYREF_LEN])> {
    use nv_stx_kms_proto::envelope::{KeyContext, WrappedDek};
    let kc = KeyContext::from_bytes(key_context).ok()?;
    let w = WrappedDek::from_bytes(wrapped_dek_value).ok()?;
    let r = nv_stx_kms_proto::keyref::KeyRef::new(kc.key_provider, domain, w.key_id, w.key_version);
    Some((w.key_version, r.to_bytes()))
}

/// The SEAM-04 TLV values of one record's envelope (SEAM-15 §3.9 `EnvelopeValues`): KEY_CONTEXT 0x0002 (40 bytes, in
/// the record AAD) and WRAPPED_DEK 0x0007. Not secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeValues {
    /// The KEY_CONTEXT value.
    pub key_context: [u8; KEY_CONTEXT_LEN],
    /// The WRAPPED_DEK value (`aes256-kwp-ctx-v1` under the pool lease's key, `RELEASE_MODE` `prewrapped-pool`).
    pub wrapped_dek: Vec<u8>,
}

/// A write key (SEAM-15 §3.9 `WriteKey`): a fresh single-use DEK and the envelope values the sealed record carries.
#[derive(Debug)]
pub struct WriteKey {
    /// The DEK; it seals one record payload and is consumed doing so.
    pub dek: SingleUseDek,
    /// KEY_CONTEXT and WRAPPED_DEK for the record.
    pub envelope: EnvelopeValues,
}

/// One pool lease and its DEKs, in the order the KMS issued them.
pub struct DekBatch {
    lease: Lease,
    key_context: [u8; KEY_CONTEXT_LEN],
    items: VecDeque<(SecretSlot, Vec<u8>)>,
}

impl core::fmt::Debug for DekBatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-15 INV-KEY-27: the lease and a count, never a key byte
        f.debug_struct("DekBatch")
            .field("lease", &self.lease)
            .field("remaining", &self.items.len())
            .finish_non_exhaustive()
    }
}

impl DekBatch {
    pub(crate) fn new(
        lease: Lease,
        key_context: [u8; KEY_CONTEXT_LEN],
        items: Vec<(SecretSlot, Vec<u8>)>,
    ) -> DekBatch {
        DekBatch {
            lease,
            key_context,
            items: items.into(),
        }
    }

    /// The pool lease (its key version, deadline and stamp).
    #[must_use]
    pub const fn lease(&self) -> &Lease {
        &self.lease
    }

    /// DEKs not yet handed out.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.items.len()
    }

    /// The next DEK and its envelope, `None` when the batch is used up.
    ///
    /// # Errors
    /// [`KeyError::LeaseExpired`] once the lease's `local_deadline` has passed on `clock`; every DEK left is wiped
    /// then, so the batch hands out nothing more (SEAM-15 INV-KEY-07, §3.8 pool rule).
    pub fn next_write_key(
        &mut self,
        clock: &dyn MonotonicClock,
    ) -> Result<Option<WriteKey>, KeyError> {
        if let Err(e) = self.lease.check_live_on(clock) {
            // an unused pooled DEK is zeroized at lease end, each slot wiping on drop (SEAM-15 §3.8)
            self.items.clear();
            return Err(e);
        }
        Ok(self.items.pop_front().map(|(slot, wrapped_dek)| WriteKey {
            dek: SingleUseDek::from_slot(slot),
            envelope: EnvelopeValues {
                key_context: self.key_context,
                wrapped_dek,
            },
        }))
    }
}

/// One record's envelope for `UnwrapDeks` (SEAM-15 §3.13): the KMS checks each field against its own records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrapRequest {
    /// The bucket encryption profile the record names.
    pub bep: BucketEncryptionProfileId,
    /// The record's KEY_CONTEXT value.
    pub key_context: [u8; KEY_CONTEXT_LEN],
    /// The record's WRAPPED_DEK value (the newest superseding envelope's, or the record's own).
    pub wrapped_dek_value: Vec<u8>,
    /// The record.
    pub record_id: RecordId,
}

/// One `UnwrapDeks` outcome: the DEK in the locked arena, or the item's refusal.
pub type Unwrapped = Result<Dek, KeyStatus>;

/// One record's envelope for `RewrapEnvelopes` (SEAM-15 §3.13, S4.3): the KMS checks each field against its own
/// records and moves the DEK to the requested version without releasing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrapRequest {
    /// The record's KEY_CONTEXT value (unchanged by the rewrap).
    pub key_context: [u8; KEY_CONTEXT_LEN],
    /// The WRAPPED_DEK value to rewrap (the newest superseding envelope's, or the record's own).
    pub wrapped_dek_value: Vec<u8>,
}

/// One `RewrapEnvelopes` outcome: the new WRAPPED_DEK value (not secret), or the item's refusal.
pub type Rewrapped = Result<Vec<u8>, KeyStatus>;
