//! The record-encryption seam (WP-M0-20 task 4c slice 2b; SEAM-05 W3 "encrypt" and R6 "decode", SEAM-15 §3.8): the
//! traits through which a PUT seals and a GET opens the records of an encrypted bucket, with no crypto provider in this
//! crate. The provider (CP-011 crypto-at-rest) and the key client stay in nv-stx-storage behind its optional
//! `provider-cp-011` feature, which implements both traits and injects them, as the parity coder is injected
//! ([`super::ec::ParityCoder`]). A build without it injects nothing, so an encrypted bucket is refused explicitly
//! ([`super::put::PutSession::begin`] refuses every selected transform; a GET without an opener refuses the record's
//! representation), never written or read as raw (SEAM-05 INV-IO-09, INV-IO-11).
//!
//! The AAD is SEAM-04 §3.11, computed by `nv_stx_format::record::record_aad_into` from the header: the session hands
//! the sealer the header of the record it is about to write (every AAD field set, physical fields zero), and the GET
//! hands the opener the header the store decoded, so both sides bind the same identity, lengths, codes and IN_AAD TLVs.

use nv_stx_errors::{NvStxError, err};
use nv_stx_format::record::{
    COMPRESSION_NONE, ENCRYPTION_NONE, RecordHeaderV1, TLV_AEAD_PARAMS, TLV_KEY_CONTEXT,
    TLV_WRAPPED_DEK,
};
use nv_stx_types::context::RequestContext;

/// Seals record payloads for one PUT (SEAM-15 §3.8 PUT sequence: a fresh single-use DEK per record, a caller nonce,
/// the record AAD). Owned by one session; it may hold a pool batch of DEKs between records.
pub trait RecordSealer: Send {
    /// Seals `buf` in place. `header` is the record about to be written: its kind, representation, tenant, namespace,
    /// security domain, record ID, lengths and its TLVs so far (PROFILE_CONTEXT) are set; the physical fields are zero.
    /// On success the sealer has set `encryption_code`/`encryption_version` to the suite it applied and appended
    /// KEY_CONTEXT 0x0002, AEAD_PARAMS 0x0003 and WRAPPED_DEK 0x0007, and `buf` holds the ciphertext (the same length).
    ///
    /// # Errors
    /// Any failure (no key, a refused batch, an engine error): the session fails and `buf` is never written.
    fn seal(&mut self, header: &mut RecordHeaderV1, buf: &mut [u8]) -> Result<(), NvStxError>;

    /// (S4.3 PR-B) The SEAM-15 `KeyRef v1` (96 bytes) of the key the record sealed last was wrapped under: its
    /// RecordDirectory entry's `key_ref` (SEAM-03 §3.6.3 L809), the creation envelope's key that a retirement census
    /// counts. `None` (the default) leaves `key_ref` empty.
    fn last_key_ref(&self) -> Option<[u8; KEY_REF_LEN]> {
        None
    }

    /// (S4.3 C2, SEAM-03 ruling R-S43C1-c) The `CLOCK_BOOTTIME` local deadline, in nanoseconds, of the pool lease the
    /// DEK of the record sealed last came from (SEAM-15 §3.11.1). In process only, never written: the session keeps the
    /// oldest over its records ([`super::put::PutReady::oldest_lease_deadline_ns`]) for the publication guard
    /// ([`super::publication::LeaseGuard`]). `None` (the default: a sealer without leases) leaves the record unguarded.
    fn last_lease_deadline_boottime_ns(&self) -> Option<u64> {
        None
    }
}

/// The length of a SEAM-15 `KeyRef v1` (SEAM-03's RecordDirectory `key_ref`).
pub const KEY_REF_LEN: usize = 96;

/// (S4.3 PR-B; SEAM-15 §3.7, SEAM-04 OD-PF-18 (b)) A record's newest superseding envelope, read from its SEAM-03
/// SupersedingEnvelope `0x26` rows in the GET's own snapshot: a same-profile rewrap's new WRAPPED_DEK for the record's
/// unchanged KEY_CONTEXT. The opener uses it in place of the record's own WRAPPED_DEK only when `key_context` equals the
/// record's KEY_CONTEXT byte for byte; any other value is an integrity failure, never a silent fallback to either.
///
/// The rows are keyed by the record's own ID, so a stripe member's escrow copy of its creation envelope resolves
/// through the member's rows exactly as the record does (nv-stx7's SEAM-15 escrow condition).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superseding {
    /// The row's KEY_CONTEXT (40 bytes as stored; checked against the record's).
    pub key_context: Vec<u8>,
    /// The row's WRAPPED_DEK value.
    pub wrapped_dek_value: Vec<u8>,
}

/// Why a record did not open.
#[derive(Debug)]
pub enum OpenError {
    /// The record's envelope or tag did not authenticate: a tampered payload, AAD field, KEY_CONTEXT or WRAPPED_DEK, or
    /// a KMS refusal of the record's envelope. An integrity failure: no byte of the record is released.
    Authentication,
    /// No key could be had (no provider, the KMS unreachable or refusing the session): the read fails closed with this
    /// error, never as plaintext.
    Key(NvStxError),
}

/// Opens records of encrypted buckets for every GET (SEAM-15 §3.8 GET sequence: unwrap the record's DEK, open, verify the
/// tag before any byte leaves). Shared by the read path's workers.
pub trait RecordOpener: Send + Sync {
    /// Opens `buf` (the record's whole stored payload) in place under `ctx`'s scope. On success `buf` holds the
    /// plaintext; on any failure the opener has zeroed `buf`.
    ///
    /// (S4.3 PR-B) `superseding` is the record's newest SupersedingEnvelope `0x26` row from the GET's snapshot, if any
    /// ([`Superseding`]).
    ///
    /// # Errors
    /// [`OpenError`].
    fn open(
        &self,
        ctx: &RequestContext,
        header: &RecordHeaderV1,
        superseding: Option<&Superseding>,
        buf: &mut [u8],
    ) -> Result<(), OpenError>;
}

/// The sealer's word, checked before anything is written: the header names an applied encryption suite of the SEAM-02
/// encryption family, every other representation field and length is what the session set, and the three key TLVs are
/// each present once (SEAM-04 §3.10 flag/content agreement). A sealer that answered `Ok` without sealing is refused
/// here, so its buffer is never written as if it were sealed.
pub(crate) fn check_sealed(
    before: &RecordHeaderV1,
    after: &RecordHeaderV1,
) -> Result<(), NvStxError> {
    let [family, _] = after.encryption_code.to_be_bytes();
    let once = |typ| after.tlvs.iter().filter(|t| t.typ == typ).count() == 1;
    let same = after.kind == before.kind
        && after.tenant == before.tenant
        && after.namespace == before.namespace
        && after.security_domain == before.security_domain
        && after.record_id == before.record_id
        && after.logical_length == before.logical_length
        && after.stored_length == before.stored_length
        && after.compression_code == COMPRESSION_NONE
        && after.chunking_code == before.chunking_code
        && after.tlvs.starts_with(&before.tlvs);
    // SEAM-05 INV-IO-09: a selected encryption is never written raw, whatever its sealer answered
    if !same
        || after.encryption_code == ENCRYPTION_NONE
        || family != 0x02
        || !once(TLV_KEY_CONTEXT)
        || !once(TLV_AEAD_PARAMS)
        || !once(TLV_WRAPPED_DEK)
    {
        tracing::error!(
            err.code = "ERR_INTERNAL",
            "io.put: the record sealer's header is not a sealed record's; nothing is written"
        );
        return Err(NvStxError::builder(err::ERR_INTERNAL).build());
    }
    Ok(())
}
