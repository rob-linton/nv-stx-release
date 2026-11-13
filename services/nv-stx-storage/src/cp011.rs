//! WP-M0-20 task 4c slice 2b: CP-011 crypto at rest on storage's data path (cargo feature `provider-cp-011`, in
//! neither `default` nor `generic`; the zero-plugin core never links CP-011).
//!
//! A PUT to an encrypted bucket seals every record before it is written, and a GET opens every record of one before any
//! byte leaves, through object-io's injection points ([`RecordSealer`], [`RecordOpener`]); object-io names no crypto
//! provider and no key client. The sequences are SEAM-15 §3.8's:
//!
//! - PUT: `IssueDekBatch` for the bucket's encryption profile (BEP) and suite on the namespace's session, then per
//!   record `next_write_key` (a fresh single-use DEK and its envelope), a nonce from the OS random source, the SEAM-04
//!   §3.11 AAD of the record's header with its KEY_CONTEXT appended, and CP-011's in-place AES-256-GCM seal under the
//!   DEK, which `expose_once` lends to the engine's key import and then wipes. The record carries KEY_CONTEXT 0x0002,
//!   AEAD_PARAMS 0x0003 and WRAPPED_DEK 0x0007, in that order after its PROFILE_CONTEXT, and the suite's code (SEAM-04
//!   §3.10; the store sets the ENCRYPTED bit from the code).
//! - GET: `UnwrapDeks` for the record's envelope (the bucket's BEP, the record's KEY_CONTEXT, WRAPPED_DEK and ID), then
//!   CP-011's in-place open over the AAD of the header the store decoded; the tag is verified before success, and any
//!   failure leaves zeros (SEAM-15 INV-KEY-28).
//!
//! Fail closed, never raw (SEAM-15 INV-KEY-03, SEAM-05 INV-IO-09): no key provider is `ERR_FEATURE_NOT_INSTALLED`, a KMS
//! that is unreachable or refuses the session is `ERR_DEPENDENCY_UNAVAILABLE` (SEAM-20 registers no `KEY_*` code yet),
//! and a record whose envelope the KMS refuses or whose tag does not verify is an integrity failure with no byte.
//! Key bytes are never logged: the refusals log their kind and code only (SEAM-15 INV-KEY-27).
//!
//! Not claimed here: SEAM-15 OD-KEY-23 (the AES key schedule aws-lc-rs builds lives in its own heap, outside the locked
//! arena); the KMS calls block the PUT's ingest thread and the GET's verify worker (one `IssueDekBatch` per up to 256
//! records, one `UnwrapDeks` per record). Multipart and COPY of an encrypted bucket never reach this module: the lb
//! refuses CreateMultipartUpload on an encrypted bucket (`nv-stx-lb` `pipeline/mod.rs`) and every CopyObject and
//! UploadPartCopy with an encrypted source or destination (`pipeline/copy.rs` `refuse_encrypted`, interim until a
//! re-seal copy exists), each `ERR_UNSUPPORTED`; storage refuses an UploadPart into one ([`sealer_for`]).

use aws_lc_rs::aead::{AES_256_GCM, LessSafeKey, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_011_crypto_at_rest::{AeadParams, NONCE_LEN, SoftwareEngine};
use nv_stx_errors::{ErrorCode, NvStxError, err};
use nv_stx_format::record::{
    RecordHeaderV1, ReprField, ReprRegistry, TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_IN_AAD,
    TLV_KEY_CONTEXT, TLV_WRAPPED_DEK, Tlv, record_aad_into,
};
use nv_stx_kms_client::pool::{DekBatch, KeyDomain, UnwrapRequest};
use nv_stx_kms_client::provider::KeyPurpose;
use nv_stx_kms_client::secret::KeyImportSink;
use nv_stx_kms_client::session::ClientError;
use nv_stx_kms_client::{KeyError, KeyProviderHandle};
use nv_stx_locks::MonotonicClock;
use nv_stx_object_io::pipeline::seal::{OpenError, RecordOpener, RecordSealer};
use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary, RequestContext};
use nv_stx_types::id::RecordId;
use nv_stx_types::repr::{self, ReprTag};

/// The one suite this build seals and opens: AES-256-GCM, version 1 (SEAM-02 representation registry).
pub(crate) const SUITE: ReprTag = ReprTag {
    code: repr::ENCRYPTION_AES_256_GCM,
    version: 1,
};

/// The most DEKs one `IssueDekBatch` asks for (SEAM-15 §3.13 `count ≤ 256`).
const MAX_BATCH: u64 = 256;

/// No trace context yet: the KMS checks only its length (SEAM-18 §3.13 propagation onto `nvkms/1` is not wired).
const NO_TRACE: [u8; 32] = [0; 32];

fn refuse(code: ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// The PUT and GET refusal of a key-path error: no provider is a missing feature; anything else (unreachable, refused
/// session, no arena, an expired lease) is the key authority unavailable. Never a raw fallback.
fn key_refusal(e: &ClientError) -> NvStxError {
    match e {
        ClientError::Key(KeyError::NotConfigured) => refuse(err::ERR_FEATURE_NOT_INSTALLED),
        _ => refuse(err::ERR_DEPENDENCY_UNAVAILABLE),
    }
}

/// `CLOCK_BOOTTIME`, the clock a pool lease's `local_deadline` is kept on (SEAM-06 `MonotonicClock`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BoottimeClock;

impl MonotonicClock for BoottimeClock {
    fn boottime_ns(&self) -> u64 {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        let s = u64::try_from(t.tv_sec).unwrap_or(0);
        let ns = u64::try_from(t.tv_nsec).unwrap_or(0);
        s.saturating_mul(1_000_000_000).saturating_add(ns)
    }
}

/// The representation registry of a `provider-cp-011` build's pool stores: CP-014's raw baseline and AES-256-GCM v1,
/// so the store writes and reads sealed records; any other suite stays `PF_FORMAT_UNSUPPORTED` (SEAM-04 INV-PF-04).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Cp011Repr;

impl ReprRegistry for Cp011Repr {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        nv_stx_cp_014_xfs_store::store::BaselineRepr.accepts(field, code, version)
            || (field == ReprField::Encryption && code == SUITE.code && version == SUITE.version)
    }
}

/// The key domain and BEP of `ctx`'s bucket, for an encrypted bucket of this build's suite.
fn bucket_keys(ctx: &RequestContext) -> Result<(KeyDomain, BucketEncryptionSummary), NvStxError> {
    let bucket = ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    let enc = bucket.encryption;
    match enc.mode {
        EncryptionSummary::Encrypted { suite } if suite.tag() == SUITE => {}
        // another payload suite (or none): this build seals nothing else
        _ => return Err(refuse(err::ERR_UNSUPPORTED)),
    }
    let domain = KeyDomain::new(
        *ctx.scope(),
        Some(enc.security_domain),
        KeyPurpose::ObjectRecord,
    )
    .map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok((domain, enc))
}

/// Builds the engine's key from the DEK bytes it is lent (SEAM-15 §3.9 `KeyImportSink`); keeps no copy of them.
#[derive(Default)]
struct UnboundSink(Option<UnboundKey>);

impl KeyImportSink for UnboundSink {
    fn import(&mut self, key: &[u8]) {
        self.0 = UnboundKey::new(&AES_256_GCM, key).ok();
    }
}

/// Seals one PUT's records (module doc, PUT). One per session; its batch serves the session's records in order.
pub(crate) struct Cp011Sealer {
    keys: KeyProviderHandle,
    domain: KeyDomain,
    enc: BucketEncryptionSummary,
    /// Records the PUT still has to seal (each batch asks for at most this many DEKs).
    left: u64,
    batch: Option<DekBatch>,
    rng: SystemRandom,
    aad: Vec<u8>,
}

impl core::fmt::Debug for Cp011Sealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-15 INV-KEY-27: the batch's lease and count only (DekBatch's own Debug), never a key byte
        f.debug_struct("Cp011Sealer")
            .field("left", &self.left)
            .field("batch", &self.batch)
            .finish_non_exhaustive()
    }
}

impl Cp011Sealer {
    /// The sealer of a PUT of `records` records into `ctx`'s bucket, over `keys`. Makes no KMS call yet.
    ///
    /// # Errors
    /// `ERR_UNSUPPORTED` for a bucket that is not encrypted with this build's suite; `ERR_CONCEALED_NOT_FOUND` with no
    /// bucket.
    pub(crate) fn new(
        keys: KeyProviderHandle,
        ctx: &RequestContext,
        records: u64,
    ) -> Result<Self, NvStxError> {
        let (domain, enc) = bucket_keys(ctx)?;
        Ok(Self {
            keys,
            domain,
            enc,
            left: records,
            batch: None,
            rng: SystemRandom::new(),
            aad: Vec::with_capacity(256),
        })
    }

    /// The next record's DEK and envelope, from the current batch or a new one.
    fn next_key(&mut self) -> Result<nv_stx_kms_client::pool::WriteKey, NvStxError> {
        let clock = BoottimeClock;
        if let Some(b) = self.batch.as_mut() {
            match b.next_write_key(&clock) {
                Ok(Some(k)) => return Ok(k),
                Ok(None) => {}
                // SEAM-15 INV-KEY-07: an expired pool lease hands out nothing; a fresh batch is a new lease
                Err(KeyError::LeaseExpired) => {}
                Err(e) => {
                    tracing::warn!(error = ?e, "storage: CP-011: no write DEK; the PUT fails closed");
                    return Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE));
                }
            }
        }
        let count = u16::try_from(self.left.clamp(1, MAX_BATCH)).unwrap_or(1);
        let batch = self
            .keys
            .issue_dek_batch(self.domain, self.enc.id, SUITE.code, count, NO_TRACE, &clock)
            .map_err(|e| {
                tracing::warn!(error = ?e, "storage: CP-011: IssueDekBatch failed; the PUT fails closed");
                key_refusal(&e)
            })?;
        let b = self.batch.insert(batch);
        match b.next_write_key(&clock) {
            Ok(Some(k)) => Ok(k),
            other => {
                tracing::warn!(outcome = ?other.map(|k| k.is_some()), "storage: CP-011: a new batch handed out no DEK");
                Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE))
            }
        }
    }
}

impl RecordSealer for Cp011Sealer {
    fn seal(&mut self, header: &mut RecordHeaderV1, buf: &mut [u8]) -> Result<(), NvStxError> {
        let key = self.next_key()?;
        self.left = self.left.saturating_sub(1);
        let nv_stx_kms_client::pool::WriteKey { dek, envelope } = key;
        let mut nonce = [0u8; NONCE_LEN];
        self.rng
            .fill(&mut nonce)
            .map_err(|_| refuse(err::ERR_DEPENDENCY_UNAVAILABLE))?;
        header.encryption_code = SUITE.code;
        header.encryption_version = SUITE.version;
        // KEY_CONTEXT is critical and in the AAD; the AAD is taken with it, before the unbound TLVs (SEAM-04 §3.9)
        header.tlvs.push(Tlv {
            typ: TLV_KEY_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: envelope.key_context.to_vec(),
        });
        record_aad_into(header, &mut self.aad).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let mut sink = UnboundSink::default();
        // SEAM-15 INV-KEY-13: the DEK is consumed by this one record
        dek.expose_once(&mut sink).map_err(|e| {
            tracing::warn!(error = ?e, "storage: CP-011: the write DEK could not be read; the PUT fails closed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE)
        })?;
        let unbound = sink.0.ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let params = SoftwareEngine
            .seal_in_place(unbound, nonce, &self.aad, buf)
            .map_err(|e| {
                tracing::error!(error = ?e, "storage: CP-011: the seal failed; nothing is written");
                refuse(err::ERR_INTERNAL)
            })?;
        header.tlvs.push(Tlv {
            typ: TLV_AEAD_PARAMS,
            flags: TLV_CRITICAL,
            value: params.encode().to_vec(),
        });
        header.tlvs.push(Tlv {
            typ: TLV_WRAPPED_DEK,
            flags: TLV_CRITICAL,
            value: envelope.wrapped_dek,
        });
        Ok(())
    }
}

/// Opens records for every GET of the process (module doc, GET); shared by the read path's workers.
pub(crate) struct Cp011Opener {
    keys: KeyProviderHandle,
}

impl Cp011Opener {
    pub(crate) fn new(keys: KeyProviderHandle) -> Self {
        Self { keys }
    }
}

/// The value of `h`'s only TLV `typ`.
fn tlv(h: &RecordHeaderV1, typ: u16) -> Option<&[u8]> {
    let mut it = h.tlvs.iter().filter(|t| t.typ == typ);
    match (it.next(), it.next()) {
        (Some(t), None) => Some(&t.value),
        _ => None,
    }
}

impl Cp011Opener {
    fn open_inner(
        &self,
        ctx: &RequestContext,
        header: &RecordHeaderV1,
        buf: &mut [u8],
    ) -> Result<(), OpenError> {
        let (domain, enc) = bucket_keys(ctx).map_err(OpenError::Key)?;
        // SEAM-04 INV-PF-25: the record names this build's suite and carries its envelope, or it is not authentic here
        if header.encryption_code != SUITE.code
            || header.encryption_version != SUITE.version
            || header.security_domain != *enc.security_domain.as_bytes()
        {
            return Err(OpenError::Authentication);
        }
        let (Some(kc), Some(wrapped), Some(params)) = (
            tlv(header, TLV_KEY_CONTEXT),
            tlv(header, TLV_WRAPPED_DEK),
            tlv(header, TLV_AEAD_PARAMS),
        ) else {
            return Err(OpenError::Authentication);
        };
        let key_context = kc.try_into().map_err(|_| OpenError::Authentication)?;
        let params = AeadParams::decode(params).map_err(|_| OpenError::Authentication)?;
        let record_id =
            RecordId::from_bytes(header.record_id).map_err(|_| OpenError::Authentication)?;
        let item = UnwrapRequest {
            bep: enc.id,
            key_context,
            wrapped_dek_value: wrapped.to_vec(),
            record_id,
        };
        let mut answers = self
            .keys
            .unwrap_deks(domain, core::slice::from_ref(&item), NO_TRACE)
            .map_err(|e| {
                tracing::warn!(error = ?e, "storage: CP-011: UnwrapDeks failed; the GET fails closed");
                OpenError::Key(key_refusal(&e))
            })?;
        let dek = match (answers.pop(), answers.pop()) {
            (Some(Ok(dek)), None) => dek,
            // SEAM-15 INV-KEY-14: the KMS refused this record's envelope: it does not authenticate here
            (Some(Err(status)), None) => {
                tracing::warn!(status = ?status, "storage: CP-011: the KMS refused a record's envelope");
                return Err(OpenError::Authentication);
            }
            _ => return Err(OpenError::Key(refuse(err::ERR_DEPENDENCY_UNAVAILABLE))),
        };
        let mut sink = UnboundSink::default();
        dek.expose_to(&mut sink)
            .map_err(|_| OpenError::Key(refuse(err::ERR_DEPENDENCY_UNAVAILABLE)))?;
        drop(dek);
        let key = LessSafeKey::new(
            sink.0
                .ok_or_else(|| OpenError::Key(refuse(err::ERR_INTERNAL)))?,
        );
        let mut aad = Vec::with_capacity(256);
        record_aad_into(header, &mut aad).map_err(|_| OpenError::Authentication)?;
        // SEAM-15 INV-KEY-28: plaintext only after the tag verified; the engine zeroes `buf` on failure
        SoftwareEngine
            .open_in_place(&key, &params, &aad, buf)
            .map_err(|_| OpenError::Authentication)
    }
}

impl RecordOpener for Cp011Opener {
    fn open(
        &self,
        ctx: &RequestContext,
        header: &RecordHeaderV1,
        buf: &mut [u8],
    ) -> Result<(), OpenError> {
        let out = self.open_inner(ctx, header, buf);
        if out.is_err() {
            // the trait's word: on any failure the buffer holds zeros, never ciphertext handed on as bytes
            buf.fill(0);
        }
        out
    }
}

/// A PUT's admission on the key path (`route_put`): what the bucket selects, against `keys`. `Ok(None)` is the raw
/// path (no key call, no sealer); `Ok(Some(_))` seals every record of the PUT.
///
/// # Errors
/// For an encrypted bucket: `ERR_FEATURE_NOT_INSTALLED` with no key provider; `ERR_DEPENDENCY_UNAVAILABLE` when the
/// configured KMS failed its last connect or `HELLO`; `ERR_UNSUPPORTED` for an UploadPart (multipart into an encrypted
/// bucket is not served) or another suite. Each before any byte is written.
pub(crate) fn sealer_for(
    keys: &KeyProviderHandle,
    ctx: &RequestContext,
    part: bool,
    declared_len: u64,
    record_size: u64,
) -> Result<Option<Cp011Sealer>, NvStxError> {
    let selected = ctx
        .bucket()
        .is_some_and(|b| !matches!(b.encryption.mode, EncryptionSummary::None));
    match keys.admit_sealing(selected) {
        Ok(()) if !selected => return Ok(None),
        Ok(()) => {}
        Err(KeyError::NotConfigured) => return Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
        Err(_) => return Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE)),
    }
    // WP-M0-20 4c slice 2b scope: multipart into an encrypted bucket is refused, never written raw
    if part {
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    let records = declared_len.div_ceil(record_size.max(1)).max(1);
    Cp011Sealer::new(keys.clone(), ctx, records).map(Some)
}

#[cfg(test)]
pub(crate) mod tests;
