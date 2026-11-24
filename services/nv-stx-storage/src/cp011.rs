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
//! that is unreachable, busy or refuses the session is `ERR_DEPENDENCY_UNAVAILABLE` (SEAM-20 registers no `KEY_*` code
//! yet), a whole request the KMS refuses by policy (`DENIED_ROLE`, `DENIED_POLICY`, `NAMESPACE_MISMATCH`: for example an
//! unwrap under another namespace's key domain) is the concealed, non-retryable `ERR_CONCEALED_DENIED` (S4.10e,
//! [`key_refusal`]), and a record whose envelope the KMS refuses or whose tag does not verify is an integrity failure
//! with no byte.
//! Key bytes are never logged: the refusals log their kind and code only (SEAM-15 INV-KEY-27).
//!
//! Not claimed here: SEAM-15 OD-KEY-23 (the AES key schedule aws-lc-rs builds lives in its own heap, outside the locked
//! arena); the KMS calls block the PUT's ingest thread and the GET's verify worker (one `IssueDekBatch` per up to 256
//! records, one `UnwrapDeks` per record). Multipart of an encrypted bucket never reaches this module: the lb refuses
//! CreateMultipartUpload on an encrypted bucket (`nv-stx-lb` `pipeline/mod.rs`) and every UploadPartCopy with an
//! encrypted source or destination (`pipeline/copy.rs` `refuse_encrypted`), each `ERR_UNSUPPORTED`; storage refuses an
//! UploadPart into one ([`sealer_for`]). (S4.10d) A CopyObject into an encrypted bucket is a plain PUT here: its write
//! arrives as any PutObject's and is sealed by [`sealer_for`] under the destination bucket's BEP; the lb still refuses
//! an encrypted source into an unencrypted destination.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use aws_lc_rs::aead::{AES_256_GCM, LessSafeKey, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_011_crypto_at_rest::{AeadParams, NONCE_LEN, SoftwareEngine};
use nv_stx_encoded_store::store::EncodedStore;
use nv_stx_errors::{ErrorCode, NvStxError, err};
use nv_stx_format::record::{
    RecordHeaderV1, ReprField, ReprRegistry, TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_IN_AAD,
    TLV_KEY_CONTEXT, TLV_WRAPPED_DEK, Tlv, record_aad_into,
};
use nv_stx_kms_client::pool::{
    DekBatch, KeyDomain, KeyVersion, RewrapRequest, UnwrapRequest, envelope_key_ref,
};
use nv_stx_kms_client::provider::{KeyPurpose, KeyStatus};
use nv_stx_kms_client::secret::{KeyImportSink, SingleUseDek, SubKey, SubKeyLabel};
use nv_stx_kms_client::session::ClientError;
use nv_stx_kms_client::{KeyError, KeyProviderHandle};
use nv_stx_locks::MonotonicClock;
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope, ScopePurpose};
use nv_stx_metadata::records::record_directory::SupersedingEnvelope;
use nv_stx_object_io::pipeline::engine::GetRequest;
use nv_stx_object_io::pipeline::get::{GetEngine, GetError, ReadScopes, SnapshotSource};
use nv_stx_object_io::pipeline::rewrap::{REWRAP_BATCH, RewrapRow, write_superseding};
use nv_stx_object_io::pipeline::seal::{
    KeyUse, OpenError, RecordOpener, RecordSealer, Superseding,
};
use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary, RequestContext};
use nv_stx_types::id::{CommitId, RecordId};
use nv_stx_types::repr::{self, ReprTag};
use nv_stx_types::scope::NamespaceScope;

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

/// The refusal of a whole-request key-path error (`IssueDekBatch`, `UnwrapDeks`, `RewrapEnvelopes`): no provider is a
/// missing feature (`ERR_FEATURE_NOT_INSTALLED`); a KMS policy deny of the request (`DENIED_ROLE`, `DENIED_POLICY`,
/// `NAMESPACE_MISMATCH`, SEAM-15 §6 rows 2-4, each `permission_denied`) is `ERR_CONCEALED_DENIED` (403 AccessDenied,
/// retry `no`; S4.10e, nv-stx7's ruling of 22 November 2026); anything else (unreachable, refused session, busy,
/// rate-limited, no arena, an expired lease, and every status not classified here) is the key authority unavailable
/// (`ERR_DEPENDENCY_UNAVAILABLE`, backoff). Never a raw fallback. The raw `KeyStatus` is logged server-side by
/// [`note_refusal`], once per (namespace, status) with a count; it never reaches the response.
pub(crate) fn key_refusal(e: &ClientError) -> NvStxError {
    match e {
        ClientError::Key(KeyError::NotConfigured) => refuse(err::ERR_FEATURE_NOT_INSTALLED),
        // SEAM-15 INV-KEY-10: the KMS's own check refused the request's namespace, domain or purpose; a deny, never an
        // outage a client backs off and retries into.
        // SEAM-20 INV-ERR-06: concealed: the client learns neither the status nor that another namespace's key domain
        // exists (not AUZ_NAMESPACE_MISMATCH)
        ClientError::Refused {
            status: KeyStatus::DeniedRole | KeyStatus::DeniedPolicy | KeyStatus::NamespaceMismatch,
            ..
        } => refuse(err::ERR_CONCEALED_DENIED),
        _ => refuse(err::ERR_DEPENDENCY_UNAVAILABLE),
    }
}

/// The status name a [`key_refusal`] is counted under: the KMS's `KeyStatus` (SEAM-15 §6 name), else the client-side
/// failure's class. Never a key byte or an identifier.
fn refusal_status(e: &ClientError) -> &'static str {
    match e {
        ClientError::Refused { status, .. } => status.name(),
        ClientError::Key(KeyError::AuthorityUnavailable) => "AUTHORITY_UNAVAILABLE",
        ClientError::Key(KeyError::LeaseExpired) => "LEASE_EXPIRED",
        ClientError::Key(KeyError::NotConfigured) => "NOT_CONFIGURED",
        ClientError::Key(_) => "KEY_ERROR",
        ClientError::SessionClosed(_) => "SESSION_CLOSED",
        ClientError::Io(_) => "IO",
        ClientError::Handshake(_) => "HANDSHAKE",
        _ => "CLIENT_ERROR",
    }
}

/// The most (namespace, status) pairs [`RefusalLog`] counts; a full map starts over.
const REFUSAL_KEYS: usize = 256;
/// A counted refusal logs again at least this often, between its power-of-two counts.
const REFUSAL_REPEAT: Duration = Duration::from_secs(300);

/// A counted pair: the namespace and the refusal's status name.
type RefusalKey = (NamespaceScope, &'static str);

/// (S4.10e, nv-stx7's condition 1) The key-path refusals counted per (namespace, status), in process and bounded at
/// [`REFUSAL_KEYS`] pairs: a namespace the KMS never admits or always denies shows in the log with its count instead of
/// one line per request. The count travels in the log line only; there is no metric (SEAM-18's registry owns those).
#[derive(Debug, Default)]
pub(crate) struct RefusalLog {
    seen: std::sync::Mutex<HashMap<RefusalKey, (u64, Instant)>>,
}

impl RefusalLog {
    /// Counts one refusal of `status` in `scope` at `now`: `Some(count)` when it is logged (the first, every
    /// power-of-two count, or the first [`REFUSAL_REPEAT`] after the last logged one), else `None`.
    pub(crate) fn note(
        &self,
        scope: NamespaceScope,
        status: &'static str,
        now: Instant,
    ) -> Option<u64> {
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.len() >= REFUSAL_KEYS && !seen.contains_key(&(scope, status)) {
            // bounded: a full map starts over, and each pair's next refusal logs as a first
            seen.clear();
        }
        let (count, logged) = seen.entry((scope, status)).or_insert((0, now));
        *count = count.saturating_add(1);
        let due =
            count.is_power_of_two() || now.saturating_duration_since(*logged) >= REFUSAL_REPEAT;
        if due {
            *logged = now;
        }
        due.then_some(*count)
    }

    /// The pairs counted now.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

/// The process's [`RefusalLog`].
pub(crate) fn refusal_log() -> &'static RefusalLog {
    static LOG: std::sync::OnceLock<RefusalLog> = std::sync::OnceLock::new();
    LOG.get_or_init(RefusalLog::default)
}

/// Logs `call`'s key-path error `e` in `scope`, refused as `refusal`, at warn when [`RefusalLog`] says it is due, with
/// the namespace, the status, its count and the SEAM-18 `err` fields. Server-side only: neither the namespace nor the
/// status reaches the response, and no key byte is logged (SEAM-15 INV-KEY-27).
pub(crate) fn note_refusal(
    scope: &NamespaceScope,
    call: &'static str,
    e: &ClientError,
    refusal: &NvStxError,
) {
    let status = refusal_status(e);
    if let Some(count) = refusal_log().note(*scope, status, Instant::now()) {
        tracing::warn!(
            namespace = ?scope.namespace,
            status,
            count,
            call,
            error = ?e,
            err.code = %refusal.code(),
            err.kind = refusal.kind().public_code(),
            "storage: CP-011: a key-path call failed; the request fails closed"
        );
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

/// One record's DEK, exposed exactly once (SEAM-15 INV-KEY-13: `dek` is consumed by value): the payload's AES-256-GCM
/// key and, when `meta` names the record's KEY_CONTEXT and ID, the record's sealed-OBJECT_META key `K_meta` (S6.21 3f(i)
/// B; [`meta_seal`]), derived inside that same exposure into the DEK's own locked slot. Without `meta` it is the plain
/// `expose_once` the seal always made.
///
/// # Errors
/// `ERR_DEPENDENCY_UNAVAILABLE` when the DEK's slot cannot be read (or K_meta derived): the PUT fails closed;
/// `ERR_INTERNAL` when the engine refused the key.
fn record_keys(
    dek: SingleUseDek,
    meta: Option<(
        &[u8; nv_stx_format::object_meta_sealed::KEY_CONTEXT_LEN],
        &[u8; 16],
    )>,
) -> Result<(UnboundKey, Option<SubKey>), NvStxError> {
    let read_failed = |e: KeyError| {
        tracing::warn!(error = ?e, "storage: CP-011: the write DEK could not be read; the PUT fails closed");
        refuse(err::ERR_DEPENDENCY_UNAVAILABLE)
    };
    let mut sink = UnboundSink::default();
    let k_meta = match meta {
        Some((key_context, record_id)) => {
            let info: [&[u8]; 2] = [key_context, record_id];
            let label = SubKeyLabel {
                salt: meta_seal::META_KEY_SALT,
                info: &info,
            };
            // SEAM-15 INV-KEY-13: one exposure lends the DEK to the payload key and derives K_meta over it (nv-stx7's
            // condition 1: no second exposure, the DEK never copied out of its locked slot by this crate)
            Some(
                dek.expose_once_deriving(&mut sink, &label)
                    .map_err(read_failed)?,
            )
        }
        None => {
            // SEAM-15 INV-KEY-13: the DEK is consumed by this one record
            dek.expose_once(&mut sink).map_err(read_failed)?;
            None
        }
    };
    let unbound = sink.0.ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    Ok((unbound, k_meta))
}

/// (S4.10b2-2; nv-stx7's SEAM-15 ruling Q2 (c)) The KMS's refusal of one PUT's `IssueDekBatch`: the security domain the
/// batch asked for, the `KeyStatus` and the SEAM-20 code the KMS answered. Never key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IssueRefusal {
    /// The bucket's key domain (its SecurityDomainId).
    pub(crate) security_domain: nv_stx_types::id::SecurityDomainId,
    /// The KMS's `KeyStatus`.
    pub(crate) status: KeyStatus,
    /// The KMS's `ErrorStatus` code (0: none).
    pub(crate) error_code: u32,
}

/// (S4.10b2-2) Where a sealer leaves its [`IssueRefusal`] for the PUT's caller, which reads the registration after the
/// PUT failed ([`report_issue_refusal`]): the sealer holds no metadata store.
pub(crate) type IssueRefusalNote = std::sync::Arc<std::sync::Mutex<Option<IssueRefusal>>>;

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
    /// (S4.10b2-2) The KMS's refusal of this PUT's `IssueDekBatch`, if it refused one.
    refused: IssueRefusalNote,
    /// (S6.21 3f(i) B) Whether each seal also derives the record's `K_meta` ([`Self::with_meta_keys`]); off by default.
    meta_keys: bool,
    /// (S6.21 3f(i) B) The last sealed record's ID and `K_meta`, kept until its meta is sealed at the flush
    /// ([`Self::take_meta_key`]); a later seal replaces it, and dropping it zeroizes its locked slot.
    meta_key: Option<([u8; 16], SubKey)>,
}

impl core::fmt::Debug for Cp011Sealer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-15 INV-KEY-27: the batch's lease and count only (DekBatch's own Debug), never a key byte
        f.debug_struct("Cp011Sealer")
            .field("left", &self.left)
            .field("batch", &self.batch)
            .field("meta_keys", &self.meta_keys)
            .field("meta_key", &self.meta_key.is_some())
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
            refused: IssueRefusalNote::default(),
            meta_keys: false,
            meta_key: None,
        })
    }

    /// (S6.21 3f(i) B) This sealer, deriving each record's `K_meta` inside its DEK's one exposure and keeping the last
    /// one for [`Self::take_meta_key`]. Nothing on a live path asks for it yet (slice B2: key `object_meta_one_sync_sealed`).
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "S6.21 3f(i) B2 wires it behind object_meta_one_sync_sealed"
        )
    )]
    pub(crate) fn with_meta_keys(mut self) -> Self {
        self.meta_keys = true;
        self
    }

    /// (S6.21 3f(i) B) The `K_meta` of the last record this sealer sealed, if it is `record_id` (the held carrier, whose
    /// meta is sealed at the flush with [`meta_seal::seal_object_meta`]); taken once.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "S6.21 3f(i) B2 wires it behind object_meta_one_sync_sealed"
        )
    )]
    pub(crate) fn take_meta_key(&mut self, record_id: &[u8; 16]) -> Option<SubKey> {
        match self.meta_key.take() {
            Some((id, key)) if id == *record_id => Some(key),
            other => {
                self.meta_key = other;
                None
            }
        }
    }

    /// (S4.10b2-2) The note this sealer leaves a refused `IssueDekBatch` in, for the PUT's caller.
    pub(crate) fn refusal_note(&self) -> IssueRefusalNote {
        std::sync::Arc::clone(&self.refused)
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
            .issue_dek_batch(
                self.domain,
                self.enc.id,
                SUITE.code,
                count,
                NO_TRACE,
                &clock,
            )
            .map_err(|e| {
                let refusal = key_refusal(&e);
                note_refusal(self.domain.scope(), "IssueDekBatch", &e, &refusal);
                // (S4.10b2-2) a KMS refusal (never a transport failure) is left for the caller's registration check
                if let ClientError::Refused {
                    status, error_code, ..
                } = &e
                    && let Ok(mut n) = self.refused.lock()
                {
                    *n = Some(IssueRefusal {
                        security_domain: self.enc.security_domain,
                        status: *status,
                        error_code: *error_code,
                    });
                }
                refusal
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
        // a sealer that keeps no K_meta drops the last one now, so a stale key never outlives its record's seal
        self.meta_key = None;
        let record_id = header.record_id;
        let (unbound, k_meta) = record_keys(
            dek,
            self.meta_keys
                .then_some((&envelope.key_context, &record_id)),
        )?;
        if let Some(k) = k_meta {
            self.meta_key = Some((record_id, k));
        }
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

    fn last_key_ref(&self) -> Option<[u8; nv_stx_object_io::pipeline::seal::KEY_REF_LEN]> {
        // S4.3 PR-B (SEAM-03 §3.6.3 L809): the key of the pool lease the last record's DEK came from (its directory
        // entry's `key_ref`, which a retirement census counts)
        self.batch.as_ref().map(|b| b.lease().key().to_bytes())
    }

    fn last_lease_deadline_boottime_ns(&self) -> Option<u64> {
        // S4.3 C2 (R-S43C1-c): the same lease's CLOCK_BOOTTIME local deadline, for the publication guard; in process
        // only, never written
        self.batch.as_ref().map(|b| b.lease().deadline().as_nanos())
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

/// (S4.12b part (b), nv-stx7's R3 and condition 5) A KMS refusal of one record's envelope: a refusal that says the key
/// cannot be released now (`KEY_UNAVAILABLE`, which is also a destroyed version, `NAMESPACE_INACTIVE`, `KEY_REVOKED`,
/// and the busy `RATE_LIMITED` and `UNAVAILABLE`) is [`OpenError::KeyUnavailable`]; every other refusal says the
/// envelope does not authenticate here (`ENVELOPE_INVALID`, `NAMESPACE_MISMATCH`, ...) and stays
/// [`OpenError::Authentication`]. A GET renders both alike (object-io `open_sealed`), so its error is unchanged.
fn unwrap_refusal(status: KeyStatus) -> OpenError {
    match status {
        KeyStatus::KeyUnavailable | KeyStatus::NamespaceInactive | KeyStatus::KeyRevoked => {
            OpenError::KeyUnavailable { busy: false }
        }
        KeyStatus::RateLimited | KeyStatus::Unavailable => OpenError::KeyUnavailable { busy: true },
        _ => OpenError::Authentication,
    }
}

/// Whether `ctx` is one of the kernel's scrub contexts (`PARITY_SCRUB`, `SCRUB_OPEN`).
fn scrub_context(ctx: &RequestContext) -> bool {
    use nv_stx_kernel::authority::op;
    ctx.operation() == op::PARITY_SCRUB || ctx.operation() == op::SCRUB_OPEN
}

impl Cp011Opener {
    fn open_inner(
        &self,
        ctx: &RequestContext,
        header: &RecordHeaderV1,
        superseding: Option<&Superseding>,
        buf: &mut [u8],
        scrub: bool,
    ) -> Result<Option<u64>, OpenError> {
        // SEAM-14 INV-AUZ-13: (S4.12b part (b), nv-stx7's conditions 1 and 2) a scrub's open runs only under the kernel's
        // scrub-open context, and a GET's never under a scrub context: a plain PARITY_SCRUB context (no bucket), a noted
        // request context on the scrub path, or a scrub context on the GET path never reaches bucket_keys or UnwrapDeks
        let scrub_open = ctx.operation() == nv_stx_kernel::authority::op::SCRUB_OPEN;
        if scrub != scrub_open || (!scrub && scrub_context(ctx)) {
            return Err(OpenError::Key(refuse(err::ERR_CONCEALED_DENIED)));
        }
        // SEAM-14 INV-AUZ-13: (S4.18 T5-1b, SEAM-14 owner nv-stx7's C1) a namespace export reads only unencrypted
        // records until T5-1c: an export-read context never reaches bucket_keys or UnwrapDeks, on either door, so no
        // encrypted record is ever opened under it (T5-1c replaces this with its own EXPORT_OPEN context)
        if ctx.operation() == nv_stx_kernel::authority::op::EXPORT_READ {
            tracing::warn!(
                namespace = ?ctx.scope().namespace,
                request_id = ?ctx.request_id(),
                "storage: CP-011: an export-read context asked to open an encrypted record; refused"
            );
            return Err(OpenError::Key(refuse(err::ERR_CONCEALED_DENIED)));
        }
        // SEAM-15 INV-KEY-10: §3.10 checks 2 and 4 (nv-stx7's R4): a scrub-open reads the record's own escrowed header, already
        // checked against its directory facts and CRC by object-io, before bucket_keys: the record says it is encrypted
        // with this build's suite and names the context's tenant and namespace, never the bucket's default
        if scrub
            && (header.encryption_code != SUITE.code
                || header.encryption_version != SUITE.version
                || header.tenant != *ctx.scope().tenant.as_bytes()
                || header.namespace != *ctx.scope().namespace.as_bytes())
        {
            return Err(OpenError::Authentication);
        }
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
        // S4.3 PR-B (SEAM-15 §3.7, INV-KEY-32; SEAM-04 OD-PF-18): the record's newest superseding envelope stands in for its
        // own WRAPPED_DEK only under the record's KEY_CONTEXT, byte for byte; any other row is ENVELOPE_INVALID here,
        // never a silent fallback to either envelope
        let wrapped = match superseding {
            None => wrapped,
            Some(s) if s.key_context.as_slice() == kc => s.wrapped_dek_value.as_slice(),
            Some(_) => {
                tracing::warn!(
                    "storage: CP-011: a superseding envelope names another KEY_CONTEXT; the GET fails closed"
                );
                return Err(OpenError::Authentication);
            }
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
        let failed = |e: ClientError| {
            let mut refusal = key_refusal(&e);
            // the scrub's door keeps a policy deny unverifiable this pass, as before S4.10e: its scrub reads
            // ERR_CONCEALED_DENIED as the opener's context-guard trip, an integrity finding (object-io get_ec), and a
            // policy error is never an integrity one (SEAM-15 §6 behaviour rules)
            if scrub && refusal.code() == err::ERR_CONCEALED_DENIED {
                refusal = refuse(err::ERR_DEPENDENCY_UNAVAILABLE);
            }
            note_refusal(domain.scope(), "UnwrapDeks", &e, &refusal);
            OpenError::Key(refusal)
        };
        // (S4.12b part (b), nv-stx7's R1') a scrub's unwrap also takes the revocation sequence it ran under
        let (mut answers, seq) = if scrub {
            self.keys
                .unwrap_deks_observed(domain, core::slice::from_ref(&item), NO_TRACE)
                .map(|(a, seq)| (a, Some(seq)))
                .map_err(failed)?
        } else {
            self.keys
                .unwrap_deks(domain, core::slice::from_ref(&item), NO_TRACE)
                .map(|a| (a, None))
                .map_err(failed)?
        };
        let dek = match (answers.pop(), answers.pop()) {
            (Some(Ok(dek)), None) => dek,
            // SEAM-15 INV-KEY-14: the KMS refused this record's envelope: it does not authenticate here, or (R3) its key
            // cannot be released now
            (Some(Err(status)), None) => {
                tracing::warn!(status = ?status, "storage: CP-011: the KMS refused a record's envelope");
                return Err(unwrap_refusal(status));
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
            .map_err(|_| OpenError::Authentication)?;
        Ok(seq)
    }
}

impl RecordOpener for Cp011Opener {
    fn open(
        &self,
        ctx: &RequestContext,
        header: &RecordHeaderV1,
        superseding: Option<&Superseding>,
        buf: &mut [u8],
    ) -> Result<(), OpenError> {
        let out = self.open_inner(ctx, header, superseding, buf, false);
        if out.is_err() {
            // the trait's word: on any failure the buffer holds zeros, never ciphertext handed on as bytes
            buf.fill(0);
        }
        out.map(|_| ())
    }

    /// S4.12b part (b): the scrub's open under the kernel's scrub-open context, as [`Self::open`], with the DEK of this
    /// one open dropped inside it and the revocation sequence its unwrap ran under.
    fn open_for_scrub(
        &self,
        ctx: &RequestContext,
        header: &RecordHeaderV1,
        superseding: Option<&Superseding>,
        buf: &mut [u8],
    ) -> Result<KeyUse, OpenError> {
        let out = self.open_inner(ctx, header, superseding, buf, true);
        if out.is_err() {
            buf.fill(0);
        }
        match out? {
            Some(seq) => Ok(KeyUse::at(seq)),
            None => {
                buf.fill(0);
                Err(OpenError::Key(refuse(err::ERR_INTERNAL)))
            }
        }
    }

    /// S4.12b part (b) (nv-stx7's R1'): the scope's KMS session still holds the revocation sequence `used` ran under
    /// (read only; a closed session is not current).
    fn key_use_current(&self, ctx: &RequestContext, used: KeyUse) -> bool {
        ctx.operation() == nv_stx_kernel::authority::op::SCRUB_OPEN
            && self.keys.revocation_seq(ctx.scope()) == Some(used.revocation_seq())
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

/// (S4.10b2-2) The revision of `ctx`'s namespace's SecurityDomainRegistration `0xC3` row for `security_domain` (its
/// body's `revision`), `None` when there is none: one point get under the request's own object-io scope, which the
/// gate admits (an unrestricted purpose keeps its `0xC3` point get) and which never writes.
///
/// # Errors
/// The scope's or the store's refusal.
pub(crate) async fn registration_revision<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    security_domain: nv_stx_types::id::SecurityDomainId,
) -> Result<Option<u64>, NvStxError> {
    use nv_stx_metadata::authority::{GuardedTxn, SecurityDomainRegistrationKey, TxnOptions};
    use nv_stx_metadata::records::security_domain_registration::SecurityDomainRegistration;
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let read = txn
        .get::<SecurityDomainRegistration>(&SecurityDomainRegistrationKey { security_domain })
        .await;
    // read only: nothing to commit, whatever the outcome
    let _ = txn.rollback().await;
    Ok(read?.map(|v| v.record.revision))
}

/// (S4.10b2-2; nv-stx7's SEAM-15 ruling Q2 (c)) After a PUT failed on the KMS's refusal `r` of its `IssueDekBatch`:
/// an ERROR when the refused security domain HAS a registration (`revision`, [`registration_revision`]), since the
/// namespace recorded a key domain the KMS does not honour (a forged or stale record shows here). Nothing for an
/// unregistered domain (the expected refusal) and a WARN when the record could not be read. Rate-bounded per process
/// ([`crate::exec::WarnGate`]); names the namespace, the security domain, the record's revision, the KMS status and the
/// PUT's answer status, never key material (SEAM-15 INV-KEY-27).
pub(crate) fn report_issue_refusal(
    r: &IssueRefusal,
    scope: &nv_stx_types::scope::NamespaceScope,
    revision: Result<Option<u64>, ErrorCode>,
    status: nv_stx_rpc::status::RpcStatus,
) {
    static GATE: crate::exec::WarnGate = crate::exec::WarnGate::new();
    match revision {
        Ok(None) => {}
        Ok(Some(revision)) => {
            if let Some((total, suppressed)) = GATE.tick() {
                // SEAM-15 INV-KEY-27: ids, revision and statuses only, never a key byte
                tracing::error!(
                    site = "cp011.issue_dek_batch",
                    namespace = %scope.namespace.to_text(),
                    security_domain = %r.security_domain.to_text(),
                    record_revision = revision,
                    kms_status = r.status.name(),
                    kms_error_code = r.error_code,
                    status = status.name(),
                    refused_total = total,
                    suppressed,
                    "storage: CP-011: the KMS refused IssueDekBatch for a security domain this namespace registered"
                );
            }
        }
        Err(code) => {
            if let Some((total, suppressed)) = GATE.tick() {
                tracing::warn!(
                    site = "cp011.issue_dek_batch",
                    err.code = %code,
                    security_domain = %r.security_domain.to_text(),
                    kms_status = r.status.name(),
                    refused_total = total,
                    suppressed,
                    "storage: CP-011: IssueDekBatch refused; the domain's registration could not be read"
                );
            }
        }
    }
}

/// What one [`rewrap_object`] did, by count (key material is never counted, logged or returned).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RewrapOutcome {
    /// The version's sealed records read.
    pub(crate) records: usize,
    /// SupersedingEnvelope rows written.
    pub(crate) written: usize,
    /// Records already under `to` (an earlier rewrap's row), or whose row was found present at its key.
    pub(crate) present: usize,
    /// Records whose directory entry changed after the read (retired, or a new `live_generation`).
    pub(crate) stale: usize,
    /// Records the KMS refused, or whose new envelope is not under `to`: left on their current envelope.
    pub(crate) refused: usize,
    /// (S4.3 slice (a)) `refused` by reason: the KMS item status's SEAM-15 §6 name, or [`REFUSED_NOT_UNDER_TARGET`].
    pub(crate) refused_by: std::collections::BTreeMap<&'static str, usize>,
    /// (S4.3 slice (a)) Rows of a batch whose transaction lost a conflict with a concurrent writer (`MD_CONFLICT`):
    /// nothing of the batch was written. Skipped, never rewritten or refused; a later step finds them done or redoes them.
    pub(crate) conflicted: usize,
}

/// The `refused_by` reason of a returned envelope that is not under the asked version (SEAM-15 INV-KEY-32).
pub(crate) const REFUSED_NOT_UNDER_TARGET: &str = "NOT_UNDER_TARGET_VERSION";

/// S4.3 PR-B (SEAM-15 §3.7, §3.13 `RewrapEnvelopes`; SEAM-04 OD-PF-18 (b), CT-PF-45): a same-profile rewrap of `req`'s
/// version to key version `to`. The engine reads each sealed record's KEY_CONTEXT and current effective WRAPPED_DEK
/// (its newest SupersedingEnvelope row's, else its own; [`GetEngine::sealed_records`]); the KMS moves each DEK to `to`
/// without releasing it, at most 64 per call; and every new envelope is written as a SupersedingEnvelope `0x26` row in
/// one guarded metadata transaction per batch ([`write_superseding`]). The record and its segment are never rewritten.
/// A row's `key_ref` is the key the returned envelope names ([`envelope_key_ref`]); an envelope under any version but
/// `to` is refused, not written.
///
/// `to` is the operator's explicit target and is never resolved through a "current version" lookup: after nv-stx7's
/// C2b-1 a manifest-auth domain's current version prefers the working-key lineage, while the KMS checks a rewrap's
/// lineage by `key_id`, so a looked-up version could name another lineage.
///
/// The KMS call blocks the calling thread (as every CP-011 key call does; module docs). Logs counts only.
///
/// # Errors
/// [`bucket_keys`]' refusals; the engine's (`GetError::into_error`); a key-path error ([`key_refusal`]); the metadata
/// store's. A batch written before the error stays written; a later run finds its rows present.
#[allow(
    clippy::too_many_arguments,
    reason = "one rewrap's inputs: the key client, the read engine and store, the metadata store, the request"
)]
pub(crate) async fn rewrap_object<M, Sn, S>(
    keys: &KeyProviderHandle,
    engine: &GetEngine<Sn>,
    md: &M,
    store: &S,
    ctx: &RequestContext,
    req: &GetRequest,
    scopes: ReadScopes,
    to: KeyVersion,
    mut mint: impl FnMut() -> Result<CommitId, NvStxError>,
) -> Result<RewrapOutcome, NvStxError>
where
    M: MetadataAuthority,
    Sn: SnapshotSource,
    S: EncodedStore,
{
    let (domain, _) = bucket_keys(ctx)?;
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let sealed = engine
        .sealed_records(ctx, req, scopes, store)
        .await
        .map_err(GetError::into_error)?;
    let mut out = RewrapOutcome {
        records: sealed.len(),
        ..RewrapOutcome::default()
    };
    let at_ms = wall_ms();
    // a record whose current envelope is already under `to` (an earlier rewrap's row) needs no KMS call and no row
    let sealed: Vec<_> = sealed
        .into_iter()
        .filter(|r| {
            let done = envelope_key_ref(domain, &r.key_context, &r.wrapped_dek_value)
                .is_some_and(|(v, _)| v == to);
            out.present += usize::from(done);
            !done
        })
        .collect();
    for batch in sealed.chunks(REWRAP_BATCH) {
        let items = batch
            .iter()
            .map(|r| {
                Ok(RewrapRequest {
                    key_context: r
                        .key_context
                        .as_slice()
                        .try_into()
                        .map_err(|_| refuse(err::ERR_INTERNAL))?,
                    wrapped_dek_value: r.wrapped_dek_value.clone(),
                })
            })
            .collect::<Result<Vec<_>, NvStxError>>()?;
        let answers = keys
            .rewrap_envelopes(domain, to, &items, NO_TRACE)
            .map_err(|e| {
                let refusal = key_refusal(&e);
                note_refusal(domain.scope(), "RewrapEnvelopes", &e, &refusal);
                refusal
            })?;
        // one answer per item, never a short list read as refusals
        if answers.len() != items.len() {
            return Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        let mut rows = Vec::with_capacity(batch.len());
        for (r, answer) in batch.iter().zip(answers) {
            let wrapped = match answer {
                Ok(w) => w,
                Err(status) => {
                    tracing::warn!(status = ?status, "storage: CP-011: the KMS refused to rewrap a record's envelope");
                    out.refused += 1;
                    *out.refused_by.entry(status.name()).or_default() += 1;
                    continue;
                }
            };
            // SEAM-15 INV-KEY-32: the row names the key the KMS wrapped under, and that is `to` or nothing is written
            let Some((v, key_ref)) =
                envelope_key_ref(domain, &r.key_context, &wrapped).filter(|(v, _)| *v == to)
            else {
                tracing::warn!(
                    "storage: CP-011: a rewrapped envelope is not under the asked version; not written"
                );
                out.refused += 1;
                *out.refused_by.entry(REFUSED_NOT_UNDER_TARGET).or_default() += 1;
                continue;
            };
            debug_assert_eq!(v, to);
            rows.push(RewrapRow {
                record: r.record,
                live_generation: r.live_generation,
                row: SupersedingEnvelope {
                    key_context: r.key_context.clone(),
                    wrapped_dek_value: wrapped,
                    key_ref: key_ref.to_vec(),
                    commit_ts: 0,
                    at_ms,
                },
            });
        }
        if rows.is_empty() {
            continue;
        }
        // SEAM-04 OD-PF-18: insert-only under the per-record fence; a concurrent step that committed first makes this
        // batch's transaction conflict, and its rows are skipped (never counted written or refused)
        let w = match write_superseding(md, &scope, req.bucket, &req.key, &rows, &mut mint).await {
            Ok(w) => w,
            Err(e) if e.code() == nv_stx_errors::md::MD_CONFLICT => {
                tracing::info!(
                    rows = rows.len(),
                    "storage: CP-011: a rewrap batch lost a conflict with a concurrent writer; skipped"
                );
                out.conflicted += rows.len();
                continue;
            }
            Err(e) => return Err(e),
        };
        out.written += w.written;
        out.present += w.present;
        out.stale += w.stale;
    }
    tracing::info!(
        records = out.records,
        written = out.written,
        present = out.present,
        stale = out.stale,
        refused = out.refused,
        conflicted = out.conflicted,
        to_version = to.get(),
        "storage: CP-011: an object's records were rewrapped"
    );
    Ok(out)
}

/// (S4.3 slices (a)+(b)) The key `ctx`'s bucket domain issues under now: the `KeyRef` of the pool lease of one DEK
/// (SEAM-15 §3.13 `IssueDekBatch`, count 1), which the KMS grants only under the domain's current Active version. The DEK
/// is never used: the batch is dropped here, which wipes it.
///
/// # Errors
/// [`bucket_keys`]' refusals; a key-path error ([`key_refusal`]).
pub(crate) fn issuing_key(
    keys: &KeyProviderHandle,
    ctx: &RequestContext,
) -> Result<nv_stx_kms_client::pool::KeyRef, NvStxError> {
    let (domain, enc) = bucket_keys(ctx)?;
    let batch = keys
        .issue_dek_batch(domain, enc.id, SUITE.code, 1, NO_TRACE, &BoottimeClock)
        .map_err(|e| {
            let refusal = key_refusal(&e);
            note_refusal(domain.scope(), "IssueDekBatch (issuing key)", &e, &refusal);
            refusal
        })?;
    Ok(*batch.lease().key())
}

/// The writer's clock in Unix ms, for a row's informational `created_stamp.at_ms` (never ordering).
#[allow(
    clippy::disallowed_methods,
    reason = "an informational stamp; nothing orders or validates by it (SEAM-04 INV-PF-41)"
)]
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) mod meta_seal;
pub(crate) mod retire_census;
pub(crate) mod rewrap_step;

#[cfg(test)]
pub(crate) mod tests;
