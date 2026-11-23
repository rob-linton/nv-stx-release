//! S4.9 slice 1: CP-009 deduplication on the PUT path (SEAM-05 W3 "dedup"), single node, same bucket, fixed-size v1
//! with chunk = record.
//!
//! - **Keyed fingerprints only.** A record's fingerprint is the keyed MAC storage computes under the namespace's SEAM-15
//!   `fingerprint` key ([`RecordFingerprinter`], injected by nv-stx-storage, as the record codec and sealer are), never a
//!   plain content hash, and its bytes are never logged (SEAM-16 INV-EXT-74).
//! - **The index is a hint.** A candidate from the FingerprintIndex `0x21` is reused only after its owner row, its
//!   directory entry (fingerprint, key version, `Protected`, the owner's self-pin), its representation and its stored
//!   bytes all match, and only under a reuse pin taken against its live generation ([`MdReuse`]). Any doubt writes the
//!   record fresh: a missed dedup, never a wrong reuse (SEAM-05 INV-IO-13/14/34; SEAM-04 INV-PF-38).
//! - **Pins.** The reuse is held by a `Staging` pin from the moment it is chosen until the publication converts it to
//!   the version's `Version` pin ([`nv_stx_metadata::record_pins::convert_pin`]); a fresh record of a dedup bucket is
//!   published with its own version's `Version` pin (the self-pin). Only self-pinned records are candidates (nv-stx's
//!   SEAM-05 ruling (2)), and the index is written after the publication commits ([`index_fresh`]), so it never names
//!   an unpublished record.

use std::future::Future;
use std::pin::Pin;

use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, StoreScope};
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_format::locator::decode_locator;
use nv_stx_metadata::authority::{
    FingerprintIndexKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope,
    RecordDirectoryKey, RecordOwnerKey, RecordPinKey, TxnOptions, commit_placed,
};
use nv_stx_metadata::record_pins::{PinRequest, pin_record, record_entry_key};
use nv_stx_metadata::records::fingerprint_index::{FingerprintCandidate, FingerprintIndexEntry};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_metadata::records::record_directory::{
    PinKind, ProtectionState, RecordDirectoryEntry, RecordOwner, RecordPin,
};
use nv_stx_types::id::{
    BucketId, CommitId, InternalGenerationId, RecordId, SecurityDomainId, StagingLeaseId,
};
use nv_stx_types::repr::{COMPRESSION_NONE, ENCRYPTION_NONE, FINGERPRINT_NVSTX_CP009_V1};
use nv_stx_types::scope::NamespaceScope;

/// The keyed fingerprint's length (HMAC-SHA-256).
pub const FINGERPRINT_LEN: usize = 32;
/// The length of a RecordDirectory entry's `fingerprint` field as this slice writes it: the algorithm (u16 BE), the key
/// version (u64 BE), then the keyed fingerprint (SEAM-03 bounds the field to 1..=64 bytes).
pub const ENTRY_FINGERPRINT_LEN: usize = 2 + 8 + FINGERPRINT_LEN;
/// How long a `Staging` reuse pin outlives a PUT that never published (a leak, never a loss: kept until slice 2's
/// sweeper releases expired pins; failpoint `io.reuse.after_pin_before_commit`, CT-IO-28).
pub const STAGING_PIN_TTL_NS: i64 = 3_600_000_000_000;

/// The caller's CommitId mint (storage's CSPRNG, `ids::mint::<Storage, CommitKind>`): each reuse pin and index append
/// commits under a fresh standalone marker (object-io mints nothing).
pub type MintCommit = dyn Fn() -> Result<CommitId, NvStxError> + Send + Sync;

/// Commits `txn`, which publishes no object (a reuse pin, an index append), under a standalone marker `0x16 ‖ id` of a
/// fresh `id` (SEAM-03 INV-MD-60: every commit carries its marker; as reclaim's compactions).
///
/// # Errors
/// The mint's refusal (the transaction is rolled back) or the commit's.
async fn commit_standalone<T: GuardedTxn>(
    txn: T,
    mint: &MintCommit,
    bucket: BucketId,
) -> Result<(), NvStxError> {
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
    commit_placed(txn, MarkerPut::standalone, marker)
        .await
        .map(|_| ())
}

/// One record's keyed fingerprint and the fingerprint key version it was made under. Its `Debug` never prints the
/// bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint {
    bytes: [u8; FINGERPRINT_LEN],
    key_version: u64,
}

impl core::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Fingerprint")
            .field("key_version", &self.key_version)
            .finish_non_exhaustive()
    }
}

impl Fingerprint {
    /// A fingerprint made under key version `key_version` (never 0).
    ///
    /// # Errors
    /// `ERR_INTERNAL` for key version 0.
    pub fn new(bytes: [u8; FINGERPRINT_LEN], key_version: u64) -> Result<Self, NvStxError> {
        if key_version == 0 {
            return Err(refuse(err::ERR_INTERNAL));
        }
        Ok(Self { bytes, key_version })
    }
    /// The fingerprint key version.
    #[must_use]
    pub fn key_version(&self) -> u64 {
        self.key_version
    }
    /// The keyed fingerprint bytes (for the record's TLV and the index key only; never logged).
    #[must_use]
    pub fn bytes(&self) -> &[u8; FINGERPRINT_LEN] {
        &self.bytes
    }
    /// The RecordDirectory entry `fingerprint` field: `alg ‖ key_version ‖ bytes`, big-endian.
    #[must_use]
    pub fn entry_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(ENTRY_FINGERPRINT_LEN);
        v.extend_from_slice(&FINGERPRINT_NVSTX_CP009_V1.to_be_bytes());
        v.extend_from_slice(&self.key_version.to_be_bytes());
        v.extend_from_slice(&self.bytes);
        v
    }
    /// The FingerprintIndex `0x21` key of this fingerprint in `security_domain`.
    #[must_use]
    pub fn index_key(&self, security_domain: SecurityDomainId) -> FingerprintIndexKey {
        FingerprintIndexKey {
            security_domain,
            digest: self.bytes,
            encoding_version: FINGERPRINT_NVSTX_CP009_V1,
        }
    }
}

/// Storage's keyed fingerprint (SEAM-15 `fingerprint` purpose, `Storage` role): one function over the CURRENT lease.
pub trait RecordFingerprinter: Send + Sync {
    /// The current fingerprint key version of `scope`, leased now if not held: asked when a dedup session begins, so a
    /// refused or unreachable key fails the PUT before any byte is written.
    ///
    /// # Errors
    /// `ERR_DEPENDENCY_UNAVAILABLE` when the KMS refuses or cannot answer the lease; `ERR_FEATURE_NOT_INSTALLED` for a
    /// node with no KMS.
    fn current_key_version(&self, scope: &NamespaceScope) -> Result<u64, NvStxError>;

    /// The keyed fingerprint of `chunk` (one record's logical bytes) in `security_domain`, under the current key.
    ///
    /// # Errors
    /// As [`Self::current_key_version`]; the PUT then fails and publishes nothing.
    fn fingerprint(
        &self,
        scope: &NamespaceScope,
        security_domain: SecurityDomainId,
        chunk: &[u8],
    ) -> Result<Fingerprint, NvStxError>;

    /// The `DEDUP_FINGERPRINT` TLV value the provider lays for `fp` (SEAM-04 §3.10, 8..=72 bytes).
    fn tlv_value(&self, fp: &Fingerprint) -> Vec<u8>;
}

/// A record a PUT reuses instead of writing: the owner's record, under this PUT's `Staging` pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReusedRecord {
    pub record_id: RecordId,
    pub logical_length: u64,
    /// The entry's live generation the pin was taken against (the publication's version pin is taken at it too).
    pub live_generation: u64,
    /// The `Staging` pin this PUT holds on it.
    pub staging_pin: RecordPinKey,
}

/// What a dedup PUT hands its publication: the reused records with their position in object order, and the fresh
/// records with their fingerprints (the publication self-pins them; [`index_fresh`] indexes them after the commit).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DedupRows {
    /// `(position, record)`, positions strictly increasing, each a slot of the object's record order no receipt fills.
    pub reused: Vec<(usize, ReusedRecord)>,
    /// The records written fresh, each with its fingerprint, in write order.
    pub fresh: Vec<(RecordId, Fingerprint)>,
}

impl DedupRows {
    /// The fingerprint of fresh record `id`, if this PUT wrote it.
    #[must_use]
    pub fn fresh_fingerprint(&self, id: &RecordId) -> Option<&Fingerprint> {
        self.fresh.iter().find(|(r, _)| r == id).map(|(_, f)| f)
    }
    /// The version pin of `record` for the version of `generation`.
    #[must_use]
    pub fn version_pin(record: RecordId, generation: &InternalGenerationId) -> RecordPinKey {
        RecordPinKey {
            record,
            kind: PinKind::Version,
            holder: *generation.as_bytes(),
        }
    }
}

/// One reuse question: is there a reusable record of `bucket` storing exactly `chunk`?
#[derive(Clone, Copy, Debug)]
pub struct ReuseQuery<'a> {
    pub bucket: BucketId,
    pub security_domain: SecurityDomainId,
    pub fingerprint: &'a Fingerprint,
    pub chunk: &'a [u8],
    /// The PUT's staging lease: the `Staging` pin's holder.
    pub staging: StagingLeaseId,
    /// Records this PUT already reuses: never reused twice by one PUT (its manifest names each record once).
    pub skip: &'a [RecordId],
}

/// A boxed future of a reuse answer.
pub type ReuseFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<ReusedRecord>, NvStxError>> + Send + 'a>>;

/// Finds and pins a reusable record for a PUT session (object-safe, so the session holds one without a metadata type
/// parameter).
pub trait ReuseLookup: Send + Sync {
    /// The reused record, pinned `Staging` for `q.staging`, or `None` to write fresh.
    fn reuse<'a>(&'a self, q: ReuseQuery<'a>) -> ReuseFuture<'a>;
}

/// The reuse lookup over a metadata authority and the node's store: index, owner, entry, bytes, then the pin.
pub struct MdReuse<'m, M: MetadataAuthority, St: EncodedStore> {
    md: &'m M,
    scope: MetadataScope,
    store: &'m St,
    /// The kernel-issued READ scopes of the pools this node hosts; a candidate on no local pool is not reused.
    read: Vec<StoreScope>,
    /// The writer's clock now, ns (informational on the pin; never ordering).
    now_ns: i64,
    /// The CommitId mint of each pin's standalone marker.
    mint: Box<MintCommit>,
}

impl<'m, M: MetadataAuthority, St: EncodedStore> MdReuse<'m, M, St> {
    #[must_use]
    pub fn new(
        md: &'m M,
        scope: MetadataScope,
        store: &'m St,
        read: Vec<StoreScope>,
        now_ns: i64,
        mint: Box<MintCommit>,
    ) -> Self {
        Self {
            md,
            scope,
            store,
            read,
            now_ns,
            mint,
        }
    }

    /// The candidate's entry, checked, or `None` (not a candidate): the owner row in `q.bucket`, the entry `Protected`
    /// with this fingerprint and key version, raw, of the chunk's length and domain, and the owner's self-pin present.
    async fn candidate(
        &self,
        q: &ReuseQuery<'_>,
        record: RecordId,
    ) -> Result<Option<(RecordDirectoryKey, RecordDirectoryEntry)>, NvStxError> {
        let mut txn = self
            .md
            .begin(&self.scope, TxnOptions::publication(self.scope.deadline()))
            .await?;
        let got = async {
            let Some(owner) = txn.get::<RecordOwner>(&RecordOwnerKey { record }).await? else {
                return Ok(None);
            };
            let key = record_entry_key(&owner.record, record)?;
            // SEAM-05 INV-IO-14: slice 1 reuses within the PUT's own bucket only
            if key.bucket != q.bucket {
                return Ok(None);
            }
            let Some(entry) = txn.get::<RecordDirectoryEntry>(&key).await? else {
                return Ok(None);
            };
            let e = entry.record;
            if !entry_matches(&e, q) {
                return Ok(None);
            }
            // nv-stx's ruling (2): only a self-pinned record (published by a dedup PUT) is a candidate
            let Ok(generation) = <[u8; 16]>::try_from(owner.record.generation.as_slice()) else {
                return Ok(None);
            };
            let self_pin = RecordPinKey {
                record,
                kind: PinKind::Version,
                holder: generation,
            };
            if txn.get::<RecordPin>(&self_pin).await?.is_none() {
                return Ok(None);
            }
            Ok::<_, NvStxError>(Some((key, e)))
        }
        .await;
        let _ = txn.rollback().await;
        got
    }

    /// Whether the candidate's stored bytes are exactly `chunk` (read whole and verified by the store, from a local
    /// pool only).
    async fn same_bytes(&self, e: &RecordDirectoryEntry, record: RecordId, chunk: &[u8]) -> bool {
        let Some(locator) = e
            .placements
            .first()
            .and_then(|p| decode_locator(&p.locator).ok())
        else {
            return false;
        };
        let Some(scope) = self
            .read
            .iter()
            .find(|s| *s.allocation.as_bytes() == locator.allocation_id)
        else {
            return false;
        };
        let (Ok(sd), Ok(len)) = (
            <[u8; 16]>::try_from(e.security_domain.as_slice())
                .map_err(|_| ())
                .and_then(|b| SecurityDomainId::from_bytes(b).map_err(|_| ())),
            usize::try_from(e.stored_length),
        ) else {
            return false;
        };
        let mut buf = vec![0u8; len];
        let req = ReadRequest {
            record_id: record,
            security_domain: sd,
            locator,
            range: None,
        };
        match self.store.read_record(scope, req, &mut buf).await {
            Ok(rec) => {
                rec.header.record_id == *record.as_bytes()
                    && usize::try_from(rec.verified.len).ok() == Some(chunk.len())
                    && buf.get(..chunk.len()) == Some(chunk)
            }
            Err(e) => {
                tracing::info!(code = %e.code(), "io.put: a dedup candidate did not read; written fresh");
                false
            }
        }
    }

    /// Takes the `Staging` pin on `record` at `live_generation`, re-checking the entry under its lock (fingerprint, key
    /// version, `Protected`); `false` when the record moved (retired, flipped): the PUT writes fresh.
    async fn pin(
        &self,
        q: &ReuseQuery<'_>,
        key: &RecordDirectoryKey,
        record: RecordId,
        live_generation: u64,
    ) -> Result<bool, NvStxError> {
        let mut txn = self
            .md
            .begin(&self.scope, TxnOptions::publication(self.scope.deadline()))
            .await?;
        let req = PinRequest {
            record,
            kind: PinKind::Staging,
            holder: *q.staging.as_bytes(),
            live_generation,
            created_ns: self.now_ns,
            expires_ns: Some(self.now_ns.saturating_add(STAGING_PIN_TTL_NS)),
        };
        let pinned = async {
            pin_record(&mut txn, &req).await?;
            // nv-stx2's ruling (i): re-verified under the entry lock pin_record holds (the locked read is answered
            // from the held lock)
            let still = txn
                .get_for_update::<RecordDirectoryEntry>(key)
                .await?
                .is_some_and(|e| entry_matches(&e.record, q));
            Ok::<_, NvStxError>(still)
        }
        .await;
        match pinned {
            Ok(true) => match commit_standalone(txn, &*self.mint, q.bucket).await {
                Ok(_) => Ok(true),
                Err(e) if e.code() == md::MD_CONFLICT => Ok(false),
                Err(e) => Err(e),
            },
            Ok(false) => {
                let _ = txn.rollback().await;
                Ok(false)
            }
            Err(e) => {
                let _ = txn.rollback().await;
                // SEAM-05 INV-IO-34: a pin that loses to a retire writes the record fresh
                if e.code() == md::MD_CONFLICT {
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        }
    }
}

/// The checks of a candidate's directory entry against the question (shared by the plain read and the locked re-read).
fn entry_matches(e: &RecordDirectoryEntry, q: &ReuseQuery<'_>) -> bool {
    let raw = e.representation.as_ref().is_some_and(|r| {
        r.compression
            .as_ref()
            .is_some_and(|c| c.code == u32::from(COMPRESSION_NONE))
            && r.encryption
                .as_ref()
                .is_some_and(|c| c.code == u32::from(ENCRYPTION_NONE))
    });
    // SEAM-04 INV-PF-38: same security domain and stored representation (raw); nv-stx7's SEAM-15 ruling (b): the
    // same key version, else never a match
    raw && matches!(e.state(), Ok(ProtectionState::Protected))
        && e.security_domain.as_slice() == q.security_domain.as_bytes()
        && u64::try_from(q.chunk.len()).ok() == Some(e.logical_length)
        && e.stored_length == e.logical_length
        && e.fingerprint == q.fingerprint.entry_bytes()
        && e.stripe.is_none()
        && e.placements.len() == 1
}

impl<M: MetadataAuthority + Sync, St: EncodedStore> ReuseLookup for MdReuse<'_, M, St> {
    fn reuse<'a>(&'a self, q: ReuseQuery<'a>) -> ReuseFuture<'a> {
        Box::pin(async move {
            let key = q.fingerprint.index_key(q.security_domain);
            let mut txn = self
                .md
                .begin(&self.scope, TxnOptions::publication(self.scope.deadline()))
                .await?;
            let idx = txn.get::<FingerprintIndexEntry>(&key).await;
            let _ = txn.rollback().await;
            let Some(idx) = idx? else {
                return Ok(None);
            };
            for c in &idx.record.candidates {
                // nv-stx7's ruling (b): a fingerprint made under another key version never matches
                if c.key_version != q.fingerprint.key_version() {
                    continue;
                }
                let Some(record) = <[u8; 16]>::try_from(c.record_id.as_slice())
                    .ok()
                    .and_then(|b| RecordId::from_bytes(b).ok())
                else {
                    continue;
                };
                if q.skip.contains(&record) {
                    continue;
                }
                let Some((entry_key, e)) = self.candidate(&q, record).await? else {
                    continue;
                };
                if !self.same_bytes(&e, record, q.chunk).await {
                    // a collision (or an unreadable record): written fresh, appended as a further candidate
                    tracing::info!("io.put: a dedup candidate's bytes differ; written fresh");
                    continue;
                }
                if self.pin(&q, &entry_key, record, e.live_generation).await? {
                    return Ok(Some(ReusedRecord {
                        record_id: record,
                        logical_length: e.logical_length,
                        live_generation: e.live_generation,
                        staging_pin: RecordPinKey {
                            record,
                            kind: PinKind::Staging,
                            holder: *q.staging.as_bytes(),
                        },
                    }));
                }
            }
            Ok(None)
        })
    }
}

/// After a dedup publication commits: appends each fresh record to its fingerprint's FingerprintIndex `0x21` entry
/// (append-if-absent, one transaction per fingerprint, best effort). A failure or a lost race costs a future dedup
/// only and never fails the PUT; a full entry (8 candidates) is left as it is. Each append commits under a standalone
/// marker of a fresh id from `mint`, naming the PUT's `bucket`. Answers how many entries it wrote.
pub async fn index_fresh<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    security_domain: SecurityDomainId,
    fresh: &[(RecordId, Fingerprint)],
    mint: &MintCommit,
) -> usize {
    let mut written = 0usize;
    for (record, fp) in fresh {
        let key = fp.index_key(security_domain);
        let one = async {
            let mut txn = md
                .begin(scope, TxnOptions::publication(scope.deadline()))
                .await?;
            let current = match txn.get_for_update::<FingerprintIndexEntry>(&key).await {
                Ok(c) => c,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            let next = FingerprintIndexEntry::appended(
                current.as_ref().map(|c| &c.record),
                FingerprintCandidate {
                    record_id: record.as_bytes().to_vec(),
                    key_version: fp.key_version(),
                },
            );
            let Some(next) = next else {
                let _ = txn.rollback().await;
                return Ok(false);
            };
            if let Err(e) = txn.put_if_revision(&key, &next, current.map(|c| c.revision)) {
                let _ = txn.rollback().await;
                return Err(e);
            }
            commit_standalone(txn, mint, bucket).await.map(|()| true)
        }
        .await;
        match one {
            Ok(true) => written += 1,
            Ok(false) => {}
            Err(e) => {
                tracing::info!(
                    code = %e.code(),
                    "io.put: a dedup index append failed; the record stays unindexed (a missed dedup only)"
                );
            }
        }
    }
    written
}

/// The pure checks of a publication's dedup rows, before any transaction (`publication::precheck`): one root page of a
/// whole PUT (no chunks, inline, EC or copies); reused positions strictly increasing and within the record count;
/// every record named once; every fresh record one of the receipts.
///
/// # Errors
/// `ERR_INTERNAL` for a wiring fault no client can cause.
pub(crate) fn check_rows(req: &super::publication::PublishRequest<'_>) -> Result<(), NvStxError> {
    let Some(d) = req.dedup else {
        return Ok(());
    };
    let bad = || refuse(err::ERR_INTERNAL);
    if !req.chunks.is_empty() || req.inline.is_some() || req.ec.is_some() || req.copies.is_some() {
        return Err(bad());
    }
    let total = req
        .receipts
        .len()
        .checked_add(d.reused.len())
        .ok_or_else(bad)?;
    let mut last: Option<usize> = None;
    for (i, (p, r)) in d.reused.iter().enumerate() {
        if *p >= total
            || last.is_some_and(|l| l >= *p)
            || req.receipts.iter().any(|x| x.record_id == r.record_id)
            || d.reused[..i]
                .iter()
                .any(|(_, o)| o.record_id == r.record_id)
            || r.staging_pin.record != r.record_id
            || r.staging_pin.kind != PinKind::Staging
            || r.live_generation == 0
        {
            return Err(bad());
        }
        last = Some(*p);
    }
    if d.fresh
        .iter()
        .any(|(id, _)| !req.receipts.iter().any(|x| x.record_id == *id))
    {
        return Err(bad());
    }
    Ok(())
}

/// The dedup pins of a version transaction (SEAM-05 G9): each fresh record's self-pin (expected absent: the record is
/// new), and each reused record's `Staging` pin converted to this version's `Version` pin under `Guard::RecordLive` at
/// the live generation it was pinned at. A reuse whose record is no longer live is `ERR_INTERNAL` (its Staging pin
/// kept it from retiring, so only a lost pin gets here; `IO_REUSE_LOST` stays held): nothing commits.
///
/// # Errors
/// As above; the transaction's own failure class.
pub(crate) async fn publish_pins<T: GuardedTxn>(
    txn: &mut T,
    rows: &DedupRows,
    generation: &InternalGenerationId,
    committed_at_ns: i64,
) -> Result<(), NvStxError> {
    let created_ns = committed_at_ns.max(0);
    for (record, _) in &rows.fresh {
        // SEAM-05 INV-IO-34: the self-pin, so the owner's own version holds its record as a reuser's does
        txn.put_if_revision(
            &DedupRows::version_pin(*record, generation),
            &RecordPin {
                live_generation_at_pin: 1,
                created_ns,
                expires_ns: None,
            },
            None,
        )?;
    }
    for (_, r) in &rows.reused {
        let req = PinRequest {
            record: r.record_id,
            kind: PinKind::Version,
            holder: *generation.as_bytes(),
            live_generation: r.live_generation,
            created_ns,
            expires_ns: None,
        };
        // SEAM-05 INV-IO-13: G9, the reuse pin rechecked in the publishing transaction
        if let Err(e) = nv_stx_metadata::record_pins::convert_pin(txn, &req, &r.staging_pin).await {
            if e.code() == md::MD_CONFLICT {
                tracing::warn!(
                    err.code = "ERR_INTERNAL",
                    "io.put: a reused record is no longer live under its staging pin (G9); nothing is published"
                );
                return Err(refuse(err::ERR_INTERNAL));
            }
            return Err(e);
        }
    }
    Ok(())
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}
