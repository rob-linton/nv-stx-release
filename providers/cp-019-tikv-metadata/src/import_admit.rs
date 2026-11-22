//! S4.18 T5-2: a namespace import's admission (SEAM-24 §3.16 `ImportAdmission`, CT-BAK-30; SEAM-03 §3.6 ImportRecord
//! `0xB0` kind `0x08`), ONE transaction under the destination namespace's [`ScopePurpose::ImportAdmit`] scope
//! (purpose 56, nv-stx5's allocation) of a kernel-minted grant.
//!
//! [`TikvAuthority::admit_import`]:
//! 1. Only a self-marked `ImportAdmit` scope whose actor is the request's (`MD_SCOPE_VIOLATION`).
//! 2. A replay of the request's Idempotency `0x0B` key answers the first admission from its ImportRecord (another
//!    binding digest is `ERR_IDEMPOTENCY_KEY_REUSED`); nothing is written.
//! 3. The destination namespace's fence `0x0F` must be `Active`; anything else (absent included) is
//!    `ERR_CONCEALED_NOT_FOUND`, with no record written (nv-stx5's ruling: an inactive destination is a concealed 404).
//! 4. The Destination `0x0E` row `dest_id` under the scope's own key, the cp-005 provider's, purpose E-11; absent
//!    (another namespace's `dest_id` is not under this key) or held by anyone else: `ERR_CONCEALED_NOT_FOUND`.
//! 5. Each mapped destination bucket by name `0x02` and record `0x03`; a bucket that is not there or not `Active` is
//!    simply not a destination bucket, so I5 refuses the mapping.
//! 6. The pure `nv_stx_backup::import::admit` (I1-I5) over the facts: the destination's (step 3, the scope's tenant and
//!    namespace, baseline trust class: v1 has no confidential namespace, OD-BAK-24) and the caller's (the verified
//!    package header and manifest; storage verified them before this call, SEAM-24 I2).
//! 7. The ImportRecord inserted (`Admitted` with the mapping and bucket IDs, or `Refused` with the first failed check
//!    and its code), the caller's audit row (`bak.import.admitted` or `bak.import.refused`, partition 0) emitted and the
//!    `0x0B` record written (202 for both: the import exists, `refused` or not), naming the import, all in one self-marked commit.
//!
//! The import ID is the storage kernel's, passed in; CP-019 never chooses one. A refusal commits its record: the import
//! is then visible by its ID with state `refused` and the code (SEAM-24 §3.16, the GET answer).

use nv_stx_backup::import::{
    BucketMapping, ImportDestination, ImportFacts, ImportRefusal, ImportSource, admit,
};
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketRecordKey, DestinationKey, GuardedTxn, IdempotencyRecordKey,
    ImportRecordKey, MdError, MetadataAuthority, MetadataScope, NamespaceFenceKey,
    OutboxEventDraft, OutboxPosition, TxnOptions,
};
use nv_stx_metadata::records::backup_import::{
    ImportBucketMapping, ImportRecord, STATE_ADMITTED, STATE_REFUSED,
};
use nv_stx_metadata::records::destination::{Destination, OWNER_PROVIDER, PURPOSE_E11_BACKUP};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};
use nv_stx_metadata::records::policy_state::{BucketNameEntry, BucketRecord, BucketState};
use nv_stx_types::id::{ImportId, NamespaceId, TenantId};
use nv_stx_types::lifecycle::NamespaceState;
use nv_stx_types::name::BucketName;
use nv_stx_types::profile::TrustClass;

use crate::authority::TikvAuthority;
use crate::backup_policy::BACKUP_PROVIDER;
use crate::namespace_profile::ProfileIdempotency;

/// What one admission asks for: the kernel-minted import ID, the Destination it read the package through, the verified
/// package facts and the operator's mapping.
#[derive(Clone, Copy, Debug)]
pub struct ImportAdmitRequest<'a> {
    /// The kernel-minted import ID (`im`).
    pub import: ImportId,
    /// The MD `0x0E` Destination row of the importing namespace the package was read through.
    pub dest_id: [u8; 16],
    /// The importing namespace's live trust class, from its profile in the snapshot the package was read under (I3);
    /// the caller has no default for it (nv-stx7 SEAM-14/24 ruling on #3639: fail closed).
    pub destination_trust_class: TrustClass,
    /// The source, as the verified header names it (meaningful only when `manifest_verified`).
    pub source: ImportSource,
    /// The package verified under the operator-supplied anchor (I2).
    pub manifest_verified: bool,
    /// The distinct source buckets the verified manifest names.
    pub package_buckets: &'a [BucketName],
    /// The operator's mapping, at most 64 entries (the route's bound; the record refuses more).
    pub mapping: &'a [BucketMapping],
    /// The verified manifest's object count (0 when it did not verify).
    pub objects_total: u64,
    /// SHA-256 of the stored manifest container.
    pub manifest_digest: [u8; 32],
    /// SHA-256 of the operator-supplied anchor SPKI (DER).
    pub anchor_spki_sha256: [u8; 32],
    /// The request's idempotency facts (its actor is the scope's).
    pub idem: &'a ProfileIdempotency,
}

/// What the caller's audit row of an admission names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitFacts {
    pub import: ImportId,
    /// `None`: admitted (`bak.import.admitted`); else the refusal (`bak.import.refused`).
    pub refusal: Option<ImportRefusal>,
}

/// The caller's audit row of one admission (partition 0) and its 16-byte SEAM-18 event ID.
pub trait AdmitAudit:
    FnOnce(&AdmitFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(&AdmitFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> AdmitAudit
    for F
{
}

/// The answer of an admission: the committed ImportRecord (admitted or refused), or the first one's on a replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportAdmitted {
    pub import: ImportId,
    pub record: ImportRecord,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// A replay of a committed admission under the same key and digest; nothing was written now.
    pub replayed: bool,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn concealed() -> MdError {
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], MdError> {
    <[u8; 16]>::try_from(b).map_err(|_| malformed(why))
}

/// The scope's tenant and namespace; a scope without both is refused.
fn scope_ns(scope: &MetadataScope) -> Result<(TenantId, NamespaceId), MdError> {
    match (scope.tenant_id(), scope.namespace_id()) {
        (Some(t), Some(n)) => Ok((t, n)),
        _ => Err(violation()),
    }
}

impl TikvAuthority {
    /// Admits (or refuses, with a record) `req.import` into the scope's namespace (module docs).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `ERR_CONCEALED_NOT_FOUND` (an inactive destination namespace, a Destination that is not
    /// this namespace's cp-005 E-11 row); `ERR_IDEMPOTENCY_KEY_REUSED`; `MD_VALUE_MALFORMED` (a mapping the record
    /// refuses); the audit closure's refusal; `MD_DEADLINE`; the store's class. Nothing is written on any of them.
    pub async fn admit_import<F: AdmitAudit>(
        &self,
        scope: &MetadataScope,
        req: ImportAdmitRequest<'_>,
        audit: F,
    ) -> Result<ImportAdmitted, MdError> {
        admit_import(self, scope, req, audit).await
    }
}

/// [`TikvAuthority::admit_import`] over any store.
pub(crate) async fn admit_import<A, F>(
    store: &A,
    scope: &MetadataScope,
    req: ImportAdmitRequest<'_>,
    audit: F,
) -> Result<ImportAdmitted, MdError>
where
    A: MetadataAuthority,
    F: AdmitAudit,
{
    let (t, n) = scope_ns(scope)?;
    // SEAM-03 INV-MD-02: only the import scope, with its own reconcile identity and the request's actor
    if scope.self_marked_commit().is_none() || scope.profile_actor() != Some(&req.idem.actor) {
        return Err(violation());
    }
    crate::count_versions::within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage(&mut txn, scope, &t, &n, req, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(o) if !o.replayed => txn.commit(None).await.map(|_| o).inspect_err(|e| {
            tracing::warn!(step = "commit", code = %e.code(), err = ?e, "cp-019: an import admission failed");
        }),
        Ok(o) => {
            let _ = txn.rollback().await;
            Ok(o)
        }
        Err(e) => {
            tracing::warn!(step = "stage", code = %e.code(), err = ?e, "cp-019: an import admission failed");
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<T: GuardedTxn, F: AdmitAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    t: &TenantId,
    n: &NamespaceId,
    req: ImportAdmitRequest<'_>,
    audit: F,
) -> Result<ImportAdmitted, MdError> {
    let idem = req.idem;
    let key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first admission, or refuses a changed request
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        return replay(txn, &prior.record, idem).await;
    }
    // SEAM-24 INV-BAK-19: I1: the destination's own fence (SEAM-06 §3.17), Active; anything else is concealed and
    // writes nothing (nv-stx5's ruling)
    match txn.get::<NamespaceFence>(&NamespaceFenceKey).await? {
        Some(f) if f.record.state()? == FenceState::Active => {}
        _ => {
            tracing::info!(
                "cp-019: import admit: the destination namespace is not Active; concealed"
            );
            return Err(concealed());
        }
    }
    // SEAM-24 INV-BAK-07: the package was read through THIS namespace's cp-005 E-11 Destination; another namespace's
    // dest_id is not under this key and answers as an absent one
    let dest = txn
        .get::<Destination>(&DestinationKey {
            dest_id: req.dest_id,
        })
        .await?;
    match dest {
        Some(d)
            if d.record.owner_kind == OWNER_PROVIDER
                && d.record.owner_provider == BACKUP_PROVIDER
                && d.record.purpose == PURPOSE_E11_BACKUP => {}
        _ => {
            tracing::info!(
                "cp-019: import admit: the Destination is not this namespace's cp-005 E-11 row; concealed"
            );
            return Err(concealed());
        }
    }
    // I5 (SEAM-24 §3.16): the mapped destination buckets that exist and are Active, with their IDs
    let mut existing: Vec<(BucketName, Vec<u8>)> = Vec::new();
    for m in req.mapping {
        if existing.iter().any(|(b, _)| b == &m.destination) {
            continue;
        }
        let Some(entry) = txn
            .get::<BucketNameEntry>(&BucketNameKey {
                name: m.destination.as_str().as_bytes().to_vec(),
            })
            .await?
        else {
            continue;
        };
        let id = id16(&entry.record.bucket_id, "bucket name entry bucket_id")?;
        let bucket = nv_stx_types::id::BucketId::from_bytes(id)
            .map_err(|_| malformed("bucket name entry bucket_id is not a BucketId"))?;
        if let Some(r) = txn.get::<BucketRecord>(&BucketRecordKey { bucket }).await?
            && r.record.state == BucketState::Active as i32
        {
            existing.push((m.destination.clone(), id.to_vec()));
        }
    }
    let destination_buckets: Vec<BucketName> = existing.iter().map(|(b, _)| b.clone()).collect();
    let facts = ImportFacts {
        destination: ImportDestination {
            tenant: *t,
            namespace: *n,
            state: NamespaceState::Active,
            // SEAM-24 INV-BAK-10: (I3) the live namespace's class (nv-stx7 ruling on #3639, 22 Nov), never a default: a
            // ConfidentialNamespace refuses a baseline package with BAK_TRUST_CLASS_MISMATCH
            trust_class: req.destination_trust_class,
        },
        source: req.source,
        manifest_verified: req.manifest_verified,
        // I4 (SEAM-24 §3.16): the route's authorization admitted the request before dispatch; a caller without the
        // action never reaches storage (the agent's concealed answer)
        import_authorized: true,
        package_buckets: req.package_buckets,
        mapping: req.mapping,
        destination_buckets: &destination_buckets,
    };
    let refusal = admit(&facts).err();
    let record = match refusal {
        None => ImportRecord {
            state: STATE_ADMITTED,
            mapping: req
                .mapping
                .iter()
                .map(|m| ImportBucketMapping {
                    source_bucket: m.source.as_str().into(),
                    destination_bucket: m.destination.as_str().into(),
                    destination_bucket_id: existing
                        .iter()
                        .find(|(b, _)| b == &m.destination)
                        .map(|(_, id)| id.clone())
                        .unwrap_or_default(),
                })
                .collect(),
            ..base_record(&req)
        },
        Some(r) => ImportRecord {
            state: STATE_REFUSED,
            check: check_no(r),
            code: r.code.name().into(),
            ..base_record(&req)
        },
    };
    // SEAM-03 INV-MD-02: insert-if-absent; the kernel's fresh import ID never names an existing row
    txn.put_if_revision(&ImportRecordKey { import: req.import }, &record, None)?;
    // SEAM-18 INV-TEL-02: the admission's T1 audit row commits with the record or not at all
    let (draft, audit_event_id) = audit(&AdmitFacts {
        import: req.import,
        refusal,
    })?;
    let at = txn
        .emit_all(vec![draft])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    let commit = scope.self_marked_commit().ok_or_else(violation)?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, naming the import a replay answers. Status 202 for both
    // outcomes (the record holds a 2xx only): a refusal also created the import, in state `refused`, and the caller
    // renders its problem document from the ImportRecord the first answer and every replay return
    txn.put_if_revision(
        &key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 202,
            etag_revision: None,
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.import.as_bytes().to_vec(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok(ImportAdmitted {
        import: req.import,
        record,
        audit: at,
        audit_event_id,
        replayed: false,
    })
}

/// The record fields every outcome shares.
fn base_record(req: &ImportAdmitRequest<'_>) -> ImportRecord {
    ImportRecord {
        import_id: req.import.as_bytes().to_vec(),
        export_id: req.source.export_id.as_bytes().to_vec(),
        dest_id: req.dest_id.to_vec(),
        state: 0,
        check: 0,
        code: String::new(),
        objects_total: req.objects_total,
        objects_published: 0,
        mapping: Vec::new(),
        manifest_digest: req.manifest_digest.to_vec(),
        anchor_spki_sha256: req.anchor_spki_sha256.to_vec(),
    }
}

/// The record's `check`: I1..I5 as 1..=5.
fn check_no(r: ImportRefusal) -> u32 {
    use nv_stx_backup::import::ImportCheck::*;
    match r.check {
        I1 => 1,
        I2 => 2,
        I3 => 3,
        I4 => 4,
        I5 => 5,
    }
}

/// The first admission's answer, from its idempotency record and ImportRecord.
async fn replay<T: GuardedTxn>(
    txn: &mut T,
    r: &IdempotencyRecord,
    idem: &ProfileIdempotency,
) -> Result<ImportAdmitted, MdError> {
    if r.binding_digest.as_slice() != idem.binding_digest {
        return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
    }
    let import = ImportId::from_bytes(id16(&r.resource_id, "idempotency resource_id")?)
        .map_err(|_| malformed("idempotency resource_id is not an ImportId"))?;
    let partition =
        u16::try_from(r.audit_partition).map_err(|_| malformed("audit partition above u16"))?;
    let record = txn
        .get::<ImportRecord>(&ImportRecordKey { import })
        .await?
        .ok_or_else(|| malformed("idempotency record names an import that is not there"))?
        .record;
    Ok(ImportAdmitted {
        import,
        record,
        audit: OutboxPosition {
            partition,
            commit_order: r.audit_commit_order,
        },
        audit_event_id: id16(&r.audit_event_id, "idempotency audit_event_id")?,
        replayed: true,
    })
}

// the tests run over bucket_admin_tests' in-memory store (`bucket_admin_tests.rs`, module `import_admit`)
