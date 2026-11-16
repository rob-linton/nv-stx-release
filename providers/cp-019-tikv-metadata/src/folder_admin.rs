//! Folder-security metadata (S4.7, WP-D3-07; the XO's GO and format ruling of 13 November 2026): a bucket's
//! FolderSecurity `0x40` records and their SecurityDescriptor `0x41` records (SEAM-03 §3.4.4, §3.6.10; SEAM-14 §3.14),
//! behind the three nv-stx S3 extension operations the namespace owner calls (interim: owner;
//! `namespace.security-admin` replaces it when namespace role bindings land).
//!
//! - [`put_folder_security`] and [`delete_folder_security`] resolve the bucket by name inside the scope's namespace
//!   (BucketNameCatalog `0x02`, then an `Active` BucketRecord `0x03`, both read for update), read the prefix's folder
//!   row and its descriptor row for update, and on a create or delete walk the candidate explicit ancestors nearest
//!   first ([`ancestor_candidates`], at most 64, a deeper prefix refused `MD_BOUND_EXCEEDED` before anything is read),
//!   each read for update, stopping at the first present. They decide with [`plan_put`] / [`plan_delete`] and write, in
//!   one guarded transaction committed with a publication marker carrying the caller's `CommitId`:
//!   - the folder and descriptor rows (a create's descriptor under the caller's storage-minted `DescriptorId`);
//!   - (SEAM-03 §3.8 (b2)) on a create or delete, the nearest explicit ancestor's `guard_generation` + 1, or, with no
//!     explicit ancestor, `BucketPolicy(bucket)`: the BucketRecord's `bucket_policy_generation` + 1 and all S bucket
//!     stripes at it, exactly as a bucket-policy write advances it;
//!   - the `NsPolicy` bump (every one of the namespace's S stripes advanced, SEAM-14 §3.12), as the identity mappings'.
//!
//!   A put of the bytes already stored commits nothing and answers the stored rows.
//!
//!   (S4.7 folder ACL slice A) Each returns the change's commit timestamp (none for a put that commits nothing), so the
//!   caller drains this broker's writers that started before it before answering, as a bucket-policy change does
//!   (SEAM-05 G2, OD-IO-05 option 2: `TikvAuthority::drain_writers_before`): a guarded DELETE decided under the old
//!   descriptor commits, or is refused, before the change is acknowledged.
//! - [`get_folder_security`] is point reads at one snapshot: the bucket, the folder row, its descriptor row.
//!
//! An absent bucket, a bucket that is not `Active` and an absent record are all `ERR_CONCEALED_NOT_FOUND`. Every key
//! derives from the scope (INV-MD-02): another namespace's bucket of the same name, or its folder of the same prefix, is
//! another key, so it is simply absent here (SEAM-14 INV-AUZ-26).

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketRecordKey, CommitOutcome, FolderSecurityKey, GuardedTxn, MarkerPut,
    MdError, MetadataAuthority, MetadataScope, OP_DELETE_FOLDER_SECURITY, OP_GET_FOLDER_SECURITY,
    OP_PUT_FOLDER_SECURITY, PolicyStripeKey, STRIPES, ScopePurpose, SecurityDescriptorKey,
    StripeScope, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::folder_security::{
    AncestorBump, AncestorRefused, FolderPlan, FolderRefused, FolderSecurity, MAX_DESCRIPTOR_BYTES,
    SecurityDescriptorBody, ancestor_candidates, is_exact_prefix, plan_delete, plan_put,
};
use nv_stx_metadata::records::policy_state::{BucketNameEntry, BucketRecord, BucketState};
use nv_stx_metadata::records::publication::{MarkerOutcome, PolicyStripe, PublicationMarker};
use nv_stx_types::context::OperationCode;
use nv_stx_types::id::{BucketId, CommitId, DescriptorId};

/// A folder-security create or replace.
pub struct PutFolderSecurityRequest<'a> {
    /// A `FolderSecurityAdmin` scope with operation `PutFolderSecurity`
    /// ([`MetadataScope::for_folder_security_admin`]).
    pub scope: &'a MetadataScope,
    /// The bucket's name, resolved inside the scope's namespace.
    pub bucket_name: &'a [u8],
    /// The exact prefix.
    pub prefix: &'a [u8],
    /// The canonical self-relative descriptor the PUT path validated, 1..=[`MAX_DESCRIPTOR_BYTES`] bytes.
    pub canonical: &'a [u8],
    /// The storage-minted `DescriptorId` a create uses (a replace keeps the stored one).
    pub new_descriptor: DescriptorId,
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
}

/// A folder-security delete.
pub struct DeleteFolderSecurityRequest<'a> {
    /// A `FolderSecurityAdmin` scope with operation `DeleteFolderSecurity`.
    pub scope: &'a MetadataScope,
    /// The bucket's name.
    pub bucket_name: &'a [u8],
    /// The exact prefix.
    pub prefix: &'a [u8],
    /// The storage-minted commit identity.
    pub commit_id: CommitId,
}

/// One stored folder record with its descriptor record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredFolderSecurity {
    /// The FolderSecurity `0x40` row.
    pub folder: FolderSecurity,
    /// The SecurityDescriptor `0x41` row it names.
    pub descriptor: SecurityDescriptorBody,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(code).build()
}

fn integrity(what: &'static str) -> MdError {
    // SEAM-18 INV-TEL-10: bucket names, prefixes and descriptors are tenant data and are never logged
    tracing::error!(check = what, "folder admin found malformed folder state");
    nv_stx_metadata::MdCodecError::ValueMalformed(what).into()
}

fn check_scope(scope: &MetadataScope, op: OperationCode) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: the purpose and operation come from the kernel-minted context only
    if scope.purpose() != ScopePurpose::FolderSecurityAdmin || scope.operation() != Some(op) {
        return Err(refuse(md::MD_SCOPE_VIOLATION));
    }
    Ok(())
}

fn refused(r: FolderRefused) -> MdError {
    match r {
        FolderRefused::NotFound => refuse(err::ERR_CONCEALED_NOT_FOUND),
        FolderRefused::Inconsistent => {
            integrity("a folder record and its descriptor record disagree")
        }
        FolderRefused::Exhausted => integrity("a folder generation is exhausted"),
    }
}

/// The candidate ancestors, checked before anything is read.
fn candidates(prefix: &[u8]) -> Result<Vec<&[u8]>, MdError> {
    // at most 64 explicit ancestors; a deeper prefix is refused, never truncated (SEAM-14 §3.14)
    ancestor_candidates(prefix).map_err(|r| match r {
        AncestorRefused::Prefix => refuse(md::MD_VALUE_MALFORMED),
        AncestorRefused::TooDeep => refuse(md::MD_BOUND_EXCEEDED),
    })
}

/// The marker of a folder commit: the caller's `CommitId`, outcome `Committed`; bucket and generation carry the bucket's
/// and the descriptor's ID bytes (non-zero 16-byte values).
fn marker(bucket: BucketId, descriptor: &[u8], commit_id: CommitId) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: Vec::new(),
        generation: descriptor.to_vec(),
        expires_after_ns: 0,
    }
}

fn descriptor_id(f: &FolderSecurity) -> Result<DescriptorId, MdError> {
    let id: [u8; 16] = f
        .descriptor_id
        .as_slice()
        .try_into()
        .map_err(|_| integrity("a folder descriptor_id is not 16 bytes"))?;
    DescriptorId::from_bytes(id).map_err(|_| integrity("a folder descriptor_id is not an ID"))
}

/// The bucket `name` names in the scope's namespace, `Active`, with its record and revision; `for_update` reads both
/// rows for update.
async fn bucket<T: GuardedTxn>(
    txn: &mut T,
    name: &[u8],
    for_update: bool,
) -> Result<(BucketId, BucketRecord, u64), MdError> {
    let name_key = BucketNameKey {
        name: name.to_vec(),
    };
    // SEAM-03 INV-MD-02: the name resolves inside the scope's namespace only, so another namespace's bucket of this
    // name is absent here, concealed exactly like a bucket that does not exist
    let entry = if for_update {
        txn.get_for_update::<BucketNameEntry>(&name_key).await?
    } else {
        txn.get::<BucketNameEntry>(&name_key).await?
    };
    let Some(entry) = entry else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    let id = crate::bucket_admin::catalog_bucket(&entry.record)?;
    let record_key = BucketRecordKey { bucket: id };
    let record = if for_update {
        txn.get_for_update::<BucketRecord>(&record_key).await?
    } else {
        txn.get::<BucketRecord>(&record_key).await?
    };
    match record {
        Some(r) if r.record.state == BucketState::Active as i32 => Ok((id, r.record, r.revision)),
        _ => Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

/// The prefix's folder row and its descriptor row, read for update.
async fn current<T: GuardedTxn>(
    txn: &mut T,
    key: &FolderSecurityKey,
) -> Result<(Option<FolderSecurity>, Option<SecurityDescriptorBody>), MdError> {
    let folder = txn
        .get_for_update::<FolderSecurity>(key)
        .await?
        .map(|v| v.record);
    let descriptor = match &folder {
        Some(f) => txn
            .get_for_update::<SecurityDescriptorBody>(&SecurityDescriptorKey {
                descriptor: descriptor_id(f)?,
            })
            .await?
            .map(|v| v.record),
        None => None,
    };
    Ok((folder, descriptor))
}

/// The nearest explicit ancestor's prefix and row: each candidate read for update, nearest first, so a concurrent
/// create of an intermediate folder conflicts with this transaction instead of slipping past the (b2) bump.
async fn nearest_ancestor<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    candidates: &[&[u8]],
) -> Result<Option<(Vec<u8>, FolderSecurity)>, MdError> {
    for c in candidates {
        let key = FolderSecurityKey {
            bucket,
            prefix: c.to_vec(),
        };
        if let Some(v) = txn.get_for_update::<FolderSecurity>(&key).await? {
            return Ok(Some((c.to_vec(), v.record)));
        }
    }
    Ok(None)
}

/// Writes `plan`, its (b2) bump and the `NsPolicy` bump; nothing is committed.
async fn stage_plan<T: GuardedTxn>(
    txn: &mut T,
    key: &FolderSecurityKey,
    plan: &FolderPlan,
    bucket: (BucketId, &BucketRecord, u64),
) -> Result<(), MdError> {
    match &plan.folder {
        Some(f) => txn.put(key, f)?,
        None => txn.delete::<FolderSecurity>(key)?,
    }
    if let Some(d) = &plan.descriptor {
        let id: [u8; 16] = d
            .descriptor_id
            .as_slice()
            .try_into()
            .map_err(|_| integrity("a descriptor_id is not 16 bytes"))?;
        let descriptor =
            DescriptorId::from_bytes(id).map_err(|_| integrity("a descriptor_id is not an ID"))?;
        txn.put(&SecurityDescriptorKey { descriptor }, d)?;
    }
    if let Some(id) = plan.delete_descriptor {
        let descriptor =
            DescriptorId::from_bytes(id).map_err(|_| integrity("a descriptor_id is not an ID"))?;
        txn.delete::<SecurityDescriptorBody>(&SecurityDescriptorKey { descriptor })?;
    }
    let (bucket_id, record, revision) = bucket;
    match &plan.bump {
        AncestorBump::None => {}
        // SEAM-03 INV-MD-16: (b2) the nearest explicit ancestor's own guard, read for update in this transaction
        AncestorBump::Folder { prefix, record: a } => {
            txn.put(
                &FolderSecurityKey {
                    bucket: bucket_id,
                    prefix: prefix.clone(),
                },
                a,
            )?;
        }
        // SEAM-03 INV-MD-16: (b2) no explicit ancestor, so BucketPolicy(bucket) advances as a policy write advances it,
        // the record's generation and all S stripes at it, so every decision under the bucket conflicts
        AncestorBump::BucketPolicy => {
            let next = record
                .bucket_policy_generation
                .checked_add(1)
                .ok_or_else(|| integrity("the bucket policy generation is exhausted"))?;
            // the read-modify-write keeps every other field of the record read for update
            let mut bumped = record.clone();
            bumped.bucket_policy_generation = next;
            // (SEAM-03 §3.16, S4.7) the bucket's first folder create always takes this path (no folder exists, so no
            // explicit ancestor), and it opens the ReadPolicyState folder gate for good: `folders_ever` is never
            // cleared, so a delete (which also lands here) keeps it, and setting it on every bump only fails closed
            bumped.folders_ever = true;
            txn.put_if_revision(
                &BucketRecordKey { bucket: bucket_id },
                &bumped,
                Some(revision),
            )?;
            for stripe in 0..STRIPES {
                txn.put(
                    &PolicyStripeKey {
                        scope: StripeScope::Bucket(bucket_id),
                        stripe,
                    },
                    &PolicyStripe {
                        policy_generation: next,
                    },
                )?;
            }
        }
    }
    // per SEAM-14 §3.14 and §3.12, a folder-security change advances NsPolicy too (as an identity-mapping change does),
    // so every decision, cache entry and capability bound to the old namespace policy is refused at acceptance; stripe
    // 0 is read for update, so two changes conflict
    let stripe0 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    };
    let now = txn
        .get_for_update::<PolicyStripe>(&stripe0)
        .await?
        .map_or(0, |v| v.record.policy_generation);
    let next = now
        .checked_add(1)
        .ok_or_else(|| integrity("the namespace policy generation is exhausted"))?;
    for stripe in 0..STRIPES {
        txn.put(
            &PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            },
            &PolicyStripe {
                policy_generation: next,
            },
        )?;
    }
    Ok(())
}

/// Commits the staged change (`Some(commit_ts)`) or rolls back one with nothing to write (`None`).
async fn commit_or_rollback<A: MetadataAuthority>(
    txn: A::Txn<'_>,
    staged: Result<Option<PublicationMarker>, MdError>,
) -> Result<Option<u64>, MdError> {
    match staged {
        // D37 K1: no object is published; the marker stays at `0x16 commit_id`
        Ok(Some(m)) => {
            let CommitOutcome::Committed { commit_ts } =
                commit_placed(txn, MarkerPut::standalone, m).await?;
            Ok(Some(commit_ts))
        }
        Ok(None) => {
            let _ = txn.rollback().await;
            Ok(None)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Creates or replaces one exact prefix's folder security in one guarded transaction (module doc). Returns the stored
/// rows and the commit timestamp; a put of the bytes already stored commits nothing and returns the stored rows with no
/// timestamp.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a `FolderSecurityAdmin` scope with operation `PutFolderSecurity`; before anything is read.
/// - `MD_VALUE_MALFORMED`: an empty or over-long prefix, or an empty descriptor; `MD_BOUND_EXCEEDED`: a descriptor over
///   [`MAX_DESCRIPTOR_BYTES`] or a prefix with more than 64 candidate ancestors; each before anything is read.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of that name in the scope's namespace.
/// - `MD_VALUE_MALFORMED`: a stored folder whose descriptor row is missing or at another generation.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn put_folder_security<A: MetadataAuthority>(
    authority: &A,
    req: &PutFolderSecurityRequest<'_>,
) -> Result<(StoredFolderSecurity, Option<u64>), MdError> {
    check_scope(req.scope, OP_PUT_FOLDER_SECURITY)?;
    let cands = candidates(req.prefix)?;
    if req.canonical.is_empty() {
        return Err(refuse(md::MD_VALUE_MALFORMED));
    }
    // SEAM-03 INV-MD-38: the §3.6.10 bound, before anything is read (the decode refuses it too)
    if req.canonical.len() > MAX_DESCRIPTOR_BYTES {
        return Err(refuse(md::MD_BOUND_EXCEEDED));
    }
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    let staged = async {
        let (bucket_id, record, revision) = bucket(&mut txn, req.bucket_name, true).await?;
        let key = FolderSecurityKey {
            bucket: bucket_id,
            prefix: req.prefix.to_vec(),
        };
        let (folder, descriptor) = current(&mut txn, &key).await?;
        // the ancestor matters to a create only (a replace bumps its own guard)
        let ancestor = if folder.is_none() {
            nearest_ancestor(&mut txn, bucket_id, &cands).await?
        } else {
            None
        };
        let plan = plan_put(
            folder.as_ref(),
            descriptor.as_ref(),
            ancestor.as_ref().map(|(p, a)| (p.as_slice(), a)),
            *req.new_descriptor.as_bytes(),
            req.canonical,
        )
        .map_err(refused)?;
        let Some(plan) = plan else {
            // the bytes already stored: nothing to write
            let (Some(folder), Some(descriptor)) = (folder, descriptor) else {
                return Err(integrity("an unchanged folder without its rows"));
            };
            return Ok((None, StoredFolderSecurity { folder, descriptor }));
        };
        let (Some(f), Some(d)) = (plan.folder.clone(), plan.descriptor.clone()) else {
            return Err(integrity("a put plan without its rows"));
        };
        // SEAM-03 INV-MD-38: a writer never stores what a reader refuses
        nv_stx_metadata::records::publication::encode_body(&f)?;
        nv_stx_metadata::records::publication::encode_body(&d)?;
        stage_plan(&mut txn, &key, &plan, (bucket_id, &record, revision)).await?;
        Ok((
            Some(marker(bucket_id, &d.descriptor_id, req.commit_id)),
            StoredFolderSecurity {
                folder: f,
                descriptor: d,
            },
        ))
    }
    .await;
    match staged {
        Ok((m, stored)) => {
            let commit_ts = commit_or_rollback::<A>(txn, Ok(m)).await?;
            Ok((stored, commit_ts))
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Deletes one exact prefix's folder security in one guarded transaction: both rows go, with the (b2) bump and the
/// `NsPolicy` bump. Returns the commit timestamp.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a `FolderSecurityAdmin` scope with operation `DeleteFolderSecurity`.
/// - `MD_VALUE_MALFORMED` / `MD_BOUND_EXCEEDED`: as [`put_folder_security`]'s prefix checks.
/// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of that name, or no record at the prefix, in the scope's namespace.
/// - `MD_VALUE_MALFORMED`, `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn delete_folder_security<A: MetadataAuthority>(
    authority: &A,
    req: &DeleteFolderSecurityRequest<'_>,
) -> Result<u64, MdError> {
    check_scope(req.scope, OP_DELETE_FOLDER_SECURITY)?;
    let cands = candidates(req.prefix)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    let staged = async {
        let (bucket_id, record, revision) = bucket(&mut txn, req.bucket_name, true).await?;
        let key = FolderSecurityKey {
            bucket: bucket_id,
            prefix: req.prefix.to_vec(),
        };
        let (folder, descriptor) = current(&mut txn, &key).await?;
        if folder.is_none() {
            return Err(refused(FolderRefused::NotFound));
        }
        let ancestor = nearest_ancestor(&mut txn, bucket_id, &cands).await?;
        let plan = plan_delete(
            folder.as_ref(),
            descriptor.as_ref(),
            ancestor.as_ref().map(|(p, a)| (p.as_slice(), a)),
        )
        .map_err(refused)?;
        let id = plan
            .delete_descriptor
            .ok_or_else(|| integrity("a delete plan without its descriptor"))?;
        stage_plan(&mut txn, &key, &plan, (bucket_id, &record, revision)).await?;
        Ok(Some(marker(bucket_id, &id, req.commit_id)))
    }
    .await;
    // a delete always stages its rows, so it commits or fails
    commit_or_rollback::<A>(txn, staged)
        .await?
        .ok_or_else(|| integrity("a delete committed nothing"))
}

/// One exact prefix's folder security, `None` when it has none (point reads at one snapshot; nothing is written).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another scope; `MD_VALUE_MALFORMED` for a prefix that names no record or a stored folder
/// whose descriptor row is missing or at another generation; `ERR_CONCEALED_NOT_FOUND` for no `Active` bucket of that
/// name; the store's failure class.
pub async fn get_folder_security<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    bucket_name: &[u8],
    prefix: &[u8],
) -> Result<Option<StoredFolderSecurity>, MdError> {
    check_scope(scope, OP_GET_FOLDER_SECURITY)?;
    if !is_exact_prefix(prefix) {
        return Err(refuse(md::MD_VALUE_MALFORMED));
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = async {
        let (bucket_id, _, _) = bucket(&mut txn, bucket_name, false).await?;
        let key = FolderSecurityKey {
            bucket: bucket_id,
            prefix: prefix.to_vec(),
        };
        let Some(folder) = txn.get::<FolderSecurity>(&key).await?.map(|v| v.record) else {
            return Ok(None);
        };
        let descriptor = txn
            .get::<SecurityDescriptorBody>(&SecurityDescriptorKey {
                descriptor: descriptor_id(&folder)?,
            })
            .await?
            .map(|v| v.record);
        match descriptor {
            Some(d)
                if d.descriptor_id == folder.descriptor_id
                    && d.generation == folder.descriptor_generation =>
            {
                Ok(Some(StoredFolderSecurity {
                    folder,
                    descriptor: d,
                }))
            }
            _ => Err(refused(FolderRefused::Inconsistent)),
        }
    }
    .await;
    // read only: nothing to commit, whatever the outcome
    let _ = txn.rollback().await;
    read
}

// The unit half is `folder_admin_tests.rs`, a child of `bucket_admin`'s tests (it shares their in-memory authority).
