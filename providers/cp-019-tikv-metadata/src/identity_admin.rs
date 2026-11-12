//! Identity-mapping metadata (S4.7, WP-D3-07 task 2; XO ruling (d) of 12 November 2026): a namespace's SID realm,
//! the IdentityMapping `0x07` subject and SID lookup rows (SEAM-03 §3.4.4, SEAM-14 §3.14), behind the four nv-stx S3
//! extension operations the namespace owner calls (interim: owner; `namespace.security-admin` replaces it when
//! namespace role bindings land).
//!
//! - [`put_identity_mapping`] and [`delete_identity_mapping`] read the subject row, its SID row and the requested
//!   SID's row for update, decide with [`plan_put`] / [`plan_delete`], and write the plan with the `NsPolicy` guard
//!   bump (every one of the namespace's `S` stripes advanced, SEAM-14 §3.12) in one guarded transaction committed with
//!   a publication marker carrying the caller's `CommitId`. A SID that names, or once named, another subject is
//!   `AUZ_SID_IN_USE` with nothing written; an old SID row stays `Retired`, never deleted or re-pointed.
//! - [`get_identity_mapping`] is one point read; [`list_identity_mappings`] scans the subject rows only (one
//!   `subject_kind` lead at a time, never the `0xFF` SID rows).
//!
//! Every key derives from the scope (INV-MD-02): another namespace's mapping of the same subject or SID is another key,
//! so it is simply absent here (CT-AUZ-24, no cross-namespace effect).

use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, IdentityMappingKey, MarkerPut, MdError, MetadataAuthority,
    MetadataScope, OP_DELETE_IDENTITY_MAPPING, OP_GET_IDENTITY_MAPPING, OP_LIST_IDENTITY_MAPPINGS,
    OP_PUT_IDENTITY_MAPPING, PolicyStripeKey, STRIPES, ScopePurpose, ScopedRange, SidLookupKey,
    StripeScope, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::identity_mapping::{
    IdentityMapping, MappingPlan, MappingRefused, MappingRequest, SidLookup, SubjectKind,
    is_binary_sid, plan_delete, plan_put,
};
use nv_stx_metadata::records::publication::{MarkerOutcome, PolicyStripe, PublicationMarker};
use nv_stx_types::context::OperationCode;
use nv_stx_types::id::CommitId;

/// The most subject rows one list page returns: one scan's bound (SEAM-03 §3.7 `MAX_SCAN_READ`).
pub const LIST_PAGE_MAX: u32 = nv_stx_metadata::authority::MAX_SCAN_READ;

/// A mapping create or change.
pub struct PutIdentityMappingRequest<'a> {
    /// An `IdentityAdmin` scope with operation `PutIdentityMapping` ([`MetadataScope::for_identity_admin`]).
    pub scope: &'a MetadataScope,
    pub kind: SubjectKind,
    pub subject: [u8; 16],
    /// The SID, MS-DTYP binary form.
    pub sid: &'a [u8],
    pub valid_from_ms: u64,
    /// 0 = no end.
    pub valid_until_ms: u64,
    /// The storage-minted commit identity the publication marker carries.
    pub commit_id: CommitId,
}

/// A mapping delete.
pub struct DeleteIdentityMappingRequest<'a> {
    /// An `IdentityAdmin` scope with operation `DeleteIdentityMapping`.
    pub scope: &'a MetadataScope,
    pub kind: SubjectKind,
    pub subject: [u8; 16],
    pub commit_id: CommitId,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(code).build()
}

fn integrity(what: &'static str) -> MdError {
    // SEAM-18 INV-TEL-10: subjects and SIDs are tenant data and are never logged; the check names itself
    tracing::error!(check = what, "identity admin found malformed mapping state");
    nv_stx_metadata::MdCodecError::ValueMalformed(what).into()
}

fn check_scope(scope: &MetadataScope, op: OperationCode) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: the purpose and operation come from the kernel-minted context only
    if scope.purpose() != ScopePurpose::IdentityAdmin || scope.operation() != Some(op) {
        return Err(refuse(md::MD_SCOPE_VIOLATION));
    }
    Ok(())
}

fn refused(r: MappingRefused) -> MdError {
    match r {
        // per SEAM-14 §3.14, a SID names at most one subject, ever, within the namespace
        MappingRefused::SidInUse => refuse(auz::AUZ_SID_IN_USE),
        MappingRefused::NotFound => refuse(err::ERR_CONCEALED_NOT_FOUND),
        MappingRefused::Inconsistent => {
            integrity("an identity mapping's subject and SID rows disagree")
        }
    }
}

/// The marker of a mapping commit: the caller's `CommitId`, outcome `Committed`; bucket and generation carry the
/// subject's ID bytes (non-zero 16-byte values), as [`crate::principal_admin`]'s marker carries the principal's.
fn marker(subject: &[u8; 16], commit_id: CommitId) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: subject.to_vec(),
        key: Vec::new(),
        generation: subject.to_vec(),
        expires_after_ns: 0,
    }
}

/// The subject row and its SID row, read for update.
async fn current<T: GuardedTxn>(
    txn: &mut T,
    kind: SubjectKind,
    subject: [u8; 16],
) -> Result<(Option<IdentityMapping>, Option<SidLookup>), MdError> {
    let cur = txn
        .get_for_update::<IdentityMapping>(&IdentityMappingKey { kind, subject })
        .await?
        .map(|v| v.record);
    let row = match &cur {
        Some(c) => txn
            .get_for_update::<SidLookup>(&SidLookupKey { sid: c.sid.clone() })
            .await?
            .map(|v| v.record),
        None => None,
    };
    Ok((cur, row))
}

/// Writes `plan` and the `NsPolicy` bump; nothing is committed.
async fn stage_plan<T: GuardedTxn>(
    txn: &mut T,
    kind: SubjectKind,
    subject: [u8; 16],
    plan: &MappingPlan,
) -> Result<(), MdError> {
    let key = IdentityMappingKey { kind, subject };
    match &plan.subject_row {
        Some(m) => txn.put(&key, m)?,
        None => txn.delete::<IdentityMapping>(&key)?,
    }
    for (sid, row) in &plan.sid_rows {
        txn.put(&SidLookupKey { sid: sid.clone() }, row)?;
    }
    // per SEAM-14 §3.14 and §3.12, a mapping change advances NsPolicy, so every decision, cache entry and capability bound to
    // the old SID realm is refused at acceptance; stripe 0 is read for update, so two changes conflict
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

async fn commit_or_rollback<A: MetadataAuthority>(
    txn: A::Txn<'_>,
    staged: Result<Option<PublicationMarker>, MdError>,
) -> Result<bool, MdError> {
    match staged {
        // D37 K1: no object is published; the marker stays at `0x16 commit_id`
        Ok(Some(m)) => {
            let CommitOutcome::Committed { .. } =
                commit_placed(txn, MarkerPut::standalone, m).await?;
            Ok(true)
        }
        Ok(None) => {
            let _ = txn.rollback().await;
            Ok(false)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Creates or changes one subject's mapping in one guarded transaction (module doc). Returns the stored subject row;
/// a request that changes nothing commits nothing and returns the current row.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not an `IdentityAdmin` scope with operation `PutIdentityMapping`, or no principal; before
///   anything is read.
/// - `MD_VALUE_MALFORMED`: a SID that is not binary, or validity the row refuses; before anything is read.
/// - `AUZ_SID_IN_USE`: the SID names, or once named, another subject in the namespace; nothing written.
/// - `MD_VALUE_MALFORMED`: a stored subject row whose SID row is missing or names another subject.
/// - `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn put_identity_mapping<A: MetadataAuthority>(
    authority: &A,
    req: &PutIdentityMappingRequest<'_>,
) -> Result<IdentityMapping, MdError> {
    check_scope(req.scope, OP_PUT_IDENTITY_MAPPING)?;
    // per SEAM-14 §3.14 (provenance Admin), the writer is the context's principal; a scope with none never writes
    let admin = *req
        .scope
        .principal()
        .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?
        .principal
        .as_bytes();
    if !is_binary_sid(req.sid) {
        return Err(refuse(md::MD_VALUE_MALFORMED));
    }
    let mreq = MappingRequest {
        kind: req.kind,
        subject: req.subject,
        sid: req.sid,
        valid_from_ms: req.valid_from_ms,
        valid_until_ms: req.valid_until_ms,
        admin,
    };
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    let staged = async {
        let (cur, cur_row) = current(&mut txn, req.kind, req.subject).await?;
        let target = txn
            .get_for_update::<SidLookup>(&SidLookupKey {
                sid: req.sid.to_vec(),
            })
            .await?
            .map(|v| v.record);
        let plan =
            plan_put(&mreq, cur.as_ref(), cur_row.as_ref(), target.as_ref()).map_err(refused)?;
        let stored = plan
            .subject_row
            .clone()
            .ok_or_else(|| integrity("a put plan without a subject row"))?;
        if plan.sid_rows.is_empty() {
            return Ok((None, stored));
        }
        // SEAM-03 INV-MD-38: a writer never stores what a reader refuses
        nv_stx_metadata::records::publication::encode_body(&stored)?;
        stage_plan(&mut txn, req.kind, req.subject, &plan).await?;
        Ok((Some(marker(&req.subject, req.commit_id)), stored))
    }
    .await;
    match staged {
        Ok((m, stored)) => {
            commit_or_rollback::<A>(txn, Ok(m)).await?;
            Ok(stored)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Deletes one subject's mapping in one guarded transaction: the subject row goes, its SID row stays `Retired`.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not an `IdentityAdmin` scope with operation `DeleteIdentityMapping`.
/// - `ERR_CONCEALED_NOT_FOUND`: the subject has no mapping in the scope's namespace.
/// - `MD_VALUE_MALFORMED`, `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn delete_identity_mapping<A: MetadataAuthority>(
    authority: &A,
    req: &DeleteIdentityMappingRequest<'_>,
) -> Result<(), MdError> {
    check_scope(req.scope, OP_DELETE_IDENTITY_MAPPING)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    let staged = async {
        let (cur, cur_row) = current(&mut txn, req.kind, req.subject).await?;
        let plan =
            plan_delete(req.kind, &req.subject, cur.as_ref(), cur_row.as_ref()).map_err(refused)?;
        stage_plan(&mut txn, req.kind, req.subject, &plan).await?;
        Ok(Some(marker(&req.subject, req.commit_id)))
    }
    .await;
    commit_or_rollback::<A>(txn, staged).await.map(|_| ())
}

/// One subject's mapping, `None` when it has none (a point read; nothing is written).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another scope; the store's failure class.
pub async fn get_identity_mapping<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    kind: SubjectKind,
    subject: [u8; 16],
) -> Result<Option<IdentityMapping>, MdError> {
    check_scope(scope, OP_GET_IDENTITY_MAPPING)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = txn
        .get::<IdentityMapping>(&IdentityMappingKey { kind, subject })
        .await;
    // read only: nothing to commit, whatever the outcome
    let _ = txn.rollback().await;
    Ok(read?.map(|v| v.record))
}

/// Up to `limit` (1..=[`LIST_PAGE_MAX`]) subject rows in key order (principals, then groups), strictly after `after`
/// when given; `true` with a full page when more may follow.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another scope; `MD_BOUND_EXCEEDED` for a `limit` out of range; the store's failure class.
pub async fn list_identity_mappings<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    after: Option<IdentityMappingKey>,
    limit: u32,
) -> Result<(Vec<IdentityMapping>, bool), MdError> {
    check_scope(scope, OP_LIST_IDENTITY_MAPPINGS)?;
    if limit == 0 || limit > LIST_PAGE_MAX {
        return Err(refuse(md::MD_BOUND_EXCEEDED));
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = async {
        let mut out = Vec::new();
        for kind in [SubjectKind::Principal, SubjectKind::Group] {
            // resume inside the kind the cursor names; skip kinds before it
            let range = match after {
                Some(a) if a.kind > kind => continue,
                Some(a) if a.kind == kind => ScopedRange::lead_byte(kind.code()).after(a),
                _ => ScopedRange::lead_byte(kind.code()),
            };
            let want = limit - u32::try_from(out.len()).unwrap_or(limit);
            if want == 0 {
                break;
            }
            let rows = txn.scan::<IdentityMapping>(&range, want).await?;
            out.extend(rows.into_iter().map(|(_, v)| v.record));
        }
        Ok::<_, MdError>(out)
    }
    .await;
    let _ = txn.rollback().await;
    let rows = read?;
    let full = u32::try_from(rows.len()).is_ok_and(|n| n == limit);
    Ok((rows, full))
}

// The unit half is `identity_admin_tests.rs`, a child of `bucket_admin`'s tests (it shares their in-memory authority).
