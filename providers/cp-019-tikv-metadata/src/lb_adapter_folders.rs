//! S4.7 (WP-D3-07; SEAM-03 §3.16 `ReadPolicyState` [PROPOSED], agreed with the SEAM-03 owner, XO ruling of 13 November
//! 2026): the folder half of `ReadPolicyState`, read in the request's one snapshot, inside the endpoint's namespace.
//!
//! - The gate is the answered bucket's `BucketRecord.folders_ever`, which `read_bucket` already read. With it false (or
//!   no answered bucket, or no prefix requested) nothing here runs, so the read set is exactly the one before S4.7.
//! - With it true: one point read per requested prefix (FolderSecurity `0x40` `(bucket, prefix)`, batched in one
//!   round). No scan and no enumeration: the request names one key's chain, which the shape check holds.
//! - Only when at least one prefix is `Present`: the nearest one's SecurityDescriptor `0x41` and the caller's
//!   IdentityMapping subject row (`0x07`, kind Principal, the verified credential's principal from its `0x08` record),
//!   then that row's SID lookup row (`0xFF`). No request field names a principal or a SID; groups are not read.
//!
//! Every key derives from the endpoint's scope (INV-MD-02), so another namespace's bucket of the same name, its
//! folders and its mappings are other keys and simply absent here (SEAM-14 INV-AUZ-26).
use core::num::NonZeroU64;

use nv_stx_metadata::authority::{
    FolderSecurityKey, IdentityMappingKey, MdError, NamespaceKey as _, S3CredentialByIdKey,
    S3CredentialKey, SecurityDescriptorKey, SidLookupKey,
};
use nv_stx_metadata::lb_adapter::{
    CallerSidMapping, FolderAnswer, FolderDescriptor, FolderRead, SidRowState,
};
use nv_stx_metadata::records::credential::S3CredentialBody;
use nv_stx_metadata::records::folder_security::{FolderSecurity, SecurityDescriptorBody};
use nv_stx_metadata::records::identity_mapping::{
    IdentityMapping, SidLookup, SidState, SubjectKind,
};
use nv_stx_metadata::records::policy_state::S3CredentialById;
use nv_stx_types::id::{BucketId, CredentialId, DescriptorId};
use nv_stx_types::{FolderPrefix, NamespaceScope};

use super::{MIXED_VALUE_MAX, PolicySnapshot, Prefetch, malformed, read_record};

/// The folder answers for `prefixes` under `bucket`, in request order, and the caller's mapping when a folder is
/// `Present`. The caller has checked the gate.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a folder whose descriptor row is missing, names another ID or is at another generation (the
/// answer would be stale or torn), or for any record failing its §3.5 checks; the store's failure class.
pub(super) async fn read_folders<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    bucket: BucketId,
    prefixes: &[FolderPrefix],
    credential: CredentialId,
) -> Result<(Vec<FolderAnswer>, Option<CallerSidMapping>), MdError> {
    // SEAM-03 INV-MD-34: one point read per requested prefix, one batch round; never a scan
    let mut keys = Vec::with_capacity(prefixes.len());
    for p in prefixes {
        keys.push(
            FolderSecurityKey {
                bucket,
                prefix: p.as_bytes().to_vec(),
            }
            .encode_in(scope)?,
        );
    }
    snap.prime(keys.clone(), MIXED_VALUE_MAX).await?;
    let mut rows: Vec<Option<FolderSecurity>> = Vec::with_capacity(keys.len());
    for k in keys {
        rows.push(read_record::<FolderSecurity, _>(snap, k).await?);
    }
    let mut answers = rows
        .iter()
        .map(|r| match r {
            Some(f) => present(f).map(|read| FolderAnswer {
                read,
                descriptor: None,
            }),
            None => Ok(FolderAnswer {
                read: FolderRead::Absent,
                descriptor: None,
            }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    // the nearest explicit ancestor: the longest present prefix, the last in request order
    let Some((i, nearest)) = rows
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, r)| r.as_ref().map(|f| (i, f)))
    else {
        // SEAM-03 INV-MD-34: no folder applies, so no descriptor and no identity row is read
        return Ok((answers, None));
    };
    let descriptor_id = descriptor_of(nearest)?;
    let principal = caller_principal(snap, scope, credential).await?;
    let descriptor_key = SecurityDescriptorKey {
        descriptor: descriptor_id,
    }
    .encode_in(scope)?;
    let subject_key = principal
        .map(|p| {
            IdentityMappingKey {
                kind: SubjectKind::Principal,
                subject: p,
            }
            .encode_in(scope)
        })
        .transpose()?;
    let mut second = vec![descriptor_key.clone()];
    second.extend(subject_key.clone());
    snap.prime(second, MIXED_VALUE_MAX).await?;
    // SEAM-14 INV-AUZ-27: the descriptor at exactly the generation the folder names, else stale or torn: fail closed
    let d = read_record::<SecurityDescriptorBody, _>(snap, descriptor_key)
        .await?
        .ok_or_else(malformed)?;
    if d.descriptor_id.as_slice() != descriptor_id.as_bytes().as_slice()
        || d.generation != nearest.descriptor_generation
    {
        tracing::error!(
            code = ?nv_stx_errors::md::MD_VALUE_MALFORMED,
            "md.lb_adapter: a folder's descriptor row is missing or at another generation"
        );
        return Err(malformed());
    }
    let generation = NonZeroU64::new(d.generation).ok_or_else(malformed)?;
    if let Some(a) = answers.get_mut(i) {
        a.descriptor = Some(FolderDescriptor {
            generation,
            canonical: d.canonical,
        });
    }
    let caller = match (principal, subject_key) {
        (Some(p), Some(k)) => caller_mapping(snap, scope, p, k).await?,
        _ => None,
    };
    Ok((answers, caller))
}

fn present(f: &FolderSecurity) -> Result<FolderRead, MdError> {
    Ok(FolderRead::Present {
        descriptor_id: descriptor_of(f)?,
        descriptor_generation: NonZeroU64::new(f.descriptor_generation).ok_or_else(malformed)?,
        guard_generation: NonZeroU64::new(f.guard_generation).ok_or_else(malformed)?,
    })
}

fn descriptor_of(f: &FolderSecurity) -> Result<DescriptorId, MdError> {
    let id: [u8; 16] = f
        .descriptor_id
        .as_slice()
        .try_into()
        .map_err(|_| malformed())?;
    DescriptorId::from_bytes(id).map_err(|_| malformed())
}

/// The verified credential's principal, from its S3CredentialById `0x45` index and S3Credential `0x08` record at this
/// snapshot (the reads `read_guard` makes for `Credential(c)`, so read #2 finds them primed). `None` when the namespace
/// holds no such credential: no mapping, and nv-stx-lb then denies.
pub(super) async fn caller_principal<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    credential: CredentialId,
) -> Result<Option<[u8; 16]>, MdError> {
    let index = S3CredentialByIdKey { credential }.encode_in(scope)?;
    let Some(i) = read_record::<S3CredentialById, _>(snap, index).await? else {
        return Ok(None);
    };
    let key = S3CredentialKey {
        access_key_id: i.access_key_id,
    }
    .encode_in(scope)
    .map_err(|_| malformed())?;
    let Some(body) = read_record::<S3CredentialBody, _>(snap, key).await? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-38: an index row whose record names another credential is malformed state
    if body.credential_id.as_slice() != credential.as_bytes().as_slice() {
        return Err(malformed());
    }
    Ok(Some(
        body.principal_id
            .as_slice()
            .try_into()
            .map_err(|_| malformed())?,
    ))
}

/// The caller's subject row and its SID lookup row's state; `None` when the caller has no mapping.
async fn caller_mapping<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    principal: [u8; 16],
    subject_key: Vec<u8>,
) -> Result<Option<CallerSidMapping>, MdError> {
    let Some(m) = read_record::<IdentityMapping, _>(snap, subject_key).await? else {
        return Ok(None);
    };
    let sid_key = SidLookupKey { sid: m.sid.clone() }
        .encode_in(scope)
        .map_err(|_| malformed())?;
    let row = read_record::<SidLookup, _>(snap, sid_key).await?;
    // SEAM-14 INV-AUZ-26: (CT-AUZ-24) a SID row naming another subject, or Retired, confers nothing (cp-018 decides)
    let sid_row = match row {
        None => SidRowState::Absent,
        Some(r) if !r.names(SubjectKind::Principal, &principal) => SidRowState::OtherSubject,
        Some(r) => match r.sid_state() {
            Some(SidState::Active) => SidRowState::Active,
            Some(SidState::Retired) => SidRowState::Retired,
            None => return Err(malformed()),
        },
    };
    Ok(Some(CallerSidMapping {
        sid: m.sid,
        sid_row,
        valid_from_ms: m.valid_from_ms,
        valid_until_ms: m.valid_until_ms,
    }))
}
