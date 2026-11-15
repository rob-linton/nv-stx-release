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
//! - (S4.7 task 3, "owner-at-GET", under the SEAM-03 owner's conditions and the SEAM-14 owner's ruling "compare
//!   principals, not SIDs") Under the same condition, and only for a caller with a principal: whether the object's
//!   owner is the caller ([`caller_is_owner`]), the version's `owner_principal` compared with the caller's principal
//!   in this snapshot. The version is the one the request's `version_id` names, else the current one: a `Versioned`
//!   token is one point read of its ObjectVersion `0x11`; the current version (or `Null`) is two, the ObjectHead
//!   `0x10` then the version it names. The first of these (the token's version, or the head) rides the descriptor's
//!   batch, so the comparison costs at most one round trip of its own (the version after a head) and none for a token.
//!   No IdentityMapping or SID row of the owner is read. Absent is the only fallback: a caller with no principal, no
//!   head or version, a delete marker, a token naming a null-kind version, or a read error on any of these rows
//!   answers no owner (logged by code only), never `false`, never a guess and never a failed answer.
//! - (S4.7 task 3, the M1 pin: graded MAJOR by the orchestrator, shape agreed with the SEAM-03 owner) Beside an
//!   answered owner whose version the head selected (no `version_id`: `head.current`; `Null`: `head.null_version`, or
//!   `head.current` on a never-versioned bucket), the generation compared ([`FolderReads::evaluated_generation`],
//!   answer field 13). None for a `Versioned` token, which names its generation itself. nv-stx-lb pins it into
//!   `ResolveRead` (`expected_generation`, `lb_adapter_resolve`), whose own snapshot may select another version if a
//!   writer moved the head in between: that read is then refused `MD_SELECTION_MOVED` and serves nothing, so a
//!   `CREATOR OWNER` grant on one version never serves another.
//!
//! Every key derives from the endpoint's scope (INV-MD-02), so another namespace's bucket of the same name, its
//! folders and its mappings are other keys and simply absent here (SEAM-14 INV-AUZ-26).
use core::num::NonZeroU64;

use nv_stx_metadata::authority::{
    FolderSecurityKey, IdentityMappingKey, MdError, NamespaceKey as _, ObjectHeadKey,
    ObjectVersionKey, S3CredentialByIdKey, S3CredentialKey, SecurityDescriptorKey, SidLookupKey,
};
use nv_stx_metadata::lb_adapter::{
    CallerSidMapping, FolderAnswer, FolderDescriptor, FolderRead, SidRowState,
};
use nv_stx_metadata::records::credential::S3CredentialBody;
use nv_stx_metadata::records::folder_security::{FolderSecurity, SecurityDescriptorBody};
use nv_stx_metadata::records::identity_mapping::{
    IdentityMapping, SidLookup, SidState, SubjectKind,
};
use nv_stx_metadata::records::policy_state::{S3CredentialById, Versioning};
use nv_stx_metadata::records::publication::{
    EntryKind, ObjectHead, ObjectVersion, PublicVersionKind,
};
use nv_stx_types::id::{BucketId, CredentialId, DescriptorId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::{FolderPrefix, NamespaceScope, PublicVersionId};

use super::{MIXED_VALUE_MAX, PolicySnapshot, Prefetch, malformed, read_record};

/// (S4.7 task 3) The object whose owner [`read_folders`] compares beside a `Present` folder: the request's one key (the
/// folder chain's), its explicit version (`None`: the current one) and the answered bucket's stored versioning (from
/// the BucketRecord `read_bucket` already read; it decides a `Null` read of a head written before `null_version`).
#[derive(Debug, Clone, Copy)]
pub(super) struct OwnerAsk<'a> {
    pub(super) key: &'a [u8],
    pub(super) version: Option<PublicVersionId>,
    pub(super) versioning: Option<Versioning>,
}

/// What [`read_folders`] answers: fields 9, 10 and (S4.7 task 3) 12 and 13 of the `PolicyStateAnswer`.
#[derive(Debug, Default)]
pub(super) struct FolderReads {
    pub(super) folders: Vec<FolderAnswer>,
    pub(super) caller_mapping: Option<CallerSidMapping>,
    pub(super) caller_is_owner: Option<bool>,
    /// (S4.7 task 3, the M1 pin) The generation `caller_is_owner` compared when the head selected it; `None` beside a
    /// token and whenever `caller_is_owner` is.
    pub(super) evaluated_generation: Option<InternalGenerationId>,
}

/// (S4.7 task 3) An answered owner comparison: whether the caller owns the version, and the generation the head
/// selected for it (`None` for a token, which names its own).
type Owner = (bool, Option<InternalGenerationId>);

/// The folder answers for `prefixes` under `bucket`, in request order, and the caller's mapping and (S4.7 task 3)
/// whether the caller owns the object, when a folder is `Present`. The caller has checked the gate.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a folder whose descriptor row is missing, names another ID or is at another generation (the
/// answer would be stale or torn), or for any record failing its §3.5 checks; the store's failure class. Never for the
/// owner's rows, which answer an unknown owner instead.
pub(super) async fn read_folders<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    bucket: BucketId,
    prefixes: &[FolderPrefix],
    credential: CredentialId,
    object: OwnerAsk<'_>,
) -> Result<FolderReads, MdError> {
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
        // SEAM-03 INV-MD-34: no folder applies, so no descriptor and no identity row is read (the owner's neither)
        return Ok(FolderReads {
            folders: answers,
            ..FolderReads::default()
        });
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
    // (S4.7 task 3) the owner read's first row (the head, or a token's version) rides this batch: no round trip of its
    // own. A caller with no principal owns nothing, so nothing of the owner is read for it
    if principal.is_some() {
        second.extend(owner_first_key(scope, bucket, &object));
    }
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
    // SEAM-03 INV-MD-34: (S4.7 task 3) beside a Present folder only, after every row the answer must have; a caller
    // with no principal reads nothing more and answers an unknown owner
    let owner = match principal {
        Some(p) => caller_is_owner(snap, scope, bucket, object, p).await,
        None => None,
    };
    Ok(FolderReads {
        folders: answers,
        caller_mapping: caller,
        caller_is_owner: owner.map(|(is, _)| is),
        // SEAM-03 INV-MD-34: (the M1 pin) only beside an answered owner, and only for a head-selected version
        evaluated_generation: owner.and_then(|(_, g)| g),
    })
}

/// (S4.7 task 3) Whether the caller owns the object, for [`read_folders`], in its snapshot and scope: the
/// `owner_principal` of the version `object` names compared with `caller`, the verified credential's principal. No
/// identity row is read. Absent is the only fallback (the SEAM-03 owner's condition 2): an object that is not there,
/// and a read error on its head or version row, answer `None` (the owner is unknown, so nv-stx-lb drops a `CREATOR
/// OWNER` allow and refuses a `CREATOR OWNER` deny), never `Some(false)`, never a failed answer and never a guess.
/// (S4.7 task 3, the M1 pin) Beside the comparison, the generation the head selected for it, if it did.
async fn caller_is_owner<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    bucket: BucketId,
    object: OwnerAsk<'_>,
    caller: [u8; 16],
) -> Option<Owner> {
    match owner_rows(snap, scope, bucket, object, caller).await {
        Ok(m) => m,
        Err(e) => {
            // SEAM-18 INV-TEL-10: the code only; never the key or a principal (the SEAM-03 owner's condition 3)
            tracing::warn!(
                code = ?e.code(),
                "md.lb_adapter: the object owner's rows could not be read; the owner is answered unknown"
            );
            None
        }
    }
}

/// The first row [`owner_rows`] reads for `object`: a token's version, else the head. `None` when the key does not
/// encode, which `owner_rows` then answers itself.
fn owner_first_key(
    scope: &NamespaceScope,
    bucket: BucketId,
    object: &OwnerAsk<'_>,
) -> Option<Vec<u8>> {
    let key = ObjectKey::from_wire_bytes(object.key).ok()?;
    match object.version {
        Some(PublicVersionId::Versioned(t)) => ObjectVersionKey {
            bucket,
            key,
            generation: t.generation(),
        }
        .encode_in(scope)
        .ok(),
        None | Some(PublicVersionId::Null) => ObjectHeadKey { bucket, key }.encode_in(scope).ok(),
    }
}

/// The reads behind [`caller_is_owner`]: for a token, its version (primed by [`read_folders`], so no round trip); for
/// the current or the null version, the head (primed) and then the version it names (one round trip). `Ok(None)`: the
/// owner is unknown. (S4.7 task 3, the M1 pin) The generation is answered beside the comparison only when the head
/// selected it: nv-stx-lb pins exactly that one into its `ResolveRead`.
async fn owner_rows<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    bucket: BucketId,
    object: OwnerAsk<'_>,
    caller: [u8; 16],
) -> Result<Option<Owner>, MdError> {
    // the chain's key is the request's one object key (1..=1,024 bytes of UTF-8, which the decode held)
    let key = ObjectKey::from_wire_bytes(object.key).map_err(|_| malformed())?;
    // SEAM-02 INV-DM-06: a token is a candidate generation, read under this request's own (scope, bucket, exact key),
    // so a token of another key, bucket or namespace finds no version (1 read). The current and the null version go
    // through the head (2 reads), exactly as `build_plan` selects them
    let generation = match object.version {
        Some(PublicVersionId::Versioned(t)) => t.generation(),
        None | Some(PublicVersionId::Null) => {
            let head_key = ObjectHeadKey {
                bucket,
                key: key.clone(),
            }
            .encode_in(scope)?;
            let Some(head) = read_record::<ObjectHead, _>(snap, head_key).await? else {
                return Ok(None);
            };
            let selected = if object.version.is_none() {
                head.current
            } else if !head.null_version.is_empty() {
                head.null_version
            } else if object.versioning == Some(Versioning::Unversioned) {
                // a head written before `null_version` on a never-versioned bucket: every version is the null one
                head.current
            } else {
                return Ok(None);
            };
            let Some(g) = <[u8; 16]>::try_from(selected.as_slice())
                .ok()
                .and_then(|g| InternalGenerationId::from_bytes(g).ok())
            else {
                return Ok(None);
            };
            g
        }
    };
    let version_key = ObjectVersionKey {
        bucket,
        key,
        generation,
    }
    .encode_in(scope)?;
    let Some(version) = read_record::<ObjectVersion, _>(snap, version_key).await? else {
        return Ok(None);
    };
    // a delete marker has no object to read, so no owner is resolved for it
    if EntryKind::try_from(version.kind) != Ok(EntryKind::Object) {
        return Ok(None);
    }
    // SEAM-03 INV-MD-34: a token names a Versioned version only (`build_plan`'s fail-closed rule): a null-kind version
    // named by a token is concealed there, so its owner is none here
    if matches!(object.version, Some(PublicVersionId::Versioned(_)))
        && PublicVersionKind::try_from(version.public_version) != Ok(PublicVersionKind::Versioned)
    {
        return Ok(None);
    }
    // SEAM-03 INV-MD-34: (the SEAM-14 owner's ruling) principals are compared, never SIDs; a stored owner that is not
    // a 16-byte principal is malformed, so the owner is unknown, never "someone else"
    let owner: [u8; 16] = version
        .owner_principal
        .as_slice()
        .try_into()
        .map_err(|_| malformed())?;
    // SEAM-03 INV-MD-34: (the M1 pin) a token's generation is the request's own, so only a head selection is answered
    let selected =
        (!matches!(object.version, Some(PublicVersionId::Versioned(_)))).then_some(generation);
    Ok(Some((owner == caller, selected)))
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
