//! S4.7 (WP-D3-07 task 2, XO ruling (d)): the four namespace identity-mapping operations after admission (SEAM-14
//! §3.14 SID realm; owner-only at the lb, interim: owner; `namespace.security-admin` replaces it when namespace role
//! bindings land). What an `IdentityMapping` target (SEAM-08 tag 12) carries, in CP-019's terms; the call through
//! [`IdentityStore`] (CP-019's `identity_admin` in the product, [`Cp019Store`]); and the `Completed` storage answers.
//!
//! - A put's or delete's `CommitId` is minted here (`ids::mint::<Storage, CommitKind>`), never taken from the request.
//! - A put's validity starts at the host's informational clock (`StampClock::unix_ms`) and has no end; no clock, no
//!   write (`AUZ_TIME_UNTRUSTED`, retryable).
//! - The writer (provenance `Admin`) is the scope's principal, which CP-019 takes from the kernel-minted context.
//! - A subject with no mapping is `ERR_CONCEALED_NOT_FOUND` on a get or delete; another namespace's mapping of the same
//!   subject is another key, so it is simply absent (CT-AUZ-24). A SID that names, or once named, another subject is
//!   `AUZ_SID_IN_USE` (409 on S3), with nothing written.
//!
//! Subjects and SIDs are tenant data: nothing here logs them (SEAM-18 INV-TEL-10).

use nv_stx_cp_019_tikv_metadata::identity_admin::{
    DeleteIdentityMappingRequest, LIST_PAGE_MAX, PutIdentityMappingRequest,
    delete_identity_mapping, get_identity_mapping, list_identity_mappings, put_identity_mapping,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{IdentityMappingKey, MetadataAuthority, MetadataScope};
use nv_stx_metadata::records::identity_mapping::{IdentityMapping, SubjectKind};
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::id::{CommitId, CommitKind};

use super::entropy::OsEntropy;

/// The four CP-019 calls one identity-mapping operation makes; [`Cp019Store`] in the product.
pub(crate) trait IdentityStore {
    /// CP-019's `put_identity_mapping`.
    fn put(&self, req: &PutIdentityMappingRequest<'_>) -> Result<IdentityMapping, NvStxError>;
    /// CP-019's `get_identity_mapping`.
    fn get(
        &self,
        scope: &MetadataScope,
        kind: SubjectKind,
        subject: [u8; 16],
    ) -> Result<Option<IdentityMapping>, NvStxError>;
    /// CP-019's `delete_identity_mapping`.
    fn delete(&self, req: &DeleteIdentityMappingRequest<'_>) -> Result<(), NvStxError>;
    /// CP-019's `list_identity_mappings`.
    fn list(
        &self,
        scope: &MetadataScope,
        after: Option<IdentityMappingKey>,
        limit: u32,
    ) -> Result<(Vec<IdentityMapping>, bool), NvStxError>;
}

/// The product's store: CP-019 over the worker's metadata authority, driven on the worker's runtime.
pub(crate) struct Cp019Store<'a, A: MetadataAuthority> {
    /// The worker's metadata authority.
    pub(crate) authority: &'a A,
    /// The worker's runtime.
    pub(crate) rt: &'a tokio::runtime::Handle,
}

impl<A: MetadataAuthority> IdentityStore for Cp019Store<'_, A> {
    fn put(&self, req: &PutIdentityMappingRequest<'_>) -> Result<IdentityMapping, NvStxError> {
        self.rt.block_on(put_identity_mapping(self.authority, req))
    }

    fn get(
        &self,
        scope: &MetadataScope,
        kind: SubjectKind,
        subject: [u8; 16],
    ) -> Result<Option<IdentityMapping>, NvStxError> {
        self.rt
            .block_on(get_identity_mapping(self.authority, scope, kind, subject))
    }

    fn delete(&self, req: &DeleteIdentityMappingRequest<'_>) -> Result<(), NvStxError> {
        self.rt
            .block_on(delete_identity_mapping(self.authority, req))
    }

    fn list(
        &self,
        scope: &MetadataScope,
        after: Option<IdentityMappingKey>,
        limit: u32,
    ) -> Result<(Vec<IdentityMapping>, bool), NvStxError> {
        self.rt
            .block_on(list_identity_mappings(self.authority, scope, after, limit))
    }
}

fn malformed() -> NvStxError {
    NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build()
}

/// The subject a target names (`validate_target` admitted a known kind and a 16-byte non-zero ID).
fn subject_of(kind: u32, subject: &[u8]) -> Result<(SubjectKind, [u8; 16]), NvStxError> {
    let kind = SubjectKind::from_code(kind).ok_or_else(malformed)?;
    let id = <[u8; 16]>::try_from(subject).map_err(|_| malformed())?;
    if id == [0u8; 16] {
        return Err(malformed());
    }
    Ok((kind, id))
}

/// One stored row as the wire entry.
fn entry(m: &IdentityMapping) -> px::IdentityMappingEntry {
    px::IdentityMappingEntry {
        subject_kind: m.subject_kind,
        subject: m.subject_id.clone(),
        sid: m.sid.clone(),
        valid_from_ms: m.valid_from_ms,
        valid_until_ms: m.valid_until_ms,
        admin: m.admin.clone(),
        generation: m.generation,
    }
}

fn completed(done: px::IdentityMappingDone) -> px::Completed {
    px::Completed {
        outcome: Some(px::Outcome {
            kind: Some(px::outcome::Kind::IdentityMapping(done)),
        }),
        audit: Some(px::AuditEvidence {
            required: false,
            persisted: Vec::new(),
        }),
    }
}

fn commit_id() -> Result<CommitId, NvStxError> {
    // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
    ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

/// One identity-mapping operation under the admitted `IdentityAdmin` scope (module docs): the `Completed` to answer, or
/// the refusal (its status is `engine_status`'s).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a target outside its shape; `AUZ_TIME_UNTRUSTED` for a put with no clock;
/// `ERR_CONCEALED_NOT_FOUND` for a get or delete of an unmapped subject; CP-019's refusals unchanged
/// (`AUZ_SID_IN_USE`, `MD_SCOPE_VIOLATION`, `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT`, the store's failure class).
pub(crate) fn serve(
    md_scope: &MetadataScope,
    now_ms: Option<u64>,
    t: &px::IdentityMappingTarget,
    store: &impl IdentityStore,
) -> Result<px::Completed, NvStxError> {
    let done = match t.op {
        px::IDENTITY_MAPPING_OP_PUT => {
            let (kind, subject) = subject_of(t.subject_kind, &t.subject)?;
            let Some(valid_from_ms) = now_ms else {
                return Err(crate::stamp::time_untrusted());
            };
            let commit_id = commit_id()?;
            let stored = store.put(&PutIdentityMappingRequest {
                scope: md_scope,
                kind,
                subject,
                sid: &t.sid,
                valid_from_ms,
                valid_until_ms: 0,
                commit_id,
            })?;
            tracing::info!("exec: PutIdentityMapping committed");
            px::IdentityMappingDone {
                mappings: vec![entry(&stored)],
                truncated: false,
                commit_id: commit_id.as_bytes().to_vec(),
            }
        }
        px::IDENTITY_MAPPING_OP_GET => {
            let (kind, subject) = subject_of(t.subject_kind, &t.subject)?;
            // SEAM-14 INV-AUZ-26: an unmapped subject (another namespace's included) is the concealed not-found
            let stored = store
                .get(md_scope, kind, subject)?
                .ok_or_else(|| NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build())?;
            px::IdentityMappingDone {
                mappings: vec![entry(&stored)],
                truncated: false,
                commit_id: Vec::new(),
            }
        }
        px::IDENTITY_MAPPING_OP_DELETE => {
            let (kind, subject) = subject_of(t.subject_kind, &t.subject)?;
            let commit_id = commit_id()?;
            store.delete(&DeleteIdentityMappingRequest {
                scope: md_scope,
                kind,
                subject,
                commit_id,
            })?;
            tracing::info!("exec: DeleteIdentityMapping committed");
            px::IdentityMappingDone {
                mappings: Vec::new(),
                truncated: false,
                commit_id: commit_id.as_bytes().to_vec(),
            }
        }
        px::IDENTITY_MAPPING_OP_LIST => {
            if t.max_keys == 0 || t.max_keys > LIST_PAGE_MAX {
                return Err(malformed());
            }
            let after = match (t.subject_kind, t.subject.is_empty()) {
                (0, true) => None,
                (k, _) => {
                    let (kind, subject) = subject_of(k, &t.subject)?;
                    Some(IdentityMappingKey { kind, subject })
                }
            };
            let (rows, more) = store.list(md_scope, after, t.max_keys)?;
            px::IdentityMappingDone {
                mappings: rows.iter().map(entry).collect(),
                truncated: more,
                commit_id: Vec::new(),
            }
        }
        _ => return Err(malformed()),
    };
    Ok(completed(done))
}

// The tests are `identity_mapping_tests.rs`, a child of `exec::tests` (they share its admission fixture).
