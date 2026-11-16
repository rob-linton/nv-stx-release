//! S4.7 (WP-D3-07; the XO's GO and format ruling of 13 November 2026): the three folder-security operations after
//! admission (SEAM-14 §3.14 FolderSecurity; owner-only at the lb, interim: owner; `namespace.security-admin` replaces it
//! when namespace role bindings land). What a `FolderSecurity` target (SEAM-08 tag 13) carries, in CP-019's terms; the
//! call through [`FolderStore`] (CP-019's `folder_admin` in the product, [`Cp019Store`]); and the `Completed` storage
//! answers.
//!
//! - A put's or delete's `CommitId`, and a put's `DescriptorId` (SEAM-02 0x00D7, used when the put creates the record),
//!   are minted here (`ids::mint::<Storage, _>`, the OS CSPRNG), never taken from the request.
//! - A put's descriptor is parsed again here with `SecurityDescriptor::from_self_relative` (the lb parsed it first; an
//!   lb-only check never decides what storage stores), refused `AUZ_DESCRIPTOR_UNSUPPORTED` with the bytes untouched,
//!   and its `canonical()` bytes are what CP-019 stores; MD never interprets the ACEs.
//! - An absent bucket or record is `ERR_CONCEALED_NOT_FOUND` on every operation; another namespace's bucket of the same
//!   name is another key, so it is simply absent (SEAM-14 INV-AUZ-26).
//! - (S4.7 folder ACL slice A) A put that committed, and every delete, is answered only after this broker's writers that
//!   started before its commit have ended ([`FolderStore::drain_writers_before`]; SEAM-05 G2, OD-IO-05 option 2, as a
//!   bucket-policy change is): a guarded DELETE (or later a PUT) decided under the old descriptor commits, or is
//!   refused, before the change is acknowledged. A drain that does not finish by the deadline is `MD_DEADLINE` with
//!   effect `committed`, never a success.
//!
//! Bucket names, prefixes and descriptors are tenant data: nothing here logs them (SEAM-18 INV-TEL-10).

use nv_stx_auth::windows::SecurityDescriptor;
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::folder_admin::{
    DeleteFolderSecurityRequest, PutFolderSecurityRequest, StoredFolderSecurity,
    delete_folder_security, get_folder_security, put_folder_security,
};
use nv_stx_errors::{Deadline, NvStxError, auz, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope};
use nv_stx_metadata::records::folder_security::MAX_DESCRIPTOR_BYTES;
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::id::{CommitId, CommitKind, DescriptorId, DescriptorKind};

use super::entropy::OsEntropy;

/// The CP-019 calls one folder-security operation makes; [`Cp019Store`] in the product.
pub(crate) trait FolderStore {
    /// CP-019's `put_folder_security`: the stored rows and the commit timestamp (none for the bytes already stored).
    fn put(
        &self,
        req: &PutFolderSecurityRequest<'_>,
    ) -> Result<(StoredFolderSecurity, Option<u64>), NvStxError>;
    /// CP-019's `get_folder_security`.
    fn get(
        &self,
        scope: &MetadataScope,
        bucket_name: &[u8],
        prefix: &[u8],
    ) -> Result<Option<StoredFolderSecurity>, NvStxError>;
    /// CP-019's `delete_folder_security`: the commit timestamp.
    fn delete(&self, req: &DeleteFolderSecurityRequest<'_>) -> Result<u64, NvStxError>;
    /// (S4.7 folder ACL slice A) CP-019's `TikvAuthority::drain_writers_before`: returns once every guarded transaction
    /// of this broker that started before `commit_ts` has ended, bounded by `deadline`.
    fn drain_writers_before(&self, commit_ts: u64, deadline: Deadline) -> Result<(), NvStxError>;
}

/// The product's store: CP-019 over the worker's metadata authority (the TiKV broker, whose writer drain it calls),
/// driven on the worker's runtime.
pub(crate) struct Cp019Store<'a, A: MetadataAuthority> {
    /// The worker's metadata authority.
    pub(crate) authority: &'a A,
    /// The worker's runtime.
    pub(crate) rt: &'a tokio::runtime::Handle,
}

impl FolderStore for Cp019Store<'_, TikvAuthority> {
    fn put(
        &self,
        req: &PutFolderSecurityRequest<'_>,
    ) -> Result<(StoredFolderSecurity, Option<u64>), NvStxError> {
        self.rt.block_on(put_folder_security(self.authority, req))
    }

    fn get(
        &self,
        scope: &MetadataScope,
        bucket_name: &[u8],
        prefix: &[u8],
    ) -> Result<Option<StoredFolderSecurity>, NvStxError> {
        self.rt.block_on(get_folder_security(
            self.authority,
            scope,
            bucket_name,
            prefix,
        ))
    }

    fn delete(&self, req: &DeleteFolderSecurityRequest<'_>) -> Result<u64, NvStxError> {
        self.rt
            .block_on(delete_folder_security(self.authority, req))
    }

    fn drain_writers_before(&self, commit_ts: u64, deadline: Deadline) -> Result<(), NvStxError> {
        self.rt
            .block_on(self.authority.drain_writers_before(commit_ts, deadline))
    }
}

fn malformed() -> NvStxError {
    NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build()
}

fn completed(done: px::FolderSecurityDone) -> px::Completed {
    px::Completed {
        outcome: Some(px::Outcome {
            kind: Some(px::outcome::Kind::FolderSecurity(done)),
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

fn descriptor_id() -> Result<DescriptorId, NvStxError> {
    // SEAM-02 INV-DM-24: the descriptor's ID is storage-minted and random, never the request's
    // SEAM-02 INV-DM-32: a call site of the `STORAGE_PILOT_ISSUED` kind DescriptorId (0x00D7), for PutFolderSecurity
    // only (S4.7, WP-D3-07)
    ids::mint::<Storage, DescriptorKind>(&mut OsEntropy::new())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

/// The canonical bytes of a put's descriptor: the SEAM-14 0.23 strict codec's, within the 60 KiB bound.
///
/// # Errors
/// `AUZ_DESCRIPTOR_UNSUPPORTED` for anything `from_self_relative` refuses or past [`MAX_DESCRIPTOR_BYTES`], with the
/// bytes untouched.
pub(crate) fn canonical(descriptor: &[u8]) -> Result<Vec<u8>, NvStxError> {
    let unsupported = || NvStxError::builder(auz::AUZ_DESCRIPTOR_UNSUPPORTED).build();
    // at most 60 KiB, refused, never truncated (SEAM-03 §3.6.10)
    if descriptor.is_empty() || descriptor.len() > MAX_DESCRIPTOR_BYTES {
        return Err(unsupported());
    }
    // SEAM-14 INV-AUZ-25: an unsupported form is refused losslessly, never stripped to make it parse
    let sd = SecurityDescriptor::from_self_relative(descriptor).map_err(|reason| {
        tracing::debug!(
            ?reason,
            "a folder-security descriptor outside the 0.23 codec"
        );
        unsupported()
    })?;
    Ok(sd.canonical().to_vec())
}

fn done_of(
    stored: &StoredFolderSecurity,
    with_bytes: bool,
    commit: Vec<u8>,
) -> px::FolderSecurityDone {
    px::FolderSecurityDone {
        descriptor: if with_bytes {
            stored.descriptor.canonical.clone()
        } else {
            Vec::new()
        },
        descriptor_generation: stored.folder.descriptor_generation,
        guard_generation: stored.folder.guard_generation,
        commit_id: commit,
    }
}

/// One folder-security operation under the admitted `FolderSecurityAdmin` scope (module docs): the `Completed` to
/// answer, or the refusal (its status is `engine_status`'s).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a target outside its shape; `AUZ_DESCRIPTOR_UNSUPPORTED` for a put's descriptor the codec
/// refuses; `ERR_CONCEALED_NOT_FOUND` for an absent bucket or record; CP-019's refusals unchanged (`MD_SCOPE_VIOLATION`,
/// `MD_BOUND_EXCEEDED`, `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT`, the store's failure class).
pub(crate) fn serve(
    md_scope: &MetadataScope,
    t: &px::FolderSecurityTarget,
    store: &impl FolderStore,
) -> Result<px::Completed, NvStxError> {
    if t.bucket.is_empty() || t.prefix.is_empty() {
        return Err(malformed());
    }
    let done = match t.op {
        px::FOLDER_SECURITY_OP_PUT => {
            let bytes = canonical(&t.descriptor)?;
            let commit_id = commit_id()?;
            let (stored, commit_ts) = store.put(&PutFolderSecurityRequest {
                scope: md_scope,
                bucket_name: &t.bucket,
                prefix: &t.prefix,
                canonical: &bytes,
                new_descriptor: descriptor_id()?,
                commit_id,
            })?;
            // SEAM-05 OD-IO-05: G2 option 2, as a bucket-policy change: the change is answered only after every guarded
            // transaction this broker started before its commit has ended. Bytes already stored commit nothing, yet they
            // may be a client's retry after this drain missed its deadline (MD_DEADLINE, effect committed): with no
            // timestamp to place it, wait for every writer open now (0: fail closed), so the retry never acknowledges a
            // change while a writer decided under the old descriptor may still commit (pilot review M1)
            store.drain_writers_before(commit_ts.unwrap_or(0), md_scope.deadline())?;
            tracing::info!("exec: PutFolderSecurity committed");
            done_of(&stored, false, commit_id.as_bytes().to_vec())
        }
        px::FOLDER_SECURITY_OP_GET => {
            if !t.descriptor.is_empty() {
                return Err(malformed());
            }
            // SEAM-14 INV-AUZ-26: an absent record (another namespace's included) is the concealed not-found
            let stored = store
                .get(md_scope, &t.bucket, &t.prefix)?
                .ok_or_else(|| NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build())?;
            done_of(&stored, true, Vec::new())
        }
        px::FOLDER_SECURITY_OP_DELETE => {
            if !t.descriptor.is_empty() {
                return Err(malformed());
            }
            let commit_id = commit_id()?;
            let commit_ts = store.delete(&DeleteFolderSecurityRequest {
                scope: md_scope,
                bucket_name: &t.bucket,
                prefix: &t.prefix,
                commit_id,
            })?;
            // SEAM-05 OD-IO-05: G2 option 2, as for a put
            store.drain_writers_before(commit_ts, md_scope.deadline())?;
            tracing::info!("exec: DeleteFolderSecurity committed");
            px::FolderSecurityDone {
                descriptor: Vec::new(),
                descriptor_generation: 0,
                guard_generation: 0,
                commit_id: commit_id.as_bytes().to_vec(),
            }
        }
        _ => return Err(malformed()),
    };
    Ok(completed(done))
}

// The tests are `folder_security_tests.rs`, a child of `exec::tests` (they share its admission fixture).
