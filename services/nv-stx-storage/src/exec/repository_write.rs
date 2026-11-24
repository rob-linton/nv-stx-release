//! S4.18 T2-1c-1: storage's answer to CP-005's recovery host method 0x0219 `PutRepositoryObject` (SEAM-24 §3.6), the
//! repository write path of a `DevelopmentLoopback` checkpoint: one repository object of the attempt published into the
//! ticket's namespace's own loopback bucket, by the storage kernel's backup writer.
//!
//! Rule (SEAM-16 body exception, recovery 0x0219, interim until SEAM-09 Backup purpose)
//!
//! The object travels in the one `REQUEST` frame's body (no `BODY_FOLLOWS`, no `DATA`); the session already refused a
//! frame over its negotiated `max_body`. The rulings of 16 November 2026 (nv-stx6 SEAM-16, nv-stx7 SEAM-14, nv-stx
//! SEAM-05 and SEAM-02) decide every step, in this order; a refusal before the publication writes nothing:
//! 1. **Request** ([`check_request`]): the body at most `HARD_MAX_BODY` and the bytes at most [`object_bound`] (960 KiB
//!    and never above the engine's inline bound B4, which is never raised for it), else `ERR_LIMIT_EXCEEDED`, never
//!    truncated; a 16-byte attempt, a 32-byte SHA-256 and a normalised key of SEAM-24 §3.10.1's per-attempt objects
//!    (S4.18 T2-1d, M1): `snap/<seq>-<ck>/<part>.sp`, `inv/<seq>-<ck>/<part>.iv` or `ckpt/<seq>-<ck>.mf` (never
//!    `ckpt/<seq>.seal`, which only the kernel writes, no `..`, no empty segment, no leading `/`, length-bounded), or
//!    (S4.18 T2-1e, R-e2) a repository-wide `rec/<rid[0..2]>/<rid>/<part:08x>.rc` part, whose gate is
//!    `recovery_methods::fetch` (served to this attempt, the body the served chunk), else `ERR_MALFORMED_MESSAGE`; the
//!    SHA-256 of the bytes equal to the one carried, else `BAK_REPOSITORY_INTEGRITY`.
//! 2. **Ticket**: the attempt is one the kernel holds open ([`AttemptBinding`], filled by `OpenCheckpoint`) and the
//!    key's sequence and CheckpointId are its checkpoint's; another attempt's or an unknown one is the concealed
//!    `ERR_CONCEALED_NOT_FOUND`. CP-005 names no bucket and no namespace: both come from the ticket. An attempt that
//!    ended without acceptance leaves its objects under its own CheckpointId, so the next attempt at the same sequence
//!    writes its own keys. **Seal** (step 2a, M2): after acceptance the storage kernel itself puts `ckpt/<seq>.seal`
//!    (the signed acceptance) through the same writer; its publication is admitted on [`TicketRows`]' seal branch (the
//!    Checkpoint row Accepted with this attempt, BackupState.accepted at this sequence), never on the closed ticket.
//!    (S4.18) Before the seal, at the repository's first accepted checkpoint (activation), the kernel puts the
//!    repository descriptor `repository` (`NXBK` kind 1, signed by storage's leaf) the same way, on the same branch;
//!    a later acceptance finds it present and writes nothing.
//! 3. **Destination**: the ticket's policy, its Destination and that Destination's bucket in the ticket's own namespace,
//!    in one snapshot (CP-019 `read_backup_write_target`; another namespace's bucket is concealed). A Destination that
//!    is not a `DevelopmentLoopback` this storage qualifies is `BAK_DESTINATION_NOT_QUALIFIED`.
//! 4. **Context**: `mint_backup_write_context` (the ticket's tenant, namespace and epoch; a moved epoch mints nothing,
//!    `LK_NAMESPACE_EPOCH_STALE`), under the backup writer principal [`writer_principal`]. Encryption: the key admit,
//!    as a PUT's route. Quota: a PUT's bucket-limits decision, read before any write (fails closed).
//! 5. **Publication**: one inline object through the derived-output ingest and the ordinary SEAM-05 publication, put
//!    if absent (`IfNoneMatchAny`), with all of G1..G13, E10 metering and E11 audit (actor = the backup writer), under
//!    [`TicketRows`]: the ticket, its policy, the Destination and the bucket's binding-set head row re-read locked in
//!    the transaction. The answer follows only `Committed` (an inline body is durable in the commit).
//! 6. **Idempotence** ([`existing_answer`]): on the put-if-absent refusal the current version is read; an equal length
//!    and `payload_sha256` (ObjectVersion field 21) is the same object, answered with its version and nothing
//!    published; another one, or a delete marker, is `BAK_REPOSITORY_INTEGRITY`.
//!
//! The context is write-only: it is never returned from here, and object-io's GET and DELETE refuse a backup writer's
//! context (nv-stx7's condition). The receipt's `binding_mac` is the attempt's kernel MAC (ruling R4).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_backup::destination::{DestinationKind, DestinationProfile};
use nv_stx_backup::receipt::{ReceiptMac, ReceiptScope, mac_input};
use nv_stx_backup::wire::{PutRepositoryObjectRequest, Receipt};
use nv_stx_encoded_store::store::{EncodedStore, StoreScope};
use nv_stx_errors::{Deadline, ErrorCode, NvStxError, bak, err, io, lk};
use nv_stx_kernel::authority::{
    BackupTicketAuthority, JobAuthorityRead, LocalService, OwnedBucket, mint_backup_write_context,
};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kernel::resources::admission::QuotaCommit;
use nv_stx_kernel::resources::metering::Metering;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_metadata::authority::{
    BackupPolicyKey, BackupStateKey, CheckpointKey, DestinationKey, MetadataAuthority,
    MetadataScope, ObjectHeadKey, ObjectVersionKey, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::backup_policy::BackupPolicy;
use nv_stx_metadata::records::destination::Destination;
use nv_stx_metadata::records::publication::{EntryKind, ObjectHead, ObjectVersion};
use nv_stx_object_io::pipeline::engine::{EngineLimits, PutCondition, PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::publication::{
    BackupRows, PublishBackup, PublishRequest, RetentionJudgement,
};
use nv_stx_types::DomainError;
use nv_stx_types::context::{RequestContext, StorageFormatVersion};
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{
    AuditEventKind, BackupAttemptId, BackupPolicyId, BucketId, CheckpointId, CommitKind,
    InternalGenerationId, InternalGenerationKind, ManifestKind, OutboxEventKind, PrincipalId,
    RequestKind, StagingLeaseKind,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::profile::NamespaceProfileRef;
use nv_stx_types::scope::{BucketScope, NamespaceScope};

use super::audit_sealer::AuditSealer;
use super::bed_authority::ExecReads;
use super::entropy::OsEntropy;
use super::index_feed::IndexFeed;
use super::put::Publish;
use super::reclaim::Reclaimer;
use super::route_put::{MdPublisher, committed_at_ns, ingest_derived, ordered_at_ns};
use super::serve::DataPath;
use crate::meta_serve::SharedAuthority;

/// The largest repository object one 0x0219 carries (nv-stx6's SEAM-16 condition), before the inline bound.
pub(crate) const OBJECT_MAX: usize = 960 * 1024;
/// The longest repository-relative key (the `repository.get` bound, SEAM-17).
pub(crate) const KEY_MAX: usize = nv_stx_mgmt_api::dispatch::REPOSITORY_GET_MAX_KEY_BYTES;
/// How long one repository publication may take, from its fresh read to its commit.
const PUBLISH_DEADLINE: Duration = Duration::from_secs(10);
/// The backup writer principal's hash domain (SEAM-02 ruling, 16 November 2026).
const PRINCIPAL_DOMAIN: &[u8] = b"nvstx-bak-writer-principal-v1";

/// SEAM-05 condition 8: the object bound, `min(960 KiB, B4)`; B4 is never raised for a repository object.
pub(crate) fn object_bound(inline_max: u64) -> usize {
    usize::try_from(inline_max).map_or(OBJECT_MAX, |b| b.min(OBJECT_MAX))
}

/// The object bound a ticket names to CP-005, `object_max`, for the engine inline bound `inline_max` (B4): the one
/// derivation that answers both `CheckpointTicket` field 19 (`OpenCheckpoint`, T2-1e-1b) and (S4.18 T5-1b, the SEAM-24
/// owner's ruling (a)) `ExportTicket` field 13 (`BeginExport`), [`object_bound`] on the wire.
pub(crate) fn ticket_object_max(inline_max: u64) -> u32 {
    u32::try_from(object_bound(inline_max)).unwrap_or(u32::MAX)
}

/// The backup writer principal of `attempt` in `scope` (SEAM-02 ruling): the first 16 bytes of
/// SHA-256("nvstx-bak-writer-principal-v1" ‖ tenant ‖ namespace ‖ attempt), every field fixed-width, so the same attempt
/// bytes in another tenant or namespace are another principal. `None` for an all-zero result.
pub(crate) fn writer_principal(
    scope: &NamespaceScope,
    attempt: &BackupAttemptId,
) -> Option<PrincipalId> {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    c.update(PRINCIPAL_DOMAIN);
    c.update(scope.tenant.as_bytes());
    c.update(scope.namespace.as_bytes());
    c.update(attempt.as_bytes());
    let d = c.finish();
    principal_of(d.as_ref().get(..16)?.try_into().ok()?)
}

/// SEAM-02 ruling: an all-zero digest is refused, never a principal.
pub(crate) fn principal_of(digest: [u8; 16]) -> Option<PrincipalId> {
    if digest == [0u8; 16] {
        return None;
    }
    PrincipalId::from_bytes(digest).ok()
}

/// One open checkpoint attempt as the storage kernel holds it (filled by `OpenCheckpoint`, S4.18 T2-1c-2): a pointer to
/// the ticket, whose authority is its BackupState row, re-read locked in every publication.
#[derive(Clone)]
pub(crate) struct AttemptBinding {
    pub(crate) ticket: BackupTicketAuthority,
    pub(crate) policy: BackupPolicyId,
    pub(crate) checkpoint: CheckpointId,
    pub(crate) attempt: BackupAttemptId,
    pub(crate) seq: u64,
    /// The attempt's receipt MAC (ruling R4: the kernel issues `binding_mac`).
    pub(crate) mac: Arc<dyn ReceiptMac + Send + Sync>,
    /// (T2-1c-2) The ticket as `OpenCheckpoint` adopted it (`None` only in a test binding made without one).
    pub(crate) view: Option<Arc<nv_stx_backup::proposal::CheckpointTicket>>,
    /// (S4.18 T2-1d-3a, nv-stx6's condition 3) The one manifest this attempt signed: the SHA-256 of its body and the
    /// `SignManifest` answer, shared by every clone of the binding, so a retry answers the same trailer.
    pub(crate) signed_manifest: Arc<Mutex<Option<SignedManifest>>>,
    /// (S4.18 T2-1e) What `FetchRecords` served this attempt and the `rec/` parts it put, shared by every clone.
    pub(crate) served: Arc<Mutex<crate::recovery_methods::fetch::Served>>,
}

/// The manifest an attempt signed: the SHA-256 of its body and the `SignManifest` answer.
pub(crate) type SignedManifest = ([u8; 32], Vec<u8>);

impl core::fmt::Debug for AttemptBinding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AttemptBinding")
            .field("attempt", &self.attempt)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl AttemptBinding {
    /// The binding of `attempt` of `policy`'s checkpoint `checkpoint` (sequence `seq`) in `scope`, opened at
    /// `namespace_epoch` under `authority`; `None` when the writer principal would be all-zero.
    #[allow(
        clippy::too_many_arguments,
        reason = "one constructor of the ticket's own fields"
    )]
    pub(crate) fn new(
        scope: NamespaceScope,
        namespace_epoch: NamespaceEpoch,
        authority: AuthorityScope,
        policy: BackupPolicyId,
        checkpoint: CheckpointId,
        attempt: BackupAttemptId,
        seq: u64,
        mac: Arc<dyn ReceiptMac + Send + Sync>,
    ) -> Option<Self> {
        let principal = writer_principal(&scope, &attempt)?;
        Some(Self {
            ticket: BackupTicketAuthority {
                scope,
                namespace_epoch,
                authority,
                principal,
            },
            policy,
            checkpoint,
            attempt,
            seq,
            mac,
            view: None,
            signed_manifest: Arc::default(),
            served: Arc::default(),
        })
    }

    /// This binding holding the adopted ticket `view`.
    #[must_use]
    pub(crate) fn with_view(mut self, view: nv_stx_backup::proposal::CheckpointTicket) -> Self {
        self.view = Some(Arc::new(view));
        self
    }
}

/// The attempts the kernel holds open, by attempt ID (at most one per policy: the BackupState row's `open`), and
/// (T2-1c-2) the tickets the kernel opened for CP-005 to adopt, by policy: the namespace and epoch each was opened in
/// (CP-005 names a policy, never a namespace; the `POST N/backups` of T2-1d records it here when it opens the ticket).
#[derive(Debug, Default)]
pub(crate) struct OpenAttempts {
    held: Mutex<HashMap<[u8; 16], AttemptBinding>>,
    opened: Mutex<HashMap<[u8; 16], (NamespaceScope, NamespaceEpoch)>>,
}

impl OpenAttempts {
    /// Holds `b` open (`OpenCheckpoint`). (S4.18 T2-1d L4) A policy has at most one open ticket, so a binding of
    /// another attempt of the same policy is replaced: its ticket is closed.
    pub(crate) fn insert(&self, b: AttemptBinding) {
        if let Ok(mut m) = self.held.lock() {
            m.retain(|_, h| h.policy != b.policy);
            m.insert(*b.attempt.as_bytes(), b);
        }
    }
    /// Forgets `attempt` (accepted, rejected or abandoned, or found closed or expired).
    pub(crate) fn remove(&self, attempt: &BackupAttemptId) {
        let gone = self
            .held
            .lock()
            .ok()
            .and_then(|mut m| m.remove(attempt.as_bytes()));
        // SEAM-18 INV-TEL-07: (nv-stx6's C7) one line per attempt: what it was served, never payload or a locator
        if let Some((records, bytes)) = gone
            .as_ref()
            .and_then(|b| b.served.lock().ok().map(|s| s.summary()))
            .filter(|(records, _)| *records > 0)
        {
            tracing::info!(attempt = ?attempt, records, bytes, "recovery: records served to a checkpoint attempt");
        }
    }
    /// (S4.18 T2-1d L4) Forgets every binding of `policy` other than `keep`: the policy's ticket was found closed
    /// (`keep` `None`) or open for `keep` only.
    pub(crate) fn retain_policy(&self, policy: &BackupPolicyId, keep: Option<&BackupAttemptId>) {
        if let Ok(mut m) = self.held.lock() {
            m.retain(|_, h| h.policy != *policy || keep == Some(&h.attempt));
        }
    }
    /// The open attempt `attempt`, if held.
    pub(crate) fn get(&self, attempt: &BackupAttemptId) -> Option<AttemptBinding> {
        self.held.lock().ok()?.get(attempt.as_bytes()).cloned()
    }
    /// The kernel opened `policy`'s ticket in `scope` at `epoch` (T2-1d's POST).
    pub(crate) fn kernel_opened(
        &self,
        policy: BackupPolicyId,
        scope: NamespaceScope,
        epoch: NamespaceEpoch,
    ) {
        if let Ok(mut m) = self.opened.lock() {
            m.insert(*policy.as_bytes(), (scope, epoch));
        }
    }
    /// Where the kernel opened `policy`'s ticket, if it did.
    pub(crate) fn opened(
        &self,
        policy: &BackupPolicyId,
    ) -> Option<(NamespaceScope, NamespaceEpoch)> {
        self.opened.lock().ok()?.get(policy.as_bytes()).copied()
    }
}

/// What a writable key names (module docs step 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyScope {
    /// An object of one checkpoint attempt (or the kernel's seal): its sequence and CheckpointId.
    Attempt { seq: u64, checkpoint: CheckpointId },
    /// (S4.18 T2-1e) Part `part` of record `record_id`'s DataRecord image, repository-wide.
    Rec { record_id: [u8; 16], part: u32 },
    /// (S4.18 T2-1e-2) An EnvelopePart of one checkpoint attempt, in its prefix: its sequence and CheckpointId. Its
    /// body is gated on the attempt's served envelopes (`recovery_methods::fetch::check_env_part`).
    Env { seq: u64, checkpoint: CheckpointId },
}

/// A checked 0x0219 request (module docs step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PutInput {
    pub(crate) attempt: BackupAttemptId,
    /// The repository-relative key.
    pub(crate) key: String,
    /// What the key names (for the kernel's seal: the binding's sequence and CheckpointId).
    pub(crate) scope: KeyScope,
    pub(crate) bytes: Vec<u8>,
    pub(crate) sha256: [u8; 32],
}

impl PutInput {
    /// The kernel's own seal put of `binding`'s accepted checkpoint: the signed acceptance `bytes` at
    /// `ckpt/<seq:016x>.seal` (module docs step 2a).
    pub(crate) fn seal(binding: &AttemptBinding, bytes: Vec<u8>) -> Self {
        Self::kernel(binding, nv_stx_backup::verify::seal_key(binding.seq), bytes)
    }

    /// (S4.18) The kernel's own put of the repository descriptor `bytes` at `repository`, at `binding`'s accepted
    /// checkpoint, the repository's activation (module docs step 2a).
    pub(crate) fn descriptor(binding: &AttemptBinding, bytes: Vec<u8>) -> Self {
        Self::kernel(
            binding,
            nv_stx_backup::verify::DESCRIPTOR_KEY.to_owned(),
            bytes,
        )
    }

    /// A kernel-written object `bytes` at `key` of `binding`'s accepted checkpoint.
    fn kernel(binding: &AttemptBinding, key: String, bytes: Vec<u8>) -> Self {
        let sha256 = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
        let mut d = [0u8; 32];
        d.copy_from_slice(sha256.as_ref());
        Self {
            attempt: binding.attempt,
            key,
            scope: KeyScope::Attempt {
                seq: binding.seq,
                checkpoint: binding.checkpoint,
            },
            bytes,
            sha256: d,
        }
    }
}

/// Whether `key` is a seal key (`ckpt/<seq:016x>.seal`), which only the kernel writes (module docs step 2a).
pub(crate) fn is_seal_key(key: &str) -> bool {
    matches!(
        nv_stx_backup::verify::key_kind(key),
        Some((nv_stx_backup::container::ObjectKind::Seal, ..))
    )
}

/// (S4.18) Whether `key` is one only the kernel writes after acceptance, on the seal's admission (module docs step
/// 2a): the seal, or the repository descriptor `repository`.
pub(crate) fn is_kernel_key(key: &str) -> bool {
    is_seal_key(key) || key == nv_stx_backup::verify::DESCRIPTOR_KEY
}

/// The checkpoint sequence and CheckpointId of a repository-relative `key` of one attempt the loopback put may write
/// (module docs step 1), an `env/` part included; `None` for any other key, the seal, the descriptor and `rec/`
/// included.
pub(crate) fn key_seq(key: &str) -> Option<(u64, CheckpointId)> {
    match key_scope(key)? {
        KeyScope::Attempt { seq, checkpoint } | KeyScope::Env { seq, checkpoint } => {
            Some((seq, checkpoint))
        }
        KeyScope::Rec { .. } => None,
    }
}

/// What a repository-relative `key` the loopback put may write names (module docs step 1); `None` for any other key,
/// the seal included.
pub(crate) fn key_scope(key: &str) -> Option<KeyScope> {
    use nv_stx_backup::container::ObjectKind;
    // nv-stx6's condition: normalised and bounded, never a path a reader would navigate
    if key.is_empty()
        || key.len() > KEY_MAX
        || !key.bytes().all(|c| c.is_ascii_graphic() && c != b'\\')
        || key
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return None;
    }
    match nv_stx_backup::verify::key_kind(key)? {
        (
            ObjectKind::SnapshotPart | ObjectKind::InventoryPart | ObjectKind::Manifest,
            Some(seq),
            Some(checkpoint),
        ) => Some(KeyScope::Attempt { seq, checkpoint }),
        // SEAM-24 INV-BAK-07: (S4.18 T2-1e-2) an env/ part names its attempt; the put admits it only in that attempt's
        // prefix and only with the envelopes served to it (the gate)
        (ObjectKind::EnvelopePart, Some(seq), Some(checkpoint)) => {
            Some(KeyScope::Env { seq, checkpoint })
        }
        // SEAM-14 INV-AUZ-13: (S4.18 T2-1e, nv-stx7's S1) a rec/ key is derived from its record and part, exactly the
        // writer's form; whether that record was served to this attempt is the gate's (recovery_methods::fetch)
        (ObjectKind::DataRecord, None, None) => {
            let (record_id, part) = nv_stx_backup::verify::data_record_of(key)?;
            Some(KeyScope::Rec { record_id, part })
        }
        // SEAM-24 INV-BAK-04: (S4.18 T2-1d M2) never the seal from a provider: the kernel writes it after acceptance;
        // never a segment, the ledger or the repository descriptor through this method
        _ => None,
    }
}

/// Module docs step 1, before any read.
///
/// # Errors
/// `ERR_LIMIT_EXCEEDED`, `ERR_MALFORMED_MESSAGE` or `BAK_REPOSITORY_INTEGRITY` (module docs).
pub(crate) fn check_request(body: &[u8], inline_max: u64) -> Result<PutInput, ErrorCode> {
    use prost::Message as _;
    // Rule (SEAM-16 body exception, recovery 0x0219, interim until SEAM-09 Backup purpose)
    // nv-stx6's condition: the body within min(max_body, HARD_MAX_BODY), checked on this side too, never truncated
    let hard = nv_stx_extension_api::provider_channel::frame::HARD_MAX_BODY;
    if u32::try_from(body.len()).map_or(true, |n| n > hard) {
        return Err(err::ERR_LIMIT_EXCEEDED);
    }
    let bad = err::ERR_MALFORMED_MESSAGE;
    let req = PutRepositoryObjectRequest::decode(body).map_err(|_| bad)?;
    let attempt = <[u8; 16]>::try_from(req.attempt.as_slice()).map_err(|_| bad)?;
    let attempt = BackupAttemptId::from_bytes(attempt).map_err(|_| bad)?;
    if req.bytes.len() > object_bound(inline_max) {
        return Err(err::ERR_LIMIT_EXCEEDED);
    }
    let sha256 = <[u8; 32]>::try_from(req.sha256.as_slice()).map_err(|_| bad)?;
    let scope = key_scope(&req.key).ok_or(bad)?;
    // nv-stx6's condition: the SHA-256 travels with the bytes and is checked before any write
    let got = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &req.bytes);
    if got.as_ref() != sha256.as_slice() {
        return Err(bak::BAK_REPOSITORY_INTEGRITY);
    }
    Ok(PutInput {
        attempt,
        key: req.key,
        scope,
        bytes: req.bytes,
        sha256,
    })
}

/// The Destination's profile when it is a `DevelopmentLoopback` this storage qualifies (`development`: storage's own
/// switch, `scc_metadata::backup_policy::BackupDevelopment::on`).
///
/// # Errors
/// `BAK_DESTINATION_NOT_QUALIFIED` for any other kind, a profile that does not decode, or development off.
pub(crate) fn loopback(
    dest: &Destination,
    development: bool,
) -> Result<DestinationProfile, ErrorCode> {
    let p = nv_stx_backup::destination_codec::decode(&dest.backup_profile)
        .map_err(|_| bak::BAK_DESTINATION_NOT_QUALIFIED)?;
    // SEAM-24 INV-BAK-07: loopback only, until a qualified egress exists (nv-stx6's condition)
    if p.kind != DestinationKind::DevelopmentLoopback || p.check(development).is_err() {
        return Err(bak::BAK_DESTINATION_NOT_QUALIFIED);
    }
    Ok(p)
}

/// The rows a repository publication is admitted on (SEAM-05 `PublishBackup`): the ticket must still be this attempt's,
/// open and unexpired; the policy and Destination exactly as the pre-read named them; no binding set on the bucket.
/// The kernel's seal (`seal`, module docs step 2a) is admitted on the accepted checkpoint instead of the open ticket.
#[derive(Debug)]
pub(crate) struct TicketRows {
    pub(crate) policy_id: BackupPolicyId,
    pub(crate) attempt: BackupAttemptId,
    pub(crate) checkpoint: CheckpointId,
    pub(crate) seq: u64,
    pub(crate) policy: BackupPolicy,
    pub(crate) destination: Destination,
    /// The object is one the kernel writes for this attempt's accepted checkpoint ([`is_kernel_key`]: the seal, or the
    /// repository descriptor at activation), admitted on the seal's branch.
    pub(crate) seal: bool,
}

impl TicketRows {
    /// The decision on one attempt's locked rows.
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` for a ticket that is closed, another attempt's or expired, or a policy or Destination
    /// that changed (for the seal: a checkpoint not Accepted with this attempt, or an accepted sequence not this one);
    /// `BAK_DESTINATION_NOT_QUALIFIED` for a bucket with a binding set.
    pub(crate) fn decide(&self, rows: &BackupRows<'_>) -> Result<(), ErrorCode> {
        let gone = err::ERR_CONCEALED_NOT_FOUND;
        if self.seal {
            return self.decide_seal(rows);
        }
        // SEAM-24 INV-BAK-01: only the live ticket of this attempt authorises the write (the ticket is the revocation
        // point: a close committed before this read refuses, one racing it conflicts)
        let open = rows.state.and_then(|s| s.open.as_ref()).ok_or(gone)?;
        if open.attempt.as_slice() != self.attempt.as_bytes()
            || open.checkpoint_id.as_slice() != self.checkpoint.as_bytes()
            || open.seq != self.seq
            || rows
                .state
                .is_some_and(|s| s.policy_id.as_slice() != self.policy_id.as_bytes())
        {
            return Err(gone);
        }
        // SEAM-24 INV-BAK-05: an expired ticket's snapshot is fenced; PD TSO physical time, never a wall clock
        let now_ms = nv_stx_cp_019_tikv_metadata::gc_safepoint::physical_ms(rows.start_ts);
        if now_ms >= open.expires_at_tso_ms {
            return Err(gone);
        }
        // nv-stx7's condition: the policy (its generation the ticket's) and the Destination as named, read locked
        if rows.policy != Some(&self.policy)
            || self.policy.generation != open.policy_generation
            || rows.destination != Some(&self.destination)
        {
            return Err(gone);
        }
        // SEAM-05 INV-IO-31: (condition 4) a bucket with any binding refuses, fail closed (no gate is run for a repository object)
        if rows.binding_head.is_some() {
            return Err(bak::BAK_DESTINATION_NOT_QUALIFIED);
        }
        Ok(())
    }

    /// The seal's decision (module docs step 2a): the Checkpoint row Accepted with this attempt, checkpoint, policy and
    /// sequence, and the policy's BackupState.accepted at this sequence; the policy and Destination as named.
    fn decide_seal(&self, rows: &BackupRows<'_>) -> Result<(), ErrorCode> {
        use nv_stx_metadata::records::backup_state::CheckpointState;
        let gone = err::ERR_CONCEALED_NOT_FOUND;
        // SEAM-24 INV-BAK-04: (S4.18 T2-1d M2) only an accepted checkpoint is sealed, and only by the attempt that
        // the acceptance committed: a rejected, abandoned or open attempt, or another attempt's acceptance, refuses
        let ck = rows.checkpoint.ok_or(gone)?;
        if ck.state != CheckpointState::Accepted as i32
            || ck.attempt.as_slice() != self.attempt.as_bytes()
            || ck.checkpoint_id.as_slice() != self.checkpoint.as_bytes()
            || ck.policy_id.as_slice() != self.policy_id.as_bytes()
            || ck.seq != self.seq
        {
            return Err(gone);
        }
        let state = rows.state.ok_or(gone)?;
        if state.policy_id.as_slice() != self.policy_id.as_bytes()
            || state.accepted.as_ref().map(|a| a.seq) != Some(self.seq)
        {
            return Err(gone);
        }
        if rows.policy != Some(&self.policy) || rows.destination != Some(&self.destination) {
            return Err(gone);
        }
        // SEAM-05 INV-IO-31: (condition 4) as for every repository object, a bucket with any binding refuses
        if rows.binding_head.is_some() {
            return Err(bak::BAK_DESTINATION_NOT_QUALIFIED);
        }
        Ok(())
    }
}

impl PublishBackup for TicketRows {
    fn state(&self) -> BackupStateKey {
        BackupStateKey {
            policy: self.policy_id,
        }
    }
    fn policy(&self) -> BackupPolicyKey {
        BackupPolicyKey {
            policy: self.policy_id,
        }
    }
    fn destination(&self) -> DestinationKey {
        let mut dest_id = [0u8; 16];
        if let Some(b) = self.destination.dest_id.get(..16) {
            dest_id.copy_from_slice(b);
        }
        DestinationKey { dest_id }
    }
    fn checkpoint(&self) -> Option<CheckpointKey> {
        self.seal.then_some(CheckpointKey {
            checkpoint: self.checkpoint,
        })
    }
    fn admit(&self, rows: &BackupRows<'_>) -> Result<(), NvStxError> {
        self.decide(rows).map_err(|code| {
            tracing::warn!(
                code = ?code,
                attempt = ?self.attempt,
                "recovery: a repository object is refused on its ticket rows"
            );
            NvStxError::builder(code).build()
        })
    }
}

/// What an existing object at the key is (module docs step 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Existing {
    pub(crate) generation: Vec<u8>,
    pub(crate) etag: Vec<u8>,
}

/// SEAM-05 condition 5: after the put-if-absent refusal, the current version is the same object (same length and
/// `payload_sha256`, field 21) or the key holds something else.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` for other bytes or a delete marker; `IO_PRECONDITION_FAILED` (retryable by CP-005) when
/// the head moved between the refusal and this read.
pub(crate) fn existing_answer(
    head: Option<&ObjectHead>,
    version: Option<&ObjectVersion>,
    len: u64,
    sha256: &[u8; 32],
) -> Result<Existing, ErrorCode> {
    let head = head.ok_or(io::IO_PRECONDITION_FAILED)?;
    if head.current_kind == EntryKind::DeleteMarker as i32 {
        return Err(bak::BAK_REPOSITORY_INTEGRITY);
    }
    let v = version
        .filter(|v| v.generation == head.current)
        .ok_or(io::IO_PRECONDITION_FAILED)?;
    if v.kind != EntryKind::Object as i32 {
        return Err(bak::BAK_REPOSITORY_INTEGRITY);
    }
    if v.logical_length == len && v.payload_sha256.as_slice() == sha256.as_slice() {
        Ok(Existing {
            generation: v.generation.clone(),
            etag: v.etag.clone(),
        })
    } else {
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    }
}

/// The current head and version of `key` in `bucket`, read under `ctx` (the head compare: the context's only read).
async fn read_current<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    bucket: BucketId,
    key: &ObjectKey,
) -> Result<(Option<ObjectHead>, Option<ObjectVersion>), NvStxError> {
    use nv_stx_metadata::authority::GuardedTxn as _;
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let read = async {
        let head = txn
            .get::<ObjectHead>(&ObjectHeadKey {
                bucket,
                key: key.clone(),
            })
            .await?
            .map(|v| v.record);
        let version = match head
            .as_ref()
            .and_then(|h| <[u8; 16]>::try_from(h.current.as_slice()).ok())
            .and_then(|g| InternalGenerationId::from_bytes(g).ok())
        {
            Some(generation) => txn
                .get::<ObjectVersion>(&ObjectVersionKey {
                    bucket,
                    key: key.clone(),
                    generation,
                })
                .await?
                .map(|v| v.record),
            None => None,
        };
        Ok::<_, NvStxError>((head, version))
    }
    .await;
    // read only: nothing to commit
    let _ = txn.rollback().await;
    read
}

/// One repository object, ready to publish under a minted context.
pub(crate) struct Prepared<'a> {
    pub(crate) ctx: &'a RequestContext,
    /// The bucket key: the repository root, then the repository-relative key ([`bucket_key`]).
    pub(crate) key: &'a ObjectKey,
    pub(crate) rows: &'a TicketRows,
    pub(crate) input: &'a PutInput,
    pub(crate) quota: Option<QuotaCommit>,
    pub(crate) committed_at_ns: i64,
    pub(crate) tso_ordered: bool,
}

/// What the publication answered: the version now at the key, and whether it was there already.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) generation: Vec<u8>,
    pub(crate) etag: Vec<u8>,
    pub(crate) replayed: bool,
}

/// Module docs steps 5 and 6 over `md`, `publisher` and `store` (the product's or a test's).
///
/// # Errors
/// The publication's refusal code, or step 6's.
pub(crate) async fn publish_object<Md, P, St>(
    md: &Md,
    publisher: &P,
    store: &St,
    scope: StoreScope,
    limits: &EngineLimits,
    p: Prepared<'_>,
    entropy: &mut OsEntropy,
) -> Result<Stored, ErrorCode>
where
    Md: MetadataAuthority,
    P: Publish,
    St: EncodedStore,
{
    let mint = |e: DomainError| NvStxError::from(e).code();
    let bucket = p.ctx.bucket().map(|b| b.bucket).ok_or(err::ERR_INTERNAL)?;
    let key = p.key.clone();
    let len = u64::try_from(p.input.bytes.len()).map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
    let generation = ids::mint::<Storage, InternalGenerationKind>(entropy).map_err(mint)?;
    let commit_id = ids::mint::<Storage, CommitKind>(entropy).map_err(mint)?;
    let manifest_id = ids::mint::<Storage, ManifestKind>(entropy).map_err(mint)?;
    let lease = ids::mint::<Storage, StagingLeaseKind>(entropy).map_err(mint)?;
    let put = PutRequest {
        bucket,
        key: key.clone(),
        len,
        // SEAM-24 INV-BAK-22: write-once; an existing object is compared, never replaced (module docs step 6)
        conditional: PutCondition::IfNoneMatchAny,
        generation,
        metadata: PutMetadata::default(),
        expected_head: None,
    };
    // SEAM-05 INV-IO-04: (condition 8) the derived-output ingest is inline only; a body past B4 writes no record
    let ready = ingest_derived(
        p.ctx,
        store,
        scope,
        &put,
        limits,
        lease,
        &p.input.bytes,
        entropy,
    )
    .await
    .map_err(|e| e.code())?;
    let (Some(inline), Some(etag)) = (ready.inline(), ready.inline_etag()) else {
        return Err(err::ERR_LIMIT_EXCEEDED);
    };
    // SEAM-05 INV-IO-19: the kernel's own digest of the stored bytes is the one CP-005 carried; a session that
    // computed none (q143) is refused, never published unverified
    if ready.sha256() != Some(&p.input.sha256) {
        return Err(bak::BAK_REPOSITORY_INTEGRITY);
    }
    let verdict = ready.kernel_verdict(commit_id);
    let (Ok(audit_event_id), Ok(outbox_event_id), Ok(handoff_event_id)) = (
        ids::mint::<Storage, AuditEventKind>(entropy),
        ids::mint::<Storage, OutboxEventKind>(entropy),
        ids::mint::<Storage, OutboxEventKind>(entropy),
    ) else {
        return Err(err::ERR_INTERNAL);
    };
    let req = PublishRequest {
        ctx: p.ctx,
        put: &put,
        // SEAM-06 INV-LK-22: G11 in the transaction with no qualified time, as a derived output: a bucket default
        // retention rule refuses (fail closed), never an object published unprotected
        retention: RetentionJudgement::InTransaction(None),
        verdict: &verdict,
        commit_id,
        manifest_id,
        receipts: &[],
        // SEAM-05 INV-IO-48: (S4.3 PR-B) the engine's own key refs; with no receipts any ref is refused, so a sealed
        // repository body fails closed
        key_refs: ready.key_refs(),
        // (S4.3 C2) no publication guard, as a derived output's (`derived.rs`): the inline body carries no receipts,
        // so the publisher refuses any sealed body (its key refs, above) before a lease could matter
        lease_guard: None,
        inline: Some(inline),
        etag: etag.clone(),
        committed_at_ns: p.committed_at_ns,
        tso_ordered: p.tso_ordered,
        placement_generation: nv_stx_types::generation::PlacementGeneration::FIRST.get(),
        chunks: &[],
        // SEAM-05 INV-IO-48: E11, the publication's io.object.published row, actor = the backup writer
        audit_event_id,
        outbox_event_id,
        handoff_event_id,
        staged_event_id: None,
        answered: false,
        committed_event_id: None,
        // E10: the publisher draws the metering.evidence ID when the node meters
        metering_event_id: None,
        // SEAM-21 INV-ADM-02: the decision read before any write, counted at E8
        quota: p.quota,
        gate: None,
        job: None,
        backup: Some(p.rows),
        // no version-lifecycle provider: an unversioned bucket only; a versioned one fails closed
        versioning: None,
        writer: None,
        ec: None,
        copies: None,
        release: None,
        // a repository body is no restart replay's publication: no HeldKeyMarker row to delete
        held_marker: false,
        coverage: None,
        dedup: None,
    };
    match publisher.publish(&req).await {
        Ok(out) if out.generation == generation => Ok(Stored {
            generation: generation.as_bytes().to_vec(),
            etag,
            replayed: false,
        }),
        Ok(_) => Err(err::ERR_INTERNAL),
        Err(e) if e.code() == io::IO_PRECONDITION_FAILED => {
            let (head, version) = read_current(md, p.ctx, bucket, &key)
                .await
                .map_err(|e| e.code())?;
            let e = existing_answer(head.as_ref(), version.as_ref(), len, &p.input.sha256)?;
            tracing::info!(
                attempt = ?p.rows.attempt,
                key = %p.input.key,
                "recovery: a repository object already stored with the same bytes; answered, nothing published"
            );
            Ok(Stored {
                generation: e.generation,
                etag: e.etag,
                replayed: true,
            })
        }
        Err(e) => Err(e.code()),
    }
}

/// The receipt of `stored` for `input` under `binding` (SEAM-24 §3.8; ruling R4: the kernel's MAC).
pub(crate) fn receipt(
    binding: &AttemptBinding,
    repository: nv_stx_types::id::RepositoryId,
    input: &PutInput,
    stored: &Stored,
) -> Receipt {
    let size = u64::try_from(input.bytes.len()).unwrap_or(u64::MAX);
    let scope = ReceiptScope {
        namespace: binding.ticket.scope.namespace,
        repository,
        attempt: binding.attempt,
        seq: binding.seq,
    };
    let mac = binding
        .mac
        .mac(&mac_input(&scope, &input.key, size, &input.sha256, None));
    Receipt {
        key: input.key.clone(),
        size,
        sha256: input.sha256.to_vec(),
        dest_version_id: None,
        etag: String::from_utf8_lossy(&stored.etag).into_owned(),
        retain_until_ms: None,
        lock_mode: 0,
        // DestinationCommitted: an inline object is durable in the commit that published it
        durability: 1,
        qualification_id: Vec::new(),
        binding_mac: mac.to_vec(),
    }
}

/// The bucket key of repository-relative `rel_key` in `repository` under `profile`'s prefix (SEAM-24 §3.10.1).
///
/// # Errors
/// `ERR_LIMIT_EXCEEDED` for a key the object key bound refuses.
pub(crate) fn bucket_key(
    profile: &DestinationProfile,
    repository: nv_stx_types::id::RepositoryId,
    rel_key: &str,
) -> Result<ObjectKey, ErrorCode> {
    let full = format!(
        "{}{rel_key}",
        nv_stx_backup::destination::repository_root(profile, repository)
    );
    ObjectKey::from_wire_bytes(full.as_bytes()).map_err(|_| err::ERR_LIMIT_EXCEEDED)
}

/// The stored bytes of a key's current version (`read_stored`): an object version at the head's current generation
/// carrying its payload inline; anything else is `None` (nothing the kernel could read back).
pub(crate) fn stored_bytes(
    head: Option<&ObjectHead>,
    version: Option<ObjectVersion>,
) -> Option<Vec<u8>> {
    let head = head.filter(|h| h.current_kind == EntryKind::Object as i32)?;
    version
        .filter(|v| v.generation == head.current && v.kind == EntryKind::Object as i32)
        .map(|v| v.inline_payload)
        .filter(|b| !b.is_empty())
}

/// One repository object's write target (module docs steps 3-4).
pub(crate) struct Target {
    pub(crate) ctx: Arc<RequestContext>,
    pub(crate) bucket: BucketId,
    /// The bucket key under the repository root.
    pub(crate) key: ObjectKey,
    pub(crate) view: nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::BackupWriteView,
    pub(crate) entropy: OsEntropy,
}

/// A context the kernel refused to mint, as the answer's code.
fn mint_refused(e: DomainError) -> ErrorCode {
    match e {
        DomainError::StaleGeneration => lk::LK_NAMESPACE_EPOCH_STALE,
        _ => err::ERR_CONCEALED_NOT_FOUND,
    }
}

/// The product's repository writer: the handles a PUT's publication uses (as the derived-output sink holds them).
pub(crate) struct RepositoryWriter<S, G> {
    pub(crate) meta: SharedAuthority,
    pub(crate) reads: Arc<ExecReads<S, G>>,
    pub(crate) data: Arc<OnceLock<DataPath>>,
    pub(crate) service: LocalService,
    pub(crate) keys: KeyProviderHandle,
    pub(crate) limits: EngineLimits,
    pub(crate) sealer: Arc<AuditSealer>,
    pub(crate) index: Option<Arc<IndexFeed>>,
    pub(crate) reclaim: Arc<Reclaimer>,
    pub(crate) stamp: crate::stamp::StampClock,
    pub(crate) bench: Option<Arc<super::bench_ack::BenchAck>>,
    pub(crate) metering: Metering,
    /// Storage's own development switch (S4.18 F1, read on every target): a `DevelopmentLoopback` only while it is on.
    pub(crate) development: crate::scc_metadata::backup_policy::BackupDevelopment,
    /// (T2-1c-2) This instance's admission now, for the live view a ticket scope's grant is minted on.
    pub(crate) admitted: Arc<dyn super::bench_replay::AdmittedNow>,
    /// (T2-1c-2) This storage's admitted cluster: the authority an adopted ticket acts under (`None` refuses the adopt).
    pub(crate) cluster: Option<nv_stx_types::id::ClusterId>,
    /// (T2-1c-2) The node and S1 boot the `bak.checkpoint.*` audit rows name.
    pub(crate) node: [u8; 16],
    pub(crate) boot_epoch: u32,
    /// (S4.18 T5-1b) This worker's execution generations, one drawn for each GET a namespace export reads a pool
    /// payload with (`DataPath::export_payload`).
    pub(crate) executions: Arc<super::Executions>,
}

impl<S, G> core::fmt::Debug for RepositoryWriter<S, G> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RepositoryWriter").finish_non_exhaustive()
    }
}

impl<S, G> RepositoryWriter<S, G>
where
    S: nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
    G: nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns,
{
    /// Module docs steps 3-4 for `rel_key` of the open `binding`: the Destination's bucket and the bucket key under the
    /// repository root, and the minted write context.
    ///
    /// # Errors
    /// The answer's registered code.
    pub(crate) async fn target(
        &self,
        binding: &AttemptBinding,
        rel_key: &str,
    ) -> Result<Target, ErrorCode> {
        let scope = binding.ticket.scope;
        let profile = std::cell::RefCell::new(None);
        let view = self
            .reads
            .backup_write_target(&scope, binding.policy, |d| {
                // SEAM-24 INV-BAK-07: the current decision, read for this write, before the write context is minted
                let p = loopback(d, self.development.on());
                let name = p.as_ref().ok().map(|p| p.bucket.clone());
                *profile.borrow_mut() = Some(p);
                name
            })
            .await
            .map_err(|_| nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE)?;
        let profile = match profile.into_inner() {
            Some(Err(code)) => return Err(code),
            Some(Ok(p)) => p,
            None => return Err(err::ERR_CONCEALED_NOT_FOUND),
        };
        let view = view.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // SEAM-24 INV-BAK-07: (T2-1c-2) every repository object lies under its own repository's root
        // `<prefix>/nvstx-bak/v1/<repository_id>/` (§3.10.1), the one the B3a reader reads under
        let key = bucket_key(&profile, view.repository, rel_key)?;
        let (Some(ns), Some(context)) = (view.facts.namespace.clone(), view.facts.bucket.clone())
        else {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        let bucket = context.bucket;
        let fresh = JobAuthorityRead {
            profile: NamespaceProfileRef {
                profile_id: ns.profile_id,
                profile_version: ns.profile_version,
                trust_class: ns.trust_class,
            },
            policy_generation: ns.policy_generation,
            storage_format: StorageFormatVersion(ns.storage_format_version.get()),
            namespace_epoch: ns.namespace_epoch,
            bucket: OwnedBucket {
                scope: BucketScope {
                    ns: scope,
                    bucket: context.bucket,
                },
                context,
            },
        };
        let mut entropy = OsEntropy::new();
        let request_id = ids::mint::<Storage, RequestKind>(&mut entropy)
            .map_err(|e| NvStxError::from(e).code())?;
        let ctx = mint_backup_write_context(
            &self.service,
            binding.ticket,
            fresh,
            request_id,
            Deadline::after(Instant::now(), PUBLISH_DEADLINE),
        )
        .map_err(mint_refused)?;
        Ok(Target {
            ctx,
            bucket,
            key,
            view,
            entropy,
        })
    }

    /// (S4.18) The Destination `binding`'s repository is written to, as module docs step 3 reads it (the policy's
    /// Destination in the ticket's namespace, a qualified `DevelopmentLoopback`).
    ///
    /// # Errors
    /// The answer's registered code.
    pub(crate) async fn destination(
        &self,
        binding: &AttemptBinding,
    ) -> Result<Destination, ErrorCode> {
        let t = self
            .target(binding, nv_stx_backup::verify::DESCRIPTOR_KEY)
            .await?;
        Ok(t.view.destination)
    }

    /// The bytes now stored at `rel_key` of the open `binding`, read back by the kernel itself (SEAM-24 §3.8 A9; the
    /// review's L4/L5): the current version's inline payload (ObjectVersion field 22), from the same head compare read
    /// the put-if-absent answer takes, under the same write-only context; never CP-005's copy. `None` when the key
    /// holds no current object version, or one that is not inline (a repository object always is: B4).
    ///
    /// # Errors
    /// The answer's registered code.
    pub(crate) async fn read_stored(
        &self,
        binding: &AttemptBinding,
        rel_key: &str,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        let t = self.target(binding, rel_key).await?;
        let (head, version) = read_current(self.meta.authority(), &t.ctx, t.bucket, &t.key)
            .await
            .map_err(|e| e.code())?;
        Ok(stored_bytes(head.as_ref(), version))
    }

    /// Module docs steps 3-6 for a checked `input` of the open `binding`: the encoded [`Receipt`], and whether the key
    /// already held these bytes (an idempotent replay, nothing published).
    ///
    /// # Errors
    /// The answer's registered code.
    pub(crate) async fn put(
        &self,
        binding: &AttemptBinding,
        input: &PutInput,
    ) -> Result<(Receipt, bool), ErrorCode> {
        let scope = binding.ticket.scope;
        let Target {
            ctx,
            bucket,
            key,
            view,
            mut entropy,
        } = self.target(binding, &input.key).await?;
        // SEAM-15 INV-KEY-01: a selected encryption with no key consumer refuses, never plaintext
        let encrypted = ctx.bucket().is_some_and(|b| {
            !matches!(
                b.encryption.mode,
                nv_stx_types::context::EncryptionSummary::None
            )
        });
        if self.keys.admit(encrypted).is_err() {
            return Err(err::ERR_FEATURE_NOT_INSTALLED);
        }
        // SEAM-21 INV-ADM-02: the bucket-limits decision before any write; a failed read fails closed
        let quota = nv_stx_object_io::pipeline::quota::derived(self.meta.authority(), &ctx, bucket)
            .await
            .map_err(|e| e.code())?;
        let Some(data) = self.data.get() else {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let cap = *binding.attempt.as_bytes();
        let store_scope = data.write_scope(&ctx, cap).map_err(|r| r.code())?;
        // SEAM-05 INV-IO-45: (S6.21 gap 3e fence audit, HIGH) a repository object is a key writer: fenced as a client PUT
        // on the normal path is, before its commit time, and held until its publication ended, so it never publishes
        // over (or ahead of) an answered, unpublished one-sync PUT of its key, and no PUT of the key is answered early
        // meanwhile. A fence that does not clear within the bound refuses retryably (nothing written)
        let _fence = super::bench_ack::fence_key_writer(
            self.bench.as_ref(),
            bucket,
            key.as_bytes(),
            ctx.deadline(),
        )
        .map_err(|e| e.code())?;
        let ordered = self.bench.as_ref().is_some_and(|b| b.object_meta());
        let committed_at_ns = if ordered {
            match self.reads.fresh_ts(&scope).await {
                Ok(Some(ts)) => ordered_at_ns(ts),
                _ => return Err(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE),
            }
        } else {
            committed_at_ns(
                self.stamp
                    .unix_ns()
                    .ok_or(nv_stx_errors::auz::AUZ_TIME_UNTRUSTED)?,
            )
        };
        let rows = TicketRows {
            policy_id: binding.policy,
            attempt: binding.attempt,
            checkpoint: binding.checkpoint,
            seq: binding.seq,
            policy: view.policy,
            destination: view.destination,
            seal: is_kernel_key(&input.key),
        };
        let publisher = MdPublisher(
            self.meta.authority(),
            Some((&*self.reclaim, cap)),
            None,
            Some(&*self.sealer),
            None,
            self.index.as_deref(),
            self.metering,
        );
        // one heap frame per repository object: the publication's future is large (clippy::large_futures)
        let stored = Box::pin(publish_object(
            self.meta.authority(),
            &publisher,
            &*data.drives,
            store_scope,
            &self.limits,
            Prepared {
                ctx: &ctx,
                key: &key,
                rows: &rows,
                input,
                quota,
                committed_at_ns,
                tso_ordered: ordered,
            },
            &mut entropy,
        ))
        .await?;
        tracing::info!(
            attempt = ?binding.attempt,
            key = %input.key,
            replayed = stored.replayed,
            "recovery: a repository object is stored"
        );
        Ok((
            receipt(binding, view.repository, input, &stored),
            stored.replayed,
        ))
    }
}

// (S4.18 T2-1d-3b) crate-visible: the M3 e2e (`recovery_host::e2e_tests`) reuses its real-writer port
#[cfg(test)]
pub(crate) mod tests;
