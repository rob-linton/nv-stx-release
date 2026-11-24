//! S4.18 T2-1c: storage's [`RecoveryMethods`], the host side of `nv-stx.recovery.v1`'s `REQUEST`s (SEAM-24 §3.6). The
//! kernel serves seven of the family's host methods; the other three (`Renew`, `ReadEvents`, `ReadKeysAtBarrier`) are
//! answered `ERR_FEATURE_PLANNED` (later S4.18 slices). Every refusal before a write writes nothing. Backups cover
//! every namespace as a Full; encrypted objects are copied as ciphertext and the key versions they need are kept while
//! the backup is held; backup encryption is not offered (policies are explicit none); a namespace with superseding key
//! envelopes (0x26) is refused until their codec exists.
//!
//! - **`OpenCheckpoint` (0x0211)** adopts the ticket the kernel already opened (T2-1d's `POST N/backups`, builder fence
//!   0, through `open_backup_ticket`); it never opens one. CP-005 names a policy only: the namespace is the one the
//!   kernel recorded when it opened that policy's ticket ([`OpenAttempts::kernel_opened`]), and the ticket is that
//!   namespace's open one, read now. A policy the kernel opened nothing for, a closed ticket or one of another
//!   namespace is the concealed `ERR_CONCEALED_NOT_FOUND`; a policy generation or builder fence other than the ticket's
//!   is `ERR_REVISION_CONFLICT`. The adopt draws the attempt's in-memory MAC key ([`seal::AttemptMac`]) and holds the
//!   attempt; an identical resend answers the same ticket under the same key. XO R6 as narrowed by T2-1e-2b (a live
//!   striped `0x22`, any live SupersedingEnvelope `0x26`) is refused by the ticket open itself, before any write
//!   (CP-019 `backup_ticket` "Open" step 3), so no ticket of such a namespace exists to adopt and the adopt adds no
//!   second check.
//! - **`ReadSnapshot` (0x0214)**: one page of the ticket's snapshot at its barrier (`backup_snapshot_page`), framed as
//!   §3.10.3 SnapshotPart rows, at most [`PAGE_ROWS`] rows and [`PAGE_BYTES`] row bytes (under the session's default
//!   `max_body`; a single row past it is `ERR_LIMIT_EXCEEDED`, never sent). Its cursor is tagged under the attempt's
//!   key: another attempt's cursor is concealed. A snapshot found expired ends the attempt (T6-1b: the kernel abandons
//!   it, `BAK_SNAPSHOT_FENCED`). (S4.18 T2-1e) The page's
//!   `records` name each live RecordDirectory row it carries (CP-019 carries them without placements, R-e6), each with
//!   a `record_ref` tagged under the attempt's key ([`seal::record_ref`]).
//! - **`FetchRecords` (0x0216)**, S4.18 T2-1e: [`fetch`] (nv-stx6's SEAM-16 C1-C9).
//! - **`PutRepositoryObject` (0x0219)**: [`crate::exec::repository_write`]; (S4.18 T2-1e) a `rec/` part only through
//!   [`fetch::check_part`] (nv-stx6's C10-C11, nv-stx7's S1-S6).
//! - **`SignManifest` (0x021A)**, S4.18 T2-1d-3a (the SEAM-24 owner's ruling and nv-stx6's SEAM-16 conditions of 17
//!   November 2026): 0x0219's body limits (`HARD_MAX_BODY`, the manifest within the object bound), an attempt the kernel
//!   holds open (else concealed), no signature without the svc leaf (`ERR_FEATURE_NOT_INSTALLED`), a body that
//!   re-encodes byte-identical as a manifest (else `ERR_MALFORMED_MESSAGE`) and names the held ticket's sequence,
//!   CheckpointId, tenant, namespace and repository (else concealed). The leaf signs `"nv-stx backup-manifest v1"` ‖ the
//!   kernel's own commitment of it; the answer is the trailer (algorithm, signer digest, signature) and the chain. The
//!   binding records (body SHA-256, answer): a retry of the same body answers the same trailer, another body is
//!   `BAK_PROPOSAL_STALE` (answered `ERR_REVISION_CONFLICT`, its SEAM-20 class). One `tracing::info!` per signature.
//! - **`ProposeCheckpoint` (0x0217)**: refused before anything when no seal signer exists (no fallback key, never an
//!   unsigned seal). The kernel reads the manifest back itself (`RepositoryWriter::read_stored`: the stored bytes in
//!   the metadata store, never the proposal's copy), decodes it as an `NXBK` kind-2 object and keeps it only when its
//!   body is the one canonical protobuf form (the review's L5: what the commitment covers is the stored bytes, no
//!   unknown field dropped). CP-019's acceptance transaction then runs the kernel's `accept_checkpoint` (A1..A13; A8
//!   under the attempt's MAC, A9 on that readback). `Accepted` (or the commit's `Replayed`) is signed by storage's svc
//!   leaf, (S4.18) the kernel stores the repository descriptor `repository` when the repository holds none (its first
//!   accepted checkpoint is its activation; `NXBK` kind 1 signed by the same leaf, put if absent, a stored descriptor of
//!   this repository is the answer and anything else `BAK_REPOSITORY_INTEGRITY`), then stores that signed acceptance as
//!   the seal `ckpt/<seq>.seal` through the same writer (S4.18 T2-1d
//!   M2; CP-005 never puts a seal; T2-1d-3a: as an `NXBK` kind-8 container, the acceptance its body and the leaf's
//!   signature over the seal signing input its trailer), and only then answers the acceptance; a seal put that fails
//!   answers its code and keeps the
//!   attempt. The attempt is forgotten on `Accepted` (once sealed), `Rejected`, and a ticket found closed or a
//!   snapshot found expired. An identical resend after a lost answer gets the same bytes while one of the
//!   [`REPLAY_KEPT`] answers kept in memory holds it, or while the attempt is still held (a seal put that failed:
//!   CP-019's `Replayed`, and the stored seal if one landed). Past the kept answers, or after a restart, the attempt
//!   is forgotten and the resend is the concealed `ERR_CONCEALED_NOT_FOUND`: CP-005 must open a new attempt (and reads
//!   the accepted checkpoint from its seal).
//!   Of the §6.1 acceptance codes only `BAK_SNAPSHOT_FENCED` is registered in `bak.v1.toml` (S4.18 T6-1b), so every
//!   other refusal answers the registered SEAM-20 code of its class ([`refusal_code`]) and logs the §6.1 name.
//! - **A fenced snapshot lease** (S4.18 T6-1b, the SEAM-24 owner's ruling D-3a): wherever the kernel finds the
//!   attempt's lease fenced or expired (`ReadSnapshot`, `FetchRecords`, `ProposeCheckpoint`'s A4), it abandons the
//!   attempt itself (CP-019's abandon with `BAK_SNAPSHOT_FENCED`), forgets it, and answers `BAK_SNAPSHOT_FENCED`. The
//!   attempt is never continued from a newer snapshot: the next build needs the kernel's next ticket.
//! - **`AbandonCheckpoint` (0x0218)**: `abandon_backup_ticket` (code `ERR_CANCELLED`), then the attempt is forgotten.
//!
//! Rule (SEAM-16 body exception, recovery 0x0219, interim until SEAM-09 Backup purpose)

/// S4.18 T6-1: `bak.destination.put` (test builds only).
#[cfg(test)]
pub(crate) mod failpoints;
pub(crate) mod fetch;
pub(crate) mod port;
pub(crate) mod seal;
// S4.18 T5-1: the export host methods (BeginExport, ExportRead, SignExportManifest, PutExportObject)
pub(crate) mod export;
// S4.18 T4-3d: the restore stage host methods (BeginStage, StageMetadata, CompleteStage), admitted sessions only
pub(crate) mod stage;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use nv_stx_backup::container::{self, ObjectKind};
use nv_stx_backup::inventory::ServedSet;
use nv_stx_backup::proposal::{
    BakCode, BakRefusal, CheckpointProposal, CheckpointTicket, ManifestRead, MdReads, NeededKey,
};
use nv_stx_backup::receipt::ReceiptMac;
use nv_stx_backup::recovery_family::{
    ABANDON_CHECKPOINT, FETCH_RECORDS, OPEN_CHECKPOINT, PROPOSE_CHECKPOINT, PUT_REPOSITORY_OBJECT,
    READ_SNAPSHOT, SIGN_MANIFEST,
};
use nv_stx_backup::wire::{
    AbandonCheckpointRequest, Acceptance, FetchRecordsAnswer, FetchRecordsRequest, KeyDep,
    OpenCheckpointRequest, Proposal, ReadSnapshotRequest, Receipt, RepositoryDescriptor,
    SignManifestRequest, SnapshotPage, SnapshotRecord, Ticket,
};
use nv_stx_cp_019_tikv_metadata::backup_accept::{
    CheckpointAccept, CheckpointAcceptance, ends_attempt,
};
use nv_stx_cp_019_tikv_metadata::backup_ticket::TicketClose;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_kernel::protection::recovery::{SessionFacts, accept_checkpoint, readback_commitment};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{BackupAttemptId, BackupPolicyId, ClusterId, NamespaceId, TenantId};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::scope::NamespaceScope;
use prost::Message as _;

use crate::exec::repository_write::{
    AttemptBinding, KeyScope, OpenAttempts, PutInput, check_request, key_seq, object_bound,
};
use crate::recovery_host::RecoveryMethods;

/// The most rows one `ReadSnapshot` page answers.
pub(crate) const PAGE_ROWS: u32 = 1_000;
/// The most row bytes (MD key and value) one page carries (S4.18 T2-1d L3: a hard bound, CP-019 ends the page before a
/// row that would pass it and refuses a single row past it, `ERR_LIMIT_EXCEEDED`, never sent): with the frame overhead
/// (8 bytes a row, under the key bytes counted here) and the cursor (a stored key and a 32-byte tag), a page stays
/// under the session's default `max_body` (256 KiB). An inline version (at most 128 KiB) fits one page.
pub(crate) const PAGE_BYTES: usize = 192 * 1024;
/// How many signed acceptances are kept for an identical resend.
pub(crate) const REPLAY_KEPT: usize = 64;

/// One snapshot page: its rows (MD key and value bytes, in key order), the next page's start key and (S4.18 T2-1e) the
/// live records among the rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SnapshotRows {
    pub(crate) rows: Vec<(Vec<u8>, Vec<u8>)>,
    pub(crate) next: Option<Vec<u8>>,
    pub(crate) records: Vec<nv_stx_cp_019_tikv_metadata::backup_snapshot::SnapshotRecord>,
}

/// SHA-256 (the workspace crypto provider; the kernel takes no crypto edge).
pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    out
}

/// A digest's lowercase hex, for logs (a manifest digest; never a body or key byte).
/// (S4.18 T2-1e, nv-stx7's S6) What one `rec/` put came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecOutcome {
    /// A new part was published.
    Written,
    /// The key already held these exact bytes: nothing published, the receipt answered again.
    IdempotentIdentical,
    /// Refused under the named condition (S1, S2, S3, V1, V3' or `put` for the writer's own refusal).
    Refused(&'static str),
}

impl core::fmt::Display for RecOutcome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Written => f.write_str("written"),
            Self::IdempotentIdentical => f.write_str("idempotent_identical"),
            Self::Refused(c) => write!(f, "refused({c})"),
        }
    }
}

/// (nv-stx7's S6) The one line of a `rec/` put's outcome: the principal, the ticket (attempt and checkpoint), the
/// repository, the record, the part and the object's SHA-256, never a byte of it. A written part's SEAM-18 audit is the
/// backup-writer publication's own (E10 `metering.evidence` and E11 `audit.required`, in its commit transaction, from
/// S4.18 T2-1c); a refusal publishes nothing, and no registered audit kind names a refused `rec/` part (a new kind is a
/// new SEAM-18 code, out of this slice's scope), so a refusal is this tracing line only, at warn.
fn rec_outcome(
    b: &AttemptBinding,
    repository: &[u8; 16],
    record_id: &[u8; 16],
    part: u32,
    digest: &[u8; 32],
    outcome: RecOutcome,
) {
    let (principal, attempt, checkpoint) = (&b.ticket.principal, &b.attempt, &b.checkpoint);
    let (repository, record, digest) = (hex(repository), hex(record_id), hex(digest));
    match outcome {
        RecOutcome::Refused(_) => tracing::warn!(
            ?principal, ?attempt, ?checkpoint, %repository, %record, part, %digest, %outcome,
            "recovery: a rec/ part"
        ),
        _ => tracing::info!(
            ?principal, ?attempt, ?checkpoint, %repository, %record, part, %digest, %outcome,
            "recovery: a rec/ part"
        ),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One repository object's write, as the session thread calls it (blocking).
pub(crate) trait RepositoryPut: Send + Sync {
    /// The engine's inline bound (B4), which bounds the object with 960 KiB.
    fn inline_max(&self) -> u64;
    /// Stores `input` for the open `binding`: its receipt, and whether the key already held these bytes (an
    /// idempotent replay: nothing published).
    ///
    /// # Errors
    /// The answer's registered code.
    fn put_stored(
        &self,
        binding: &AttemptBinding,
        input: &PutInput,
    ) -> Result<(Receipt, bool), ErrorCode>;
    /// [`Self::put_stored`]'s receipt.
    ///
    /// # Errors
    /// As [`Self::put_stored`].
    fn put(&self, binding: &AttemptBinding, input: &PutInput) -> Result<Receipt, ErrorCode> {
        self.put_stored(binding, input).map(|(r, _)| r)
    }
}

/// The checkpoint's metadata and readback, as the session thread calls them (blocking; the product's is
/// [`port`]'s, over CP-019 under a `BackupTicket` scope of a kernel-minted grant).
pub(crate) trait CheckpointPort: RepositoryPut {
    /// This storage's admitted cluster, the authority an adopted ticket acts under.
    fn cluster(&self) -> Option<ClusterId>;
    /// `policy`'s open ticket in `scope` now.
    ///
    /// # Errors
    /// The read's registered code.
    fn open_ticket(
        &self,
        scope: &NamespaceScope,
        policy: BackupPolicyId,
    ) -> Result<Option<CheckpointTicket>, ErrorCode>;
    /// One page of `b`'s snapshot after stored key `after`: MD key and value bytes, and the next page's start.
    ///
    /// # Errors
    /// The read's registered code (a fenced lease included).
    fn snapshot_page(
        &self,
        b: &AttemptBinding,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<SnapshotRows, ErrorCode>;
    /// The bytes stored at repository-relative `key` of `b` (the kernel's own readback).
    ///
    /// # Errors
    /// The read's registered code.
    fn read_stored(&self, b: &AttemptBinding, key: &str) -> Result<Option<Vec<u8>>, ErrorCode>;
    /// (S4.18) The Destination `b`'s repository is written to (the repository descriptor binds it).
    ///
    /// # Errors
    /// The read's registered code.
    fn destination(
        &self,
        b: &AttemptBinding,
    ) -> Result<nv_stx_metadata::records::destination::Destination, ErrorCode>;
    /// CP-019's acceptance transaction of `p` under `k`.
    ///
    /// # Errors
    /// The transaction's registered code (nothing written).
    fn accept(
        &self,
        b: &AttemptBinding,
        p: &CheckpointProposal,
        k: &KernelAcceptance<'_>,
    ) -> Result<CheckpointAccept, ErrorCode>;
    /// CP-019's abandon of `b`'s ticket with `code`.
    ///
    /// # Errors
    /// The transaction's registered code (nothing written).
    fn abandon(&self, b: &AttemptBinding, code: &str) -> Result<TicketClose, ErrorCode>;
    /// (S4.18 T2-1e, V1) Storage's own development switch: `FetchRecords` and `rec/` only then.
    fn development(&self) -> bool;
    /// (S4.18 T2-1e) CP-019's RecordDirectory row at stored `key` of `b`'s snapshot at its barrier, placements
    /// included (`backup_record_at`); `None` when none is stored there.
    ///
    /// # Errors
    /// The read's registered code; a fenced lease is `ERR_SNAPSHOT_EXPIRED`.
    fn record_at(
        &self,
        b: &AttemptBinding,
        key: &[u8],
    ) -> Result<Option<nv_stx_metadata::records::record_directory::RecordDirectoryEntry>, ErrorCode>;
    /// (S4.18 T2-1e) Row `e`'s record of `b`'s namespace read whole ([`fetch::read_whole`]): its header and payload.
    ///
    /// # Errors
    /// The read's registered code.
    fn read_record(
        &self,
        b: &AttemptBinding,
        e: &nv_stx_metadata::records::record_directory::RecordDirectoryEntry,
    ) -> Result<(nv_stx_format::record::RecordHeaderV1, Vec<u8>), ErrorCode>;
}

/// The storage kernel's acceptance of one proposal (CP-019's [`CheckpointAcceptance`]): the kernel's
/// `accept_checkpoint` over the session's facts.
pub(crate) struct KernelAcceptance<'a> {
    pub(crate) proposal: &'a CheckpointProposal,
    /// A1: the admitted CP-005 release (the session's `HELLO` was admitted on it).
    pub(crate) release: ArtifactDigest,
    /// A2: the ticket's tenant and namespace.
    pub(crate) tenant: TenantId,
    pub(crate) namespace: NamespaceId,
    /// A9: the kernel's own readback.
    pub(crate) read: Option<ManifestRead>,
    /// A8: the attempt's MAC.
    pub(crate) mac: &'a (dyn ReceiptMac + Send + Sync),
    /// A13 (S4.18 T2-1e): the attempt's served set.
    pub(crate) served: ServedSet<'a>,
}

impl KernelAcceptance<'_> {
    fn facts(&self) -> SessionFacts<'_> {
        SessionFacts {
            // SEAM-16 INV-EXT-80: host methods are answered only on the admitted CP-005 session
            admitted_session: true,
            admitted_release: self.release,
            tenant: self.tenant,
            namespace: self.namespace,
            manifest: self.read.as_ref(),
            // SEAM-24 INV-BAK-01: (T2-1e) always the kernel's own served set, an empty one included
            served: Some(&self.served),
            mac: self.mac,
            sha256: &sha256,
            key_ref: &needed_key,
        }
    }
}

/// (S4.18 T2-1e-2b) A RecordDirectory row's `key_ref` as the kernel's [`NeededKey`]: SEAM-15's strict `KeyRef v1`
/// parser (`nv-stx-kms-proto`, decode only); `None` for bytes it refuses.
pub(crate) fn needed_key(raw: &[u8]) -> Option<NeededKey> {
    // SEAM-15 INV-KEY-25: the strict parser (linked per SEAM-15 §3.1 dependency rules (L139: lb/storage link
    // nv-stx-kms-client and nv-stx-kms-proto)); a refused key_ref is a gap in the kernel, never skipped
    let r = nv_stx_kms_proto::keyref::KeyRef::from_bytes(raw).ok()?;
    let d = r.domain();
    Some(NeededKey {
        tenant: d.scope().tenant,
        namespace: d.scope().namespace,
        security_domain: d.security_domain().map(|s| *s.as_bytes()),
        purpose: d.purpose().code(),
        key_id: *r.key_id().as_bytes(),
        key_version: r.version().get(),
        provider: *r.authority().as_bytes(),
    })
}

impl CheckpointAcceptance for KernelAcceptance<'_> {
    fn accept(&self, md: &MdReads) -> Result<[u8; 32], BakRefusal> {
        // SEAM-24 INV-BAK-01: only the kernel's accept_checkpoint decides, inside CP-019's transaction
        accept_checkpoint(self.proposal, &self.facts(), md)
    }
    fn readback_commitment(&self) -> Option<[u8; 32]> {
        readback_commitment(&self.facts())
    }
}

/// The kernel's readback of a stored manifest object (A9): the SHA-256 of every stored byte and its `NXBK` kind-2
/// body, kept only when the body is the one canonical protobuf form of what it decodes to (no unknown or repeated
/// field the decode would drop). `None` reads as "nothing could be read": A9 refuses.
pub(crate) fn manifest_read(stored: &[u8]) -> Option<ManifestRead> {
    let c = container::decode(stored, &sha256).ok()?;
    if c.header.kind != ObjectKind::Manifest || c.header.flags & container::FLAG_BODY_ENCRYPTED != 0
    {
        return None;
    }
    let body = nv_stx_backup::wire::Manifest::decode(c.body.as_slice()).ok()?;
    // the review's L5: the commitment is over the stored body bytes, so they must be exactly the decoded form's
    (body.encode_to_vec() == c.body).then(|| ManifestRead {
        sha256: sha256(stored),
        body,
    })
}

/// (S4.18 T2-1d-3a) The stored seal of `b`'s accepted checkpoint: the `NXBK` kind-8 container of the ticket's tenant,
/// namespace, repository and sequence, explicit `none` encryption, whose body is the signed acceptance `sealed` and
/// whose trailer is `sealer`'s signature over its seal signing input (the acceptance's own signature).
///
/// # Errors
/// `ERR_INTERNAL` when the binding holds no ticket or the container refuses the object.
fn seal_object(
    b: &AttemptBinding,
    sealer: &seal::BackupSealer,
    sealed: &Acceptance,
) -> Result<Vec<u8>, ErrorCode> {
    let view = b.view.as_ref().ok_or(err::ERR_INTERNAL)?;
    let subject = nv_stx_types::Id128::from_bytes(*view.repository.as_bytes())
        .map_err(|_| err::ERR_INTERNAL)?;
    let c = container::Container {
        header: container::ContainerHeader {
            kind: ObjectKind::Seal,
            flags: container::FLAG_SIGNED_TRAILER,
            tenant: b.ticket.scope.tenant,
            namespace: b.ticket.scope.namespace,
            subject,
            checkpoint_seq: b.seq,
            // SEAM-24 INV-BAK-08: none is written explicitly, never implied
            encryption_code: container::ENCRYPTION_NONE,
            required_caps: Vec::new(),
            ext: Vec::new(),
        },
        body: sealed.encode_to_vec(),
        // SEAM-24 INV-BAK-09: (nv-stx7's SEAM-13 ruling) the trailer is the leaf's signature over the seal signing input
        trailer: Some(sealer.trailer(sealed.signature.clone())),
    };
    container::encode(&c, &sha256).map_err(|e| {
        tracing::error!(attempt = ?b.attempt, error = ?e, "recovery: the seal container was refused");
        err::ERR_INTERNAL
    })
}

/// (S4.18) The repository descriptor of `b`'s repository (SEAM-24 §3.10.1 `repository`, written at activation): the
/// `NXBK` kind-1 container of the ticket's tenant, namespace and repository, `checkpoint_seq` 0 (not applicable),
/// explicit `none` encryption, whose body is the canonical [`RepositoryDescriptor`] binding them to `dest`, the writer's
/// leaf and the `NXBK` major, and whose trailer is `sealer`'s signature over the container's signing input.
///
/// # Errors
/// `ERR_INTERNAL` when the binding holds no ticket, the leaf does not sign or the container refuses the object.
fn descriptor_object(
    b: &AttemptBinding,
    sealer: &seal::BackupSealer,
    dest: &nv_stx_metadata::records::destination::Destination,
) -> Result<Vec<u8>, ErrorCode> {
    let view = b.view.as_ref().ok_or(err::ERR_INTERNAL)?;
    let subject = nv_stx_types::Id128::from_bytes(*view.repository.as_bytes())
        .map_err(|_| err::ERR_INTERNAL)?;
    let scope = &b.ticket.scope;
    let body = RepositoryDescriptor {
        tenant: scope.tenant.as_bytes().to_vec(),
        namespace: scope.namespace.as_bytes().to_vec(),
        repository: view.repository.as_bytes().to_vec(),
        destination: dest.dest_id.clone(),
        destination_profile_sha256: sha256(&dest.backup_profile).to_vec(),
        writer_spki_sha256: sealer.spki_sha256().to_vec(),
        format_major: u32::from(container::FORMAT_MAJOR),
    }
    .encode_to_vec();
    let header = container::ContainerHeader {
        kind: ObjectKind::Repository,
        flags: container::FLAG_SIGNED_TRAILER,
        tenant: scope.tenant,
        namespace: scope.namespace,
        subject,
        checkpoint_seq: 0,
        // SEAM-24 INV-BAK-08: none is written explicitly, never implied
        encryption_code: container::ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let trailer = sealer.sign_descriptor(&header, &body)?;
    container::encode(
        &container::Container {
            header,
            body,
            trailer: Some(trailer),
        },
        &sha256,
    )
    .map_err(|e| {
        tracing::error!(attempt = ?b.attempt, error = ?e, "recovery: the repository descriptor container was refused");
        err::ERR_INTERNAL
    })
}

/// (S4.18) Whether `stored` is `b`'s repository's descriptor: a signed `NXBK` kind-1 container whose header and body
/// name the ticket's tenant, namespace and repository and this codec's major. Its writer leaf and Destination are the
/// activation's and are not compared (a later leaf or profile never rewrites it); the operator's anchor decides the
/// signature at verify time.
fn is_own_descriptor(b: &AttemptBinding, stored: &[u8]) -> bool {
    let Some(view) = b.view.as_ref() else {
        return false;
    };
    let Ok(c) = container::decode(stored, &sha256) else {
        return false;
    };
    let scope = &b.ticket.scope;
    c.trailer.is_some()
        && c.header.tenant == scope.tenant
        && c.header.namespace == scope.namespace
        && c.header.subject.as_bytes() == view.repository.as_bytes()
        && nv_stx_backup::verify::descriptor_body(&c.header, &c.body).is_ok()
}

/// The body and acceptance of a stored seal container (`None` for anything else).
fn stored_acceptance(stored: &[u8]) -> Option<(Vec<u8>, Acceptance)> {
    let c = container::decode(stored, &sha256).ok()?;
    if c.header.kind != ObjectKind::Seal {
        return None;
    }
    let a = Acceptance::decode(c.body.as_slice()).ok()?;
    Some((c.body, a))
}

/// The registered code a refusal is answered with (module docs): a §6.1 acceptance code `bak.v1.toml` registers
/// (`BAK_SNAPSHOT_FENCED`, S4.18 T6-1b) answers itself; each other answers its SEAM-20 class.
pub(crate) fn refusal_code(r: BakRefusal) -> ErrorCode {
    match r.code {
        BakCode::ScopeMismatch => err::ERR_CONCEALED_NOT_FOUND,
        BakCode::FeaturePlanned => err::ERR_FEATURE_PLANNED,
        // (S4.18 T6-1b) registered at its §6.1 ordinal 5: CP-005 receives the real code
        BakCode::SnapshotFenced => nv_stx_errors::bak::BAK_SNAPSHOT_FENCED,
        BakCode::ProposalFenced | BakCode::ProposalStale => err::ERR_REVISION_CONFLICT,
        BakCode::PolicyPaused => err::ERR_FEATURE_DISABLED,
        // not durable yet (A9): retryable while the attempt stays open
        BakCode::CheckpointNotDurable => err::ERR_NOT_AVAILABLE,
        // the attempt ended (Rejected): barrier, gap, chain, receipt, protection
        BakCode::BarrierInvalid
        | BakCode::ProposalGap
        | BakCode::ChainBroken
        | BakCode::ReceiptInvalid
        | BakCode::ProtectionIncomplete => err::ERR_FAILED_PREREQUISITE,
    }
}

/// The host methods storage serves.
pub(crate) struct StorageRecoveryMethods<W> {
    pub(crate) attempts: Arc<OpenAttempts>,
    pub(crate) writer: W,
    /// A1: the CP-005 release the session admits (`[recovery_provider] release_digest`).
    pub(crate) release: ArtifactDigest,
    /// The seal signer; `None` refuses every proposal before acceptance.
    pub(crate) sealer: Option<Arc<seal::BackupSealer>>,
    /// Signed answers by the SHA-256 of their proposal body (an identical resend), newest last.
    answered: Mutex<VecDeque<([u8; 32], Vec<u8>)>>,
}

impl<W> core::fmt::Debug for StorageRecoveryMethods<W> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StorageRecoveryMethods")
            .field("signed", &self.sealer.is_some())
            .finish_non_exhaustive()
    }
}

fn id16(b: &[u8]) -> Result<[u8; 16], ErrorCode> {
    <[u8; 16]>::try_from(b).map_err(|_| err::ERR_MALFORMED_MESSAGE)
}

fn attempt_of(b: &[u8]) -> Result<BackupAttemptId, ErrorCode> {
    BackupAttemptId::from_bytes(id16(b)?).map_err(|_| err::ERR_MALFORMED_MESSAGE)
}

impl<W: CheckpointPort> StorageRecoveryMethods<W> {
    pub(crate) fn new(
        attempts: Arc<OpenAttempts>,
        writer: W,
        release: ArtifactDigest,
        sealer: Option<Arc<seal::BackupSealer>>,
    ) -> Self {
        Self {
            attempts,
            writer,
            release,
            sealer,
            answered: Mutex::new(VecDeque::new()),
        }
    }

    /// The open attempt `attempt`; another, unknown or forgotten one is concealed.
    fn held(&self, attempt: &BackupAttemptId) -> Result<AttemptBinding, ErrorCode> {
        self.attempts
            .get(attempt)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)
    }

    /// (S4.18 T6-1b, the SEAM-24 owner's ruling D-3a) `b`'s snapshot lease is found fenced or expired: the kernel
    /// abandons the attempt itself (CP-019's abandon with `BAK_SNAPSHOT_FENCED`, its Checkpoint row `Abandoned` and the
    /// `bak.checkpoint.abandoned` audit in one commit, then the lease released), then forgets it, and answers
    /// `BAK_SNAPSHOT_FENCED`. An abandon that fails or finds the ticket closed is logged and changes no answer: the
    /// attempt is forgotten either way, so nothing more is written or accepted under the old snapshot. A ticket the
    /// failed abandon leaves open stays open until the policy's next open finds it (CP-019's `TicketOpen::Busy`) and
    /// abandons it for expiry once its lease is over (`scc_metadata::backups`, module docs step 8).
    fn snapshot_fenced(&self, b: &AttemptBinding) -> ErrorCode {
        // SEAM-24 INV-BAK-05: an expired snapshot lease ends the attempt (abandoned by the kernel, D-3a); it is never
        // continued from a newer snapshot: a retry is a new ticket at a new barrier
        let code = nv_stx_cp_019_tikv_metadata::backup_ticket::CODE_SNAPSHOT_FENCED;
        match self.writer.abandon(b, code) {
            Ok(closed) => {
                tracing::warn!(attempt = ?b.attempt, seq = b.seq, code, closed = ?closed, "recovery: the snapshot lease is fenced; the kernel abandons the attempt");
            }
            Err(e) => {
                tracing::error!(attempt = ?b.attempt, seq = b.seq, code, abandon = ?e, "recovery: the snapshot lease is fenced and the kernel's abandon failed; the attempt is forgotten");
            }
        }
        self.attempts.remove(&b.attempt);
        nv_stx_errors::bak::BAK_SNAPSHOT_FENCED
    }

    /// A read's `code` under `b`: a fenced lease (`ERR_SNAPSHOT_EXPIRED` from CP-019) ends the attempt
    /// ([`Self::snapshot_fenced`]); any other code is answered as it is.
    fn read_refused(&self, b: &AttemptBinding, code: ErrorCode) -> ErrorCode {
        if code == err::ERR_SNAPSHOT_EXPIRED {
            self.snapshot_fenced(b)
        } else {
            code
        }
    }

    /// 0x0211 (module docs).
    fn open(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = OpenCheckpointRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let policy = BackupPolicyId::from_bytes(id16(&req.policy)?)
            .map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        // SEAM-24 INV-BAK-03: the kernel's ticket in the namespace the kernel opened it in; CP-005 chooses neither
        let (scope, epoch) = self
            .attempts
            .opened(&policy)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let Some(t) = self.writer.open_ticket(&scope, policy)? else {
            // (S4.18 T2-1d L4) the policy's ticket is found closed: no binding of it is live
            self.attempts.retain_policy(&policy, None);
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        // SEAM-24 INV-BAK-02: a stale policy generation or builder fence adopts nothing
        if t.policy_generation != req.policy_generation || t.builder_fence != req.builder_fence {
            return Err(err::ERR_REVISION_CONFLICT);
        }
        // (T2-1e-1b) the answer names the object bound, which every part and FetchRecords chunk is held to
        let answer = Ticket {
            object_max: crate::exec::repository_write::ticket_object_max(self.writer.inline_max()),
            ..Ticket::from(&t)
        }
        .encode_to_vec();
        if self
            .attempts
            .get(&t.attempt)
            .is_some_and(|b| b.checkpoint == t.checkpoint_id)
        {
            return Ok(answer);
        }
        let cluster = self
            .writer
            .cluster()
            .ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
        let b = adopt(scope, epoch, cluster, policy, t)?;
        tracing::info!(attempt = ?b.attempt, seq = b.seq, "recovery: a checkpoint ticket is adopted");
        self.attempts.insert(b);
        Ok(answer)
    }

    /// 0x0214 (module docs).
    fn read_snapshot(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = ReadSnapshotRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let b = self.held(&attempt_of(&req.attempt)?)?;
        let after = if req.cursor.is_empty() {
            None
        } else {
            Some(seal::cursor_key(&*b.mac, &req.cursor).ok_or(err::ERR_CONCEALED_NOT_FOUND)?)
        };
        let limit = match req.limit {
            0 => PAGE_ROWS,
            n => n.min(PAGE_ROWS),
        };
        // (S4.18 T2-1d L4; T6-1b D-3a) a snapshot found expired ends the attempt, abandoned by the kernel (SEAM-24 §6.2:
        // never a newer snapshot)
        let page = self
            .writer
            .snapshot_page(&b, after.as_deref(), limit, PAGE_BYTES)
            .map_err(|code| self.read_refused(&b, code))?;
        let mut frames = Vec::new();
        for (k, v) in &page.rows {
            let (h, tuple) = nv_stx_metadata::key::read_header(k).map_err(|_| err::ERR_INTERNAL)?;
            // SEAM-24 INV-BAK-07: every framed row is the ticket's own namespace's (CP-019 checked key and value)
            if h.namespace != Some(*b.ticket.scope.namespace.as_bytes()) {
                tracing::error!(attempt = ?b.attempt, "recovery: a snapshot row of another namespace; refused");
                return Err(err::ERR_INTERNAL);
            }
            nv_stx_backup::snapshot::push_row(&mut frames, h.family, tuple.remaining(), v)
                .map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
        }
        // SEAM-24 INV-BAK-07: (T2-1e, C2) each record's reference is tagged under this attempt's key at its T
        let t = b
            .view
            .as_ref()
            .map(|v| v.barrier.barrier_ts)
            .ok_or(err::ERR_INTERNAL)?;
        let records = page
            .records
            .iter()
            .map(|r| SnapshotRecord {
                record_id: r.record_id.to_vec(),
                stored_length: r.stored_length,
                record_ref: seal::record_ref(
                    &*b.mac,
                    b.attempt.as_bytes(),
                    t,
                    &r.record_id,
                    &r.key,
                ),
            })
            .collect();
        Ok(SnapshotPage {
            frames,
            done: page.next.is_none(),
            next_cursor: page
                .next
                .map_or_else(Vec::new, |n| seal::cursor(&*b.mac, &n)),
            records,
        }
        .encode_to_vec())
    }

    /// 0x0216 ([`fetch`] module docs).
    fn fetch_records(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        // Rule (SEAM-16 body exception, recovery 0x0216, interim until SEAM-09 Backup purpose)
        let hard = nv_stx_extension_api::provider_channel::frame::HARD_MAX_BODY;
        if u32::try_from(body.len()).map_or(true, |n| n > hard) {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let req = FetchRecordsRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let b = self.held(&attempt_of(&req.attempt)?)?;
        // SEAM-05 INV-IO-04: (nv-stx's V1) development and loopback only; elsewhere a distinct refusal, never a skip
        if !self.writer.development() {
            tracing::warn!(attempt = ?b.attempt, "recovery: FetchRecords without the development switch; refused");
            return Err(nv_stx_errors::bak::BAK_DESTINATION_NOT_QUALIFIED);
        }
        if req.max_len == 0 {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        // nv-stx6's condition: a chunk fits one rec/ part; more is refused, never truncated
        if usize::try_from(req.max_len)
            .map_or(true, |n| n > fetch::fetch_chunk(self.writer.inline_max()))
        {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let t = b
            .view
            .as_ref()
            .map(|v| v.barrier.barrier_ts)
            .ok_or(err::ERR_INTERNAL)?;
        // SEAM-24 INV-BAK-07: (C2) only this attempt's reference at this T
        let (rid, key) = seal::open_ref(&*b.mac, b.attempt.as_bytes(), t, &req.record_ref)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // (C4, C6) order and caps before anything is read
        b.served
            .lock()
            .map_err(|_| err::ERR_INTERNAL)?
            .plan(&rid, req.offset, req.max_len)?;
        // SEAM-24 INV-BAK-05: a snapshot found expired ends the attempt (T6-1b D-3a: abandoned by the kernel), never a
        // newer snapshot
        let row = self
            .writer
            .record_at(&b, &key)
            .map_err(|code| self.read_refused(&b, code))?;
        // SEAM-03 INV-MD-05: (C1) CP-019 read the row under the ticket's scope with its owner stamp checked in key and
        // value; the row is the record the reference names
        let row = row
            .filter(|e| e.record_id.as_slice() == rid.as_slice())
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // SEAM-24 INV-BAK-08: (C3) planned before any byte is read
        fetch::servable(&row)?;
        let kept = b.served.lock().map_err(|_| err::ERR_INTERNAL)?.kept(&rid);
        // the record is read with no lock held; SEAM-15 INV-KEY-01: (P4) a sealed record is copied as stored, with no
        // key, lease, KMS or KeyProvider call: its key version and envelope come from its own header
        let kept = match kept {
            Some(kept) => kept,
            None => {
                let (h, payload) = self.writer.read_record(&b, &row)?;
                let (image, entry, keyed) = fetch::image_of(&b.ticket.scope, &row, &h, &payload)?;
                (Arc::new(image), entry, keyed)
            }
        };
        let (entry, keyed) = (kept.1, kept.2.clone());
        let (bytes, image_len, digest) =
            b.served
                .lock()
                .map_err(|_| err::ERR_INTERNAL)?
                .serve(kept, req.offset, req.max_len)?;
        // SEAM-21 INV-ADM-12: (nv-stx's V4) the backup-class rate, paced on this session thread, outside the lock
        let pause = b.served.lock().ok().and_then(|s| s.owed_pause());
        if let Some(d) = pause {
            std::thread::sleep(d);
        }
        Ok(FetchRecordsAnswer {
            record_id: rid.to_vec(),
            offset: req.offset,
            bytes,
            image_len,
            image_sha256: digest.map_or_else(Vec::new, |d| d.to_vec()),
            // (T2-1e-1b) the entry fields A13 holds the inventory to, from the record the kernel read
            representation: u32::from(entry.representation),
            security_domain: entry.security_domain.to_vec(),
            // (T2-1e-2) the envelope and key version CP-005 commits to (A13), from the same header
            envelope: keyed.as_ref().map_or_else(Vec::new, |k| k.envelope.clone()),
            key: keyed.as_ref().map(|k| KeyDep::from(&k.key)),
        }
        .encode_to_vec())
    }

    /// 0x0219 (`crate::exec::repository_write` module docs steps 1-2 here, the rest in the writer).
    fn put_object(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let input = check_request(body, self.writer.inline_max())?;
        // SEAM-24 INV-BAK-07: CP-005 names no namespace or bucket; the open attempt names both, and a key of another
        // checkpoint's sequence (another attempt's prefix) is concealed like an unknown attempt
        // SEAM-24 INV-BAK-03: (S4.18 T2-1d M1) and a key of another attempt's CheckpointId at the same sequence too
        let held = self.attempts.get(&input.attempt);
        let binding = match input.scope {
            KeyScope::Attempt { seq, checkpoint } => held
                .filter(|b| b.seq == seq && b.checkpoint == checkpoint)
                .ok_or(err::ERR_CONCEALED_NOT_FOUND)?,
            KeyScope::Rec { record_id, part } => {
                let b = held.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
                // (T6-1, cfg(test)) `bak.destination.put`, as on an attempt-scoped put below
                #[cfg(test)]
                failpoints::destination_put(b.attempt.as_bytes())?;
                return self.put_rec(&b, &input, record_id, part);
            }
            // SEAM-24 INV-BAK-07: (T2-1e-2) an env/ part is in its attempt's prefix: another attempt's is concealed
            KeyScope::Env { seq, checkpoint } => {
                let b = held
                    .filter(|b| b.seq == seq && b.checkpoint == checkpoint)
                    .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
                // (T6-1, cfg(test)) `bak.destination.put`, as on an attempt-scoped put below
                #[cfg(test)]
                failpoints::destination_put(b.attempt.as_bytes())?;
                return self.put_env(&b, &input);
            }
        };
        // SEAM-24 INV-BAK-01: (T6-1, cfg(test)) a destination that fails or stalls the put, after the binding check and
        // before anything is written (CT-BAK-06)
        #[cfg(test)]
        failpoints::destination_put(binding.attempt.as_bytes())?;
        Ok(self.writer.put(&binding, &input)?.encode_to_vec())
    }

    /// (S4.18 T2-1e) A `rec/` part of the held attempt `b` ([`fetch`] module docs): the gate, then the ordinary put,
    /// each outcome one line (nv-stx7's S6), see [`rec_outcome`].
    fn put_rec(
        &self,
        b: &AttemptBinding,
        input: &PutInput,
        record_id: [u8; 16],
        part: u32,
    ) -> Result<Vec<u8>, ErrorCode> {
        let repository = b
            .view
            .as_ref()
            .map(|v| *v.repository.as_bytes())
            .ok_or(err::ERR_INTERNAL)?;
        let line = |outcome: RecOutcome| {
            rec_outcome(b, &repository, &record_id, part, &input.sha256, outcome)
        };
        // SEAM-05 INV-IO-04: (V1) development only, a distinct refusal; the loopback destination is the put's own check
        if !self.writer.development() {
            line(RecOutcome::Refused("V1"));
            return Err(nv_stx_errors::bak::BAK_DESTINATION_NOT_QUALIFIED);
        }
        // SEAM-14 INV-AUZ-13: (S1, S2, C10) served to THIS attempt, part i = chunk i, the body that chunk's bytes
        let gate = {
            let served = b.served.lock().map_err(|_| err::ERR_INTERNAL)?;
            fetch::check_part(
                &served,
                &b.ticket.scope,
                &repository,
                &record_id,
                part,
                &input.bytes,
            )
        };
        if let Err((code, condition)) = gate {
            line(RecOutcome::Refused(condition));
            return Err(code);
        }
        // SEAM-05 INV-IO-05: (V2) the part is its own publication through the backup writer, never inside another's
        match self.writer.put_stored(b, input) {
            Ok((receipt, replayed)) => {
                let size = u64::try_from(input.bytes.len()).unwrap_or(u64::MAX);
                b.served.lock().map_err(|_| err::ERR_INTERNAL)?.note_rec(
                    &input.key,
                    input.sha256,
                    size,
                );
                line(if replayed {
                    RecOutcome::IdempotentIdentical
                } else {
                    RecOutcome::Written
                });
                Ok(receipt.encode_to_vec())
            }
            Err(code) if code == nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY => {
                // SEAM-24 INV-BAK-22: (C11, S3) an existing part with other bytes is never overwritten: refused, alarmed
                tracing::error!(attempt = ?b.attempt, record = %hex(&record_id), part, "recovery: a rec/ part already holds other bytes; refused, never overwritten");
                line(RecOutcome::Refused("S3"));
                Err(code)
            }
            Err(code) if code == nv_stx_errors::adm::ADM_QUOTA_EXCEEDED => {
                // (V3') the namespace's retained rec/ total is the loopback bucket's durable E8 quota
                line(RecOutcome::Refused("V3'"));
                Err(code)
            }
            Err(code) => {
                line(RecOutcome::Refused("put"));
                Err(code)
            }
        }
    }

    /// (S4.18 T2-1e-2) An `env/` part of the held attempt `b` ([`fetch`] module docs): the gate (its body exactly
    /// envelopes served to this attempt, each in one part), then the ordinary attempt put.
    fn put_env(&self, b: &AttemptBinding, input: &PutInput) -> Result<Vec<u8>, ErrorCode> {
        let repository = b
            .view
            .as_ref()
            .map(|v| *v.repository.as_bytes())
            .ok_or(err::ERR_INTERNAL)?;
        // SEAM-24 INV-BAK-10: (the owner's ruling) only the wrapped DEKs the kernel served, verbatim: never a key, a
        // forged envelope or another attempt's
        let gate = {
            let served = b.served.lock().map_err(|_| err::ERR_INTERNAL)?;
            fetch::check_env_part(
                &served,
                &b.ticket.scope,
                &repository,
                b.seq,
                &input.key,
                &input.bytes,
            )
        };
        let ids = match gate {
            Ok(ids) => ids,
            Err((code, condition)) => {
                // SEAM-15 INV-KEY-27: (P5) the condition and the key only, never an envelope byte
                tracing::warn!(attempt = ?b.attempt, key = %input.key, condition, "recovery: an env/ part is not the served envelopes; refused");
                return Err(code);
            }
        };
        let receipt = self.writer.put(b, input)?;
        let size = u64::try_from(input.bytes.len()).unwrap_or(u64::MAX);
        b.served.lock().map_err(|_| err::ERR_INTERNAL)?.note_env(
            &input.key,
            input.sha256,
            size,
            ids,
        );
        Ok(receipt.encode_to_vec())
    }

    /// 0x021A (module docs; nv-stx6's SEAM-16 conditions 1-6 of 17 November 2026).
    fn sign_manifest(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        // Rule (SEAM-16 body exception, recovery 0x0219, interim until SEAM-09 Backup purpose)
        // nv-stx6's condition: 0x0219's limits, the body within HARD_MAX_BODY and the manifest within the object bound
        let hard = nv_stx_extension_api::provider_channel::frame::HARD_MAX_BODY;
        if u32::try_from(body.len()).map_or(true, |n| n > hard) {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let req = SignManifestRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        if req.manifest_body.len() > object_bound(self.writer.inline_max()) {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        // SEAM-16 INV-EXT-80: (condition 4) only the admitted CP-005 session reaches here, and only for an attempt the
        // kernel holds open for it, as 0x0219; another or a forgotten attempt is concealed
        let b = self.held(&attempt_of(&req.attempt)?)?;
        // SEAM-13 INV-ID-14: (condition 5) no fallback key: without the svc leaf nothing is signed
        let Some(sealer) = &self.sealer else {
            tracing::warn!(attempt = ?b.attempt, "recovery: no svc leaf to sign a manifest with; refused");
            return Err(err::ERR_FEATURE_NOT_INSTALLED);
        };
        // SEAM-24 INV-BAK-09: (condition 2) canonical only: the body re-encodes to exactly the bytes received
        let m = nv_stx_backup::wire::Manifest::decode(req.manifest_body.as_slice())
            .map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        if m.encode_to_vec() != req.manifest_body {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        // SEAM-24 INV-BAK-07: the manifest names the held attempt's own ticket, else it is concealed like another's
        let view = b.view.as_ref().ok_or(err::ERR_INTERNAL)?;
        let scope = &b.ticket.scope;
        if m.seq != b.seq
            || m.checkpoint_id.as_slice() != b.checkpoint.as_bytes().as_slice()
            || m.tenant.as_slice() != scope.tenant.as_bytes().as_slice()
            || m.namespace.as_slice() != scope.namespace.as_bytes().as_slice()
            || m.repository.as_slice() != view.repository.as_bytes().as_slice()
        {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        }
        // (condition 1) the kernel's own commitment of the decoded manifest, never a caller's hash
        let commitment =
            nv_stx_backup::manifest::commitment(&nv_stx_backup::manifest::strip(&m), &sha256);
        let body_sha256 = sha256(&req.manifest_body);
        let mut record = b.signed_manifest.lock().map_err(|_| err::ERR_INTERNAL)?;
        // SEAM-24 INV-BAK-22: (condition 3) one manifest per attempt: a retry gets the same trailer, another is stale
        if let Some((signed, answer)) = record.as_ref() {
            if *signed == body_sha256 {
                return Ok(answer.clone());
            }
            tracing::warn!(attempt = ?b.attempt, seq = b.seq, code = BakCode::ProposalStale.name(), "recovery: another manifest for an attempt that signed one; refused");
            // BAK_PROPOSAL_STALE is not registered in bak.v1.toml: it answers its SEAM-20 class, as refusal_code does
            return Err(err::ERR_REVISION_CONFLICT);
        }
        let answer = sealer.sign_manifest(&commitment)?.encode_to_vec();
        *record = Some((body_sha256, answer.clone()));
        // SEAM-18 INV-TEL-07: (condition 6) one record per signature, with its digest and never the body
        tracing::info!(attempt = ?b.attempt, seq = b.seq, checkpoint_id = ?b.checkpoint, manifest_digest = %hex(&commitment), "recovery: a backup manifest is signed");
        Ok(answer)
    }

    /// 0x0217 (module docs).
    fn propose(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let digest = sha256(body);
        // SEAM-24 INV-BAK-04: an identical resend after a lost answer gets the answer it lost
        if let Some(a) = self
            .answered
            .lock()
            .ok()
            .and_then(|m| m.iter().find(|(d, _)| *d == digest).map(|(_, a)| a.clone()))
        {
            return Ok(a);
        }
        let wire = Proposal::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let p = CheckpointProposal::try_from(&wire).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let b = self
            .attempts
            .get(&p.attempt)
            .filter(|b| b.checkpoint == p.checkpoint_id && b.policy == p.policy && b.seq == p.seq)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let barrier_ts = b
            .view
            .as_ref()
            .map(|t| t.barrier.barrier_ts)
            .ok_or(err::ERR_INTERNAL)?;
        // SEAM-13 INV-ID-14: (nv-stx7's ruling: no fallback key) without the svc leaf nothing is accepted
        let Some(sealer) = &self.sealer else {
            tracing::warn!(attempt = ?b.attempt, "recovery: no svc leaf to seal with; the proposal is refused");
            return Err(err::ERR_FEATURE_NOT_INSTALLED);
        };
        // SEAM-24 INV-BAK-01: (A9) the kernel's own read of the stored manifest, under this attempt's prefix only
        let read = match key_seq(&p.manifest.key) {
            Some((seq, ck)) if seq == b.seq && ck == b.checkpoint => self
                .writer
                .read_stored(&b, &p.manifest.key)?
                .and_then(|s| manifest_read(&s)),
            _ => None,
        };
        // SEAM-24 INV-BAK-01: (T2-1e, A13) the kernel's own served set, read once for this acceptance
        let (records, rec, env) = b.served.lock().map_err(|_| err::ERR_INTERNAL)?.snapshot();
        let k = KernelAcceptance {
            proposal: &p,
            release: self.release,
            tenant: b.ticket.scope.tenant,
            namespace: b.ticket.scope.namespace,
            read,
            mac: &*b.mac,
            served: ServedSet {
                records: &records,
                rec: &rec,
                env: &env,
            },
        };
        let (manifest_digest, accepted_commit_ts) = match self.writer.accept(&b, &p, &k)? {
            CheckpointAccept::Accepted {
                manifest_digest,
                accepted_commit_ts,
                ..
            }
            | CheckpointAccept::Replayed {
                manifest_digest,
                accepted_commit_ts,
            } => (manifest_digest, accepted_commit_ts),
            CheckpointAccept::Rejected { refusal, .. } => {
                tracing::warn!(attempt = ?b.attempt, check = ?refusal.check, code = refusal.code.name(), "recovery: a checkpoint is rejected; the attempt ends");
                self.attempts.remove(&b.attempt);
                return Err(refusal_code(refusal));
            }
            CheckpointAccept::Refused(refusal) => {
                tracing::warn!(attempt = ?b.attempt, check = ?refusal.check, code = refusal.code.name(), ends = ends_attempt(refusal.code), "recovery: a proposal is refused; nothing written");
                // (S4.18 T2-1d L4) a ticket found closed or a snapshot found expired ends the binding: nothing can
                // be written or accepted under it any more; (T6-1b D-3a) the open ticket of an expired snapshot is
                // abandoned by the kernel first (A4 refused and wrote nothing, so the ticket is still open)
                match refusal.code {
                    BakCode::SnapshotFenced => return Err(self.snapshot_fenced(&b)),
                    BakCode::ProposalStale => {
                        self.attempts.remove(&b.attempt);
                    }
                    _ => {}
                }
                return Err(refusal_code(refusal));
            }
        };
        // a signing failure keeps the attempt: the resend reaches CP-019's Replayed and is signed then
        let sealed = sealer.seal(Acceptance {
            checkpoint_id: p.checkpoint_id.as_bytes().to_vec(),
            seq: p.seq,
            barrier_ts,
            manifest_digest: manifest_digest.to_vec(),
            // SEAM-24 INV-BAK-04: the A-commit's start TSO as CP-019 stored it (the owner's ruling, 17 November 2026);
            // `Replayed` answers the stored one, so a resend past the kept answers signs the same value
            accepted_commit_ts,
            ..Acceptance::default()
        })?;
        // SEAM-24 INV-BAK-22: (S4.18) the repository's activation: its descriptor before its first seal, once
        self.store_descriptor(&b, sealer)?;
        let answer = self.store_seal(&b, sealer, sealed)?;
        if let Ok(mut m) = self.answered.lock() {
            if m.len() >= REPLAY_KEPT {
                m.pop_front();
            }
            m.push_back((digest, answer.clone()));
        }
        self.attempts.remove(&b.attempt);
        tracing::info!(attempt = ?b.attempt, seq = p.seq, "recovery: a checkpoint is accepted and sealed");
        Ok(answer)
    }

    /// (S4.18 T2-1d M2) Stores `sealed` at `ckpt/<seq>.seal` of `b`'s repository through the same writer, before the
    /// answer and before the attempt is forgotten; returns the acceptance bytes to answer. (T2-1d-3a; SEAM-24 §3.10.1:
    /// every repository object is an `NXBK` container) The stored seal is a kind-8 container of `b`'s tenant, namespace,
    /// repository and sequence whose body is the signed acceptance and whose trailer is `sealer`'s signature over its
    /// seal signing input ([`seal_object`]). A seal already stored for the same acceptance (a resend after a lost answer
    /// whose put committed: ECDSA signs anew, so the bytes may differ) is answered as stored (its container's body). A
    /// put that fails returns its code and keeps the attempt, so the resend retries it.
    ///
    /// # Errors
    /// The put's registered code; `BAK_REPOSITORY_INTEGRITY` when another acceptance is stored at the key.
    fn store_seal(
        &self,
        b: &AttemptBinding,
        sealer: &seal::BackupSealer,
        sealed: Acceptance,
    ) -> Result<Vec<u8>, ErrorCode> {
        let answer = sealed.encode_to_vec();
        let input = PutInput::seal(b, seal_object(b, sealer, &sealed)?);
        // SEAM-24 INV-BAK-04: the kernel writes the seal last, after the A-commit, and answers only once it is stored
        match self.writer.put(b, &input) {
            Ok(_) => Ok(answer),
            Err(code) if code == nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY => {
                let stored = self.writer.read_stored(b, &input.key)?;
                match stored.as_deref().and_then(stored_acceptance) {
                    Some((body, a))
                        if nv_stx_backup::manifest::seal_input(&a)
                            == nv_stx_backup::manifest::seal_input(&sealed) =>
                    {
                        tracing::info!(attempt = ?b.attempt, seq = b.seq, "recovery: the seal is already stored for this acceptance; answered as stored");
                        Ok(body)
                    }
                    _ => {
                        tracing::error!(attempt = ?b.attempt, seq = b.seq, "recovery: another acceptance is stored at the seal key; refused");
                        Err(code)
                    }
                }
            }
            Err(code) => {
                tracing::warn!(attempt = ?b.attempt, seq = b.seq, code = ?code, "recovery: the seal put failed; the attempt stays for the resend");
                Err(code)
            }
        }
    }

    /// (S4.18) Puts `b`'s repository descriptor ([`descriptor_object`]) through the same writer and on the same
    /// admission as the seal, when the repository holds none: the first accepted checkpoint is the repository's
    /// activation. A descriptor of this repository already stored (a later acceptance, a resend, or a racing put: ECDSA
    /// signs anew, so the bytes may differ) is the answer and nothing is written; anything else at the key is
    /// `BAK_REPOSITORY_INTEGRITY`, never overwritten. A put that fails returns its code and keeps the attempt.
    ///
    /// # Errors
    /// The read's or put's registered code; `BAK_REPOSITORY_INTEGRITY` for another object at `repository`.
    fn store_descriptor(
        &self,
        b: &AttemptBinding,
        sealer: &seal::BackupSealer,
    ) -> Result<(), ErrorCode> {
        let integrity = nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY;
        let key = nv_stx_backup::verify::DESCRIPTOR_KEY;
        let present = |stored: Option<Vec<u8>>| match stored {
            Some(s) if is_own_descriptor(b, &s) => Ok(true),
            Some(_) => {
                tracing::error!(attempt = ?b.attempt, seq = b.seq, "recovery: another object is stored at the repository descriptor key; refused");
                Err(integrity)
            }
            None => Ok(false),
        };
        // SEAM-24 INV-BAK-22: written once at activation; a present descriptor is never rewritten
        if present(self.writer.read_stored(b, key)?)? {
            return Ok(());
        }
        let dest = self.writer.destination(b)?;
        let input = PutInput::descriptor(b, descriptor_object(b, sealer, &dest)?);
        match self.writer.put(b, &input) {
            Ok(_) => {
                tracing::info!(attempt = ?b.attempt, seq = b.seq, "recovery: the repository descriptor is stored (activation)");
                Ok(())
            }
            Err(code) if code == integrity => {
                if present(self.writer.read_stored(b, key)?)? {
                    Ok(())
                } else {
                    Err(code)
                }
            }
            Err(code) => {
                tracing::warn!(attempt = ?b.attempt, seq = b.seq, code = ?code, "recovery: the repository descriptor put failed; the attempt stays for the resend");
                Err(code)
            }
        }
    }

    /// 0x0218 (module docs).
    fn abandon(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let req = AbandonCheckpointRequest::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
        let b = self.held(&attempt_of(&req.attempt)?)?;
        let code = err::ERR_CANCELLED.name().unwrap_or("ERR_CANCELLED");
        let closed = self.writer.abandon(&b, code)?;
        // the attempt ends whatever the ticket's state: an abandoned or already closed ticket is never written for
        self.attempts.remove(&b.attempt);
        tracing::info!(attempt = ?b.attempt, reason = req.reason, closed = ?closed, "recovery: a checkpoint attempt is abandoned");
        match closed {
            TicketClose::Abandoned { .. } => Ok(Vec::new()),
            TicketClose::NotOpen | TicketClose::StillLeased => Err(err::ERR_CONCEALED_NOT_FOUND),
        }
    }
}

/// The binding of an adopted ticket `t` of `policy` in `scope` (opened at `epoch`) under `cluster`'s authority, with
/// a fresh attempt MAC key.
fn adopt(
    scope: NamespaceScope,
    epoch: NamespaceEpoch,
    cluster: ClusterId,
    policy: BackupPolicyId,
    t: CheckpointTicket,
) -> Result<AttemptBinding, ErrorCode> {
    // SEAM-24 INV-BAK-07: the ticket is the namespace's own (the read was in its scope, the view names it)
    if t.namespace != scope.namespace || t.tenant != scope.tenant || t.policy != policy {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    let mac = seal::AttemptMac::fresh()?;
    Ok(AttemptBinding::new(
        scope,
        epoch,
        AuthorityScope::Cluster(cluster),
        policy,
        t.checkpoint_id,
        t.attempt,
        t.seq,
        Arc::new(mac),
    )
    .ok_or(err::ERR_INTERNAL)?
    .with_view(t))
}

impl<W: CheckpointPort> RecoveryMethods for StorageRecoveryMethods<W> {
    fn handle(&self, method: u16, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        match method {
            OPEN_CHECKPOINT => self.open(body),
            READ_SNAPSHOT => self.read_snapshot(body),
            PUT_REPOSITORY_OBJECT => self.put_object(body),
            SIGN_MANIFEST => self.sign_manifest(body),
            PROPOSE_CHECKPOINT => self.propose(body),
            ABANDON_CHECKPOINT => self.abandon(body),
            FETCH_RECORDS => self.fetch_records(body),
            // Renew, ReadEvents, ReadKeysAtBarrier: S4.18 slice e
            _ => Err(err::ERR_FEATURE_PLANNED),
        }
    }
}

/// The product writer on the session thread, which is not a runtime thread: each call blocks on `rt`.
pub(crate) struct BlockingWriter<S, G> {
    pub(crate) rt: tokio::runtime::Handle,
    pub(crate) writer: Arc<crate::exec::repository_write::RepositoryWriter<S, G>>,
}

impl<S, G> core::fmt::Debug for BlockingWriter<S, G> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockingWriter").finish_non_exhaustive()
    }
}

// its scripted port and builders are shared with the writer's end-to-end test (`exec::repository_write::tests::e2e`)
#[cfg(test)]
pub(crate) mod tests;
