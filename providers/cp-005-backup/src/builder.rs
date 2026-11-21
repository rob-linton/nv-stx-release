//! S4.18 T2-1d-2: CP-005's checkpoint builder, its answer to the kernel's `BuildCheckpoint` `DISPATCH` (`0x0201`,
//! SEAM-24 §3.6 `nv-stx.recovery.v1`) on the `nvpv` session with nv-stx-storage. Every other method there answers
//! [`NO_METHOD_STATUS`].
//!
//! Inside the open `DISPATCH`, through the session's [`Requester`] (host methods nested in it, each with a bounded wait
//! that the SDK also bounds by the `DISPATCH`'s own remaining budget, so a dead host ends the `DISPATCH`, never hangs
//! it), in this order:
//! 1. `OpenCheckpoint` (`0x0211`) for the policy the dispatch names: the host answers the kernel's `CheckpointTicket`.
//! 2. `ReadSnapshot` (`0x0214`) from the empty cursor until `done`. The pages' §3.10.3 SnapshotPart frames are packed,
//!    whole and in order, into parts whose stored `NXBK` kind-4 object is at most [`part_bound`]: a frame that does not
//!    fit starts the next part, and a single frame over the bound is refused (`ERR_LIMIT_EXCEEDED`) before anything is
//!    put. CP-005 reads only the frame lengths, never a row's bytes.
//! 3. `PutRepositoryObject` (`0x0219`) for each snapshot part ([`snapshot_part_key`]), then the inventory part
//!    ([`inventory_part_key`]), then the manifest ([`manifest_key`], `nv_stx_backup::manifest::body` over the receipts
//!    the host's put answers carried). Before the manifest put, `SignManifest` (`0x021A`, S4.18 T2-1d-3a) of its body:
//!    storage's service leaf answers the trailer, and the manifest is stored as the signed `NXBK` kind-2 container.
//! 4. `ProposeCheckpoint` (`0x0217`): the host's `CheckpointAcceptance` bytes are the `DISPATCH`'s answer, verbatim.
//!
//! CP-005 never puts the `.seal`: the kernel stores it after acceptance. Any refusal after the ticket is open (the
//! host's, or the builder's own) abandons the attempt (`AbandonCheckpoint`, `0x0218`, best effort) and answers the
//! refusal's code; a `ProposeCheckpoint` whose answer never came is `ERR_OUTCOME_UNKNOWN` and abandons nothing (the
//! acceptance may have committed).
//!
//! Scope (S4.18 T2-1, XO R5-R7): a `Full` of an inline, unencrypted namespace. A ticket of another kind or encryption,
//! or a snapshot with a RecordDirectory (`0x22`) row, is `ERR_FEATURE_PLANNED`, so the inventory is always empty.

use std::time::Duration;

use nv_stx_backup::container::{
    self, Container, ContainerHeader, ENCRYPTION_NONE, FLAG_SIGNED_TRAILER, MERKLE_EMPTY_PREIMAGE,
    ObjectKind, SIG_ALG_ECDSA_P256_SHA256, SignedTrailer, TLV_PART_MODE, Tlv,
};
use nv_stx_backup::proposal::{
    BackupEncryption, CheckpointKind, CheckpointProposal, CheckpointTicket, InventoryCommitment,
    ManifestReadback, ProtectionCommitment, ReceiptCommitment, key_dependencies_digest,
};
use nv_stx_backup::receipt::ObjectReceipt;
use nv_stx_backup::recovery_family::{
    ABANDON_CHECKPOINT, BUILD_CHECKPOINT, OPEN_CHECKPOINT, PROPOSE_CHECKPOINT,
    PUT_REPOSITORY_OBJECT, READ_SNAPSHOT, SIGN_MANIFEST,
};
use nv_stx_backup::verify::{inventory_part_key, manifest_key, snapshot_part_key};
use nv_stx_backup::wire::{
    AbandonCheckpointRequest, BuildCheckpointRequest, OpenCheckpointRequest, Proposal,
    PutRepositoryObjectRequest, ReadSnapshotRequest, Receipt, SignManifestAnswer,
    SignManifestRequest, SnapshotPage, Ticket,
};
use nv_stx_backup::{manifest, snapshot};
use nv_stx_provider_sdk::nvpv::{self, HandlerResult, Reply, RequestError, Requester};
use nv_stx_types::Id128;
use nv_stx_types::artifact::ArtifactDigest;
use prost::Message as _;

use crate::provider::NO_METHOD_STATUS;

/// The largest repository object one `PutRepositoryObject` carries (storage's `OBJECT_MAX`, nv-stx6's SEAM-16
/// condition), before the inline bound.
pub const OBJECT_MAX: usize = 960 * 1024;

/// The inline bound a part is also held to. TODO(S4.18 T2-1d): neither the `CheckpointTicket` nor a host answer
/// carries storage's B4 inline bound (`namespace_profiles.inline_max_bytes`) yet, so this is the engine's default
/// (128 KiB); a bed that lowers B4 refuses a part over it (`ERR_LIMIT_EXCEEDED`, never truncated).
pub const INLINE_MAX_DEFAULT: usize = 128 * 1024;

/// How long one host method waits for its `RESPONSE`; the SDK bounds it by the open `DISPATCH`'s remaining budget
/// (SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rule 3), so this is only the ceiling.
const NESTED_WAIT: Duration = Duration::from_secs(30);

/// The MD RecordDirectory family: a T2-1 snapshot carries none (XO R6: the kernel opens no ticket while one is live).
const FAMILY_RECORD_DIRECTORY: u8 = 0x22;

/// A §3.10.3 row frame's bytes besides its tuple and value: type, family, `tuple_len` u16, `value_len` u32.
const FRAME_FIXED: usize = 1 + 1 + 2 + 4;

const MALFORMED: &str = "ERR_MALFORMED_MESSAGE";
const PLANNED: &str = "ERR_FEATURE_PLANNED";
const LIMIT: &str = "ERR_LIMIT_EXCEEDED";
const INTERNAL: &str = "ERR_INTERNAL";
const UNAVAILABLE: &str = "ERR_DEPENDENCY_UNAVAILABLE";
const DEADLINE: &str = "ERR_DEADLINE_EXCEEDED";
const UNKNOWN: &str = "ERR_OUTCOME_UNKNOWN";

/// The host methods the builder calls (the product's is the session's [`Requester`]; tests script one).
pub trait RecoveryCalls {
    /// Calls host method `method` of `nv-stx.recovery.v1` with `body`, once, with a bounded wait.
    ///
    /// # Errors
    /// [`RequestError`]: no `RESPONSE` came.
    fn call(&self, method: u16, body: &[u8]) -> Result<Reply, RequestError>;
}

/// The host methods of the open session: nested in the open `DISPATCH`, each waiting at most [`NESTED_WAIT`].
struct HostCalls<'a> {
    requester: &'a Requester,
    family: u16,
}

impl RecoveryCalls for HostCalls<'_> {
    fn call(&self, method: u16, body: &[u8]) -> Result<Reply, RequestError> {
        self.requester
            .request(self.family, method, body, NESTED_WAIT)
    }
}

/// The largest stored part: `min(960 KiB, inline_max)`.
#[must_use]
pub fn part_bound(inline_max: usize) -> usize {
    inline_max.min(OBJECT_MAX)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// One `nvpv` `DISPATCH`: [`BUILD_CHECKPOINT`] runs [`build`]; every other method is [`NO_METHOD_STATUS`].
///
/// # Errors
/// A registered SEAM-20 code name ([`build`]).
pub fn dispatch(
    method: u16,
    body: &[u8],
    release: ArtifactDigest,
    host: &dyn RecoveryCalls,
    inline_max: usize,
) -> HandlerResult {
    if method != BUILD_CHECKPOINT {
        return Err(NO_METHOD_STATUS);
    }
    build(body, release, host, inline_max)
}

/// How one step after `OpenCheckpoint` failed.
enum Fail {
    /// Refused (by the host or the builder): the attempt is abandoned.
    Refused(&'static str),
    /// The proposal went out and no answer came: the acceptance may have committed, so nothing is abandoned.
    Unknown(&'static str),
}

/// A host refusal's registered code; a status the registry does not know is `ERR_INTERNAL`.
fn registered(status: &str) -> &'static str {
    nv_stx_errors::registry::lookup_name(status).map_or(INTERNAL, |e| e.name())
}

/// The code of a request that got no `RESPONSE`.
fn transport(e: &RequestError) -> &'static str {
    match e {
        RequestError::TooLarge => LIMIT,
        RequestError::Timeout => DEADLINE,
        RequestError::NoSession
        | RequestError::UnknownFamily
        | RequestError::SessionEnded
        | RequestError::Io(_) => UNAVAILABLE,
    }
}

/// One host method answered `""`: its body; a refusal or no answer is [`Fail::Refused`] with the code.
fn call_ok(host: &dyn RecoveryCalls, method: u16, body: &[u8]) -> Result<Vec<u8>, Fail> {
    match host.call(method, body) {
        Ok(r) if r.status.is_empty() => Ok(r.body),
        Ok(r) => Err(Fail::Refused(registered(&r.status))),
        Err(e) => Err(Fail::Refused(transport(&e))),
    }
}

/// The kernel's `BuildCheckpoint` (module docs).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a body or a host answer that does not decode; the host's own refusal code;
/// `ERR_LIMIT_EXCEEDED` for a frame over the part bound; `ERR_FEATURE_PLANNED` outside the T2-1 scope; a request with
/// no answer (`ERR_DEADLINE_EXCEEDED`, `ERR_DEPENDENCY_UNAVAILABLE`, `ERR_OUTCOME_UNKNOWN` for the proposal).
pub fn build(
    body: &[u8],
    release: ArtifactDigest,
    host: &dyn RecoveryCalls,
    inline_max: usize,
) -> HandlerResult {
    let req = BuildCheckpointRequest::decode(body).map_err(|_| MALFORMED)?;
    if req.policy.len() != 16 || req.policy.iter().all(|&b| b == 0) {
        return Err(MALFORMED);
    }
    let open = OpenCheckpointRequest {
        policy: req.policy,
        policy_generation: req.policy_generation,
        // TODO(S4.18 T2-1d): `BuildCheckpoint` carries no builder fence; the kernel opens an on-demand ticket at fence 0
        builder_fence: 0,
    };
    // SEAM-24 INV-BAK-03: the kernel's ticket names the barrier, seq and namespace; CP-005 only names the policy
    let ticket = match call_ok(host, OPEN_CHECKPOINT, &open.encode_to_vec()) {
        Ok(b) => b,
        // nothing is open: nothing to abandon
        Err(Fail::Refused(code) | Fail::Unknown(code)) => return Err(code),
    };
    let Ok(ticket) = Ticket::decode(ticket.as_slice()) else {
        return Err(MALFORMED);
    };
    match run(&ticket, release, host, inline_max) {
        Ok(acceptance) => Ok(acceptance),
        Err(Fail::Refused(code)) => {
            abandon(host, &ticket.attempt, code);
            Err(code)
        }
        Err(Fail::Unknown(code)) => {
            tracing::warn!(
                provider = "cp-005",
                code,
                "recovery: no answer to a checkpoint proposal; the attempt is left to its resend"
            );
            Err(code)
        }
    }
}

/// `AbandonCheckpoint` of `attempt`, best effort: its outcome changes no answer.
fn abandon(host: &dyn RecoveryCalls, attempt: &[u8], code: &'static str) {
    if attempt.len() != 16 {
        return;
    }
    let body = AbandonCheckpointRequest {
        attempt: attempt.to_vec(),
        // no AbandonReason value is defined yet (SEAM-24 §3.6): the unset reason
        reason: 0,
    }
    .encode_to_vec();
    let outcome = match host.call(ABANDON_CHECKPOINT, &body) {
        Ok(r) if r.status.is_empty() => "abandoned",
        Ok(_) => "refused",
        Err(_) => "no answer",
    };
    tracing::warn!(
        provider = "cp-005",
        code,
        outcome,
        "recovery: a checkpoint attempt is abandoned"
    );
}

/// The open ticket's build (module docs steps 2-4).
fn run(
    wire: &Ticket,
    release: ArtifactDigest,
    host: &dyn RecoveryCalls,
    inline_max: usize,
) -> Result<Vec<u8>, Fail> {
    let t = CheckpointTicket::try_from(wire).map_err(|_| Fail::Refused(MALFORMED))?;
    // ruling R5/R6: a T2-1 Full of an unencrypted namespace only
    if t.kind != CheckpointKind::Full || t.encryption != BackupEncryption::None {
        return Err(Fail::Refused(PLANNED));
    }
    let bound = part_bound(inline_max);
    let overhead = encode(&object(&t, ObjectKind::SnapshotPart, Vec::new())?)?.len();
    let frames_max = bound.checked_sub(overhead).ok_or(Fail::Refused(LIMIT))?;
    let parts = read_parts(&t, host, frames_max)?;
    let ck = &t.checkpoint_id;
    let mut snapshot_parts = Vec::with_capacity(parts.len());
    for (i, frames) in parts.into_iter().enumerate() {
        let part = u32::try_from(i).map_err(|_| Fail::Refused(LIMIT))?;
        let bytes = encode(&object(&t, ObjectKind::SnapshotPart, frames)?)?;
        snapshot_parts.push(put(
            host,
            &t,
            snapshot_part_key(t.seq, ck, part),
            bytes,
            bound,
        )?);
    }
    // T2-1: no RecordDirectory row (checked while packing), so the inventory has no entry
    let inv_bytes = encode(&object(&t, ObjectKind::InventoryPart, Vec::new())?)?;
    let inv = put(host, &t, inventory_part_key(t.seq, ck, 0), inv_bytes, bound)?;
    let mut p = proposal(&t, release, snapshot_parts, inv)?;
    // created_tso is advisory and CP-005 reads no TSO: 0
    let body = manifest::body(&t, &p, 0).encode_to_vec();
    let trailer = sign_manifest(host, &t, &body)?;
    let mf_bytes = encode(&manifest_object(&t, body, trailer)?)?;
    let mf = put(host, &t, manifest_key(t.seq, ck), mf_bytes, bound)?;
    let others = p.snapshot_parts.len() + p.inventory.parts.len();
    p.manifest_readback = ManifestReadback {
        key: mf.key.clone(),
        sha256: mf.sha256,
        size: mf.size,
        dest_version_id: mf.dest_version_id.clone(),
        read_after_receipt_index: u32::try_from(others.saturating_sub(1))
            .map_err(|_| Fail::Refused(LIMIT))?,
        // the kernel's MAC over the same scope, key, size, digest and version as the manifest's put receipt
        binding_mac: mf.binding_mac,
    };
    p.manifest = mf;
    let body = Proposal::from(&p).encode_to_vec();
    match host.call(PROPOSE_CHECKPOINT, &body) {
        Ok(r) if r.status.is_empty() => Ok(r.body),
        Ok(r) => Err(Fail::Refused(registered(&r.status))),
        // nothing left this process: nothing can have been accepted
        Err(
            e @ (RequestError::NoSession | RequestError::UnknownFamily | RequestError::TooLarge),
        ) => Err(Fail::Refused(transport(&e))),
        Err(_) => Err(Fail::Unknown(UNKNOWN)),
    }
}

/// `ReadSnapshot` until `done`, the frames packed into parts of at most `frames_max` bytes each (module docs step 2).
fn read_parts(
    t: &CheckpointTicket,
    host: &dyn RecoveryCalls,
    frames_max: usize,
) -> Result<Vec<Vec<u8>>, Fail> {
    let mut parts = Vec::new();
    let mut part = Vec::new();
    let mut cursor = Vec::new();
    loop {
        let req = ReadSnapshotRequest {
            attempt: t.attempt.as_bytes().to_vec(),
            cursor: std::mem::take(&mut cursor),
            // the host's own page bound
            limit: 0,
        };
        let page = call_ok(host, READ_SNAPSHOT, &req.encode_to_vec())?;
        let page = SnapshotPage::decode(page.as_slice()).map_err(|_| Fail::Refused(MALFORMED))?;
        let rows = snapshot::rows(&page.frames).ok_or(Fail::Refused(MALFORMED))?;
        let mut at = 0usize;
        for (family, tuple, value) in rows {
            let len = FRAME_FIXED + tuple.len() + value.len();
            let frame = page
                .frames
                .get(at..at + len)
                .ok_or(Fail::Refused(MALFORMED))?;
            at += len;
            if family == FAMILY_RECORD_DIRECTORY {
                return Err(Fail::Refused(PLANNED));
            }
            // a part is never truncated: one frame over the bound is refused, before anything is put
            if len > frames_max {
                return Err(Fail::Refused(LIMIT));
            }
            if part.len() + len > frames_max {
                parts.push(std::mem::take(&mut part));
            }
            part.extend_from_slice(frame);
        }
        if page.done {
            break;
        }
        // a page that is not the last names where the next starts; an empty cursor would restart the snapshot
        if page.next_cursor.is_empty() {
            return Err(Fail::Refused(MALFORMED));
        }
        cursor = page.next_cursor;
    }
    if !part.is_empty() {
        parts.push(part);
    }
    Ok(parts)
}

/// The `NXBK` object of `kind` of `t`'s checkpoint with `body`: its tenant, namespace, repository and sequence, the
/// explicit `none` encryption, and (a snapshot part) `part_mode` `Full`.
fn object(t: &CheckpointTicket, kind: ObjectKind, body: Vec<u8>) -> Result<Container, Fail> {
    let subject =
        Id128::from_bytes(*t.repository.as_bytes()).map_err(|_| Fail::Refused(MALFORMED))?;
    let ext = if kind == ObjectKind::SnapshotPart {
        vec![Tlv {
            ty: TLV_PART_MODE,
            value: vec![1],
        }]
    } else {
        Vec::new()
    };
    Ok(Container {
        header: ContainerHeader {
            kind,
            flags: 0,
            tenant: t.tenant,
            namespace: t.namespace,
            subject,
            checkpoint_seq: t.seq,
            // SEAM-24 INV-BAK-08: none is written explicitly, never implied
            encryption_code: ENCRYPTION_NONE,
            required_caps: Vec::new(),
            ext,
        },
        body,
        trailer: None,
    })
}

/// The manifest object (`NXBK` kind 2) with the signed `trailer` storage answered for its `body`.
fn manifest_object(
    t: &CheckpointTicket,
    body: Vec<u8>,
    trailer: SignedTrailer,
) -> Result<Container, Fail> {
    let mut c = object(t, ObjectKind::Manifest, body)?;
    c.header.flags = FLAG_SIGNED_TRAILER;
    c.trailer = Some(trailer);
    Ok(c)
}

/// `SignManifest` (`0x021A`) of `body` for `t`'s attempt: the signed trailer storage's service leaf made over
/// `"nv-stx backup-manifest v1"` ‖ the body's commitment (S4.18 T2-1d-3a; the SEAM-24 owner's ruling, OD-BAK-04 (a)).
/// CP-005 never signs and holds no key: a refusal (no key included) abandons the attempt, never an unsigned manifest.
fn sign_manifest(
    host: &dyn RecoveryCalls,
    t: &CheckpointTicket,
    body: &[u8],
) -> Result<SignedTrailer, Fail> {
    let req = SignManifestRequest {
        attempt: t.attempt.as_bytes().to_vec(),
        manifest_body: body.to_vec(),
    };
    let answer = call_ok(host, SIGN_MANIFEST, &req.encode_to_vec())?;
    let a = SignManifestAnswer::decode(answer.as_slice()).map_err(|_| Fail::Refused(MALFORMED))?;
    // SEAM-24 INV-BAK-09: only the one algorithm a verifier knows, a 32-byte signer digest and a signature
    let alg = u16::try_from(a.alg).map_err(|_| Fail::Refused(MALFORMED))?;
    let signer_spki_sha256 = <[u8; 32]>::try_from(a.signer_spki_sha256.as_slice())
        .map_err(|_| Fail::Refused(MALFORMED))?;
    if alg != SIG_ALG_ECDSA_P256_SHA256 || a.signature.is_empty() {
        return Err(Fail::Refused(MALFORMED));
    }
    Ok(SignedTrailer {
        alg,
        signer_spki_sha256,
        signature: a.signature,
    })
}

fn encode(c: &Container) -> Result<Vec<u8>, Fail> {
    container::encode(c, &sha256).map_err(|_| Fail::Refused(INTERNAL))
}

/// `PutRepositoryObject` of `bytes` at `key` for `t`'s attempt, and the receipt the host answered.
fn put(
    host: &dyn RecoveryCalls,
    t: &CheckpointTicket,
    key: String,
    bytes: Vec<u8>,
    bound: usize,
) -> Result<ObjectReceipt, Fail> {
    // never truncated: an object over the bound is refused before the request
    if bytes.len() > bound {
        return Err(Fail::Refused(LIMIT));
    }
    let req = PutRepositoryObjectRequest {
        attempt: t.attempt.as_bytes().to_vec(),
        key,
        sha256: sha256(&bytes).to_vec(),
        bytes,
    };
    let answer = call_ok(host, PUT_REPOSITORY_OBJECT, &req.encode_to_vec())?;
    let r = Receipt::decode(answer.as_slice()).map_err(|_| Fail::Refused(MALFORMED))?;
    let r = ObjectReceipt::try_from(&r).map_err(|_| Fail::Refused(MALFORMED))?;
    // the receipt is for the object just put, or the proposal would carry another object's
    if r.key != req.key || r.size != req.bytes.len() as u64 || r.sha256.as_slice() != req.sha256 {
        return Err(Fail::Refused(MALFORMED));
    }
    Ok(r)
}

/// The proposal of `t`'s `Full` over the stored parts; its manifest receipt and readback are set once the manifest is
/// stored (`manifest::body` reads neither).
fn proposal(
    t: &CheckpointTicket,
    release: ArtifactDigest,
    snapshot_parts: Vec<ObjectReceipt>,
    inventory_part: ObjectReceipt,
) -> Result<CheckpointProposal, Fail> {
    let empty_root = sha256(MERKLE_EMPTY_PREIMAGE);
    let nothing = sha256(&[]);
    Ok(CheckpointProposal {
        attempt: t.attempt,
        checkpoint_id: t.checkpoint_id,
        namespace: t.namespace,
        policy: t.policy,
        policy_generation: t.policy_generation,
        repository: t.repository,
        builder_fence: t.builder_fence,
        provider_release: release,
        seq: t.seq,
        kind: t.kind,
        base_seq: t.base_seq,
        barrier_digest: t.barrier.digest(&sha256),
        prev_manifest_digest: t.prev.as_ref().map(|a| a.manifest_digest),
        manifest: inventory_part.clone(),
        manifest_readback: ManifestReadback {
            key: String::new(),
            sha256: [0; 32],
            size: 0,
            dest_version_id: None,
            read_after_receipt_index: 0,
            binding_mac: [0; 32],
        },
        segments: Vec::new(),
        snapshot_parts,
        inventory: InventoryCommitment {
            merkle_root: empty_root,
            records: 0,
            stored_bytes: 0,
            added: 0,
            removed: 0,
            parts: vec![inventory_part],
        },
        // no rec/ objects in an inline namespace
        data: ReceiptCommitment {
            merkle_root: empty_root,
            objects: 0,
            bytes: 0,
        },
        // ruling R5/A10: no protection generation exists yet (sync_scope None), so the protection state is empty
        protection: ProtectionCommitment {
            generation_watermark: 0,
            state_digest: nothing,
            ledger_frontier: None,
        },
        key_dependencies_digest: key_dependencies_digest(&[], &sha256)
            .ok_or(Fail::Refused(INTERNAL))?,
        key_dependencies: Vec::new(),
        extension_state_digest: nothing,
        encryption: t.encryption,
    })
}

/// CP-005's side of one `nvpv` session with its host: [`dispatch`] for each `DISPATCH`, the host methods through the
/// session's [`Requester`].
#[derive(Debug)]
pub struct RecoverySession {
    requester: Requester,
    release: ArtifactDigest,
}

impl RecoverySession {
    /// A session calling host methods through `requester` (the one [`nvpv::serve_session`] serves), proposing as the
    /// admitted `release`.
    #[must_use]
    pub const fn new(requester: Requester, release: [u8; 32]) -> Self {
        Self {
            requester,
            release: ArtifactDigest(release),
        }
    }
}

impl nvpv::Session for RecoverySession {
    fn dispatch(&mut self, family: u16, method: u16, body: &[u8]) -> HandlerResult {
        let host = HostCalls {
            requester: &self.requester,
            family,
        };
        dispatch(method, body, self.release, &host, INLINE_MAX_DEFAULT)
    }

    fn config_apply(&mut self, _family: u16, generation: u64, _body: &[u8]) {
        tracing::warn!(
            provider = "cp-005",
            generation,
            "CONFIG_APPLY ignored: nv-stx.recovery.v1 has no configuration"
        );
    }
}

#[cfg(test)]
#[path = "builder_tests.rs"]
mod tests;
