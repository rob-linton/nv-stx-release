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
//!    put. CP-005 reads only the frame lengths, never a row's bytes, and keeps each page's `records` (one per live
//!    RecordDirectory `0x22` row, top level or grouped in an object group `0xE7`).
//! 3. (S4.18 T2-1e-1b) For each named record, in record-ID order: `FetchRecords` (`0x0216`) of its image from offset 0,
//!    in order, each chunk at most [`part_bound`] less a kind-6 object's overhead, and each chunk put as it comes as
//!    `rec/` part `i` (`PutRepositoryObject`, [`data_record_key`]: the key derived from the served record, nv-stx7's S1),
//!    an `NXBK` kind-6 object of sequence 0. The image's SHA-256 is CP-005's own over the chunks, equal to the one the
//!    last answer carries. CP-005 never decodes the image (SEAM-24 INV-BAK-08). (S4.18 T2-1e-2b) Each answer also
//!    names the record's envelope (its stored `WRAPPED_DEK`, verbatim) and key version, both or neither (a `none`
//!    record); the first answer's values must repeat in every later chunk, else the attempt fails.
//!
//!    (T2-1e-2b, the SEAM-24 owner's rulings) Then the encrypted records' envelopes, sorted by record ID, are packed
//!    into kind-13 EnvelopePart objects ([`envelope_part_key`], `env/` in the attempt's prefix), as many entries a part
//!    as the host's bound holds; a plaintext checkpoint puts none. The proposal's and manifest's `key_dependencies` are
//!    the fetched records' key versions, one per (key_id, version) (two different values of one version fail the
//!    attempt), with their digest v2; `envelopes` commits to every entry's root, their count and the parts (`{empty
//!    root, 0, none}` for a plaintext checkpoint). CP-005 holds envelopes only: never a key, never a KMS call (SEAM-15
//!    P4, P5).
//! 4. `PutRepositoryObject` (`0x0219`) for each snapshot part ([`snapshot_part_key`]), then each inventory part
//!    ([`inventory_part_key`]: the fetched records' §3.10.3 entries sorted by record ID, as many a part as the host's bound holds, one
//!    empty part when there is none), then the manifest ([`manifest_key`], `nv_stx_backup::manifest::body` over the
//!    receipts the host's put answers carried). Before the manifest put, `SignManifest` (`0x021A`, S4.18 T2-1d-3a) of
//!    its body: storage's service leaf answers the trailer, and the manifest is stored as the signed `NXBK` kind-2
//!    container.
//! 5. `ProposeCheckpoint` (`0x0217`): the host's `CheckpointAcceptance` bytes are the `DISPATCH`'s answer, verbatim. The
//!    proposal's `inventory` commits to the entries and `data` to every `rec/` part put, new or found identical
//!    (ruling R-e4); `segments` (and so A6) stay empty (R-e1).
//!
//! CP-005 never puts the `.seal`: the kernel stores it after acceptance. Any refusal after the ticket is open (the
//! host's, or the builder's own) abandons the attempt (`AbandonCheckpoint`, `0x0218`, best effort) and answers the
//! refusal's code; a `ProposeCheckpoint` whose answer never came is `ERR_OUTCOME_UNKNOWN` and abandons nothing (the
//! acceptance may have committed).
//!
//! Retries (S4.18 T6-1b, the SEAM-24 owner's ruling D-2, CP-005's documented local policy): a put the host refuses as
//! transient (SEAM-20 class `backoff`) is retried byte-identical, at most [`PUT_RETRIES`] times with doubling waits
//! ([`retry_wait`]); a proposal whose answer is lost on a standing session is resent identical, at most
//! [`PROPOSE_RESENDS`] times, and the kernel answers the resend from its committed state. The waits are bounded by
//! count only (at most 750 ms per put), not by the open `DISPATCH`'s remaining budget, which the SDK does not expose:
//! a spent budget shows as a call with no answer, and a put with no answer is never retried. A non-transient refusal
//! or an exhausted put budget abandons the attempt with nothing proposed.
//!
//! Scope (S4.18 T2-1e-2b, XO R5 and the narrowed R6): backups cover every namespace as a Full; encrypted objects are
//! copied as ciphertext and the key versions they need are kept while the backup is held; backup encryption is not
//! offered (policies are explicit none: a ticket of another kind or backup encryption is `ERR_FEATURE_PLANNED`); a
//! namespace with superseding key envelopes (0x26) is refused until their codec exists (storage refuses the open), as is
//! one with striped records.

use std::collections::BTreeMap;
use std::time::Duration;

use nv_stx_backup::container::{
    self, Container, ContainerHeader, ENCRYPTION_NONE, FLAG_SIGNED_TRAILER, ObjectKind,
    SIG_ALG_ECDSA_P256_SHA256, SignedTrailer, TLV_PART_MODE, Tlv,
};
use nv_stx_backup::envelope::{self, EnvelopeCommitment, EnvelopeEntry};
use nv_stx_backup::inventory::{self, Entry, OP_PRESENT, RecObject};
use nv_stx_backup::proposal::{
    BackupEncryption, CheckpointKind, CheckpointProposal, CheckpointTicket, InventoryCommitment,
    KeyDependency, ManifestReadback, ProtectionCommitment, key_dependencies_digest, key_union,
};
use nv_stx_backup::receipt::ObjectReceipt;
use nv_stx_backup::recovery_family::{
    ABANDON_CHECKPOINT, BUILD_CHECKPOINT, FETCH_RECORDS, OPEN_CHECKPOINT, PROPOSE_CHECKPOINT,
    PUT_REPOSITORY_OBJECT, READ_SNAPSHOT, SIGN_MANIFEST,
};
use nv_stx_backup::verify::{
    data_record_key, envelope_part_key, inventory_part_key, manifest_key, snapshot_part_key,
};
use nv_stx_backup::wire::{
    AbandonCheckpointRequest, BuildCheckpointRequest, FetchRecordsAnswer, FetchRecordsRequest,
    KeyDep, OpenCheckpointRequest, Proposal, PutRepositoryObjectRequest, ReadSnapshotRequest,
    Receipt, SignManifestAnswer, SignManifestRequest, SnapshotPage, Ticket,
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

/// The inline bound a part is held to when the host's `OpenCheckpoint` answer names no object bound (`object_max` 0, a
/// host before S4.18 T2-1e-1b). Storage's answer names `min(960 KiB, B4)` (`namespace_profiles.inline_max_bytes`,
/// 16 KiB by default), which every part and `FetchRecords` chunk is then held to.
pub const INLINE_MAX_DEFAULT: usize = 128 * 1024;

/// How long one host method waits for its `RESPONSE`; the SDK bounds it by the open `DISPATCH`'s remaining budget
/// (SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rule 3), so this is only the ceiling.
const NESTED_WAIT: Duration = Duration::from_secs(30);

/// (S4.18 T6-1b, the SEAM-24 owner's ruling D-2; §6.2 "Destination down or slow: CP-005 retries with backoff inside the
/// ticket deadline") CP-005's local retry policy, part 1: a `PutRepositoryObject` the host refuses with a code whose
/// registered SEAM-20 retry class is `backoff` is sent again, byte-identical (a repository object is write-once: an
/// identical put replays, INV-BAK-22), at most this many times, after [`retry_wait`]. Any other refusal, and a put that
/// got no `RESPONSE` at all (the SDK's wait is bounded by the open `DISPATCH`'s remaining budget, so a spent budget is
/// such a put), is never retried: the attempt is abandoned with that code, and nothing is proposed.
pub const PUT_RETRIES: u32 = 4;

/// (S4.18 T6-1b, ruling D-2; §6.2 "Ambiguous acceptance: CP-005 re-reads `BackupState`; acceptance is idempotent by
/// `(checkpoint_id, manifest_digest)`") Part 2: a `ProposeCheckpoint` whose `RESPONSE` never came while the session
/// still stands (`RequestError::Timeout`) is resolved by identity: the identical proposal is sent again, at most this
/// many times, after [`retry_wait`]. The kernel answers it from its committed state (the signed acceptance it kept, or
/// CP-019's `Replayed` from the stored `BackupState` and Checkpoint row), so a resend never accepts twice. After a lost
/// answer nothing is abandoned: a refused or unanswered resend is still `ERR_OUTCOME_UNKNOWN`.
pub const PROPOSE_RESENDS: u32 = 2;

/// The first retry's wait; each later one doubles it.
const RETRY_BASE: Duration = Duration::from_millis(50);

/// The wait before retry `n` (from 0): 50, 100, 200, 400 ms. Every retry of one put waits 750 ms in all and the
/// proposal's resends 150 ms, far inside storage's `BuildCheckpoint` budget and a ticket's 60 s snapshot lease; each
/// retried call is itself bounded by the `DISPATCH`'s remaining budget.
#[must_use]
pub fn retry_wait(n: u32) -> Duration {
    RETRY_BASE.saturating_mul(1u32 << n.min(8))
}

/// Whether a host refusal `code` (a registered name) is transient (SEAM-20 retry class `backoff`).
fn transient(code: &str) -> bool {
    nv_stx_errors::registry::lookup_name(code)
        .is_some_and(|e| e.retry() == nv_stx_errors::RetryClass::Backoff)
}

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

/// (S4.18 T6-1b) One `PutRepositoryObject` of `body` with the transient-refusal retries of [`PUT_RETRIES`]: its
/// answer's body; any other refusal, an exhausted retry budget or no answer is [`Fail::Refused`] with the code.
fn put_retrying(
    host: &dyn RecoveryCalls,
    t: &CheckpointTicket,
    body: &[u8],
) -> Result<Vec<u8>, Fail> {
    let mut retried = 0u32;
    loop {
        match host.call(PUT_REPOSITORY_OBJECT, body) {
            Ok(r) if r.status.is_empty() => return Ok(r.body),
            Ok(r) => {
                let code = registered(&r.status);
                // SEAM-24 INV-BAK-01: (T6-1b, ruling D-2, §6.2) a destination down or slow is retried with backoff,
                // the same bytes (write-once, INV-BAK-22), bounded; an exhausted budget abandons and proposes nothing
                if retried >= PUT_RETRIES || !transient(code) {
                    return Err(Fail::Refused(code));
                }
                let wait = retry_wait(retried);
                retried += 1;
                tracing::warn!(provider = "cp-005", attempt = ?t.attempt, code, retried, of = PUT_RETRIES, wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX), "recovery: a repository put is refused as transient; the same put is retried after backoff");
                std::thread::sleep(wait);
            }
            Err(e) => return Err(Fail::Refused(transport(&e))),
        }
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
    // (T2-1e-1b) the host's own object bound when its answer names one: a part or chunk past it is refused there
    let bound = match usize::try_from(wire.object_max) {
        Ok(0) | Err(_) => part_bound(inline_max),
        Ok(n) => part_bound(n),
    };
    let overhead = encode(&object(&t, ObjectKind::SnapshotPart, Vec::new())?)?.len();
    let frames_max = bound.checked_sub(overhead).ok_or(Fail::Refused(LIMIT))?;
    let (parts, named) = read_parts(&t, host, frames_max)?;
    // (T2-1e-1b) each record's image, chunk by chunk, each chunk one rec/ part: a whole chunk fits one part
    let rec_overhead = encode(&object(&t, ObjectKind::DataRecord, Vec::new())?)?.len();
    let chunk_max = bound
        .checked_sub(rec_overhead)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0)
        .ok_or(Fail::Refused(LIMIT))?;
    let (entries, rec, sealed) = fetch_records(&t, host, &named, chunk_max, bound)?;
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
    // SEAM-24 INV-BAK-01: (R-e3) the inventory is the fetched records' entries, sorted by record ID, in whole parts;
    // (T2-1e review H1) as many entries a part as the host's own bound holds, as the snapshot parts are packed
    let inv_overhead = encode(&object(&t, ObjectKind::InventoryPart, Vec::new())?)?.len();
    let per_part = bound
        .checked_sub(inv_overhead)
        .map(|n| (n / inventory::ENTRY_LEN).min(inventory::PART_ENTRIES_MAX))
        .filter(|n| *n > 0)
        .ok_or(Fail::Refused(LIMIT))?;
    let mut inv = Vec::new();
    let chunks: Vec<&[Entry]> = if entries.is_empty() {
        vec![&[]]
    } else {
        entries.chunks(per_part).collect()
    };
    for (i, part_entries) in chunks.into_iter().enumerate() {
        let part = u32::try_from(i).map_err(|_| Fail::Refused(LIMIT))?;
        let body = inventory::encode_part(part_entries).ok_or(Fail::Refused(INTERNAL))?;
        let bytes = encode(&object(&t, ObjectKind::InventoryPart, body)?)?;
        inv.push(put(
            host,
            &t,
            inventory_part_key(t.seq, ck, part),
            bytes,
            bound,
        )?);
    }
    let envelopes = envelope_parts(&t, host, &sealed, bound)?;
    let keys = key_union(sealed.iter().map(|(_, k)| *k));
    let mut p = proposal(&t, release, snapshot_parts, inv, &entries, &rec)?;
    // SEAM-24 INV-BAK-28: the key versions the fetched records need, one per (key_id, version): two different values
    // of one version are no canonical list, and the attempt fails rather than drop or pick one (SEAM-15 P1)
    p.key_dependencies_digest =
        key_dependencies_digest(&keys, &sha256).ok_or(Fail::Refused(MALFORMED))?;
    p.key_dependencies = keys;
    p.envelopes = envelopes;
    // SEAM-24 INV-BAK-02: (T6-1 failpoint, CT-BAK-06) the data is put (snapshot, record, inventory and envelope parts)
    // and the manifest is not: a builder lost here leaves `accepted` unchanged
    #[cfg(feature = "failpoints")]
    point(&t, crate::failpoints::Failpoint::AfterData)?;
    // created_tso is advisory and CP-005 reads no TSO: 0
    let body = manifest::body(&t, &p, 0).encode_to_vec();
    let trailer = sign_manifest(host, &t, &body)?;
    let mf_bytes = encode(&manifest_object(&t, body, trailer)?)?;
    let mf = put(host, &t, manifest_key(t.seq, ck), mf_bytes, bound)?;
    let others = p.snapshot_parts.len() + p.inventory.parts.len() + p.envelopes.parts.len();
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
    // SEAM-24 INV-BAK-02: (T6-1 failpoint, CT-BAK-06) the manifest is put and nothing is proposed: a builder lost here
    // leaves `accepted` unchanged
    #[cfg(feature = "failpoints")]
    point(&t, crate::failpoints::Failpoint::AfterManifest)?;
    let body = Proposal::from(&p).encode_to_vec();
    propose(host, &t, &body)
}

/// `ProposeCheckpoint` of `body`, with the lost-answer resends of [`PROPOSE_RESENDS`].
fn propose(host: &dyn RecoveryCalls, t: &CheckpointTicket, body: &[u8]) -> Result<Vec<u8>, Fail> {
    let mut resent = 0u32;
    loop {
        let reply = host.call(PROPOSE_CHECKPOINT, body);
        // SEAM-24 INV-BAK-04: (T6-1 failpoint, CT-BAK-06) the proposal went out and its answer is lost: the acceptance
        // may have committed, so nothing is abandoned, and the identical resend below is idempotent
        #[cfg(feature = "failpoints")]
        let reply = match crate::failpoints::hit(
            t.attempt.as_bytes(),
            crate::failpoints::Failpoint::AfterPropose,
        ) {
            Some(crate::failpoints::Action::Continue(h)) => {
                h();
                reply
            }
            Some(crate::failpoints::Action::Stop(h)) => {
                h();
                return Err(Fail::Unknown(UNAVAILABLE));
            }
            Some(crate::failpoints::Action::DropReply) => {
                crate::failpoints::keep_dropped(*t.attempt.as_bytes(), body.to_vec());
                // as a RESPONSE that never arrives on a standing session
                Err(RequestError::Timeout)
            }
            None => reply,
        };
        match reply {
            Ok(r) if r.status.is_empty() => return Ok(r.body),
            Ok(r) if resent == 0 => return Err(Fail::Refused(registered(&r.status))),
            Ok(r) => {
                // SEAM-24 INV-BAK-04: after a lost answer a refusal proves nothing about the first send (it may have
                // been accepted and forgotten since): the outcome stays unknown and nothing is abandoned
                tracing::warn!(provider = "cp-005", attempt = ?t.attempt, code = registered(&r.status), resent, "recovery: a resent proposal is refused after a lost answer; the outcome stays unknown");
                return Err(Fail::Unknown(UNKNOWN));
            }
            // nothing left this process: nothing can have been accepted
            Err(
                e
                @ (RequestError::NoSession | RequestError::UnknownFamily | RequestError::TooLarge),
            ) if resent == 0 => return Err(Fail::Refused(transport(&e))),
            // SEAM-24 INV-BAK-04: (T6-1b, ruling D-2) the answer is lost on a standing session: resolve by identity,
            // resending the identical proposal (idempotent by checkpoint_id and manifest digest), bounded
            Err(RequestError::Timeout) if resent < PROPOSE_RESENDS => {
                let wait = retry_wait(resent);
                resent += 1;
                tracing::warn!(provider = "cp-005", attempt = ?t.attempt, resent, of = PROPOSE_RESENDS, wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX), "recovery: no answer to a checkpoint proposal; resending the identical proposal");
                std::thread::sleep(wait);
            }
            Err(_) => return Err(Fail::Unknown(UNKNOWN)),
        }
    }
}

/// (S4.18 T6-1) One fault point before the proposal: `Continue` runs its hook and goes on; `Stop` runs its hook and
/// ends the build as an unknown outcome, so nothing is abandoned, as a killed builder leaves it; `DropReply` is a miss
/// here (it acts after the proposal only).
#[cfg(feature = "failpoints")]
fn point(t: &CheckpointTicket, at: crate::failpoints::Failpoint) -> Result<(), Fail> {
    match crate::failpoints::hit(t.attempt.as_bytes(), at) {
        Some(crate::failpoints::Action::Continue(h)) => {
            h();
            Ok(())
        }
        Some(crate::failpoints::Action::Stop(h)) => {
            h();
            Err(Fail::Unknown(UNAVAILABLE))
        }
        Some(crate::failpoints::Action::DropReply) | None => Ok(()),
    }
}

/// One record a snapshot page named: its `stored_length` and the opaque reference `FetchRecords` takes back.
struct Named {
    stored_length: u64,
    record_ref: Vec<u8>,
}

/// The records the snapshot pages named, by record ID.
type NamedRecords = BTreeMap<[u8; 16], Named>;

/// `ReadSnapshot` until `done`: the frames packed into parts of at most `frames_max` bytes each, and the records the
/// pages named, by record ID (module docs step 2).
fn read_parts(
    t: &CheckpointTicket,
    host: &dyn RecoveryCalls,
    frames_max: usize,
) -> Result<(Vec<Vec<u8>>, NamedRecords), Fail> {
    let mut named = BTreeMap::new();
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
        for (_, tuple, value) in rows {
            let len = FRAME_FIXED + tuple.len() + value.len();
            let frame = page
                .frames
                .get(at..at + len)
                .ok_or(Fail::Refused(MALFORMED))?;
            at += len;
            // a part is never truncated: one frame over the bound is refused, before anything is put
            if len > frames_max {
                return Err(Fail::Refused(LIMIT));
            }
            if part.len() + len > frames_max {
                parts.push(std::mem::take(&mut part));
            }
            part.extend_from_slice(frame);
        }
        for r in page.records {
            let rid = <[u8; 16]>::try_from(r.record_id.as_slice())
                .map_err(|_| Fail::Refused(MALFORMED))?;
            if r.record_ref.is_empty() {
                return Err(Fail::Refused(MALFORMED));
            }
            // a record two rows name is fetched once: its entry is one
            named.entry(rid).or_insert(Named {
                stored_length: r.stored_length,
                record_ref: r.record_ref,
            });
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
    Ok((parts, named))
}

/// An encrypted record's envelope entry and the key version its header names (T2-1e-2b).
type Sealed = (EnvelopeEntry, KeyDependency);

/// What [`fetch_records`] answers: the inventory entries, the `rec/` parts put and the sealed records.
type Fetched = (Vec<Entry>, Vec<RecObject>, Vec<Sealed>);

/// The fields of a record's first `FetchRecords` answer every later one must repeat: image length, representation,
/// security domain, envelope and key version.
type Repeated = (u64, u32, Vec<u8>, Vec<u8>, Option<KeyDep>);

/// (T2-1e-1b, module docs step 3) Every named record fetched and put as `rec/` parts: the records' inventory entries
/// (ascending by record ID), every part put (ascending by key), each with its object's SHA-256 and size, and (T2-1e-2b)
/// each encrypted record's envelope and key version (ascending by record ID).
fn fetch_records(
    t: &CheckpointTicket,
    host: &dyn RecoveryCalls,
    named: &NamedRecords,
    chunk_max: u32,
    bound: usize,
) -> Result<Fetched, Fail> {
    let mut entries = Vec::with_capacity(named.len());
    let mut rec = Vec::new();
    let mut sealed = Vec::new();
    for (rid, n) in named {
        let (entry, s) = fetch_record(t, host, rid, n, chunk_max, bound, &mut rec)?;
        entries.push(entry);
        sealed.extend(s);
    }
    rec.sort();
    Ok((entries, rec, sealed))
}

/// (T2-1e-2b, module docs step 3a) The envelope parts of `sealed` (ascending by record ID), each put as it is packed,
/// and their commitment; none for a plaintext checkpoint.
fn envelope_parts(
    t: &CheckpointTicket,
    host: &dyn RecoveryCalls,
    sealed: &[Sealed],
    bound: usize,
) -> Result<EnvelopeCommitment, Fail> {
    let entries: Vec<EnvelopeEntry> = sealed.iter().map(|(e, _)| e.clone()).collect();
    if entries.is_empty() {
        // SEAM-24 INV-BAK-08: (the owner's ruling) a plaintext checkpoint writes no env/ part
        return Ok(EnvelopeCommitment::empty(&sha256));
    }
    let overhead = encode(&object(t, ObjectKind::EnvelopePart, Vec::new())?)?.len();
    let body_max = bound
        .checked_sub(overhead)
        .map(|n| n.min(envelope::PART_BODY_MAX))
        .ok_or(Fail::Refused(LIMIT))?;
    let mut parts = Vec::new();
    let mut start = 0usize;
    while start < entries.len() {
        // as many whole entries as fit the part's body; a single entry over it is refused, never split
        let mut end = start;
        let mut size = 0usize;
        while let Some(e) = entries.get(end) {
            let len = 18usize.saturating_add(e.envelope.len());
            if size.saturating_add(len) > body_max {
                break;
            }
            size = size.saturating_add(len);
            end += 1;
        }
        if end == start {
            return Err(Fail::Refused(LIMIT));
        }
        let part = u32::try_from(parts.len()).map_err(|_| Fail::Refused(LIMIT))?;
        let body = envelope::encode_part(entries.get(start..end).unwrap_or_default())
            .ok_or(Fail::Refused(MALFORMED))?;
        // SEAM-15 INV-KEY-27: (P5) the part holds the stored envelopes only, never a key
        let bytes = encode(&object(t, ObjectKind::EnvelopePart, body)?)?;
        parts.push(put(
            host,
            t,
            envelope_part_key(t.seq, &t.checkpoint_id, part),
            bytes,
            bound,
        )?);
        start = end;
    }
    Ok(EnvelopeCommitment {
        merkle_root: envelope::merkle_root(&entries, &sha256)
            .map_err(|_| Fail::Refused(MALFORMED))?,
        records: u64::try_from(entries.len()).map_err(|_| Fail::Refused(LIMIT))?,
        parts,
    })
}

/// One record's image, `FetchRecords` from offset 0 in order, each chunk put as its `rec/` part as it comes; its
/// inventory entry.
fn fetch_record(
    t: &CheckpointTicket,
    host: &dyn RecoveryCalls,
    rid: &[u8; 16],
    n: &Named,
    chunk_max: u32,
    bound: usize,
    rec: &mut Vec<RecObject>,
) -> Result<(Entry, Option<Sealed>), Fail> {
    let bad = Fail::Refused(MALFORMED);
    let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut offset = 0u64;
    let mut part = 0u32;
    // the image length, the entry fields, the envelope and the key the first answer names; every later answer must
    // repeat them (T2-1e-2b: an envelope or key that changes between chunks fails the attempt)
    let mut first: Option<Repeated> = None;
    loop {
        let req = FetchRecordsRequest {
            attempt: t.attempt.as_bytes().to_vec(),
            record_ref: n.record_ref.clone(),
            offset,
            max_len: chunk_max,
        };
        let a = call_ok(host, FETCH_RECORDS, &req.encode_to_vec())?;
        let a = FetchRecordsAnswer::decode(a.as_slice()).map_err(|_| Fail::Refused(MALFORMED))?;
        let len = u64::try_from(a.bytes.len()).map_err(|_| Fail::Refused(MALFORMED))?;
        let end = offset.checked_add(len).ok_or(Fail::Refused(MALFORMED))?;
        let fields = (
            a.image_len,
            a.representation,
            a.security_domain.clone(),
            a.envelope.clone(),
            a.key.clone(),
        );
        // the answer is the chunk asked for, of the record asked for, within the image every answer names
        if a.record_id.as_slice() != rid.as_slice()
            || a.offset != offset
            || a.bytes.is_empty()
            || a.bytes.len() > chunk_max as usize
            || end > a.image_len
            || first.as_ref().is_some_and(|f| *f != fields)
        {
            return Err(bad);
        }
        first.get_or_insert(fields);
        digest.update(&a.bytes);
        // SEAM-24 INV-BAK-08: the bytes are stored as served, never decoded; S1: the key is the served record's
        let bytes = encode(&object(t, ObjectKind::DataRecord, a.bytes)?)?;
        let r = put(host, t, data_record_key(rid, part), bytes, bound)?;
        rec.push((r.key, r.sha256, r.size));
        offset = end;
        part = part.checked_add(1).ok_or(Fail::Refused(LIMIT))?;
        if offset == a.image_len {
            let mut sha = [0u8; 32];
            sha.copy_from_slice(digest.finish().as_ref());
            // the image CP-005 put is the one the kernel served whole
            if a.image_sha256.as_slice() != sha.as_slice() {
                return Err(bad);
            }
            let (_, representation, domain, env, key) = first.ok_or(Fail::Refused(MALFORMED))?;
            let entry = Entry {
                record_id: *rid,
                stored_len: n.stored_length,
                sha256: sha,
                representation: u16::try_from(representation)
                    .map_err(|_| Fail::Refused(MALFORMED))?,
                security_domain: <[u8; 16]>::try_from(domain.as_slice())
                    .map_err(|_| Fail::Refused(MALFORMED))?,
                op: OP_PRESENT,
            };
            // SEAM-24 INV-BAK-28: an envelope and a key version together, or neither (a none record: P4); CP-005 only
            // carries what the kernel served, never decodes it
            let sealed = match (env.is_empty(), key) {
                (true, None) => None,
                (false, Some(k)) => Some((
                    EnvelopeEntry {
                        record_id: *rid,
                        envelope: env,
                    },
                    nv_stx_backup::wire::key_dep(&k).map_err(|_| Fail::Refused(MALFORMED))?,
                )),
                _ => return Err(bad),
            };
            return Ok((entry, sealed));
        }
    }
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
            // §3.10.2: a DataRecord is repository-wide, sequence 0
            checkpoint_seq: if kind == ObjectKind::DataRecord {
                0
            } else {
                t.seq
            },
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
    let answer = put_retrying(host, t, &req.encode_to_vec())?;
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
    inventory_parts: Vec<ObjectReceipt>,
    entries: &[Entry],
    rec: &[RecObject],
) -> Result<CheckpointProposal, Fail> {
    let nothing = sha256(&[]);
    let first_part = inventory_parts
        .first()
        .cloned()
        .ok_or(Fail::Refused(INTERNAL))?;
    let records = u64::try_from(entries.len()).map_err(|_| Fail::Refused(LIMIT))?;
    let stored_bytes = entries
        .iter()
        .try_fold(0u64, |a, e| a.checked_add(e.stored_len))
        .ok_or(Fail::Refused(LIMIT))?;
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
        manifest: first_part,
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
        // SEAM-24 INV-BAK-01: (§3.8, A13) the kernel holds both to what it served and stored for this attempt
        inventory: InventoryCommitment {
            merkle_root: inventory::merkle_root(entries, &sha256)
                .map_err(|_| Fail::Refused(INTERNAL))?,
            records,
            stored_bytes,
            added: 0,
            removed: 0,
            parts: inventory_parts,
        },
        // (R-e4) every rec/ part put, new or found identical
        data: inventory::data_commitment(rec, &sha256).map_err(|_| Fail::Refused(INTERNAL))?,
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
        // (S4.18 T2-1e-2b) the caller sets the envelopes and key versions it fetched; a plaintext checkpoint keeps these
        envelopes: EnvelopeCommitment::empty(&sha256),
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
