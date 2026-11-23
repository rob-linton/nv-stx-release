//! `POST /v1/system/console-bindings` (SEAM-17 §3.17.2, SEAM-23 §3.4.1; MASTER_PLAN §9.4.19 task 1, slices 1 and 2a):
//! the card reserves a pending console binding and its `console_pairing` claim, sends the console the SEAM-23 §3.4.2
//! device-authorization create, seals the console's secrets into the claim, and answers `202` with what the operator
//! needs to approve it (the user code, the verification URI, the console's identity, the card's fingerprint and the
//! SHA-256 of the attempt's request nonce, `request_nonce_sha256`, which the approver passes as
//! `expected_request_nonce_sha256`: SEAM-23 §3.4.3, nv-stx3's ruling of 21 November 2026).
//!
//! A register is two host-journal batches, each acknowledged only after its `fdatasync` (SEAM-19 INV-DEP-09; SEAM-17
//! INV-MGT-07):
//! 1. the pending `0x8021` `ConsoleBinding` (keys 1-4, 6, 12, 14 = 0, 15, 22 and 23 = {}), the `0x8023`
//!    `console_pairing` claim (kind 1, console-claim-v1, state 1 `pending`) naming that binding, and the J1
//!    `con.binding.requested` audit record ([`super::console_audit`]); nothing else (ruling R2);
//! 2. after the console's `201` passed every check ([`super::console_contact`]): the same claim at rev 2, state 2
//!    `authorized`, carrying dz, the request nonce and the device code sealed under the MK (ruling R-S1,
//!    [`super::console_seal`]). No new audit kind (ruling G5).
//!
//! The console is called synchronously, with no store lock held, between the two (SEAM-17 §3.17.3's order). A refusal
//! after batch 1 journals nothing more: the reservation stays counted in the floor, and the refusal is remembered under
//! the `Idempotency-Key` like a `202`. Everything after batch 1 runs as a spawned task that owns the register gate, so
//! a request cancelled by the listener's deadline still finishes, remembers its answer and only then frees the gate.
//! One nonce per attempt, no resume (ruling G7). Registers on one host run one at a time, so a duplicate key waits for
//! the first and then replays it. The `202` never carries the device code or the request nonce (a redeem secret), only
//! the nonce's digest.
//!
//! Interim (nv-stx3's rulings R2 and R4 of 7 November 2026; seam rows in the docs PR):
//! - `Idempotency-Key` is required and checked before the body is read. A `202` is recorded durably: batch 2 carries
//!   its `0x0042` IdempotencyRecord ([`super::idempotency`], SEAM-17 §3.6), so the same binding gets the first `202`
//!   again with `Idempotent-Replayed: true` across restarts, and a different one `ERR_IDEMPOTENCY_KEY_REUSED`. "The
//!   same" is SEAM-20 §3.16's binding digest (CT-ERR-14): node authority, the actor, the route's operationId and
//!   template, and the RFC 8785 canonical body, so whitespace and member order do not matter and a body with no
//!   canonical form is malformed. A refusal after batch 1 is not a committed outcome and is never recorded (SEAM-20
//!   §3.16); it is remembered in process memory only, keyed by (principal, key), at most [`MAX_REPLAYS`] (the oldest
//!   is forgotten first), and a restart forgets it.
//! - Trust is the pinned anchor only (ruling G2): a register without `expected_trust.ca_sha256` is refused before the
//!   batch (nv-stx-mgmt-api).
//! - Served only on `agent.mgmt` to an unrestricted `node.admin` session; the cluster listener refuses every
//!   non-login route before the bearer (session.rs).
//! - The binding floor (SEAM-23 §3.5.1: the maximum key 6 over every `0x8021` record, or 0) is folded from the journal
//!   at open, in memory, and raised after each durable batch. An `0x8021`, `0x8023` (kinds 1-3) or `0x8020` frame that
//!   does not decode fails the open closed: the route then answers `ERR_DEPENDENCY_UNAVAILABLE` rather than reuse a
//!   generation.
//!
//! Slice 3b (WP-D0-09 PR 3b; nv-stx3's rulings OQ-2..OQ-14 of 7 November 2026; seam rows in the docs PR):
//! - Batch 2 also writes the claim's keys 8-10 (`expires_at_unix_ms`, `console_id`, `console_role`), then starts the
//!   card's one redeem poller ([`super::console_poll`]) on the agent's runtime.
//! - A checked `200` is the activation batch [`0x8021` `active`, `0x8020` `ConsumedClaim`, J1
//!   `con.binding.activated`]; a terminal refusal or the local give-up is the failure batch [`0x8021` `removed`,
//!   `0x8023` `failed` with its cause and nothing sealed, J1 `con.binding.removed`]. No `0x8013` (OQ-5: nothing in
//!   `IdentityFloors` changes). Both re-check, under the journal lock, that the binding is still the pending one at
//!   the floor, the claim still the authorized one, and (activation) that no `0x8020` names it and no other binding is
//!   `active` or `transferring`.
//! - A register is refused with `CON_OWNER_CONFLICT`, before batch 1, while any binding is `active` or `transferring`
//!   (OQ-8).
//! - At start, [`ConsoleHost::resume`] polls again for the one eligible claim (kind 1, `authorized`, not consumed, its
//!   binding `pending` at the floor): past its give-up point it fails `expired`; a seal that does not open fails
//!   `unsealable` and is never sent (R-S1); a key store that cannot be read sends and journals nothing.
//! - `GET /v1/system/console-bindings/{binding_id}` ([`view_route`]) is the flat interim view (OQ-7), for `node.admin`;
//!   an unknown or malformed ID is the concealed `404`.
//!
//! S1.9 C1b-2 (owner rulings R-C8, R-C9): the card's one `nvcc/1` channel task ([`super::console_channel`]) starts on
//! the agent's runtime after a durable activation, and at start ([`ConsoleHost::resume`]) for the binding already
//! active with key 15 `channel_enabled`. A newer activation replaces it; dropping the host ends it. The view's `channel`
//! is `connected` or `disconnected` for an active binding (in memory, from the task), `disabled` otherwise.
//!
//! S1.9 C2c (owner ruling RN-7, card half): the channel task renews the credential ([`renew`]) and re-reads the binding
//! from the journal before every attempt, so a durable renewal is dialled at once with the new credential. The view's
//! `credential_generation` (RN-8) is the latest `0x8021`'s key 7.
//!
//! WP-D1-01 S2.1: `DELETE /v1/system/console-bindings/{binding_id}` ([`ConsoleHost::unregister`]), a `LocalOnly` row
//! served only to node-root on `agent.mgmt.local` ([`super::local`]): an active or revoked binding moves to `removed`
//! in one batch with its J1 `con.binding.removed` record (action 14), and its channel ends, so a lost console, a pin
//! change or a port change no longer leaves a register refused `CON_OWNER_CONFLICT`. The network listener conceals it
//! like every `LocalOnly` row, and the console channel refuses it (check 6: not `channel_delegable`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::session::VerifiedSession;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::{
    self, BINDING_RECORD_TYPE, BindingState, CLAIM_RECORD_TYPE, CONSUMED_RECORD_TYPE, ClaimCause,
    ClaimState, CodecError, ConsoleBinding, ConsoleClaim, ConsoleClaimKind, ConsolePin,
    ConsoleRole, ConsumedClaim, Established, IssuedFacts, PAYLOAD_VERSION, PendingTarget, TrustRef,
};
use nv_stx_console_proto::envelope::ReleaseReason;
use nv_stx_errors::{ErrorCode, con, dm, err, mgt};
use nv_stx_identity::cert::{CREDENTIAL_SIG_ALG, enroll_request_digest, enrollment_csr};
use nv_stx_identity::floors::FloorStore;
use nv_stx_identity::keystore::Zeroizing;
use nv_stx_identity::node::{MK_KEY_NAME, NodeFingerprint};
use nv_stx_identity::tls::console::ConsolePin as TlsConsolePin;
use nv_stx_journal::frame::Frame;
use nv_stx_kernel::ids::{self, Agent};
use nv_stx_mgmt_api::console::{
    ConsoleBindingView, EnrollmentView, RegisterConsoleAccepted, RegisterConsoleRequest,
};
use nv_stx_mgmt_api::jcs;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_package::sha256;
use nv_stx_types::id::{
    ConsoleBindingId, EnrollmentClaimId, NodeId, PrincipalId, RequestId, RequestKind,
};
use tokio::io::AsyncRead;
use tokio::runtime::Handle;
use tokio::task::AbortHandle;

use crate::bootstrap_store::Journal;
use crate::identity_floors::{JournalFloorStore, Keys};
use crate::journal::store::{PersistError, PersistPhase};

use super::console_audit::{self, Activated, Removed, Requested};
use super::console_channel::{self, ChannelState, ChannelTarget, ChannelTiming};
use super::console_contact::{self, CreateRequest, Redeemed};
use super::console_poll::{self, MIN_INTERVAL, PollTarget, PollTiming};
use super::console_seal::{self, ClaimSecrets, SealContext, SealError};
use super::listener::OsEntropy;
use super::local::{ClaimHost, MAX_BODY_BYTES, Refusal};
use super::package::idempotency_key;
use super::session::{Answer, Head, read_body};
use renew::RenewStore;

/// The most remembered refusals (SEAM-20 OD-ERR-06's node-journal capacity, 1,024 records).
pub(crate) const MAX_REPLAYS: usize = 1024;

/// The `202`'s `request_nonce_sha256` (SEAM-23 §3.4.3; nv-stx3's ruling, 21 November 2026): the SHA-256 of the
/// attempt's request nonce, lowercase hex, which the approver passes as `expected_request_nonce_sha256`. A digest only:
/// the nonce itself is a redeem secret and never leaves the card except in the create.
pub(crate) fn request_nonce_sha256(nonce: &[u8; 32]) -> String {
    super::inventory::sha256_hex(nonce)
}

/// The register's operation name (route registry `system.console_bindings.create`), the idempotency binding's.
const REGISTER_OPERATION: &str = "system.console_bindings.create";

/// How long an unregister waits for a connected session to send `con.binding.released` and close (a bound of this
/// host's, not a contract value: the notice is best effort and the channel ends either way).
const RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// What a register answered.
#[derive(Clone)]
enum Remembered {
    /// The `202` body (recorded in the journal by batch 2, never in memory).
    Accepted(Vec<u8>),
    /// A refusal after batch 1 (the reservation stays counted), remembered in memory only.
    Refused(Refusal),
}

/// What a local unregister did; both answer `204`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unregistered {
    /// The binding moved to `removed` in this request's batch.
    Removed,
    /// The binding was already `removed`; nothing was journalled.
    Already,
}

/// One remembered refusal: who, under which key, with which binding digest, and what it answered.
struct Replay {
    principal: PrincipalId,
    key: String,
    /// The SEAM-20 §3.16 binding digest (`idempotency::Binding`), not a hash of the raw body.
    digest: [u8; 32],
    answer: Refusal,
}

struct Inner {
    /// The binding floor: the maximum key 6 durable in the journal (or 0).
    floor: u64,
    replays: VecDeque<Replay>,
    /// The card's one redeem poller: the g it polls for and its abort handle (aborted when a register raises the
    /// floor past it).
    poller: Option<(u64, AbortHandle)>,
}

/// The console records of the journal, folded (slice 3b §6): each binding's and each claim's latest frame, and the
/// claims an `0x8020` names.
#[derive(Default)]
struct Folded {
    /// The latest `0x8021` of each binding, in first-appearance order.
    bindings: Vec<ConsoleBinding>,
    /// The latest `0x8023` of each kind 1-3 claim, in first-appearance order.
    claims: Vec<ConsoleClaim>,
    /// The claim IDs an `0x8020` names.
    consumed: Vec<EnrollmentClaimId>,
    /// The binding floor.
    floor: u64,
}

impl Folded {
    fn binding(&self, id: ConsoleBindingId) -> Option<&ConsoleBinding> {
        self.bindings.iter().find(|b| b.binding_id == id)
    }

    fn claim(&self, id: EnrollmentClaimId) -> Option<&ConsoleClaim> {
        self.claims.iter().find(|c| c.claim_id == id)
    }

    fn is_consumed(&self, id: EnrollmentClaimId) -> bool {
        self.consumed.contains(&id)
    }

    /// Whether any binding's latest frame is `active` or `transferring` (SEAM-23 §3.5.2: one owner per card).
    fn owned(&self) -> bool {
        self.bindings
            .iter()
            .any(|b| matches!(b.state, BindingState::Active | BindingState::Transferring))
    }
}

/// Folds `frames`.
///
/// # Errors
/// [`ConsoleOpenError::Undecodable`] for an `0x8021`, a kind 1-3 `0x8023` or an `0x8020` that does not decode (an
/// `0x8023` of another kind is SEAM-17's and skipped).
fn fold(frames: &[Frame]) -> Result<Folded, ConsoleOpenError> {
    let mut f = Folded::default();
    let undecodable = |seq: u64, e: CodecError| {
        tracing::error!(f.seq = seq, error = %e, "console bindings: a console record does not decode");
        ConsoleOpenError::Undecodable
    };
    for fr in frames {
        match fr.record_type {
            BINDING_RECORD_TYPE => {
                // SEAM-23 INV-CON-07: a floor read past an undecodable record could hand out a used generation
                let b = binding::decode_binding(&fr.payload, fr.payload_version)
                    .map_err(|e| undecodable(fr.seq, e))?;
                f.floor = f.floor.max(b.binding_generation);
                match f.bindings.iter_mut().find(|x| x.binding_id == b.binding_id) {
                    Some(x) => *x = b,
                    None => f.bindings.push(b),
                }
            }
            CLAIM_RECORD_TYPE => {
                let c = match binding::decode_console_claim(&fr.payload, fr.payload_version) {
                    Ok(c) => c,
                    // a SEAM-17 claim body (kinds 4 and 5) is not a console claim
                    Err(CodecError::UnknownKind) => continue,
                    Err(e) => return Err(undecodable(fr.seq, e)),
                };
                match f.claims.iter_mut().find(|x| x.claim_id == c.claim_id) {
                    Some(x) => *x = c,
                    None => f.claims.push(c),
                }
            }
            CONSUMED_RECORD_TYPE => {
                let c = binding::decode_consumed_claim(&fr.payload, fr.payload_version)
                    .map_err(|e| undecodable(fr.seq, e))?;
                f.consumed.push(c.claim_id);
            }
            _ => {}
        }
    }
    Ok(f)
}

/// The seq the next appended frame gets (frames are +1 each across the journal).
fn next_seq(frames: &[Frame]) -> u64 {
    frames.last().map_or(1, |f| f.seq.saturating_add(1))
}

/// Whether `binding_id`'s latest frame is still the pending one at `g`, and `claim_id`'s still the authorized one at
/// `rev` that no `0x8020` names: what every poll and both batches re-check.
fn still_pending(
    f: &Folded,
    binding_id: ConsoleBindingId,
    g: u64,
    claim_id: EnrollmentClaimId,
    rev: u64,
) -> bool {
    let binding_ok = f
        .binding(binding_id)
        .is_some_and(|b| b.state == BindingState::Pending && b.binding_generation == g);
    let claim_ok = f
        .claim(claim_id)
        .is_some_and(|c| c.state == ClaimState::Authorized && c.rev == rev);
    binding_ok && claim_ok && !f.is_consumed(claim_id)
}

/// The TLS pin of a binding (keys 3 and 4), or `None` for a provisioned trust (no card writes one yet).
fn tls_pin(b: &ConsoleBinding) -> Option<TlsConsolePin> {
    match b.console_pin.trust {
        TrustRef::CaSha256(anchor_sha256) => Some(TlsConsolePin {
            anchor_sha256,
            spki_sha256: b.console_pin.spki_sha256,
            identity: b.console_identity.clone(),
        }),
        TrustRef::Provisioned => None,
    }
}

/// What the channel dials for the `active` binding `b` on `node` (keys 2-10 and 13), or `None` for a binding without
/// a pinned trust, an established part or non-zero generations.
fn channel_target(
    b: &ConsoleBinding,
    node: NodeId,
    journal_high_seq: u64,
) -> Option<ChannelTarget> {
    let e = b.established.as_ref()?;
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> = e
        .credential_chain
        .iter()
        .map(|d| rustls::pki_types::CertificateDer::from(d.clone()))
        .collect();
    // owner ruling RN-7: the renewal schedule is the leaf's own lifetime; a stored chain with no readable window (it
    // was checked at install, so only a corrupt record) dials nothing
    let Some((credential_not_before, _)) = nv_stx_identity::cert::mgmt_credential_validity(&chain)
    else {
        tracing::warn!(
            binding_id = %b.binding_id.to_text(),
            "nvcc/1 channel not started: the stored credential's validity cannot be read"
        );
        return None;
    };
    Some(ChannelTarget {
        binding_id: b.binding_id,
        node_id: node,
        console_id: e.console_id,
        console_url: b.console_url.clone(),
        pin: tls_pin(b)?,
        g: std::num::NonZeroU64::new(b.binding_generation)?,
        credential_generation: std::num::NonZeroU64::new(e.credential_generation)?,
        credential_not_before,
        credential_not_after: e.credential_not_after,
        delegation_revision: e.delegation_revision,
        delegated_actions: e.delegated_actions.clone(),
        revoked_credential_floor: b.revoked_credential_floor,
        // HELLO key 24: the last accepted desired-state receipt (key 19)
        desired_state_revision_seen: b.last_desired_revision.map(|d| d.revision),
        key_epoch: e.key_epoch,
        chain,
        journal_high_seq,
        // T6c: the role the card bound, never the one a HELLO_ACK claims
        console_role: e.console_role,
        // the channel task reads the node's mode before every attempt (T6a)
        mode: nv_stx_console_proto::hello::ModeCode::Production,
        development_epoch: std::num::NonZeroU64::MIN,
        // and the core's facts (WP-D1-03 T6a)
        loaded_core: [0; 32],
        core_generation: 0,
        // and the data stack's units (WP-D1-04 task 3)
        data_ready: false,
    })
}

/// Whether a credential issued at `credential` key epoch may dial under the floors' current `current` one: only at the
/// same epoch, never when the floors cannot be read (S5.5 slice 2: an MK rotation leaves the channel down).
fn credential_at_key_epoch(credential: u64, current: Option<u64>) -> bool {
    current == Some(credential)
}

/// The MK's current `KeyEpoch` (SEAM-13 `IdentityFloors`), read for the create body and the seal's AAD.
pub(crate) trait KeyEpochs: Send + Sync {
    /// The current key epoch, or `None` when the floors cannot be read.
    fn key_epoch(&self) -> Option<u64>;
}

impl KeyEpochs for JournalFloorStore {
    fn key_epoch(&self) -> Option<u64> {
        match self.load() {
            Ok(f) => Some(f.key_epoch.get()),
            Err(e) => {
                tracing::warn!(error = %e, "console bindings: the identity floors cannot be read");
                None
            }
        }
    }
}

/// The console-binding store behind the route.
pub(crate) struct ConsoleHost {
    journal: Arc<Mutex<dyn Journal>>,
    /// The MK's key store: the CSR's signer and the seal key's source.
    keys: Keys,
    epochs: Arc<dyn KeyEpochs>,
    inner: Mutex<Inner>,
    /// One register at a time (the console call runs with no `inner` or journal lock held). Owned guards, so the
    /// spawned finish of a register holds it until its answer is remembered.
    gate: Arc<tokio::sync::Mutex<()>>,
    origin: Instant,
    /// The wall clock at `origin`, in Unix milliseconds (audit time, `poll_seq` and the give-up point; no trusted
    /// time, SEAM-06, OQ-14).
    wall_origin_ms: u64,
    /// The agent's long-lived runtime, on which the redeem poller runs (never a request's runtime).
    handle: Handle,
    timing: PollTiming,
    /// The card's one channel task (S1.9 C1b-2), its binding and its state; replaced by a newer activation.
    channel: Mutex<Option<Channel>>,
    channel_timing: ChannelTiming,
    /// The node's development-mode state, which the channel's HELLO reports (WP-D1-01 T6a).
    devmode: Option<Arc<crate::devmode::DevMode>>,
    /// The packages store the channel's delegable upload routes are served from (WP-D1-02 E1).
    packages: Option<Arc<super::package::PackageHost>>,
    /// What the channel's HELLO key 20.2 reports and its session watches: the agent's data-stack state (WP-D1-04
    /// task 3), shared with `GET /v1/readiness` and the sampler.
    data_stack: Arc<super::data_stack::DataStack>,
    /// The boot clock and node the register's `0x0042` records are stamped with and expire by
    /// ([`ConsoleHost::with_retention`]; unwired: never stamped, never expired).
    retention: super::idempotency::Retention,
    /// The journal's `0x0042` frames, each decoded once ([`super::idempotency::Decoded`]).
    idem_decoded: super::idempotency::Decoded,
}

/// The running channel task of one active binding.
struct Channel {
    binding_id: ConsoleBindingId,
    state: Arc<ChannelState>,
    task: AbortHandle,
}

impl Drop for ConsoleHost {
    fn drop(&mut self) {
        // the channel task holds no reference to the host: it ends with it
        let channel = self
            .channel
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(c) = channel {
            c.task.abort();
        }
    }
}

/// What the console contact needs from batch 1.
struct Reserved {
    node_id: NodeId,
    binding_id: ConsoleBindingId,
    claim_id: EnrollmentClaimId,
    request_id: RequestId,
    g: u64,
    floor: u64,
    pin: TlsConsolePin,
    console_url: String,
    requested_actions: Vec<&'static str>,
    /// Key 12.
    ceiling: Vec<ActionGroup>,
    /// The request's idempotency binding, recorded with the `202` in batch 2.
    binding: super::idempotency::Binding,
    /// The register's audit event (batch 1's `con.binding.requested`; batch 2 has no audit record, ruling G5).
    audit_ref: nv_stx_types::id::AuditEventId,
}

/// Why the store did not open: a console record that does not decode, or a journal lock poisoned by a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleOpenError {
    Undecodable,
    Lock,
}

impl ConsoleHost {
    /// Folds the binding floor from `journal`'s `0x8021` frames, and checks that every console record decodes. The
    /// redeem poller runs on `handle` with `timing`.
    ///
    /// # Errors
    /// [`ConsoleOpenError`]; nothing is served then.
    pub(crate) fn open(
        journal: Arc<Mutex<dyn Journal>>,
        keys: Keys,
        epochs: Arc<dyn KeyEpochs>,
        wall_origin_ms: u64,
        handle: Handle,
        timing: PollTiming,
    ) -> Result<Self, ConsoleOpenError> {
        let floor = {
            let j = journal.lock().map_err(|_| ConsoleOpenError::Lock)?;
            fold(j.frames())?.floor
        };
        Ok(Self {
            journal,
            keys,
            epochs,
            inner: Mutex::new(Inner {
                floor,
                replays: VecDeque::new(),
                poller: None,
            }),
            gate: Arc::new(tokio::sync::Mutex::new(())),
            origin: Instant::now(),
            wall_origin_ms,
            handle,
            timing,
            channel: Mutex::new(None),
            channel_timing: ChannelTiming::PRODUCTION,
            devmode: None,
            packages: None,
            data_stack: super::data_stack::DataStack::host(),
            retention: super::idempotency::Retention::unwired(),
            idem_decoded: super::idempotency::Decoded::default(),
        })
    }

    /// The boot clock and node the register's `0x0042` records are stamped with and expire by (SEAM-20 §3.16; XO
    /// ruling, 10 November 2026).
    pub(crate) fn with_retention(mut self, retention: super::idempotency::Retention) -> Self {
        self.retention = retention;
        self
    }

    /// The node's development-mode state, for the channel's HELLO keys 12 and 13 (WP-D1-01 T6a).
    #[must_use]
    pub(crate) fn with_devmode(mut self, devmode: Option<Arc<crate::devmode::DevMode>>) -> Self {
        self.devmode = devmode;
        self
    }

    /// The host with the packages store its channel serves the delegable upload routes from (WP-D1-02 E1). Set before
    /// the first channel starts.
    #[must_use]
    pub(crate) fn with_packages(
        mut self,
        packages: Option<Arc<super::package::PackageHost>>,
    ) -> Self {
        self.packages = packages;
        self
    }

    /// The agent's data-stack state the channel reports and watches (WP-D1-04 task 3; the host's own by default). The
    /// agent passes the one its `/v1/readiness` and sampler share.
    #[must_use]
    pub(crate) fn with_data_stack(mut self, data_stack: Arc<super::data_stack::DataStack>) -> Self {
        self.data_stack = data_stack;
        self
    }

    /// The channel's reconnect backoff (production by default; tests inject short ones).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_channel_timing(mut self, timing: ChannelTiming) -> Self {
        self.channel_timing = timing;
        self
    }

    fn channel_slot(&self) -> MutexGuard<'_, Option<Channel>> {
        // a poisoned lock only means a panicking caller; the slot is one assignment
        self.channel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts the channel of `b` (an `active` `0x8021` with its key 5-9 and 13, on `node`), replacing the running one.
    /// A binding with `channel_enabled` false, a provisioned trust or a chain the card cannot use starts nothing (and
    /// still stops the older task). `key_epoch` is the floors' current key epoch, read by the caller before it took the
    /// journal lock (the floors handle locks the same journal: reading it here, under that lock, would deadlock).
    fn start_channel(
        &self,
        b: &ConsoleBinding,
        node: NodeId,
        journal_high_seq: u64,
        key_epoch: Option<u64>,
    ) {
        let mut slot = self.channel_slot();
        if let Some(old) = slot.take() {
            old.task.abort();
        }
        // SEAM-23 INV-CON-12: no outbound connection while unenrolled or channel-disabled
        if b.state != BindingState::Active || !b.channel_enabled {
            return;
        }
        let Some(target) = channel_target(b, node, journal_high_seq) else {
            tracing::warn!(
                binding_generation = b.binding_generation,
                "nvcc/1 channel: the active binding has no pinned trust or generations; not dialled"
            );
            return;
        };
        // S5.5 slice 2 (the SEAM-23 owner's Q4 ruling): after an MK recovery rotation the credential names the old MK;
        // the channel stays down, fail closed with no grace, until a recovery re-authorization journals a credential at
        // the floors' key epoch (the binding stays active). Unreadable floors dial nothing either
        if !credential_at_key_epoch(target.key_epoch, key_epoch) {
            tracing::warn!(
                binding_id = %b.binding_id.to_text(),
                credential_key_epoch = target.key_epoch,
                "nvcc/1 channel: the management credential was issued for another MK key epoch (an MK rotation); \
                 not dialled until `nv-stxctl console renew` re-authorizes it"
            );
            return;
        }
        let state = Arc::new(ChannelState::default());
        // S1.9 C2c: the task re-reads the binding and installs renewals through the journal, never through the host
        let renew = Arc::new(RenewStore::new(
            Arc::clone(&self.journal),
            Arc::clone(&self.keys),
            self.origin,
            self.wall_origin_ms,
        ));
        let task = self.handle.spawn(console_channel::run(
            target,
            Arc::clone(&self.keys),
            self.channel_timing,
            Arc::clone(&state),
            renew,
            self.devmode.clone(),
            self.packages.clone(),
            Arc::clone(&self.data_stack),
        ));
        *slot = Some(Channel {
            binding_id: b.binding_id,
            state,
            task: task.abort_handle(),
        });
    }

    /// At start: the channel of the binding already active, if any (S1.9 C1b-2).
    fn connect_active(&self) {
        // the floors handle locks itself and then the journal: read it before taking the journal lock
        let key_epoch = self.epochs.key_epoch();
        let found = {
            let Ok(journal) = self.journal.lock() else {
                return;
            };
            let Ok(f) = fold(journal.frames()) else {
                return;
            };
            let node = journal.node_id().and_then(|n| NodeId::from_bytes(n).ok());
            let active = f
                .bindings
                .iter()
                .find(|b| b.state == BindingState::Active)
                .cloned();
            node.zip(active)
                .map(|(n, b)| (n, b, next_seq(journal.frames()).saturating_sub(1)))
        };
        if let Some((node, b, high)) = found {
            self.start_channel(&b, node, high, key_epoch);
        }
    }

    /// The R-C8 `channel` of `b` in the view.
    fn channel_view(&self, b: &ConsoleBinding) -> &'static str {
        if b.state != BindingState::Active || !b.channel_enabled {
            return "disabled";
        }
        let up = self
            .channel_slot()
            .as_ref()
            .is_some_and(|c| c.binding_id == b.binding_id && c.state.is_connected());
        if up { "connected" } else { "disconnected" }
    }

    /// The channel task's binding, whether the task still runs, and why its last session or attempt ended.
    #[cfg(test)]
    pub(crate) fn channel_probe(
        &self,
    ) -> Option<(ConsoleBindingId, bool, Option<console_channel::Close>)> {
        self.channel_slot()
            .as_ref()
            .map(|c| (c.binding_id, !c.task.is_finished(), c.state.last_close()))
    }

    /// How many connections the channel task in the slot has started (`None` with no task in the slot).
    #[cfg(test)]
    pub(crate) fn channel_dials(&self) -> Option<u64> {
        self.channel_slot().as_ref().map(|c| c.state.dials())
    }

    /// How many of the slot's task's sessions ended because the h2 connection ended first.
    #[cfg(test)]
    pub(crate) fn channel_conn_ended(&self) -> Option<u64> {
        self.channel_slot().as_ref().map(|c| c.state.conn_ended())
    }

    /// Ends the channel task as a process exit does.
    #[cfg(test)]
    pub(crate) fn stop_channel(&self) {
        let channel = self.channel_slot().take();
        if let Some(c) = channel {
            c.task.abort();
        }
    }

    /// The binding floor in memory.
    #[cfg(test)]
    pub(crate) fn floor(&self) -> u64 {
        self.lock().floor
    }

    /// The g the card's redeem poller polls for, while it runs.
    #[cfg(test)]
    pub(crate) fn polling(&self) -> Option<u64> {
        self.lock()
            .poller
            .as_ref()
            .filter(|(_, h)| !h.is_finished())
            .map(|(g, _)| *g)
    }

    /// Ends the redeem poller as a process exit does, returning once its task (and its hold on the journal) is gone.
    #[cfg(test)]
    pub(crate) fn stop_polling(&self) {
        let poller = self.lock().poller.take();
        if let Some((_, h)) = poller {
            h.abort();
            for _ in 0..10_000 {
                if h.is_finished() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // a poisoned lock only means a panicking request; the state is never left half-written
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The card's wall clock, in Unix milliseconds (no trusted time, SEAM-06; OQ-14).
    pub(crate) fn now_unix_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.wall_origin_ms.saturating_add(elapsed)
    }

    /// Whether the card's wall clock ([`Self::now_unix_ms`]) is behind the notBefore of the management credential the
    /// console issued to the owning binding (`Active` or `Transferring`, `0x8021` key 9) by more than SEAM-13 §3.25's
    /// `identity.max_clock_skew_s` default (§3.15 check 2, "validity ± skew"): the console issued it at a time this
    /// card has not reached yet, so this clock is not trusted (SEAM-12 INV-NET-32, CT-NET-37; bench evidence #2385 run
    /// 3). No owning binding, or a journal or chain that cannot be read, is no evidence either way: `false`. An expired
    /// credential is not this signal (SEAM-13 `ID_CERT_EXPIRED`; it renews or needs local re-authorization).
    pub(crate) fn clock_untrusted(&self) -> bool {
        let chain: Option<Vec<rustls::pki_types::CertificateDer<'static>>> = {
            let Ok(journal) = self.journal.lock() else {
                return false;
            };
            let Ok(f) = fold(journal.frames()) else {
                return false;
            };
            f.bindings
                .iter()
                .find(|b| matches!(b.state, BindingState::Active | BindingState::Transferring))
                .and_then(|b| b.established.as_ref())
                .map(|e| {
                    e.credential_chain
                        .iter()
                        .map(|d| rustls::pki_types::CertificateDer::from(d.clone()))
                        .collect()
                })
        };
        let Some((not_before_s, _)) = chain
            .as_deref()
            .and_then(nv_stx_identity::cert::mgmt_credential_validity)
        else {
            return false;
        };
        let now_s = self.now_unix_ms() / 1000;
        let skew_s = nv_stx_config::bootstrap::identity::DEFAULT_MAX_CLOCK_SKEW_S;
        // SEAM-12 INV-NET-32: TLS validity is never evaluated against a clock behind the issuer's
        let behind = now_s.saturating_add(skew_s) < not_before_s;
        if behind {
            tracing::warn!(
                now_unix_s = now_s,
                credential_not_before_unix_s = not_before_s,
                max_clock_skew_s = skew_s,
                "readiness: the wall clock is behind the management credential's notBefore; clock_untrusted"
            );
        }
        behind
    }

    /// The poller's timing.
    pub(crate) fn timing(&self) -> PollTiming {
        self.timing
    }

    /// The MK's key store.
    pub(crate) fn keys(&self) -> &Keys {
        &self.keys
    }

    /// `POST /v1/system/console-bindings` with `key` and `body`, for `principal`.
    async fn register(self: &Arc<Self>, principal: PrincipalId, key: &str, body: &[u8]) -> Answer {
        let refuse = |r: Refusal| Answer::Refused(r);
        let malformed = || refuse(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
        // a body that is not the request's JSON object is the malformed-message problem (SEAM-20 §3.21)
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
            return malformed();
        };
        if !value.is_object() {
            return malformed();
        }
        let Ok(req) = serde_json::from_value::<RegisterConsoleRequest>(value) else {
            return malformed();
        };
        let valid = match req.validate() {
            Ok(v) => v,
            Err(f) => return refuse(Refusal::field(f.0)),
        };
        let ceiling = match &valid.requested_groups {
            None => ActionGroup::DEFAULT_CEILING.to_vec(),
            Some(names) => {
                let mut groups = Vec::with_capacity(names.len());
                for n in names {
                    match ActionGroup::from_name(n) {
                        Some(g) => groups.push(g),
                        None => return refuse(Refusal::field("requested_groups")),
                    }
                }
                groups.sort_unstable();
                groups
            }
        };
        // SEAM-20 INV-ERR-24: (CT-ERR-14) the binding's body digest is SHA-256 of the RFC 8785 canonical body, so
        // whitespace and member order do not matter; a body with no canonical form (not I-JSON: a duplicate member,
        // say) is malformed, never hashed raw. The register body holds no secret input (SEAM-17 §3.10.5).
        let body_digest = match jcs::body_digest_input(body, true, &[]) {
            Ok(canonical) => sha256(&canonical),
            Err(_) => return refuse(Refusal::problem(err::ERR_MALFORMED_MESSAGE)),
        };
        // one register at a time: a duplicate key waits for the first, then replays its answer
        let gate = Arc::clone(&self.gate).lock_owned().await;
        let reserved = match self.reserve(principal, key, body_digest, valid, ceiling) {
            Ok(r) => r,
            Err(a) => return a,
        };
        // SEAM-17 INV-MGT-10: batch 1 is durable, so the rest runs to its recorded answer even if this request is
        // cancelled (the listener's deadline is shorter than the console exchange's); a retry waits on the gate
        let finish =
            tokio::spawn(Arc::clone(self).finish(gate, principal, key.to_owned(), reserved));
        let answer = finish.await.unwrap_or_else(|e| {
            // only a panic in remember() or a runtime shutting down: fail closed
            tracing::error!(error = %e, "console bindings: the register's finish did not complete");
            Remembered::Refused(Refusal::problem(err::ERR_INTERNAL))
        });
        match answer {
            Remembered::Accepted(b) => Answer::Json(202, b),
            Remembered::Refused(r) => refuse(r),
        }
    }

    /// The replay check and batch 1: the pending binding, the pending claim and the audit record.
    ///
    /// # Errors
    /// The answer to send at once: a replay, or a refusal with nothing journalled (or the floor raised past an
    /// outcome-unknown batch).
    fn reserve(
        &self,
        principal: PrincipalId,
        key: &str,
        body_digest: [u8; 32],
        valid: nv_stx_mgmt_api::console::ValidRegistration,
        ceiling: Vec<ActionGroup>,
    ) -> Result<Reserved, Answer> {
        use super::idempotency::{self as idem, Prior};
        let refuse = |r: Refusal| Answer::Refused(r);
        let mut inner = self.lock();
        let (binding, node) = {
            // Per SEAM-20 §3.16, an idempotency store that cannot be read runs nothing
            let Ok(journal) = self.journal.lock() else {
                return Err(refuse(Refusal::problem(
                    err::ERR_IDEMPOTENCY_STORE_UNAVAILABLE,
                )));
            };
            let Some(node) = journal.node_id() else {
                return Err(refuse(Refusal::problem(err::ERR_INTERNAL)));
            };
            let binding = idem::Binding::new(
                node,
                principal,
                key,
                REGISTER_OPERATION,
                nv_stx_mgmt_api::console::CONSOLE_BINDINGS_PATH,
                None,
                body_digest,
            )
            .map_err(|c| refuse(Refusal::problem(c)))?;
            // SEAM-17 INV-MGT-10: a refusal after batch 1 remembered by this process replays; a different body under
            // the key is a conflict and nothing runs
            if let Some(r) = inner
                .replays
                .iter()
                .find(|r| r.principal == principal && r.key == key)
            {
                if r.digest != binding.digest {
                    return Err(refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REUSED)));
                }
                return Err(refuse(r.answer.clone()));
            }
            // SEAM-17 INV-MGT-10: the recorded 202 replays across restarts; a different body is a conflict
            match idem::prior(
                &self.idem_decoded,
                journal.frames(),
                &binding,
                &self.retention.at(Some(node)),
            ) {
                Ok(Prior::Fresh) => (binding, node),
                Ok(Prior::Replay(r)) => {
                    return Err(idem::replay(&r, journal.frames(), &idem::no_render));
                }
                Ok(Prior::Conflict) => {
                    return Err(refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REUSED)));
                }
                Err(c) => return Err(refuse(Refusal::problem(c))),
            }
        };
        let Ok(node_id) = NodeId::from_bytes(node) else {
            return Err(refuse(Refusal::problem(err::ERR_INTERNAL)));
        };
        // The refusal order of SEAM-23 §3.4.1, the floor first. ID_REVOCATION_FEED_STALE cannot arise (this card has
        // no revocation feed yet) and CON_CLAMP_MAP_FULL cannot either (the clamp map is empty until the feed slice)
        let floor = inner.floor;
        if floor == u64::MAX {
            return Err(refuse(Refusal::problem(dm::DM_GENERATION_OVERFLOW)));
        }
        // XO GO of 7 November 2026: cb and nc are the agent's own [mint.kinds]; rq comes through the kernel minter
        let drawn = (
            ConsoleBindingId::generate(&mut OsEntropy(SystemRandom::new())),
            EnrollmentClaimId::generate(&mut OsEntropy(SystemRandom::new())),
            ids::mint::<Agent, RequestKind>(&mut OsEntropy(SystemRandom::new())),
        );
        // SEAM-02 INV-DM-24: an unavailable CSPRNG yields no ID and nothing is written
        let (Ok(binding_id), Ok(claim_id), Ok(request_id)) = drawn else {
            return Err(refuse(Refusal::problem(err::ERR_INTERNAL)));
        };
        let codes: Vec<u8> = ceiling.iter().map(|g| g.code()).collect();
        let requested_actions: Vec<&'static str> = ceiling.iter().map(|g| g.name()).collect();
        let pin = TlsConsolePin {
            anchor_sha256: valid.ca_sha256,
            spki_sha256: valid.spki_sha256,
            identity: valid.console_identity.clone(),
        };
        let console_url = valid.console_url.clone();
        let target = PendingTarget {
            console_url: valid.console_url,
            console_identity: valid.console_identity.clone(),
            console_pin: ConsolePin {
                trust: TrustRef::CaSha256(valid.ca_sha256),
                spki_sha256: valid.spki_sha256,
            },
            card_ceiling: ceiling.clone(),
            channel_enabled: valid.channel_enabled,
        };
        let claim = ConsoleClaim {
            kind: ConsoleClaimKind::ConsolePairing,
            claim_id,
            binding_id,
            request_id,
            state: ClaimState::Pending,
            rev: 1,
            sealed: None,
            issued: None,
            cause: None,
        };
        let records = binding::pending_binding(binding_id, target, floor, Vec::new())
            .and_then(|b| Ok((b.binding_generation, binding::encode_binding(&b)?)))
            .and_then(|(g, b)| Ok((g, b, binding::encode_console_claim(&claim)?)));
        let (g, binding_bytes, claim_bytes) = match records {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "console bindings: the pending records do not encode");
                return Err(refuse(Refusal::problem(err::ERR_INTERNAL)));
            }
        };
        let mut idem = principal.as_bytes().to_vec();
        idem.extend_from_slice(key.as_bytes());
        let requested = Requested {
            principal: *principal.as_bytes(),
            binding_id: *binding_id.as_bytes(),
            claim_id: *claim_id.as_bytes(),
            binding_generation: g,
            binding_floor: floor,
            console_identity: valid.console_identity,
            groups: codes,
            channel_enabled: valid.channel_enabled,
            idempotency_digest: sha256(&idem),
        };
        let audit_ref = match self.persist(&mut inner, g, binding_bytes, claim_bytes, &requested) {
            Ok(a) => a,
            Err(code) => return Err(refuse(Refusal::problem(code))),
        };
        inner.floor = g;
        // Only the binding at the floor can activate (SEAM-13 §3.16 rule 1), so an older poller stops here (its next
        // answer would be CON_OWNER_CONFLICT anyway); an abort never splits a batch (every append is synchronous)
        if let Some((old, h)) = inner.poller.take() {
            tracing::info!(
                binding_generation = old,
                "console redeem: a newer register supersedes the poller"
            );
            h.abort();
        }
        Ok(Reserved {
            node_id,
            binding_id,
            claim_id,
            request_id,
            g,
            floor,
            pin,
            console_url,
            requested_actions,
            ceiling,
            binding,
            audit_ref,
        })
    }

    /// Everything after batch 1, as one task the request cannot cancel: the contact (itself a task, so a panic in it
    /// is a remembered fail-closed refusal), a refusal remembered under (principal, key) (a `202` is recorded by batch
    /// 2 itself), then the gate released.
    async fn finish(
        self: Arc<Self>,
        gate: tokio::sync::OwnedMutexGuard<()>,
        principal: PrincipalId,
        key: String,
        reserved: Reserved,
    ) -> Remembered {
        let digest = reserved.binding.digest;
        let this = Arc::clone(&self);
        let contact = tokio::spawn(async move { this.contact(&reserved).await });
        let answer = match contact.await {
            Ok(Ok(bytes)) => Remembered::Accepted(bytes),
            Ok(Err(r)) => Remembered::Refused(r),
            Err(e) => {
                // SEAM-17 INV-MGT-10: never leave the key unremembered after batch 1
                tracing::error!(error = %e, "console bindings: the console contact did not complete");
                Remembered::Refused(Refusal::problem(err::ERR_INTERNAL))
            }
        };
        if let Remembered::Refused(r) = &answer {
            self.remember(principal, &key, digest, r.clone());
        }
        drop(gate);
        answer
    }

    /// Remembers the refusal `answer` under (principal, key), forgetting the oldest beyond [`MAX_REPLAYS`].
    fn remember(&self, principal: PrincipalId, key: &str, digest: [u8; 32], answer: Refusal) {
        let mut inner = self.lock();
        if inner.replays.len() >= MAX_REPLAYS {
            inner.replays.pop_front();
        }
        inner.replays.push_back(Replay {
            principal,
            key: key.to_owned(),
            digest,
            answer,
        });
    }

    /// The console contact after batch 1, its checks, the seal and batch 2; the `202` body.
    ///
    /// # Errors
    /// The refusal to answer and remember; nothing more is journalled, except that an outcome-unknown batch 2 may be
    /// durable (`ERR_OUTCOME_UNKNOWN`).
    async fn contact(self: &Arc<Self>, r: &Reserved) -> Result<Vec<u8>, Refusal> {
        let internal = || Refusal::problem(err::ERR_INTERNAL);
        let key_epoch = self
            .epochs
            .key_epoch()
            .ok_or_else(|| Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE))?;
        let rng = SystemRandom::new();
        // SEAM-23 INV-CON-03: one fresh request nonce per attempt (ruling G7)
        let mut nonce = Zeroizing::new([0u8; 32]);
        rng.fill(&mut nonce[..]).map_err(|_| internal())?;
        // SEAM-13 INV-ID-16: the CSR is signed by the MK and its digest binds the nonce and the floor
        let digest = enroll_request_digest(&nonce, r.floor);
        let csr = enrollment_csr(self.keys.as_ref(), &r.node_id, &digest).map_err(|e| {
            tracing::warn!(error = %e, "console bindings: the enrollment CSR could not be made");
            internal()
        })?;
        let fingerprint = self
            .keys
            .public_key_spki(MK_KEY_NAME)
            .ok()
            .and_then(|spki| NodeFingerprint::compute(r.node_id.as_bytes(), &spki).ok())
            .ok_or_else(internal)?
            .display();
        let req = CreateRequest {
            request_id: r.request_id,
            node_id: r.node_id,
            key_epoch,
            csr_der: csr,
            request_nonce: nonce,
            binding_floor: r.floor,
            fingerprint: fingerprint.clone(),
            expected_console_identity: r.pin.identity.clone(),
            requested_actions: r.requested_actions.clone(),
            claim_ref: r.claim_id,
            // a pairing names no prior binding
            prior_binding: None,
            recovery: false,
        };
        let a = console_contact::create(&r.console_url, &r.pin, &req, r.g)
            .await
            .map_err(Refusal::problem)?;
        let ctx = SealContext {
            kind: ConsoleClaimKind::ConsolePairing,
            node_id: *r.node_id.as_bytes(),
            claim_id: r.claim_id,
            binding_id: r.binding_id,
            request_id: r.request_id,
        };
        let secrets = ClaimSecrets {
            dz: *a.dz.as_bytes(),
            request_nonce: req.request_nonce.clone(),
            device_code: Zeroizing::new(*a.device_code.bytes()),
        };
        // SEAM-23 INV-CON-05: the device code is kept only sealed under the MK, never in the clear
        let sealed = console_seal::seal(self.keys.as_ref(), &ctx, key_epoch, &secrets, &rng)
            .map_err(|_| internal())?;
        let console_role = ConsoleRole::from_name(&a.console_role).ok_or_else(internal)?;
        let ttl = self
            .timing
            .unit
            .saturating_mul(a.expires_in)
            .saturating_add(self.timing.grace);
        // OQ-3: keys 8-10, so a restarted card knows the give-up point and checks the 200 against the 201's console
        let issued = IssuedFacts {
            expires_at_unix_ms: self
                .now_unix_ms()
                .saturating_add(u64::from(a.expires_in).saturating_mul(1000)),
            console_id: a.console_id,
            console_role,
        };
        let claim = ConsoleClaim {
            kind: ConsoleClaimKind::ConsolePairing,
            claim_id: r.claim_id,
            binding_id: r.binding_id,
            request_id: r.request_id,
            state: ClaimState::Authorized,
            rev: 2,
            sealed: Some(sealed),
            issued: Some(issued),
            cause: None,
        };
        let bytes = binding::encode_console_claim(&claim).map_err(|e| {
            tracing::warn!(error = %e, "console bindings: the authorized claim does not encode");
            internal()
        })?;
        let received = Instant::now();
        // the 202 is rendered before batch 2, so its idempotency record is in the batch that makes it true
        let accepted = serde_json::to_vec(&RegisterConsoleAccepted {
            binding_id: r.binding_id,
            claim_id: r.claim_id,
            binding_generation: r.g.to_string(),
            state: binding::BindingState::Pending.name().to_owned(),
            user_code: a.user_code,
            verification_uri: a.verification_uri,
            verification_uri_complete: a.verification_uri_complete,
            expires_in: a.expires_in,
            console_id: a.console_id,
            console_identity: a.console_identity,
            console_role: a.console_role,
            fingerprint,
            request_nonce_sha256: request_nonce_sha256(&req.request_nonce),
        })
        .map_err(|_| internal())?;
        self.persist_authorized(r, bytes, &accepted)
            .map_err(Refusal::problem)?;
        self.start_poller(
            PollTarget {
                binding_id: r.binding_id,
                claim_id: r.claim_id,
                request_id: r.request_id,
                kind: ConsoleClaimKind::ConsolePairing,
                g: r.g,
                rev: 2,
                node_id: r.node_id,
                console_url: r.console_url.clone(),
                pin: r.pin.clone(),
                ceiling: r.ceiling.clone(),
                issued,
                interval: a.interval,
                deadline: received.checked_add(ttl).unwrap_or(received),
            },
            secrets,
        );
        Ok(accepted)
    }

    /// Appends batch 2: the `0x8023` claim at rev 2, state `authorized`, and the `0x0042` record of the `202` it
    /// makes true (`accepted`), one `fdatasync`.
    ///
    /// # Errors
    /// `MGT_LOCAL_PERSIST_FAILED` (nothing written: the journal, or the idempotency capacity, is full),
    /// `ERR_IDEMPOTENCY_KEY_REUSED` (another request recorded the key meanwhile), `ERR_IDEMPOTENCY_STORE_UNAVAILABLE`,
    /// `ERR_INTERNAL`, or the store's code (`ERR_OUTCOME_UNKNOWN` when it may be durable).
    fn persist_authorized(
        &self,
        r: &Reserved,
        claim_bytes: Vec<u8>,
        accepted: &[u8],
    ) -> Result<(), ErrorCode> {
        use super::idempotency as idem;
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| mgt::MGT_LOCAL_PERSIST_FAILED)?;
        let now = self.now_unix_ms();
        // the boot clock at the terminal outcome: the record's stamp, and the clock the last check runs at
        let at = self.retention.at(journal.node_id());
        let link = format!(
            "{}/{}",
            nv_stx_mgmt_api::console::CONSOLE_BINDINGS_PATH,
            r.binding_id.to_text()
        );
        let outcome = idem::Outcome {
            status: 202,
            body: accepted,
            link: &link,
            etag: None,
            resource_id: Some(*r.binding_id.as_bytes()),
        };
        let record = idem::record(&r.binding, &outcome, r.audit_ref, now, at.boot)?;
        // Per SEAM-20 §3.16, under the append's lock, the key is still unrecorded and the capacity holds
        idem::admit(
            &self.idem_decoded,
            journal.frames(),
            &r.binding,
            &at,
            record.2.len(),
        )
        .map_err(|e| e.code())?;
        // SEAM-19 INV-DEP-09: the sealed claim is acknowledged only after its fdatasync; SEAM-17 INV-MGT-07: its 202's
        // idempotency record is in the same batch
        journal
            .append_batch(&[(CLAIM_RECORD_TYPE, PAYLOAD_VERSION, claim_bytes), record])
            .map(|_| ())
            .map_err(|e| {
                tracing::warn!(binding_generation = r.g, error = %e, "console bindings: the authorized claim was not journalled");
                e.code(PersistPhase::Append)
            })
    }

    /// Appends the register batch: `0x8021` + `0x8023` + the J1 audit record, one `fdatasync`; returns the audit
    /// record's event ID (the `202`'s idempotency record names it).
    ///
    /// # Errors
    /// `MGT_LOCAL_PERSIST_FAILED` (nothing written; also when the idempotency capacity has no room for the `202`'s
    /// record, so a register never starts that batch 2 could not record), `TEL_AUDIT_RESERVE_FULL`,
    /// `ERR_OUTCOME_UNKNOWN` (the batch may be durable: the floor is raised to `g` so no later register reuses it),
    /// `ERR_INTERNAL` (no audit record; nothing written).
    fn persist(
        &self,
        inner: &mut Inner,
        g: u64,
        binding_bytes: Vec<u8>,
        claim_bytes: Vec<u8>,
        requested: &Requested,
    ) -> Result<nv_stx_types::id::AuditEventId, ErrorCode> {
        use super::idempotency::{self as idem, MAX_RECORD_BYTES};
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| mgt::MGT_LOCAL_PERSIST_FAILED)?;
        // OQ-8: one owner per card (SEAM-23 §3.5.2); a register while a binding is active or transferring writes
        // nothing, checked under the journal lock the batch is appended under
        let folded = fold(journal.frames()).map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
        if folded.owned() {
            tracing::warn!(
                binding_generation = g,
                "console bindings: a binding is active or transferring; the register is refused"
            );
            return Err(con::CON_OWNER_CONFLICT);
        }
        // Per SEAM-20 §3.16, a node journal full of unexpired keys refuses new mutations before anything is written
        if !idem::room(
            &self.idem_decoded,
            journal.frames(),
            &self.retention.at(journal.node_id()),
            MAX_RECORD_BYTES,
        ) {
            tracing::warn!(
                binding_generation = g,
                "console bindings: the idempotency capacity is full; the register is refused"
            );
            return Err(mgt::MGT_LOCAL_PERSIST_FAILED);
        }
        let node = journal.node_id().ok_or(err::ERR_INTERNAL)?;
        let at = super::claim_audit::unix_ns(self.now_unix_ms()).ok_or(err::ERR_INTERNAL)?;
        let audit = console_audit::record(node, at, requested).map_err(|e| {
            tracing::warn!(error = %e, "console bindings: no audit record");
            err::ERR_INTERNAL
        })?;
        let audit_ref = idem::audit_ref(&audit).ok_or(err::ERR_INTERNAL)?;
        // SEAM-19 INV-DEP-09: one change is one batch, acknowledged only after its fdatasync
        let batch = [
            (BINDING_RECORD_TYPE, PAYLOAD_VERSION, binding_bytes),
            (CLAIM_RECORD_TYPE, PAYLOAD_VERSION, claim_bytes),
            audit,
        ];
        journal.append_batch(&batch).map(|_| audit_ref).map_err(|e| {
            tracing::warn!(binding_generation = g, error = %e, "console bindings: the register batch was not journalled");
            if matches!(e, PersistError::Io(_)) {
                // the batch may be durable: never hand this g out again
                inner.floor = inner.floor.max(g);
            }
            e.code(PersistPhase::Append)
        })
    }

    /// Starts the card's one redeem poller for `t` (holding `secrets`), replacing any older one, unless a register
    /// has raised the floor past `t.g` meanwhile.
    fn start_poller(self: &Arc<Self>, t: PollTarget, secrets: ClaimSecrets) {
        let mut inner = self.lock();
        // a re-authorization reserves nothing (SEAM-23 §3.6.3): its binding is not gated by the floor
        if t.kind != ConsoleClaimKind::Reauthorization && inner.floor != t.g {
            tracing::info!(
                binding_generation = t.g,
                "console redeem: superseded before polling started"
            );
            return;
        }
        if let Some((_, h)) = inner.poller.take() {
            h.abort();
        }
        let g = t.g;
        let task = self
            .handle
            .spawn(console_poll::run(Arc::clone(self), t, secrets));
        inner.poller = Some((g, task.abort_handle()));
    }

    /// Whether `t` is still the binding at the floor, still pending, with its claim still authorized at `t.rev` and
    /// not consumed (checked before every poll).
    pub(crate) fn still_current(&self, t: &PollTarget) -> bool {
        if t.kind == ConsoleClaimKind::Reauthorization {
            let Ok(journal) = self.journal.lock() else {
                return false;
            };
            return fold(journal.frames()).is_ok_and(|f| reauth::still_reauthorizable(&f, t));
        }
        let inner = self.lock();
        if inner.floor != t.g {
            return false;
        }
        let Ok(journal) = self.journal.lock() else {
            return false;
        };
        fold(journal.frames())
            .is_ok_and(|f| still_pending(&f, t.binding_id, t.g, t.claim_id, t.rev))
    }

    /// The activation batch of a checked `200` (slice 3b §5): `0x8021` `active` for the same binding, `0x8020` and
    /// J1 `con.binding.activated`, one `fdatasync`. Nothing is journalled when the binding is no longer the pending one
    /// at the floor, the claim no longer the authorized one, an `0x8020` names it already, another binding is active
    /// or transferring, or the floors cannot be read; an outcome-unknown append is never retried (a restart re-folds).
    pub(crate) fn activate(&self, t: &PollTarget, request_key: [u8; 32], r: Redeemed) {
        if t.kind == ConsoleClaimKind::Reauthorization {
            return self.activate_reauth(t, request_key, r);
        }
        // the floors handle locks itself and then the journal: read it before taking either lock
        let Some(key_epoch) = self.epochs.key_epoch() else {
            tracing::error!(
                binding_generation = t.g,
                "console redeem: the identity floors cannot be read; nothing is journalled"
            );
            return;
        };
        let inner = self.lock();
        let Ok(mut journal) = self.journal.lock() else {
            tracing::error!("console redeem: the journal lock is poisoned; nothing is journalled");
            return;
        };
        let Ok(folded) = fold(journal.frames()) else {
            return;
        };
        // SEAM-23 INV-CON-07: the same pending 0x8021 moves to active, once, and only at the floor
        let current =
            inner.floor == t.g && still_pending(&folded, t.binding_id, t.g, t.claim_id, t.rev);
        let pending = folded.binding(t.binding_id).filter(|_| current);
        let Some(pending) = pending else {
            tracing::warn!(
                binding_generation = t.g,
                "console redeem: the binding is no longer the pending one at the floor; nothing is journalled"
            );
            return;
        };
        // SEAM-23 INV-CON-08: one active binding per card
        if folded.owned() {
            tracing::warn!(
                binding_generation = t.g,
                code = con::CON_OWNER_CONFLICT.name().unwrap_or("?"),
                "console redeem: another binding is active or transferring; nothing is journalled"
            );
            return;
        }
        let Some(node) = journal.node_id() else {
            return;
        };
        let seq = next_seq(journal.frames());
        let groups: Vec<u8> = r.delegated.iter().map(|g| g.code()).collect();
        let console_id = r.console_id;
        let credential_generation = r.credential_generation;
        let audit = Activated {
            binding_id: *t.binding_id.as_bytes(),
            claim_id: *t.claim_id.as_bytes(),
            binding_generation: t.g,
            console_id: *console_id.as_bytes(),
            credential_generation: r.credential_generation,
            delegation_revision: r.delegation_revision,
            groups,
            console_role: u32::try_from(r.console_role.code()).unwrap_or(u32::MAX),
            role_changed: r.console_role != t.issued.console_role,
            credential_not_after: r.not_after,
            leaf_sha256: r.leaf_sha256,
            key_epoch,
            alg_credential: CREDENTIAL_SIG_ALG.to_owned(),
            alg_desired_state: r.alg_desired_state,
        };
        let active = ConsoleBinding {
            state: BindingState::Active,
            reservation: None,
            established: Some(Established {
                console_id,
                credential_generation: r.credential_generation,
                key_epoch,
                // key 9 is [leaf, CA] DER; the console re-issues the CA per serve: identify it by SPKI, never DER/issuer/serial
                credential_chain: r.chain,
                credential_not_after: r.not_after,
                delegated_actions: r.delegated,
                delegation_revision: r.delegation_revision,
                console_role: r.console_role,
                desired_state_key: r.desired_state_key,
                established_at: seq,
            }),
            ..pending.clone()
        };
        let consumed = ConsumedClaim {
            claim_id: t.claim_id,
            kind: t.kind,
            request_key,
            console_id,
            consumed_at: seq.saturating_add(1),
            prune_not_before: (t.issued.expires_at_unix_ms / 1000).saturating_add(86_400),
        };
        let at = super::claim_audit::unix_ns(self.now_unix_ms());
        let records = binding::encode_binding(&active)
            .map_err(|e| e.to_string())
            .and_then(|b| {
                Ok((
                    b,
                    binding::encode_consumed_claim(&consumed).map_err(|e| e.to_string())?,
                ))
            })
            .and_then(|(b, c)| {
                let at = at.ok_or_else(|| "no audit time".to_owned())?;
                let a = console_audit::activated_record(node, at, &audit)
                    .map_err(|e| format!("{e:?}"))?;
                Ok((b, c, a))
            });
        let (binding_bytes, consumed_bytes, audit) = match records {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "console redeem: the activation batch does not encode");
                return;
            }
        };
        // SEAM-19 INV-DEP-09: the activation is one batch, durable before anything reports it
        let batch = [
            (BINDING_RECORD_TYPE, PAYLOAD_VERSION, binding_bytes),
            (CONSUMED_RECORD_TYPE, PAYLOAD_VERSION, consumed_bytes),
            audit,
        ];
        match journal.append_batch(&batch) {
            Ok(last) if last == seq.saturating_add(2) => {
                tracing::info!(
                    binding_generation = t.g,
                    credential_generation,
                    "console redeem: the binding is active"
                );
                // S1.9 C1b-2: the channel dials only after the activation is durable
                match NodeId::from_bytes(node) {
                    Ok(node) => self.start_channel(&active, node, last, Some(key_epoch)),
                    Err(_) => tracing::error!("nvcc/1 channel: the journal's node is not an ID"),
                }
            }
            Ok(last) => tracing::error!(
                binding_generation = t.g,
                expected = seq.saturating_add(2),
                last,
                "console redeem: the activation batch landed at other seqs than keys 18 and 5 name"
            ),
            Err(e) => tracing::warn!(
                binding_generation = t.g,
                error = %e,
                "console redeem: the activation batch was not journalled; polling stops (a restart re-folds)"
            ),
        }
    }

    /// The failure batch (slice 3b §4): `0x8021` `removed` for the same binding (its g stays in the floor), `0x8023`
    /// at rev + 1 in state `failed` with `cause` and nothing sealed, and J1 `con.binding.removed`, one `fdatasync`.
    /// Nothing is journalled when the binding is no longer the pending one at the floor.
    pub(crate) fn fail(&self, t: &PollTarget, cause: ClaimCause) {
        if t.kind == ConsoleClaimKind::Reauthorization {
            return self.fail_reauth(t, cause);
        }
        let inner = self.lock();
        let Ok(mut journal) = self.journal.lock() else {
            tracing::error!("console redeem: the journal lock is poisoned; nothing is journalled");
            return;
        };
        let Ok(folded) = fold(journal.frames()) else {
            return;
        };
        let current =
            inner.floor == t.g && still_pending(&folded, t.binding_id, t.g, t.claim_id, t.rev);
        let pending = folded.binding(t.binding_id).filter(|_| current);
        let (Some(pending), Some(node)) = (pending, journal.node_id()) else {
            tracing::warn!(
                binding_generation = t.g,
                "console redeem: the binding is no longer the pending one at the floor; nothing is journalled"
            );
            return;
        };
        let removed = ConsoleBinding {
            state: BindingState::Removed,
            reservation: None,
            established: None,
            ..pending.clone()
        };
        // SEAM-23 INV-CON-05: the failed claim drops the sealed secrets (OQ-4)
        let failed = ConsoleClaim {
            kind: t.kind,
            claim_id: t.claim_id,
            binding_id: t.binding_id,
            request_id: t.request_id,
            state: ClaimState::Failed,
            rev: t.rev.saturating_add(1),
            sealed: None,
            issued: None,
            cause: Some(cause),
        };
        let audit = Removed {
            binding_id: *t.binding_id.as_bytes(),
            claim_id: *t.claim_id.as_bytes(),
            binding_generation: t.g,
            cause: u32::try_from(cause.code()).unwrap_or(u32::MAX),
        };
        let at = super::claim_audit::unix_ns(self.now_unix_ms());
        let records = binding::encode_binding(&removed)
            .map_err(|e| e.to_string())
            .and_then(|b| {
                Ok((
                    b,
                    binding::encode_console_claim(&failed).map_err(|e| e.to_string())?,
                ))
            })
            .and_then(|(b, c)| {
                let at = at.ok_or_else(|| "no audit time".to_owned())?;
                let a = console_audit::removed_record(node, at, &audit)
                    .map_err(|e| format!("{e:?}"))?;
                Ok((b, c, a))
            });
        let (binding_bytes, claim_bytes, audit) = match records {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "console redeem: the failure batch does not encode");
                return;
            }
        };
        let batch = [
            (BINDING_RECORD_TYPE, PAYLOAD_VERSION, binding_bytes),
            (CLAIM_RECORD_TYPE, PAYLOAD_VERSION, claim_bytes),
            audit,
        ];
        match journal.append_batch(&batch) {
            Ok(_) => tracing::info!(
                binding_generation = t.g,
                cause = cause.name(),
                "console redeem: the claim failed; the binding is removed"
            ),
            Err(e) => tracing::warn!(
                binding_generation = t.g,
                error = %e,
                "console redeem: the failure batch was not journalled (a restart re-folds)"
            ),
        }
    }

    /// At start (slice 3b §6): polls again for the one eligible claim (kind 1, latest frame `authorized`, no `0x8020`
    /// names it, its binding's latest frame `pending` at the floor). Past its give-up point it fails `expired`; a seal
    /// that does not open fails `unsealable` and its secrets are never sent (R-S1); a key store or floors that cannot
    /// be read send and journal nothing (the next start retries). Stale claims stay inert (OQ-11).
    pub(crate) fn resume(self: &Arc<Self>) {
        // S1.9 C1b-2: an already active binding's channel dials at start
        self.connect_active();
        // the floors handle locks itself and then the journal: read it before taking either lock
        let key_epoch = self.epochs.key_epoch();
        let found = {
            let inner = self.lock();
            let Ok(journal) = self.journal.lock() else {
                return;
            };
            let Ok(f) = fold(journal.frames()) else {
                return;
            };
            let node_id = journal.node_id().and_then(|n| NodeId::from_bytes(n).ok());
            let eligible = f
                .claims
                .iter()
                .filter(|c| {
                    c.kind == ConsoleClaimKind::ConsolePairing
                        && c.state == ClaimState::Authorized
                        && !f.is_consumed(c.claim_id)
                })
                .find_map(|c| {
                    let b = f.binding(c.binding_id)?;
                    (b.state == BindingState::Pending && b.binding_generation == inner.floor)
                        .then(|| (c.clone(), b.clone()))
                });
            eligible.map(|(c, b)| (c, b, node_id))
        };
        let Some((claim, b, node_id)) = found else {
            // S5.5 slice 2: a re-authorization's claim resumes when no pairing does (the card has one poller)
            if self.resume_reauth(key_epoch) {
                return;
            }
            tracing::info!("console redeem: no claim to resume");
            return;
        };
        let (Some(node_id), Some(issued), Some(sealed), Some(pin)) =
            (node_id, claim.issued, claim.sealed.as_ref(), tls_pin(&b))
        else {
            tracing::warn!(
                binding_generation = b.binding_generation,
                "console redeem: the claim cannot be resumed (no node ID, keys 6-10 or pinned trust)"
            );
            return;
        };
        let deadline = console_poll::deadline_at(
            issued.expires_at_unix_ms,
            self.now_unix_ms(),
            self.timing.grace,
        );
        let t = PollTarget {
            binding_id: b.binding_id,
            claim_id: claim.claim_id,
            request_id: claim.request_id,
            kind: claim.kind,
            g: b.binding_generation,
            rev: claim.rev,
            node_id,
            console_url: b.console_url.clone(),
            pin,
            ceiling: b.card_ceiling.clone(),
            issued,
            interval: MIN_INTERVAL,
            deadline: deadline.unwrap_or_else(Instant::now),
        };
        if deadline.is_none() {
            tracing::warn!(
                binding_generation = t.g,
                "console redeem: the authorization is past its give-up point at start; the claim fails"
            );
            self.fail(&t, ClaimCause::Expired);
            return;
        }
        let Some(key_epoch) = key_epoch else {
            tracing::error!(
                binding_generation = t.g,
                "console redeem: the identity floors cannot be read; not resumed (the next start retries)"
            );
            return;
        };
        let ctx = SealContext {
            kind: t.kind,
            node_id: *node_id.as_bytes(),
            claim_id: t.claim_id,
            binding_id: t.binding_id,
            request_id: t.request_id,
        };
        match console_seal::open(self.keys.as_ref(), &ctx, key_epoch, sealed) {
            Ok(secrets) => {
                tracing::info!(binding_generation = t.g, "console redeem: resumed");
                self.start_poller(t, secrets);
            }
            // SEAM-23 INV-CON-05: a seal that does not open is never sent under the same dz (R-S1)
            Err(SealError::NotOpenable) => {
                tracing::error!(
                    binding_generation = t.g,
                    "console redeem: the claim's seal does not open; the claim fails and nothing is sent"
                );
                self.fail(&t, ClaimCause::Unsealable);
            }
            Err(SealError::Unavailable) => tracing::error!(
                binding_generation = t.g,
                "console redeem: the key store cannot open the seal; not resumed (the next start retries)"
            ),
        }
    }

    /// Ends the channel task of `id`, if it runs (the unregister's "channel closed", SEAM-23 §3.7.3).
    fn end_channel_of(&self, id: ConsoleBindingId) {
        let mut slot = self.channel_slot();
        if slot.as_ref().is_some_and(|c| c.binding_id == id)
            && let Some(c) = slot.take()
        {
            c.task.abort();
        }
    }

    /// Marks the channel of `id`, if it runs, released with `reason`, without waiting: its session refuses every later
    /// request `CON_BINDING_STALE` and sends the notice. Called under the journal lock; takes only the slot lock.
    fn mark_released(&self, id: ConsoleBindingId, reason: ReleaseReason) {
        if let Some(c) = self.channel_slot().as_ref().filter(|c| c.binding_id == id) {
            c.state.release(reason);
        }
    }

    /// Ends the channel task of `id` after a durable release (SEAM-23 §3.7.3, §3.13): a connected session first sends
    /// `con.binding.released` (`reason`) and `GOAWAY`, waited for at most [`RELEASE_WAIT`]; the task is aborted
    /// either way and never dials again. Blocking (called off the async workers, like every journal handler).
    fn release_channel_of(&self, id: ConsoleBindingId, reason: ReleaseReason) {
        let channel = {
            let mut slot = self.channel_slot();
            if slot.as_ref().is_some_and(|c| c.binding_id == id) {
                slot.take()
            } else {
                None
            }
        };
        let Some(c) = channel else {
            return;
        };
        let connected = c.state.is_connected();
        c.state.release(reason);
        if connected {
            let deadline = Instant::now() + RELEASE_WAIT;
            while !c.task.is_finished() && Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            if !c.task.is_finished() {
                tracing::warn!(
                    "nvcc/1 con.binding.released: the session did not close in time; the channel task is ended"
                );
            }
        }
        c.task.abort();
    }

    /// `DELETE /v1/system/console-bindings/{binding_id}` (WP-D1-01 S2.1; SEAM-17 §3.17.2 Unregister, SEAM-23 §3.7.3),
    /// for node-root `peer` on `agent.mgmt.local`, answering request `rq`. Under the journal lock the binding's latest
    /// frame decides:
    /// - `active` or `revoked`: one batch [`0x8021` `removed` (every other key kept, so key 6 stays in the floor and
    ///   keys 7 and 21 stay readable), J1 `con.binding.removed` (action 14, actor node-root, the request ID, the
    ///   details' unregister form: initiator local, `from_state` 1 or 3, the credential generation, no claim)], one
    ///   `fdatasync`, in the teardown batch class (SEAM-13 §3.3 item 8: both audit floors pass); then, if its session
    ///   is up, `con.binding.released` (reason `removed`) and `GOAWAY`, and its channel task ends for good. A register
    ///   is no longer refused `CON_OWNER_CONFLICT`, which only an `active` or `transferring` binding causes (OQ-8).
    ///   Nothing reads a removed binding's credential or pin again: the channel and renewal start only for an `active`
    ///   one, and a consumed claim's seal is never opened (resume takes authorized, unconsumed claims only).
    /// - `removed`: [`Unregistered::Already`] and no state batch; one J1 audit-only `con.binding.removed` with
    ///   `unchanged` (`from_state` 4), whose failure is logged and never changes the answer (SEAM-13's no-op rule).
    /// - `pending` or `transferring`: `ERR_OPERATION_NOT_CANCELLABLE` (409), nothing journalled. A pending binding
    ///   blocks no register (a newer register supersedes it), and its cancel needs a claim cause no code names yet;
    ///   the `transferring` exits wait for SEAM-13 0.31 (SEAM-23 0.5).
    ///
    /// # Errors
    /// The concealed `404` for a malformed or unknown ID (the item GET's rule); `ERR_DEPENDENCY_UNAVAILABLE` when the
    /// journal cannot be read or folded; `ERR_INTERNAL` when no record can be built (nothing written);
    /// `MGT_LOCAL_PERSIST_FAILED` or `TEL_AUDIT_RESERVE_FULL` (nothing written); `ERR_OUTCOME_UNKNOWN` with the request
    /// to reconcile by (the batch may be durable: its audit record carries `rq`).
    pub(crate) fn unregister(
        &self,
        binding_id: &str,
        peer: crate::devmode::Peer,
        rq: &RequestId,
    ) -> Result<Unregistered, Refusal> {
        let concealed = || Refusal::problem(err::ERR_CONCEALED_NOT_FOUND);
        let unavailable = || Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE);
        let internal = || Refusal::problem(err::ERR_INTERNAL);
        // SEAM-20 INV-ERR-06: a malformed ID looks exactly like an unknown one
        let id = ConsoleBindingId::parse_text(binding_id).map_err(|_| concealed())?;
        let mut journal = self.journal.lock().map_err(|_| unavailable())?;
        let folded = fold(journal.frames()).map_err(|_| unavailable())?;
        let b = folded.binding(id).ok_or_else(concealed)?;
        let from_state = match b.state {
            BindingState::Active => 1,
            BindingState::Revoked => 3,
            BindingState::Removed => 4,
            BindingState::Pending | BindingState::Transferring => {
                tracing::warn!(
                    binding_generation = b.binding_generation,
                    state = b.state.name(),
                    "console unregister: only an active or revoked binding is removed here; nothing is journalled"
                );
                return Err(Refusal::problem(err::ERR_OPERATION_NOT_CANCELLABLE));
            }
        };
        let node = journal.node_id().ok_or_else(internal)?;
        let at = super::claim_audit::unix_ns(self.now_unix_ms()).ok_or_else(internal)?;
        let g = b.binding_generation;
        let audit = console_audit::Unregister {
            binding_id: *id.as_bytes(),
            binding_generation: g,
            from_state,
            credential_generation: b
                .established
                .as_ref()
                .map_or(0, |e| e.credential_generation),
        };
        if b.state == BindingState::Removed {
            // the no-op (SEAM-13 §3.3 item 8) writes no state batch, only one J1 audit-only `con.binding.removed` with
            // `unchanged` (refused at the recovery floor, like every audit-only event); a failed audit write never
            // changes the answer
            let written =
                console_audit::unregistered_decoded(node, at, &audit, peer, *rq.as_bytes())
                    .map_err(|e| format!("{e:?}"))
                    .and_then(|ev| journal.append_audit_event(&ev).map_err(|e| e.to_string()));
            drop(journal);
            if let Err(e) = written {
                tracing::warn!(
                    binding_generation = g,
                    route = "system.console_bindings.delete",
                    error = %e,
                    "console unregister: the binding is already removed; its unchanged record was not written"
                );
            }
            return Ok(Unregistered::Already);
        }
        let removed = ConsoleBinding {
            state: BindingState::Removed,
            reservation: None,
            ..b.clone()
        };
        let binding_bytes = binding::encode_binding(&removed).map_err(|e| {
            tracing::error!(error = %e, "console unregister: the removed binding does not encode");
            internal()
        })?;
        let audit = console_audit::unregistered_record(node, at, &audit, peer, *rq.as_bytes())
            .map_err(|e| {
                tracing::error!(error = ?e, "console unregister: no audit record; nothing is journalled");
                internal()
            })?;
        // SEAM-17 INV-MGT-07: the removal and its audit record are one batch, acknowledged only after its fdatasync
        // (and SEAM-19's INV-DEP-09); SEAM-13 §3.3 item 8 maps the local unregister to a teardown (the Recovery batch
        // class: both audit floors pass), so a card whose journal is at the mutation floor can still leave its console
        let appended = journal
            .append_teardown(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, binding_bytes), audit]);
        if appended.is_ok() {
            // SEAM-23 INV-CON-16: the channel learns of the removal before the journal lock drops, so no request is
            // authorized under the binding after its removal is durable (the notice and close follow, below)
            self.mark_released(id, ReleaseReason::Removed);
        }
        drop(journal);
        match appended {
            Ok(_) => {
                // then con.binding.released (removed) if connected, and the channel is closed (SEAM-23 §3.7.3)
                self.release_channel_of(id, ReleaseReason::Removed);
                tracing::info!(
                    binding_generation = g,
                    "console unregister: the binding is removed and its channel ended"
                );
                Ok(Unregistered::Removed)
            }
            Err(e) => {
                tracing::warn!(binding_generation = g, error = %e, "console unregister: the batch was not journalled");
                if matches!(e, PersistError::Io(_)) {
                    // the batch may be durable: stop dialling with the binding; a restart re-folds and redials if not
                    self.end_channel_of(id);
                    return Err(Refusal::outcome_unknown(super::local::request_reconcile(
                        rq,
                    )));
                }
                Err(Refusal::problem(e.code(PersistPhase::Append)))
            }
        }
    }

    /// `POST /v1/system/console-bindings/{binding_id}/credentials/revoke` (S5.16 task 5; SEAM-17 §3.17.2 "Revoke
    /// credential", SEAM-23 §3.6.2), for node-root `peer` on `agent.mgmt.local`, answering request `rq` with the
    /// binding's view (`200`). Nothing here waits on the network, so it works with the console offline. Under the
    /// journal lock the binding's latest frame decides:
    /// - `active`: one batch [`0x8021` `revoked` with key 21 = its current `credential_generation` (every other key
    ///   kept), J1 `con.binding.revoked` (action 13, actor node-root, the request ID)], one `fdatasync`, in the teardown
    ///   batch class (SEAM-13 §3.3 item 8: the revocation route maps to `Teardown`); then, if its session is up,
    ///   `con.binding.released` (reason `revoked`) and `GOAWAY`, and its channel task ends. A re-authorization
    ///   (`console renew`) is the way back; it keeps key 21, so the revoked generation stays refused.
    /// - `revoked` with key 21 below its `credential_generation`: the defence edge Revoked → Revoked (SEAM-23 §3.7.1),
    ///   the same batch with key 21 raised to exactly that generation and nothing else changed.
    /// - `revoked` with key 21 at (or above) its `credential_generation`: a no-op (SEAM-13 §3.3 item 8 (0.32): the
    ///   `0x8021` it would write equals the held record), so no batch and the current view. No audit-only record either:
    ///   `con.binding.revoked` defines no details to mark it `unchanged` (residual in the PR body).
    /// - `pending`, `transferring` or `removed`: `ERR_OPERATION_NOT_CANCELLABLE` (409), nothing journalled. A pending
    ///   binding holds no credential; the `transferring` exit must cancel the pending transfer claim in the same batch
    ///   (SEAM-23 §3.5.2), and the card has no transfer writer or claim to cancel yet.
    ///
    /// # Errors
    /// The concealed `404` for a malformed or unknown ID; `ERR_DEPENDENCY_UNAVAILABLE` when the journal cannot be read or
    /// folded; `ERR_INTERNAL` when no record can be built (nothing written); `MGT_LOCAL_PERSIST_FAILED` or
    /// `TEL_AUDIT_RESERVE_FULL` (nothing written); `ERR_OUTCOME_UNKNOWN` with the request to reconcile by.
    pub(crate) fn revoke(
        &self,
        binding_id: &str,
        peer: crate::devmode::Peer,
        rq: &RequestId,
    ) -> Result<Vec<u8>, Refusal> {
        let concealed = || Refusal::problem(err::ERR_CONCEALED_NOT_FOUND);
        let unavailable = || Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE);
        let internal = || Refusal::problem(err::ERR_INTERNAL);
        // SEAM-20 INV-ERR-06: a malformed ID looks exactly like an unknown one
        let id = ConsoleBindingId::parse_text(binding_id).map_err(|_| concealed())?;
        let mut journal = self.journal.lock().map_err(|_| unavailable())?;
        let folded = fold(journal.frames()).map_err(|_| unavailable())?;
        let b = folded.binding(id).ok_or_else(concealed)?;
        let credential_generation = match (b.state, b.established.as_ref()) {
            (BindingState::Active | BindingState::Revoked, Some(e)) => e.credential_generation,
            _ => {
                tracing::warn!(
                    binding_generation = b.binding_generation,
                    state = b.state.name(),
                    "console revoke: only an active or revoked binding is revoked here; nothing is journalled"
                );
                return Err(Refusal::problem(err::ERR_OPERATION_NOT_CANCELLABLE));
            }
        };
        // (SEAM-23 §3.7.1) the floor is raised to the binding's own credential generation, never above it, and never
        // lowered
        let floor = b
            .revoked_credential_floor
            .map_or(credential_generation, |f| f.max(credential_generation));
        let revoked = ConsoleBinding {
            state: BindingState::Revoked,
            revoked_credential_floor: Some(floor),
            reservation: None,
            ..b.clone()
        };
        let g = b.binding_generation;
        let was_active = b.state == BindingState::Active;
        if revoked == *b {
            // (SEAM-13 §3.3 item 8, 0.32) the record it would write is the held one, so no state batch
            drop(journal);
            tracing::info!(
                binding_generation = g,
                credential_generation,
                "console revoke: the binding is already revoked at its credential generation; nothing is journalled"
            );
            return self.view_bytes(binding_id);
        }
        let node = journal.node_id().ok_or_else(internal)?;
        let at = super::claim_audit::unix_ns(self.now_unix_ms()).ok_or_else(internal)?;
        let binding_bytes = binding::encode_binding(&revoked).map_err(|e| {
            tracing::error!(error = %e, "console revoke: the revoked binding does not encode");
            internal()
        })?;
        let audit = console_audit::revoked_record(
            node,
            at,
            *id.as_bytes(),
            console_audit::RevokedBy::Local {
                peer,
                request_id: *rq.as_bytes(),
            },
        )
        .map_err(|e| {
            tracing::error!(error = ?e, "console revoke: no audit record; nothing is journalled");
            internal()
        })?;
        // SEAM-17 INV-MGT-07: the revocation and its audit record are one batch, acknowledged only after its fdatasync;
        // and SEAM-13 §3.3 item 8 maps the revocation route to a teardown (both audit floors pass), so a card at the
        // mutation floor can still fence its console
        let appended = journal
            .append_teardown(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, binding_bytes), audit]);
        if appended.is_ok() && was_active {
            // SEAM-23 INV-CON-16: the channel learns of the revocation before the journal lock drops, so no request is
            // authorized under the revoked credential after the revocation is durable
            self.mark_released(id, ReleaseReason::Revoked);
        }
        drop(journal);
        match appended {
            Ok(_) => {
                // then con.binding.released (revoked) if connected, and the channel is closed (SEAM-23 §3.6.2)
                self.release_channel_of(id, ReleaseReason::Revoked);
                tracing::info!(
                    binding_generation = g,
                    credential_generation,
                    from_state = b.state.name(),
                    "console revoke: the credential is revoked and the channel ended"
                );
                self.view_bytes(binding_id)
            }
            Err(e) => {
                tracing::warn!(binding_generation = g, error = %e, "console revoke: the batch was not journalled");
                if matches!(e, PersistError::Io(_)) {
                    // the batch may be durable: stop dialling with the binding; a restart re-folds and redials if not
                    self.end_channel_of(id);
                    return Err(Refusal::outcome_unknown(super::local::request_reconcile(
                        rq,
                    )));
                }
                Err(Refusal::problem(e.code(PersistPhase::Append)))
            }
        }
    }

    /// The view of `binding_id` as the `200` body of a local route.
    fn view_bytes(&self, binding_id: &str) -> Result<Vec<u8>, Refusal> {
        let v = self.view(binding_id)?;
        serde_json::to_vec(&v).map_err(|_| Refusal::problem(err::ERR_INTERNAL))
    }

    /// The flat view of `binding_id` (OQ-7).
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` for a malformed or unknown ID; `ERR_DEPENDENCY_UNAVAILABLE` when the journal cannot be
    /// read or folded.
    fn view(&self, binding_id: &str) -> Result<ConsoleBindingView, Refusal> {
        let concealed = || Refusal::problem(err::ERR_CONCEALED_NOT_FOUND);
        let unavailable = || Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE);
        // SEAM-20 INV-ERR-06: a malformed ID looks exactly like an unknown one
        let id = ConsoleBindingId::parse_text(binding_id).map_err(|_| concealed())?;
        let f = {
            let journal = self.journal.lock().map_err(|_| unavailable())?;
            fold(journal.frames()).map_err(|_| unavailable())?
        };
        let b = f.binding(id).ok_or_else(concealed)?;
        let names = |g: &[ActionGroup]| g.iter().map(|a| a.name().to_owned()).collect::<Vec<_>>();
        let enrollment =
            f.claims
                .iter()
                .rev()
                .find(|c| c.binding_id == id)
                .map(|c| EnrollmentView {
                    claim_id: c.claim_id,
                    state: if f.is_consumed(c.claim_id) {
                        "consumed".to_owned()
                    } else {
                        c.state.name().to_owned()
                    },
                    cause: c.cause.map(|x| x.name().to_owned()),
                });
        let e = b.established.as_ref();
        Ok(ConsoleBindingView {
            binding_id: b.binding_id,
            state: b.state.name().to_owned(),
            binding_generation: b.binding_generation.to_string(),
            console_identity: b.console_identity.clone(),
            console_id: e.map(|e| e.console_id),
            console_role: e.map(|e| e.console_role.name().to_owned()),
            credential_generation: e.map(|e| e.credential_generation.to_string()),
            delegation_revision: e.map(|e| e.delegation_revision.to_string()),
            credential_not_after: e
                .and_then(|e| e.credential_not_after.checked_mul(1000))
                .and_then(Rfc3339Millis::from_unix_millis),
            delegated_actions: e.map(|e| names(&e.delegated_actions)).unwrap_or_default(),
            card_ceiling: names(&b.card_ceiling),
            // R-C8: connected | disconnected for an active binding with key 15 set, disabled otherwise (INV-CON-12)
            channel: self.channel_view(b).to_owned(),
            enrollment,
        })
    }
}

/// `GET /v1/system/console-bindings/{binding_id}`. `session` is verified for this node on `agent.mgmt`; `target` is
/// the request target.
pub(crate) fn view_route(target: &str, session: &VerifiedSession, host: &ClaimHost) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    // SEAM-14 INV-AUZ-13: the binding view is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(session) {
        return refuse(r);
    }
    let Some(c) = host.console.as_ref() else {
        return refuse(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let id = target
        .strip_prefix(CONSOLE_BINDINGS_ITEM_PREFIX)
        .unwrap_or_default();
    match c.view(id) {
        Ok(v) => match serde_json::to_vec(&v) {
            Ok(b) => Answer::Json(200, b),
            Err(_) => refuse(Refusal::problem(err::ERR_INTERNAL)),
        },
        Err(r) => refuse(r),
    }
}

/// The item route's prefix.
pub(crate) const CONSOLE_BINDINGS_ITEM_PREFIX: &str = "/v1/system/console-bindings/";
/// The local revoke route's suffix after the binding ID (S5.16 task 5).
pub(crate) const REVOKE_SUFFIX: &str = "/credentials/revoke";

/// `POST /v1/system/console-bindings`. `session` is verified for this node on `agent.mgmt`.
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    // SEAM-14 INV-AUZ-13: the claim's restricted session is host maintenance only; registration needs node.admin
    if let Err(r) = host.require_node_admin(session) {
        return refuse(r);
    }
    let Some(c) = host.console.as_ref() else {
        // SEAM-17 INV-MGT-34: no console store on this host is an error, never a silent success
        return refuse(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    // the key is checked before a byte of the body is read (SEAM-20 §3.17)
    let key = match idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return refuse(r),
    };
    let body = match read_body(s, &head, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(r) => return refuse(r),
    };
    ConsoleHost::register(c, session.principal_id, &key, &body).await
}

pub(crate) mod delegation;
pub(crate) mod desired;
pub(crate) mod dev;
pub(crate) mod dispatch;
pub(crate) mod faults;
pub(crate) mod reauth;
pub(crate) mod renew;

#[cfg(test)]
mod tests;
