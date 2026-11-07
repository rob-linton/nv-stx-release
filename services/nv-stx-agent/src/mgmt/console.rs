//! `POST /v1/system/console-bindings` (SEAM-17 §3.17.2, SEAM-23 §3.4.1; MASTER_PLAN §9.4.19 task 1, slices 1 and 2a):
//! the card reserves a pending console binding and its `console_pairing` claim, sends the console the SEAM-23 §3.4.2
//! device-authorization create, seals the console's secrets into the claim, and answers `202` with what the operator
//! needs to approve it (the user code, the verification URI, the console's identity and the card's fingerprint).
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
//! the first and then replays it. The `202` never carries the device code.
//!
//! Interim (nv-stx3's rulings R2 and R4 of 7 November 2026; seam rows in the docs PR):
//! - `Idempotency-Key` is required and checked before the body is read. Replays are matched in process memory, keyed by
//!   (principal, key), at most [`MAX_REPLAYS`] (the oldest is forgotten first): the same body gets the first answer
//!   again (a `202` with `Idempotent-Replayed: true`, or the same refusal), a different body
//!   `ERR_IDEMPOTENCY_KEY_REUSED`. A restart forgets them.
//! - Trust is the pinned anchor only (ruling G2): a register without `expected_trust.ca_sha256` is refused before the
//!   batch (nv-stx-mgmt-api).
//! - Served only on `agent.mgmt` to an unrestricted `node.admin` session; the cluster listener refuses every
//!   non-login route before the bearer (session.rs).
//! - The binding floor (SEAM-23 §3.5.1: the maximum key 6 over every `0x8021` record, or 0) is folded from the journal
//!   at open, in memory, and raised after each durable batch. An `0x8021` frame that does not decode fails the open
//!   closed: the route then answers `ERR_DEPENDENCY_UNAVAILABLE` rather than reuse a generation.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::session::VerifiedSession;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::{
    self, BINDING_RECORD_TYPE, CLAIM_RECORD_TYPE, ClaimState, ConsoleClaim, ConsoleClaimKind,
    ConsolePin, PAYLOAD_VERSION, PendingTarget, TrustRef,
};
use nv_stx_errors::{ErrorCode, dm, err, mgt};
use nv_stx_identity::cert::{enroll_request_digest, enrollment_csr};
use nv_stx_identity::floors::FloorStore;
use nv_stx_identity::keystore::Zeroizing;
use nv_stx_identity::node::{MK_KEY_NAME, NodeFingerprint};
use nv_stx_identity::tls::console::ConsolePin as TlsConsolePin;
use nv_stx_kernel::ids::{self, Agent};
use nv_stx_mgmt_api::console::{RegisterConsoleAccepted, RegisterConsoleRequest};
use nv_stx_package::sha256;
use nv_stx_types::id::{
    ConsoleBindingId, EnrollmentClaimId, NodeId, PrincipalId, RequestId, RequestKind,
};
use tokio::io::AsyncRead;

use crate::bootstrap_store::Journal;
use crate::identity_floors::{JournalFloorStore, Keys};
use crate::journal::store::{PersistError, PersistPhase};

use super::console_audit::{self, Requested};
use super::console_contact::{self, CreateRequest};
use super::console_seal::{self, ClaimSecrets, SealContext};
use super::listener::OsEntropy;
use super::local::{ClaimHost, MAX_BODY_BYTES, Refusal};
use super::package::idempotency_key;
use super::session::{Answer, Head, read_body};

/// The most remembered replays (SEAM-20 OD-ERR-06's node-journal capacity, 1,024 records).
pub(crate) const MAX_REPLAYS: usize = 1024;

/// What a remembered register answered.
#[derive(Clone)]
enum Remembered {
    /// The `202` body.
    Accepted(Vec<u8>),
    /// A refusal after batch 1 (the reservation stays counted).
    Refused(Refusal),
}

/// One remembered register: who, under which key, with which body, and what it answered.
struct Replay {
    principal: PrincipalId,
    key: String,
    body_digest: [u8; 32],
    answer: Remembered,
}

struct Inner {
    /// The binding floor: the maximum key 6 durable in the journal (or 0).
    floor: u64,
    replays: VecDeque<Replay>,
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
    /// The wall clock at `origin`, in Unix milliseconds (audit time only; no trusted time, SEAM-06).
    wall_origin_ms: u64,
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
}

/// Why the store did not open: an `0x8021` frame that does not decode, or a journal lock poisoned by a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleOpenError {
    Undecodable,
    Lock,
}

impl ConsoleHost {
    /// Folds the binding floor from `journal`'s `0x8021` frames.
    ///
    /// # Errors
    /// [`ConsoleOpenError`]; nothing is served then.
    pub(crate) fn open(
        journal: Arc<Mutex<dyn Journal>>,
        keys: Keys,
        epochs: Arc<dyn KeyEpochs>,
        wall_origin_ms: u64,
    ) -> Result<Self, ConsoleOpenError> {
        let floor = {
            let j = journal.lock().map_err(|_| ConsoleOpenError::Lock)?;
            let mut floor = 0u64;
            for f in j
                .frames()
                .iter()
                .filter(|f| f.record_type == BINDING_RECORD_TYPE)
            {
                // SEAM-23 INV-CON-07: a floor read past an undecodable record could hand out a used generation
                let b = binding::decode_binding(&f.payload, f.payload_version).map_err(|e| {
                    tracing::error!(f.seq = f.seq, error = %e, "console bindings: an 0x8021 frame does not decode");
                    ConsoleOpenError::Undecodable
                })?;
                floor = floor.max(b.binding_generation);
            }
            floor
        };
        Ok(Self {
            journal,
            keys,
            epochs,
            inner: Mutex::new(Inner {
                floor,
                replays: VecDeque::new(),
            }),
            gate: Arc::new(tokio::sync::Mutex::new(())),
            origin: Instant::now(),
            wall_origin_ms,
        })
    }

    /// The binding floor in memory.
    #[cfg(test)]
    pub(crate) fn floor(&self) -> u64 {
        self.lock().floor
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // a poisoned lock only means a panicking request; the state is never left half-written
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn now_unix_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.wall_origin_ms.saturating_add(elapsed)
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
        let body_digest = sha256(body);
        // one register at a time: a duplicate key waits for the first, then replays its answer
        let gate = Arc::clone(&self.gate).lock_owned().await;
        let reserved = match self.reserve(principal, key, body_digest, valid, ceiling) {
            Ok(r) => r,
            Err(a) => return a,
        };
        // SEAM-17 INV-MGT-10: batch 1 is durable, so the rest runs to its remembered answer even if this request is
        // cancelled (the listener's deadline is shorter than the console exchange's); a retry waits on the gate
        let finish = tokio::spawn(Arc::clone(self).finish(
            gate,
            principal,
            key.to_owned(),
            body_digest,
            reserved,
        ));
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
        let refuse = |r: Refusal| Answer::Refused(r);
        let mut inner = self.lock();
        // SEAM-17 INV-MGT-10: the same key and body replay; a different body is a conflict and nothing runs
        if let Some(r) = inner
            .replays
            .iter()
            .find(|r| r.principal == principal && r.key == key)
        {
            if r.body_digest != body_digest {
                return Err(refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REUSED)));
            }
            return Err(match &r.answer {
                Remembered::Accepted(b) => Answer::Replayed(202, b.clone()),
                Remembered::Refused(r) => refuse(r.clone()),
            });
        }
        let node_id = self
            .journal
            .lock()
            .ok()
            .and_then(|j| j.node_id())
            .and_then(|n| NodeId::from_bytes(n).ok());
        let Some(node_id) = node_id else {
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
            card_ceiling: ceiling,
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
        if let Err(code) = self.persist(&mut inner, g, binding_bytes, claim_bytes, &requested) {
            return Err(refuse(Refusal::problem(code)));
        }
        inner.floor = g;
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
        })
    }

    /// Everything after batch 1, as one task the request cannot cancel: the contact (itself a task, so a panic in it
    /// is a remembered fail-closed refusal), the answer remembered under (principal, key), then the gate released.
    async fn finish(
        self: Arc<Self>,
        gate: tokio::sync::OwnedMutexGuard<()>,
        principal: PrincipalId,
        key: String,
        body_digest: [u8; 32],
        reserved: Reserved,
    ) -> Remembered {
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
        self.remember(principal, &key, body_digest, answer.clone());
        drop(gate);
        answer
    }

    /// Remembers `answer` under (principal, key), forgetting the oldest beyond [`MAX_REPLAYS`].
    fn remember(
        &self,
        principal: PrincipalId,
        key: &str,
        body_digest: [u8; 32],
        answer: Remembered,
    ) {
        let mut inner = self.lock();
        if inner.replays.len() >= MAX_REPLAYS {
            inner.replays.pop_front();
        }
        inner.replays.push_back(Replay {
            principal,
            key: key.to_owned(),
            body_digest,
            answer,
        });
    }

    /// The console contact after batch 1, its checks, the seal and batch 2; the `202` body.
    ///
    /// # Errors
    /// The refusal to answer and remember; nothing more is journalled, except that an outcome-unknown batch 2 may be
    /// durable (`ERR_OUTCOME_UNKNOWN`).
    async fn contact(&self, r: &Reserved) -> Result<Vec<u8>, Refusal> {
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
        let claim = ConsoleClaim {
            kind: ConsoleClaimKind::ConsolePairing,
            claim_id: r.claim_id,
            binding_id: r.binding_id,
            request_id: r.request_id,
            state: ClaimState::Authorized,
            rev: 2,
            sealed: Some(sealed),
        };
        let bytes = binding::encode_console_claim(&claim).map_err(|e| {
            tracing::warn!(error = %e, "console bindings: the authorized claim does not encode");
            internal()
        })?;
        self.persist_authorized(r.g, bytes)
            .map_err(Refusal::problem)?;
        serde_json::to_vec(&RegisterConsoleAccepted {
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
        })
        .map_err(|_| internal())
    }

    /// Appends batch 2: the `0x8023` claim at rev 2, state `authorized`, one `fdatasync`.
    ///
    /// # Errors
    /// `MGT_LOCAL_PERSIST_FAILED` (nothing written) or the store's code (`ERR_OUTCOME_UNKNOWN` when it may be durable).
    fn persist_authorized(&self, g: u64, claim_bytes: Vec<u8>) -> Result<(), ErrorCode> {
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| mgt::MGT_LOCAL_PERSIST_FAILED)?;
        // SEAM-19 INV-DEP-09: the sealed claim is acknowledged only after its fdatasync
        journal
            .append_batch(&[(CLAIM_RECORD_TYPE, PAYLOAD_VERSION, claim_bytes)])
            .map(|_| ())
            .map_err(|e| {
                tracing::warn!(binding_generation = g, error = %e, "console bindings: the authorized claim was not journalled");
                e.code(PersistPhase::Append)
            })
    }

    /// Appends the register batch: `0x8021` + `0x8023` + the J1 audit record, one `fdatasync`.
    ///
    /// # Errors
    /// `MGT_LOCAL_PERSIST_FAILED` (nothing written), `TEL_AUDIT_RESERVE_FULL`, `ERR_OUTCOME_UNKNOWN` (the batch may be
    /// durable: the floor is raised to `g` so no later register reuses it), `ERR_INTERNAL` (no audit record; nothing
    /// written).
    fn persist(
        &self,
        inner: &mut Inner,
        g: u64,
        binding_bytes: Vec<u8>,
        claim_bytes: Vec<u8>,
        requested: &Requested,
    ) -> Result<(), ErrorCode> {
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| mgt::MGT_LOCAL_PERSIST_FAILED)?;
        let node = journal.node_id().ok_or(err::ERR_INTERNAL)?;
        let at = super::claim_audit::unix_ns(self.now_unix_ms()).ok_or(err::ERR_INTERNAL)?;
        let audit = console_audit::record(node, at, requested).map_err(|e| {
            tracing::warn!(error = %e, "console bindings: no audit record");
            err::ERR_INTERNAL
        })?;
        // SEAM-19 INV-DEP-09: one change is one batch, acknowledged only after its fdatasync
        let batch = [
            (BINDING_RECORD_TYPE, PAYLOAD_VERSION, binding_bytes),
            (CLAIM_RECORD_TYPE, PAYLOAD_VERSION, claim_bytes),
            audit,
        ];
        journal.append_batch(&batch).map(|_| ()).map_err(|e| {
            tracing::warn!(binding_generation = g, error = %e, "console bindings: the register batch was not journalled");
            if matches!(e, PersistError::Io(_)) {
                // the batch may be durable: never hand this g out again
                inner.floor = inner.floor.max(g);
            }
            e.code(PersistPhase::Append)
        })
    }
}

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

#[cfg(test)]
mod tests;
