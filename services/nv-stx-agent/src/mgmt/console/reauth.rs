//! The card's re-authorization of an established binding (S5.5 slice 2; SEAM-23 §3.6.3, §3.6.4; SEAM-17 §3.17.1 kind 3
//! and §3.17.2 "Renew credential"): `sudo nv-stxctl console renew <cb_…> [--recovery]`, served as
//! `POST /v1/system/console-bindings/{binding_id}/credentials/renew` (registry row
//! `system.console_bindings.credentials_renew`, `LocalOnly`, MGT audit_code 104) to node-root on `agent.mgmt.local`.
//!
//! It is the recovery path after an MK recovery rotation (SEAM-13 §3.5): the stored credential names the old MK, so the
//! channel stays down (fail closed, no grace, [`super::credential_at_key_epoch`]) until a fresh device-authorization
//! ceremony at the same console, approved by a console administrator who confirms the new `nvfp1:` fingerprint,
//! delivers a credential for the new MK. The same path re-authorizes an expired or locally revoked credential with the
//! same MK (SEAM-23 §3.6.3).
//!
//! The SEAM-23 owner's wire (nv-stx3, 15 November 2026): the create carries no claim-kind field; the console derives a
//! re-authorization from `prior_binding`, an object `{console_id, console_identity, binding_generation}` from the
//! binding's own record, and `recovery: true` is sent only for a recovery (the CSR key differs). The binding keeps its
//! `binding_generation`: nothing is reserved and the floor is not raised (SEAM-13 0.32 §3.16 rule 1); the console
//! answers `credential_generation` + 1 under the same device-management CA.
//!
//! Batches, each acknowledged only after its `fdatasync`:
//! 1. ([`ConsoleHost::reauthorize`]) the `0x8023` claim, kind 3 `reauthorization`, `pending`, naming the binding; no
//!    `0x8021`, and J1 `con.binding.reauth_requested` (0x000B0023, the XO's number of 15 November 2026: node-root,
//!    action 104, the request ID, no details; `con.binding.requested` records a reservation, g = floor + 1, which
//!    this never makes);
//! 2. after the console's `201` passed every check: the claim at rev 2, `authorized`, its secrets sealed under the MK;
//!    then the card's one redeem poller runs ([`super::super::console_poll`]);
//! 3. on a checked `200` ([`ConsoleHost::activate_reauth`]): the binding's `0x8021` at `active` with the new credential
//!    (key 7 + 1, key 9 the new chain, key 13 the floors' key epoch; key 6 and the revoked floor kept), the `0x8020`
//!    consumed claim and J1 `con.binding.activated` (action 104); then the channel dials;
//!    or, on a terminal refusal ([`ConsoleHost::fail_reauth`]): the claim at rev + 1 `failed`, nothing sealed. The
//!    binding is never removed by a failed re-authorization.
//!
//! Refused before batch 1, nothing journalled or sent: a malformed or unknown ID (the concealed `404`); a binding that
//! is not `active` or `revoked` with an established credential, or another binding that is active or transferring
//! (`CON_OWNER_CONFLICT`); `recovery` that disagrees with the key store (true with the credential's own MK, false with
//! a rotated one: `MGT_FIELD_INVALID` on `recovery`); the feed check of SEAM-13 §3.16 rule 2 (this card holds no feed,
//! so it proceeds).

use std::sync::Arc;
use std::time::Instant;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_console_proto::binding::{
    self, BINDING_RECORD_TYPE, BindingState, CLAIM_RECORD_TYPE, CONSUMED_RECORD_TYPE, ClaimCause,
    ClaimState, ConsoleBinding, ConsoleClaim, ConsoleClaimKind, ConsoleRole, ConsumedClaim,
    Established, IssuedFacts, PAYLOAD_VERSION,
};
use nv_stx_errors::{con, err};
use nv_stx_identity::cert::{CREDENTIAL_SIG_ALG, enroll_request_digest, enrollment_csr};
use nv_stx_identity::keystore::Zeroizing;
use nv_stx_identity::node::{MK_KEY_NAME, NodeFingerprint};
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_identity::tls::console::ConsolePin as TlsConsolePin;
use nv_stx_kernel::ids::{self, Agent};
use nv_stx_mgmt_api::console::RegisterConsoleAccepted;
use nv_stx_types::id::{ConsoleBindingId, EnrollmentClaimId, NodeId, RequestId, RequestKind};
use serde::Deserialize;

use super::renew::{FeedState, renewal_feed_check};
use super::{ConsoleHost, Folded, fold, next_seq, tls_pin};
use crate::journal::store::{PersistError, PersistPhase};
use crate::mgmt::console_audit::{self, Activated};
use crate::mgmt::console_contact::{self, CreateRequest, PriorBinding, Redeemed};
use crate::mgmt::console_poll::{self, MIN_INTERVAL, PollTarget};
use crate::mgmt::console_seal::{self, ClaimSecrets, SealContext, SealError};
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::local::Refusal;

/// The path suffix of the renew route under `/v1/system/console-bindings/{binding_id}`.
pub(crate) const RENEW_SUFFIX: &str = "/credentials/renew";
/// The largest renew body (bytes): `{"recovery": true}` and whitespace.
pub(crate) const MAX_RENEW_BODY: usize = 1024;

/// The renew body: `recovery` absent is false.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewBody {
    #[serde(default)]
    recovery: bool,
}

/// What the console contact needs from batch 1.
struct Started {
    node_id: NodeId,
    binding_id: ConsoleBindingId,
    claim_id: EnrollmentClaimId,
    request_id: RequestId,
    /// The binding's own key 6, kept.
    g: u64,
    /// The floor read at batch 1 (sent, never raised).
    floor: u64,
    /// The binding's state at batch 1 (`active` or `revoked`), the `202`'s `state`.
    state: BindingState,
    pin: TlsConsolePin,
    console_url: String,
    prior: PriorBinding,
    recovery: bool,
    /// Key 12.
    ceiling: Vec<nv_stx_console_proto::action_groups::ActionGroup>,
}

/// `ERR_INTERNAL` for a failed internal `step`, logged once (the step names the failing site, never a value).
fn internal(step: &'static str) -> Refusal {
    tracing::warn!(
        step,
        "console renew: an internal step failed; nothing more is journalled"
    );
    Refusal::problem(err::ERR_INTERNAL)
}

/// Whether `b` is a binding a re-authorization may renew: `active` or `revoked`, with an established credential.
fn reauthorizable(b: &ConsoleBinding) -> bool {
    matches!(b.state, BindingState::Active | BindingState::Revoked) && b.established.is_some()
}

/// Whether another binding than `id` is `active` or `transferring` (SEAM-23 §3.5.2: one owner per card).
fn other_owner(f: &Folded, id: ConsoleBindingId) -> bool {
    f.bindings.iter().any(|x| {
        x.binding_id != id && matches!(x.state, BindingState::Active | BindingState::Transferring)
    })
}

/// Whether `t`'s binding is still re-authorizable at `t.g`, for the console its claim names, and `t`'s claim still the
/// authorized one at `t.rev` that no `0x8020` names (checked before every poll and by both terminal batches).
pub(super) fn still_reauthorizable(f: &Folded, t: &PollTarget) -> bool {
    let binding_ok = f.binding(t.binding_id).is_some_and(|b| {
        reauthorizable(b)
            && b.binding_generation == t.g
            && b.established
                .as_ref()
                .is_some_and(|e| e.console_id == t.issued.console_id)
    });
    let claim_ok = f.claim(t.claim_id).is_some_and(|c| {
        c.kind == ConsoleClaimKind::Reauthorization
            && c.binding_id == t.binding_id
            && c.state == ClaimState::Authorized
            && c.rev == t.rev
    });
    binding_ok && claim_ok && !f.is_consumed(t.claim_id)
}

impl ConsoleHost {
    /// `POST /v1/system/console-bindings/{binding_id}/credentials/renew` with `body`, for the node-root `peer`: batch 1,
    /// the console contact and batch 2; the `202` body.
    ///
    /// # Errors
    /// The refusal to answer (module doc); after batch 1 nothing more is journalled, except that an outcome-unknown
    /// batch 2 may be durable (`ERR_OUTCOME_UNKNOWN`).
    pub(crate) async fn reauthorize(
        self: &Arc<Self>,
        binding_id: &str,
        body: &[u8],
        peer: crate::devmode::Peer,
        rq: RequestId,
    ) -> Result<Vec<u8>, Refusal> {
        let req: RenewBody = serde_json::from_slice(body)
            .map_err(|_| Refusal::problem(err::ERR_MALFORMED_MESSAGE))?;
        // one register or renew at a time (the console call runs with no store lock held)
        let gate = Arc::clone(&self.gate).lock_owned().await;
        let started = self.start_reauth(binding_id, req.recovery, peer, &rq)?;
        // batch 1 is durable: the contact runs to its answer even if the request goes away
        let this = Arc::clone(self);
        let task = tokio::spawn(async move {
            let answer = this.reauth_contact(&started, &rq).await;
            drop(gate);
            answer
        });
        task.await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "console renew: the console contact did not complete");
            Err(Refusal::problem(err::ERR_INTERNAL))
        })
    }

    /// The checks and batch 1 (module doc).
    fn start_reauth(
        &self,
        binding_id: &str,
        recovery: bool,
        peer: crate::devmode::Peer,
        rq: &RequestId,
    ) -> Result<Started, Refusal> {
        let concealed = || Refusal::problem(err::ERR_CONCEALED_NOT_FOUND);
        let unavailable = || Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE);
        let conflict = || Refusal::problem(con::CON_OWNER_CONFLICT);
        // SEAM-20 INV-ERR-06: a malformed ID looks exactly like an unknown one
        let id = ConsoleBindingId::parse_text(binding_id).map_err(|_| concealed())?;
        let mk_spki = self
            .keys
            .public_key_spki(MK_KEY_NAME)
            .map_err(|_| unavailable())?;
        let mut inner = self.lock();
        let mut journal = self.journal.lock().map_err(|_| unavailable())?;
        let folded = fold(journal.frames()).map_err(|_| unavailable())?;
        let b = folded.binding(id).ok_or_else(concealed)?.clone();
        // (SEAM-17 §3.17.1 kind 3) the same console's established binding only; a new console is a register
        let (true, Some(e)) = (reauthorizable(&b), b.established.clone()) else {
            tracing::warn!(
                binding_generation = b.binding_generation,
                state = b.state.name(),
                "console renew: only an active or revoked binding with a credential is re-authorized; nothing is journalled"
            );
            return Err(conflict());
        };
        if other_owner(&folded, id) {
            tracing::warn!(
                binding_generation = b.binding_generation,
                "console renew: another binding is active or transferring; nothing is journalled"
            );
            return Err(conflict());
        }
        // (SEAM-23 §3.6.3 (0.6), SEAM-13 §3.16 rule 2) a binding a held ConsoleBinding entry covers is not
        // re-authorizable; this card holds no feed, so it proceeds
        renewal_feed_check(FeedState::NoFeed, &b).map_err(Refusal::problem)?;
        // (SEAM-23 §3.6.4) a recovery re-authorization is exactly the case where the credential names another MK than
        // the key store's (an MK recovery rotation, SEAM-13 §3.5); the operator's flag must say so, either way
        let leaf = e.credential_chain.first().and_then(|l| leaf_spki(l));
        let rotated = leaf.as_deref() != Some(mk_spki.as_slice());
        if rotated != recovery {
            tracing::warn!(
                binding_generation = b.binding_generation,
                recovery,
                rotated,
                "console renew: `--recovery` must be given exactly when the credential names another MK; nothing is journalled"
            );
            return Err(Refusal::field("recovery"));
        }
        let pin = tls_pin(&b).ok_or_else(|| internal("pinned trust"))?;
        let node = journal.node_id().ok_or_else(|| internal("node ID"))?;
        let node_id = NodeId::from_bytes(node).map_err(|_| internal("node ID"))?;
        let drawn = (
            EnrollmentClaimId::generate(&mut OsEntropy(SystemRandom::new())),
            ids::mint::<Agent, RequestKind>(&mut OsEntropy(SystemRandom::new())),
        );
        // SEAM-02 INV-DM-24: an unavailable CSPRNG yields no ID and nothing is written
        let (Ok(claim_id), Ok(request_id)) = drawn else {
            return Err(internal("ID draw"));
        };
        let claim = ConsoleClaim {
            kind: ConsoleClaimKind::Reauthorization,
            claim_id,
            binding_id: id,
            request_id,
            state: ClaimState::Pending,
            rev: 1,
            sealed: None,
            issued: None,
            cause: None,
        };
        let claim_bytes = binding::encode_console_claim(&claim).map_err(|e| {
            tracing::warn!(error = %e, "console renew: the pending claim does not encode");
            internal("pending claim")
        })?;
        let floor = inner.floor;
        // a node-root key operation is never unaudited: no audit record, nothing journalled or sent
        let at = crate::mgmt::claim_audit::unix_ns(self.now_unix_ms())
            .ok_or_else(|| internal("audit time"))?;
        let audit = console_audit::reauth_requested_record(
            node,
            at,
            *id.as_bytes(),
            peer,
            *rq.as_bytes(),
        )
        .map_err(|e| {
            tracing::warn!(error = ?e, "console renew: no audit record; nothing is journalled");
            internal("audit record")
        })?;
        // SEAM-19 INV-DEP-09: the claim and its J1 `con.binding.reauth_requested` are durable before the create
        // leaves; no 0x8021 (nothing is reserved, SEAM-23 §3.6.3)
        journal
            .append_batch(&[(CLAIM_RECORD_TYPE, PAYLOAD_VERSION, claim_bytes), audit])
            .map_err(|e| {
                tracing::warn!(binding_generation = b.binding_generation, error = %e, "console renew: the claim batch was not journalled");
                if matches!(e, PersistError::Io(_)) {
                    return Refusal::outcome_unknown(crate::mgmt::local::request_reconcile(rq));
                }
                Refusal::problem(e.code(PersistPhase::Append))
            })?;
        // the card has one redeem poller: this claim's replaces any older one (an older renew of this binding is
        // superseded; a pending pairing resumes at the next start)
        if let Some((old, h)) = inner.poller.take() {
            tracing::info!(
                binding_generation = old,
                "console renew: a re-authorization supersedes the running poller"
            );
            h.abort();
        }
        tracing::info!(
            binding_generation = b.binding_generation,
            recovery,
            peer_uid = peer.uid,
            peer_pid = peer.pid,
            "console renew: the re-authorization claim is journalled"
        );
        Ok(Started {
            node_id,
            binding_id: id,
            claim_id,
            request_id,
            g: b.binding_generation,
            floor,
            state: b.state,
            prior: PriorBinding {
                console_id: e.console_id,
                console_identity: b.console_identity.clone(),
                binding_generation: b.binding_generation,
            },
            pin,
            console_url: b.console_url.clone(),
            recovery,
            ceiling: b.card_ceiling,
        })
    }

    /// The console contact after batch 1, its checks, the seal and batch 2; the `202` body.
    async fn reauth_contact(
        self: &Arc<Self>,
        s: &Started,
        rq: &RequestId,
    ) -> Result<Vec<u8>, Refusal> {
        let key_epoch = self
            .epochs
            .key_epoch()
            .ok_or_else(|| Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE))?;
        let rng = SystemRandom::new();
        // SEAM-23 INV-CON-03: one fresh request nonce per attempt
        let mut nonce = Zeroizing::new([0u8; 32]);
        rng.fill(&mut nonce[..])
            .map_err(|_| internal("request nonce"))?;
        // SEAM-13 INV-ID-16: the CSR is signed by the current MK and its digest binds the nonce and the floor
        let digest = enroll_request_digest(&nonce, s.floor);
        let csr = enrollment_csr(self.keys.as_ref(), &s.node_id, &digest).map_err(|e| {
            tracing::warn!(error = %e, "console renew: the enrollment CSR could not be made");
            internal("CSR")
        })?;
        let fingerprint = self
            .keys
            .public_key_spki(MK_KEY_NAME)
            .ok()
            .and_then(|spki| NodeFingerprint::compute(s.node_id.as_bytes(), &spki).ok())
            .ok_or_else(|| internal("fingerprint"))?
            .display();
        let req = CreateRequest {
            request_id: s.request_id,
            node_id: s.node_id,
            key_epoch,
            csr_der: csr,
            request_nonce: nonce,
            binding_floor: s.floor,
            fingerprint: fingerprint.clone(),
            expected_console_identity: s.pin.identity.clone(),
            requested_actions: s.ceiling.iter().map(|g| g.name()).collect(),
            claim_ref: s.claim_id,
            prior_binding: Some(s.prior.clone()),
            recovery: s.recovery,
        };
        // (SEAM-13 0.32 §3.16 rule 1) the 201 must echo the binding's own generation (CON_OWNER_CONFLICT otherwise)
        let a = console_contact::create(&s.console_url, &s.pin, &req, s.g)
            .await
            .map_err(Refusal::problem)?;
        // SEAM-23 INV-CON-03: the same console that holds the binding
        if a.console_id != s.prior.console_id {
            tracing::warn!(
                binding_generation = s.g,
                "console renew: the 201 names another console ID; nothing more is journalled"
            );
            return Err(Refusal::problem(con::CON_WRONG_CONSOLE));
        }
        let console_role =
            ConsoleRole::from_name(&a.console_role).ok_or_else(|| internal("console role"))?;
        let ctx = SealContext {
            kind: ConsoleClaimKind::Reauthorization,
            node_id: *s.node_id.as_bytes(),
            claim_id: s.claim_id,
            binding_id: s.binding_id,
            request_id: s.request_id,
        };
        let secrets = ClaimSecrets {
            dz: *a.dz.as_bytes(),
            request_nonce: req.request_nonce.clone(),
            device_code: Zeroizing::new(*a.device_code.bytes()),
        };
        // SEAM-23 INV-CON-05: the device code is kept only sealed under the MK
        let sealed = console_seal::seal(self.keys.as_ref(), &ctx, key_epoch, &secrets, &rng)
            .map_err(|_| internal("seal"))?;
        let ttl = self
            .timing
            .unit
            .saturating_mul(a.expires_in)
            .saturating_add(self.timing.grace);
        let issued = IssuedFacts {
            expires_at_unix_ms: self
                .now_unix_ms()
                .saturating_add(u64::from(a.expires_in).saturating_mul(1000)),
            console_id: a.console_id,
            console_role,
        };
        let claim = ConsoleClaim {
            kind: ConsoleClaimKind::Reauthorization,
            claim_id: s.claim_id,
            binding_id: s.binding_id,
            request_id: s.request_id,
            state: ClaimState::Authorized,
            rev: 2,
            sealed: Some(sealed),
            issued: Some(issued),
            cause: None,
        };
        let bytes = binding::encode_console_claim(&claim).map_err(|e| {
            tracing::warn!(error = %e, "console renew: the authorized claim does not encode");
            internal("authorized claim")
        })?;
        let received = Instant::now();
        let accepted = serde_json::to_vec(&RegisterConsoleAccepted {
            binding_id: s.binding_id,
            claim_id: s.claim_id,
            binding_generation: s.g.to_string(),
            state: s.state.name().to_owned(),
            user_code: a.user_code,
            verification_uri: a.verification_uri,
            verification_uri_complete: a.verification_uri_complete,
            expires_in: a.expires_in,
            console_id: a.console_id,
            console_identity: a.console_identity,
            console_role: a.console_role,
            fingerprint,
            request_nonce_sha256: super::request_nonce_sha256(&req.request_nonce),
        })
        .map_err(|_| internal("202 body"))?;
        {
            let mut journal = self
                .journal
                .lock()
                .map_err(|_| Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE))?;
            // SEAM-19 INV-DEP-09: the sealed claim is acknowledged only after its fdatasync
            journal
                .append_batch(&[(CLAIM_RECORD_TYPE, PAYLOAD_VERSION, bytes)])
                .map_err(|e| {
                    tracing::warn!(binding_generation = s.g, error = %e, "console renew: the authorized claim was not journalled");
                    if matches!(e, PersistError::Io(_)) {
                        return Refusal::outcome_unknown(crate::mgmt::local::request_reconcile(rq));
                    }
                    Refusal::problem(e.code(PersistPhase::Append))
                })?;
        }
        self.start_poller(
            PollTarget {
                binding_id: s.binding_id,
                claim_id: s.claim_id,
                request_id: s.request_id,
                kind: ConsoleClaimKind::Reauthorization,
                g: s.g,
                rev: 2,
                node_id: s.node_id,
                console_url: s.console_url.clone(),
                pin: s.pin.clone(),
                ceiling: s.ceiling.clone(),
                issued,
                interval: a.interval,
                deadline: received.checked_add(ttl).unwrap_or(received),
            },
            secrets,
        );
        Ok(accepted)
    }

    /// The re-authorization's activation batch of a checked `200` (module doc, batch 3). Beyond the pairing's checks
    /// ([`console_contact::check_redeemed`]: the binding's g, this console, a chain for the current MK), the card
    /// requires `credential_generation` = the stored one + 1 and the delivered CA to carry the stored CA's key (SEAM-23
    /// §3.6.3; the CA is identified by its key, never its DER). Nothing is journalled on any refusal, and the binding
    /// keeps its state.
    pub(super) fn activate_reauth(&self, t: &PollTarget, request_key: [u8; 32], r: Redeemed) {
        // the floors handle locks itself and then the journal: read it before taking either lock
        let Some(key_epoch) = self.epochs.key_epoch() else {
            tracing::error!(
                binding_generation = t.g,
                "console renew: the identity floors cannot be read; nothing is journalled"
            );
            return;
        };
        let _inner = self.lock();
        let Ok(mut journal) = self.journal.lock() else {
            tracing::error!("console renew: the journal lock is poisoned; nothing is journalled");
            return;
        };
        let Ok(folded) = fold(journal.frames()) else {
            return;
        };
        let refuse = |cause: &str| {
            tracing::warn!(
                binding_generation = t.g,
                cause,
                "console renew: the redeemed credential is refused; nothing is journalled"
            );
        };
        let Some(b) = folded
            .binding(t.binding_id)
            .filter(|_| still_reauthorizable(&folded, t))
        else {
            return refuse("binding_not_current");
        };
        let Some(e) = b.established.as_ref() else {
            return refuse("binding_not_current");
        };
        // SEAM-23 INV-CON-08: one active binding per card
        if other_owner(&folded, t.binding_id) {
            return refuse("CON_OWNER_CONFLICT");
        }
        if renewal_feed_check(FeedState::NoFeed, b).is_err() {
            return refuse("feed");
        }
        // (SEAM-17 §3.17.1 kind 3) the same binding at credential_generation + 1, exactly
        if e.credential_generation.checked_add(1) != Some(r.credential_generation) {
            return refuse("credential_generation");
        }
        // SEAM-23 INV-CON-48: (the owner's wire: the CA is unchanged) the device-management CA is identified by its key
        let stored_ca = e.credential_chain.get(1).and_then(|c| leaf_spki(c));
        let delivered_ca = r.chain.get(1).and_then(|c| leaf_spki(c));
        if stored_ca.is_none() || stored_ca != delivered_ca {
            return refuse("ca_key");
        }
        if r.console_id != e.console_id {
            return refuse("CON_WRONG_CONSOLE");
        }
        let Some(node) = journal.node_id() else {
            return;
        };
        let seq = next_seq(journal.frames());
        let audit = Activated {
            binding_id: *t.binding_id.as_bytes(),
            claim_id: *t.claim_id.as_bytes(),
            binding_generation: t.g,
            console_id: *r.console_id.as_bytes(),
            credential_generation: r.credential_generation,
            delegation_revision: r.delegation_revision,
            groups: r.delegated.iter().map(|g| g.code()).collect(),
            console_role: u32::try_from(r.console_role.code()).unwrap_or(u32::MAX),
            role_changed: r.console_role != e.console_role,
            credential_not_after: r.not_after,
            leaf_sha256: r.leaf_sha256,
            key_epoch,
            alg_credential: CREDENTIAL_SIG_ALG.to_owned(),
            alg_desired_state: r.alg_desired_state.clone(),
        };
        let credential_generation = r.credential_generation;
        // the same binding: key 6, the pin, the ceiling, the channel flag and the revoked floor kept
        let active = ConsoleBinding {
            state: BindingState::Active,
            reservation: None,
            established: Some(Established {
                console_id: r.console_id,
                credential_generation: r.credential_generation,
                // S5.5 slice 2: the credential is for the MK at the floors' current key epoch, so the channel dials
                key_epoch,
                credential_chain: r.chain,
                credential_not_after: r.not_after,
                delegated_actions: r.delegated,
                delegation_revision: r.delegation_revision,
                console_role: r.console_role,
                desired_state_key: r.desired_state_key,
                established_at: e.established_at,
            }),
            ..b.clone()
        };
        let consumed = ConsumedClaim {
            claim_id: t.claim_id,
            kind: ConsoleClaimKind::Reauthorization,
            request_key,
            console_id: active
                .established
                .as_ref()
                .map_or(t.issued.console_id, |x| x.console_id),
            consumed_at: seq.saturating_add(1),
            prune_not_before: (t.issued.expires_at_unix_ms / 1000).saturating_add(86_400),
        };
        let at = crate::mgmt::claim_audit::unix_ns(self.now_unix_ms());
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
                let a = console_audit::reauth_activated_record(node, at, &audit)
                    .map_err(|e| format!("{e:?}"))?;
                Ok((b, c, a))
            });
        let (binding_bytes, consumed_bytes, audit) = match records {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "console renew: the activation batch does not encode");
                return;
            }
        };
        // SEAM-19 INV-DEP-09: one batch, durable before the channel uses the credential
        let batch = [
            (BINDING_RECORD_TYPE, PAYLOAD_VERSION, binding_bytes),
            (CONSUMED_RECORD_TYPE, PAYLOAD_VERSION, consumed_bytes),
            audit,
        ];
        match journal.append_batch(&batch) {
            Ok(last) => {
                tracing::info!(
                    binding_generation = t.g,
                    credential_generation,
                    key_epoch,
                    "console renew: the binding is re-authorized"
                );
                match NodeId::from_bytes(node) {
                    Ok(node) => self.start_channel(&active, node, last, Some(key_epoch)),
                    Err(_) => tracing::error!("nvcc/1 channel: the journal's node is not an ID"),
                }
            }
            Err(e) => tracing::warn!(
                binding_generation = t.g,
                error = %e,
                "console renew: the activation batch was not journalled; polling stops (a restart re-folds)"
            ),
        }
    }

    /// A re-authorization's failure batch: the claim at rev + 1 `failed` with `cause` and nothing sealed (SEAM-23
    /// INV-CON-05). The binding is untouched: a failed re-authorization never removes it.
    pub(super) fn fail_reauth(&self, t: &PollTarget, cause: ClaimCause) {
        let Ok(mut journal) = self.journal.lock() else {
            tracing::error!("console renew: the journal lock is poisoned; nothing is journalled");
            return;
        };
        let current = fold(journal.frames()).is_ok_and(|f| {
            f.claim(t.claim_id).is_some_and(|c| {
                c.kind == ConsoleClaimKind::Reauthorization
                    && c.state == ClaimState::Authorized
                    && c.rev == t.rev
            }) && !f.is_consumed(t.claim_id)
        });
        if !current {
            tracing::warn!(
                binding_generation = t.g,
                "console renew: the claim is no longer the authorized one; nothing is journalled"
            );
            return;
        }
        let failed = ConsoleClaim {
            kind: ConsoleClaimKind::Reauthorization,
            claim_id: t.claim_id,
            binding_id: t.binding_id,
            request_id: t.request_id,
            state: ClaimState::Failed,
            rev: t.rev.saturating_add(1),
            sealed: None,
            issued: None,
            cause: Some(cause),
        };
        let bytes = match binding::encode_console_claim(&failed) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(error = %e, "console renew: the failed claim does not encode");
                return;
            }
        };
        match journal.append_batch(&[(CLAIM_RECORD_TYPE, PAYLOAD_VERSION, bytes)]) {
            Ok(_) => tracing::info!(
                binding_generation = t.g,
                cause = cause.name(),
                "console renew: the re-authorization failed; the binding is unchanged"
            ),
            Err(e) => tracing::warn!(
                binding_generation = t.g,
                error = %e,
                "console renew: the failure was not journalled (a restart re-folds)"
            ),
        }
    }

    /// At start: polls again for the latest re-authorization claim (kind 3, `authorized`, not consumed) whose binding
    /// is still re-authorizable for its console. Past its give-up point it fails `expired`; a seal that does not open
    /// fails `unsealable`. Returns whether a claim was found (resumed or failed).
    pub(super) fn resume_reauth(self: &Arc<Self>, key_epoch: Option<u64>) -> bool {
        let found = {
            let Ok(journal) = self.journal.lock() else {
                return false;
            };
            let Ok(f) = fold(journal.frames()) else {
                return false;
            };
            let node_id = journal.node_id().and_then(|n| NodeId::from_bytes(n).ok());
            let latest = f
                .claims
                .iter()
                .rev()
                .filter(|c| {
                    c.kind == ConsoleClaimKind::Reauthorization
                        && c.state == ClaimState::Authorized
                        && !f.is_consumed(c.claim_id)
                })
                .find_map(|c| {
                    let b = f.binding(c.binding_id).filter(|b| reauthorizable(b))?;
                    let issued = c.issued?;
                    let same_console = b
                        .established
                        .as_ref()
                        .is_some_and(|e| e.console_id == issued.console_id);
                    same_console.then(|| (c.clone(), b.clone()))
                });
            latest.map(|(c, b)| (c, b, node_id))
        };
        let Some((claim, b, node_id)) = found else {
            return false;
        };
        let (Some(node_id), Some(issued), Some(sealed), Some(pin)) =
            (node_id, claim.issued, claim.sealed.as_ref(), tls_pin(&b))
        else {
            tracing::warn!(
                binding_generation = b.binding_generation,
                "console renew: the claim cannot be resumed (no node ID, keys 6-10 or pinned trust)"
            );
            return true;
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
            kind: ConsoleClaimKind::Reauthorization,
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
                "console renew: the authorization is past its give-up point at start; the claim fails"
            );
            self.fail_reauth(&t, ClaimCause::Expired);
            return true;
        }
        let Some(key_epoch) = key_epoch else {
            tracing::error!(
                binding_generation = t.g,
                "console renew: the identity floors cannot be read; not resumed (the next start retries)"
            );
            return true;
        };
        let ctx = SealContext {
            kind: ConsoleClaimKind::Reauthorization,
            node_id: *node_id.as_bytes(),
            claim_id: t.claim_id,
            binding_id: t.binding_id,
            request_id: t.request_id,
        };
        match console_seal::open(self.keys.as_ref(), &ctx, key_epoch, sealed) {
            Ok(secrets) => {
                tracing::info!(binding_generation = t.g, "console renew: resumed");
                self.start_poller(t, secrets);
            }
            Err(SealError::NotOpenable) => {
                tracing::error!(
                    binding_generation = t.g,
                    "console renew: the claim's seal does not open; the claim fails and nothing is sent"
                );
                self.fail_reauth(&t, ClaimCause::Unsealable);
            }
            Err(SealError::Unavailable) => tracing::error!(
                binding_generation = t.g,
                "console renew: the key store cannot open the seal; not resumed (the next start retries)"
            ),
        }
        true
    }
}
