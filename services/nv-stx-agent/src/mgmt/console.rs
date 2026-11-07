//! `POST /v1/system/console-bindings` (SEAM-17 §3.17.2, SEAM-23 §3.4.1; MASTER_PLAN §9.4.19 task 1, slice 1): the card
//! reserves a pending console binding and its `console_pairing` claim, and answers `202`. There is no console contact
//! in this slice.
//!
//! One register is one host-journal batch, acknowledged only after its `fdatasync` (SEAM-19 INV-DEP-09; SEAM-17
//! INV-MGT-07): the pending `0x8021` `ConsoleBinding` (keys 1-4, 6, 12, 14 = 0, 15, 22 and 23 = {}), the `0x8023`
//! `console_pairing` claim (kind 1, console-claim-v1) naming that binding, and the J1 `con.binding.requested` audit
//! record ([`super::console_audit`]). The batch holds nothing else (ruling R2: no `0x0040` operation or `0x0042`
//! idempotency record in slice 1).
//!
//! Slice-1 interim (nv-stx3's rulings R2 and R4 of 7 November 2026; seam rows in the docs PR):
//! - `Idempotency-Key` is required and checked before the body is read. Replays are matched in process memory, keyed by
//!   (principal, key), at most [`MAX_REPLAYS`] (the oldest is forgotten first): the same body gets the first `202`
//!   again with `Idempotent-Replayed: true`, a different body `ERR_IDEMPOTENCY_KEY_REUSED`. A restart forgets them.
//! - Served only on `agent.mgmt` to an unrestricted `node.admin` session; the cluster listener refuses every
//!   non-login route before the bearer (session.rs).
//! - The binding floor (SEAM-23 §3.5.1: the maximum key 6 over every `0x8021` record, or 0) is folded from the journal
//!   at open, in memory, and raised after each durable batch. An `0x8021` frame that does not decode fails the open
//!   closed: the route then answers `ERR_DEPENDENCY_UNAVAILABLE` rather than reuse a generation.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::session::VerifiedSession;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::{
    self, BINDING_RECORD_TYPE, CLAIM_RECORD_TYPE, ConsoleClaim, ConsoleClaimKind, ConsolePin,
    PAYLOAD_VERSION, PendingTarget, TrustRef,
};
use nv_stx_errors::{ErrorCode, dm, err, mgt};
use nv_stx_kernel::ids::{self, Agent};
use nv_stx_mgmt_api::console::{RegisterConsoleAccepted, RegisterConsoleRequest};
use nv_stx_package::sha256;
use nv_stx_types::id::{ConsoleBindingId, EnrollmentClaimId, PrincipalId, RequestKind};
use tokio::io::AsyncRead;

use crate::bootstrap_store::Journal;
use crate::journal::store::{PersistError, PersistPhase};

use super::console_audit::{self, Requested};
use super::listener::OsEntropy;
use super::local::{ClaimHost, MAX_BODY_BYTES, Refusal};
use super::package::idempotency_key;
use super::session::{Answer, Head, read_body};

/// The most remembered replays (SEAM-20 OD-ERR-06's node-journal capacity, 1,024 records).
pub(crate) const MAX_REPLAYS: usize = 1024;

/// One remembered register: who, under which key, with which body, and what it answered.
struct Replay {
    principal: PrincipalId,
    key: String,
    body_digest: [u8; 32],
    answer: Vec<u8>,
}

struct Inner {
    /// The binding floor: the maximum key 6 durable in the journal (or 0).
    floor: u64,
    replays: VecDeque<Replay>,
}

/// The console-binding store behind the route.
pub(crate) struct ConsoleHost {
    journal: Arc<Mutex<dyn Journal>>,
    inner: Mutex<Inner>,
    origin: Instant,
    /// The wall clock at `origin`, in Unix milliseconds (audit time only; no trusted time, SEAM-06).
    wall_origin_ms: u64,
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
            inner: Mutex::new(Inner {
                floor,
                replays: VecDeque::new(),
            }),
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
    fn register(&self, principal: PrincipalId, key: &str, body: &[u8]) -> Answer {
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
        let mut inner = self.lock();
        // SEAM-17 INV-MGT-10: the same key and body replay; a different body is a conflict and nothing runs
        if let Some(r) = inner
            .replays
            .iter()
            .find(|r| r.principal == principal && r.key == key)
        {
            if r.body_digest != body_digest {
                return refuse(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REUSED));
            }
            return Answer::Replayed(202, r.answer.clone());
        }
        // The refusal order of SEAM-23 §3.4.1, the floor first. ID_REVOCATION_FEED_STALE cannot arise (this card has
        // no revocation feed yet) and CON_CLAMP_MAP_FULL cannot either (the clamp map is empty until the feed slice)
        let floor = inner.floor;
        if floor == u64::MAX {
            return refuse(Refusal::problem(dm::DM_GENERATION_OVERFLOW));
        }
        // XO GO of 7 November 2026: cb and nc are the agent's own [mint.kinds]; rq comes through the kernel minter
        let drawn = (
            ConsoleBindingId::generate(&mut OsEntropy(SystemRandom::new())),
            EnrollmentClaimId::generate(&mut OsEntropy(SystemRandom::new())),
            ids::mint::<Agent, RequestKind>(&mut OsEntropy(SystemRandom::new())),
        );
        // SEAM-02 INV-DM-24: an unavailable CSPRNG yields no ID and nothing is written
        let (Ok(binding_id), Ok(claim_id), Ok(request_id)) = drawn else {
            return refuse(Refusal::problem(err::ERR_INTERNAL));
        };
        let codes: Vec<u8> = ceiling.iter().map(|g| g.code()).collect();
        let target = PendingTarget {
            console_url: valid.console_url,
            console_identity: valid.console_identity.clone(),
            console_pin: ConsolePin {
                trust: valid
                    .ca_sha256
                    .map_or(TrustRef::Provisioned, TrustRef::CaSha256),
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
            rev: 1,
        };
        let records = binding::pending_binding(binding_id, target, floor, Vec::new())
            .and_then(|b| Ok((b.binding_generation, binding::encode_binding(&b)?)))
            .and_then(|(g, b)| Ok((g, b, binding::encode_console_claim(&claim)?)));
        let (g, binding_bytes, claim_bytes) = match records {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "console bindings: the pending records do not encode");
                return refuse(Refusal::problem(err::ERR_INTERNAL));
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
        let answer = match serde_json::to_vec(&RegisterConsoleAccepted {
            binding_id,
            claim_id,
            binding_generation: g.to_string(),
            state: binding::BindingState::Pending.name().to_owned(),
        }) {
            Ok(a) => a,
            Err(_) => return refuse(Refusal::problem(err::ERR_INTERNAL)),
        };
        if let Err(code) = self.persist(&mut inner, g, binding_bytes, claim_bytes, &requested) {
            return refuse(Refusal::problem(code));
        }
        inner.floor = g;
        if inner.replays.len() >= MAX_REPLAYS {
            inner.replays.pop_front();
        }
        inner.replays.push_back(Replay {
            principal,
            key: key.to_owned(),
            body_digest,
            answer: answer.clone(),
        });
        Answer::Json(202, answer)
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
    c.register(session.principal_id, &key, &body)
}

#[cfg(test)]
mod tests;
