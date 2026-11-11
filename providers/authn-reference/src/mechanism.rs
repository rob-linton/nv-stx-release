//! The `ref-keypair` mechanism (SEAM-14 §3.6, OD-AUZ-13 (a)): an Ed25519 key-pair challenge-response, one step.
//!
//! `BEGIN` issues a fresh 32-byte challenge bound to the transaction's pinned facts. `COMPLETE` takes the subject and
//! its signature over [`nv_stx_auth::provider::ref_keypair_message`] (every pinned fact and the challenge), and
//! answers `Verified` only when the subject's configured key verifies it. Each transaction is answered once: its
//! challenge is consumed by the first `COMPLETE`, and a transaction seen before is refused at `BEGIN`. Time is the
//! invocation's `now_ms` (the broker's trusted time); the provider reads no clock. Every failure is one typed
//! `Failed`, never a fallback; a wrong key and an unknown subject give the same answer (no user-existence oracle).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use nv_stx_auth::provider::{
    self as wire, AuthenticationResult, ChallengeStep, FACTOR_PUBLIC_KEY, FailureKind, Invocation,
    Mechanisms, Outcome, REF_KEYPAIR, Request, Response, method,
};
use prost::Message as _;

/// How long a challenge stays answerable.
pub const CHALLENGE_TTL_MS: u64 = 120_000;
/// How long a verified result is valid (the broker caps the session separately).
pub const RESULT_TTL_MS: u64 = 300_000;
/// The most transactions awaiting `COMPLETE` at once.
pub const MAX_PENDING: usize = 1024;
/// How many finished transactions are remembered, so that a reused transaction ID is refused.
pub const MAX_SEEN: usize = 4096;

/// The public key an unknown subject is verified against (RFC 8032 §7.1 test 1's): a valid point, so the verify does
/// the same work as for a configured subject. Its result never counts: an unknown subject is always refused.
const DUMMY_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// The status a body that does not decode, or names no usable invocation, is answered with.
pub const MALFORMED: &str = "ERR_MALFORMED_MESSAGE";

/// The pinned facts a `COMPLETE` must repeat exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pinned {
    provider_instance: Vec<u8>,
    provider_generation: u64,
    realm: Vec<u8>,
    audience: String,
    state_nonce: Vec<u8>,
    config_generation: u64,
}

impl Pinned {
    fn of(i: &Invocation) -> Self {
        Self {
            provider_instance: i.provider_instance.clone(),
            provider_generation: i.provider_generation,
            realm: i.realm.clone(),
            audience: i.audience.clone(),
            state_nonce: i.state_nonce.clone(),
            config_generation: i.config_generation,
        }
    }
}

struct Pending {
    pinned: Pinned,
    challenge: [u8; 32],
    expires_at_ms: u64,
}

/// The mechanism's configuration and its in-memory transactions.
pub struct Mechanism {
    issuer: Vec<u8>,
    keys: BTreeMap<Vec<u8>, [u8; 32]>,
    pending: HashMap<[u8; 16], Pending>,
    seen: HashSet<[u8; 16]>,
    seen_order: VecDeque<[u8; 16]>,
}

impl std::fmt::Debug for Mechanism {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // counts only: no subject, key or challenge
        f.debug_struct("Mechanism")
            .field("subjects", &self.keys.len())
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

fn encode(r: &Response) -> Vec<u8> {
    r.encode_to_vec()
}

fn failed(kind: FailureKind) -> Vec<u8> {
    encode(&Response::failed(kind))
}

impl Mechanism {
    /// A mechanism answering for `issuer`, with each subject's Ed25519 public key.
    #[must_use]
    pub fn new(issuer: Vec<u8>, keys: BTreeMap<Vec<u8>, [u8; 32]>) -> Self {
        Self {
            issuer,
            keys,
            pending: HashMap::new(),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
        }
    }

    /// Answers one `DISPATCH` of the family at index 0.
    ///
    /// # Errors
    /// [`MALFORMED`] for another family index, a body that does not decode strictly, or an invocation of another API
    /// major or with a fixed-size field of another length.
    pub fn handle(&mut self, family: u16, m: u16, body: &[u8]) -> Result<Vec<u8>, &'static str> {
        if family != 0 {
            return Err(MALFORMED);
        }
        let req: Request = wire::decode_strict(body).map_err(|_| MALFORMED)?;
        let inv = req.invocation.as_ref().ok_or(MALFORMED)?;
        if inv.api_major != wire::AUTHN_PROVIDER_API.0
            || inv.transaction.len() != 16
            || inv.state_nonce.len() != 32
            || inv.realm.len() != 16
            || inv.provider_instance.len() != 16
        {
            return Err(MALFORMED);
        }
        Ok(match m {
            method::DISCOVER => encode(&Response::of(Outcome::Mechanisms(Mechanisms {
                names: vec![REF_KEYPAIR.to_owned()],
            }))),
            method::BEGIN => self.begin(&req, inv),
            method::COMPLETE => self.complete(&req, inv),
            // SEAM-14 INV-AUZ-09: an operation this mechanism does not have is never success
            _ => encode(&Response::of(Outcome::Unsupported(true))),
        })
    }

    fn txn(inv: &Invocation) -> [u8; 16] {
        let mut t = [0u8; 16];
        t.copy_from_slice(&inv.transaction);
        t
    }

    fn remember(&mut self, t: [u8; 16]) {
        if self.seen.insert(t) {
            self.seen_order.push_back(t);
            if self.seen_order.len() > MAX_SEEN
                && let Some(old) = self.seen_order.pop_front()
            {
                self.seen.remove(&old);
            }
        }
    }

    fn begin(&mut self, req: &Request, inv: &Invocation) -> Vec<u8> {
        if req.mechanism != REF_KEYPAIR {
            return encode(&Response::of(Outcome::Unsupported(true)));
        }
        let now = inv.now_ms;
        // expired challenges leave first, so they never hold a slot
        self.pending.retain(|_, p| now < p.expires_at_ms);
        let t = Self::txn(inv);
        // a transaction is answered once, whatever happened to it before
        if self.pending.contains_key(&t) || self.seen.contains(&t) {
            return failed(FailureKind::Replay);
        }
        if self.pending.len() >= MAX_PENDING {
            return failed(FailureKind::Upstream);
        }
        let Ok(challenge) = wire::new_challenge() else {
            return failed(FailureKind::Upstream);
        };
        self.remember(t);
        self.pending.insert(
            t,
            Pending {
                pinned: Pinned::of(inv),
                challenge,
                expires_at_ms: now.saturating_add(CHALLENGE_TTL_MS),
            },
        );
        encode(&Response::of(Outcome::Continue(ChallengeStep {
            step: 1,
            challenge: challenge.to_vec(),
        })))
    }

    fn complete(&mut self, req: &Request, inv: &Invocation) -> Vec<u8> {
        // the challenge is consumed here, whatever the outcome: a second COMPLETE finds nothing
        let Some(p) = self.pending.remove(&Self::txn(inv)) else {
            return failed(FailureKind::Replay);
        };
        if p.pinned != Pinned::of(inv) || req.step != 1 {
            return failed(FailureKind::Replay);
        }
        if inv.now_ms >= p.expires_at_ms {
            return failed(FailureKind::Expired);
        }
        let Some((subject, sig)) = wire::parse_ref_keypair_response(&req.response) else {
            return failed(FailureKind::InvalidCredentials);
        };
        let Ok(msg) = wire::ref_keypair_message(inv, &p.challenge) else {
            return failed(FailureKind::InvalidCredentials);
        };
        // one answer, and one Ed25519 verify, for an unknown subject and a wrong signature: an unknown subject is
        // verified against a fixed dummy key and refused whatever that gives, so its timing tells nothing (#1785 M1)
        let key = self.keys.get(subject);
        let verified = wire::verify_ref_keypair(key.unwrap_or(&DUMMY_KEY), &msg, sig);
        let ok = key.is_some() && verified;
        if !ok {
            return failed(FailureKind::InvalidCredentials);
        }
        encode(&Response::of(Outcome::Verified(AuthenticationResult {
            issuer: self.issuer.clone(),
            subject: subject.to_vec(),
            realm: inv.realm.clone(),
            auth_time_ms: inv.now_ms,
            aal: 1,
            factors: FACTOR_PUBLIC_KEY,
            expires_at_ms: inv.now_ms.saturating_add(RESULT_TTL_MS),
            evidence_digest: wire::ref_keypair_evidence_digest(&msg, sig).to_vec(),
            state_nonce_echo: inv.state_nonce.clone(),
        })))
    }
}
