//! The `AuthenticationProvider` family `nv-stx.authn.v1` (SEAM-14 §3.6; WP-D3-07 task 4, slice 4a): the bodies the
//! nv-stx-agent broker (host) and a confined provider process exchange over SEAM-16 `nvpv/1`, and the reference
//! mechanism `ref-keypair` (OD-AUZ-13 (a), M0 interim: an Ed25519 key-pair challenge-response).
//!
//! The bodies are protobuf (the family's `body_encoding`), declared here by hand: there is no `build.rs`. The
//! `authn-provider.v1.proto` text and the `ext-contract-families` row are owed in the daily docs PR. Every decode is
//! strict ([`decode_strict`]): a body that does not re-encode to the same bytes (an unknown field, a non-canonical
//! encoding) is refused, so untrusted provider output cannot smuggle a field the broker would ignore (INV-AUZ-08).
//!
//! Interim against the §3.6 shapes: the invocation carries the broker's trusted time `now_ms`, because a provider
//! never reads a clock of its own (SEAM-06); a result carries no claims and no external session yet.

use prost::Message;

/// The family a provider offers and the agent expects: `(id, major, minor)`.
pub const AUTHN_FAMILY: (&str, u32, u32) = ("nv-stx.authn.v1", 1, 0);

/// The provider API version every invocation names (§3.6 `AUTHN_PROVIDER_API`).
pub const AUTHN_PROVIDER_API: (u32, u32) = (1, 0);

/// The family's methods (§3.6 `methods[]`; all unary, host → provider `DISPATCH`).
pub mod method {
    /// The provider's mechanisms.
    pub const DISCOVER: u16 = 1;
    /// Begins a login transaction.
    pub const BEGIN: u16 = 2;
    /// A further step that is not the last.
    pub const CHALLENGE: u16 = 3;
    /// The last step.
    pub const COMPLETE: u16 = 4;
    /// Refreshes an external session.
    pub const REFRESH: u16 = 5;
    /// Revokes an external session.
    pub const REVOKE: u16 = 6;
    /// Upstream health.
    pub const HEALTH: u16 = 7;
}

/// The reference mechanism's name (OD-AUZ-13 (a)).
pub const REF_KEYPAIR: &str = "ref-keypair";

/// The largest step response (§3.6: 16 KiB).
pub const MAX_RESPONSE: usize = 16 * 1024;

/// The broker's pinned facts for one call (§3.6 `ProviderInvocation`, plus `now_ms`).
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct Invocation {
    /// [`AUTHN_PROVIDER_API`]'s major.
    #[prost(uint32, tag = "1")]
    pub api_major: u32,
    /// [`AUTHN_PROVIDER_API`]'s minor.
    #[prost(uint32, tag = "2")]
    pub api_minor: u32,
    /// The provider instance, 16 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub provider_instance: Vec<u8>,
    /// Its generation.
    #[prost(uint64, tag = "4")]
    pub provider_generation: u64,
    /// The pinned realm, 16 bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub realm: Vec<u8>,
    /// The audience: the endpoint authority that will accept the session.
    #[prost(string, tag = "6")]
    pub audience: String,
    /// The login transaction, 16 bytes.
    #[prost(bytes = "vec", tag = "7")]
    pub transaction: Vec<u8>,
    /// The broker's CSPRNG nonce, 32 bytes; a result echoes it.
    #[prost(bytes = "vec", tag = "8")]
    pub state_nonce: Vec<u8>,
    /// The configuration generation pinned at begin.
    #[prost(uint64, tag = "9")]
    pub config_generation: u64,
    /// The per-step deadline.
    #[prost(uint32, tag = "10")]
    pub deadline_ms: u32,
    /// The broker's trusted time (SEAM-06), Unix milliseconds.
    #[prost(uint64, tag = "11")]
    pub now_ms: u64,
}

/// One call's body: the invocation and the method's fields (`mechanism` for `BEGIN`, `step` and `response` for
/// `CHALLENGE` and `COMPLETE`; every other field empty).
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct Request {
    /// The pinned facts.
    #[prost(message, optional, tag = "1")]
    pub invocation: Option<Invocation>,
    /// `BEGIN`: the mechanism.
    #[prost(string, tag = "2")]
    pub mechanism: String,
    /// `CHALLENGE`/`COMPLETE`: the step being answered, 1-based.
    #[prost(uint32, tag = "3")]
    pub step: u32,
    /// `CHALLENGE`/`COMPLETE`: the client's response, at most [`MAX_RESPONSE`] bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub response: Vec<u8>,
}

/// The mechanisms a provider offers (`DISCOVER`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Mechanisms {
    /// Their names, at most 16.
    #[prost(string, repeated, tag = "1")]
    pub names: Vec<String>,
}

/// A further step for the client (`Continue`).
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct ChallengeStep {
    /// The step the client answers next.
    #[prost(uint32, tag = "1")]
    pub step: u32,
    /// The opaque challenge, at most 16 KiB.
    #[prost(bytes = "vec", tag = "2")]
    pub challenge: Vec<u8>,
}

/// A verified identity (§3.6 `AuthenticationResult`): never a role, grant, namespace or session.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct AuthenticationResult {
    /// The issuer, 1-1024 bytes, byte-exact.
    #[prost(bytes = "vec", tag = "1")]
    pub issuer: Vec<u8>,
    /// The stable subject, byte-exact.
    #[prost(bytes = "vec", tag = "2")]
    pub subject: Vec<u8>,
    /// The realm; equal to the pinned realm.
    #[prost(bytes = "vec", tag = "3")]
    pub realm: Vec<u8>,
    /// When the subject authenticated (the invocation's `now_ms`).
    #[prost(uint64, tag = "4")]
    pub auth_time_ms: u64,
    /// The assurance level, 1-3.
    #[prost(uint32, tag = "5")]
    pub aal: u32,
    /// The factors satisfied, as SEAM-14 §3.6 `FactorSet` bits ([`FACTOR_PUBLIC_KEY`]).
    #[prost(uint32, tag = "6")]
    pub factors: u32,
    /// When the result expires.
    #[prost(uint64, tag = "7")]
    pub expires_at_ms: u64,
    /// SHA-256 of the bounded protocol evidence, for audit.
    #[prost(bytes = "vec", tag = "8")]
    pub evidence_digest: Vec<u8>,
    /// The invocation's `state_nonce`, echoed.
    #[prost(bytes = "vec", tag = "9")]
    pub state_nonce_echo: Vec<u8>,
}

/// The `public_key` factor: SEAM-14 §3.6 `FactorSet` bit 1 (bit 0 is `password`), the row naming OD-AUZ-13 (a).
pub const FACTOR_PUBLIC_KEY: u32 = 1 << 1;

/// Why a step failed (§3.6 `ProviderFailure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FailureKind {
    /// Never sent.
    Unspecified = 0,
    /// The credential did not verify (one answer, whatever failed: no user-existence oracle).
    InvalidCredentials = 1,
    /// The challenge expired.
    Expired = 2,
    /// The transaction is unknown, already used, or bound to other pinned facts.
    Replay = 3,
    /// The provider's own configuration is unusable.
    Misconfigured = 4,
    /// The provider cannot answer now.
    Upstream = 5,
}

/// A provider's answer.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Response {
    /// Exactly one outcome.
    #[prost(oneof = "Outcome", tags = "1, 2, 3, 4, 5")]
    pub outcome: Option<Outcome>,
}

/// The outcome of one call (§3.6 `ProviderResponse`).
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum Outcome {
    /// `DISCOVER`.
    #[prost(message, tag = "1")]
    Mechanisms(Mechanisms),
    /// A further step.
    #[prost(message, tag = "2")]
    Continue(ChallengeStep),
    /// Verified.
    #[prost(message, tag = "3")]
    Verified(AuthenticationResult),
    /// Failed ([`FailureKind`]).
    #[prost(enumeration = "FailureKind", tag = "4")]
    Failed(i32),
    /// The operation is not supported; never success (INV-AUZ-09).
    #[prost(bool, tag = "5")]
    Unsupported(bool),
}

// Credential material (a step response, a challenge, the broker's nonce, evidence) never reaches a log or a panic
// message: these bodies print lengths and plain facts only (nv-stx6's SEAM-16 hardening; SEAM-08's CredentialAnswer).
impl core::fmt::Debug for Invocation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Invocation")
            .field("api", &(self.api_major, self.api_minor))
            .field("provider_generation", &self.provider_generation)
            .field("audience", &self.audience)
            .field("config_generation", &self.config_generation)
            .field("deadline_ms", &self.deadline_ms)
            .field("now_ms", &self.now_ms)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for Request {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Request")
            .field("invocation", &self.invocation)
            .field("mechanism", &self.mechanism)
            .field("step", &self.step)
            .field("response_len", &self.response.len())
            .finish()
    }
}

impl core::fmt::Debug for ChallengeStep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChallengeStep")
            .field("step", &self.step)
            .field("challenge_len", &self.challenge.len())
            .finish()
    }
}

impl core::fmt::Debug for AuthenticationResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthenticationResult")
            .field("issuer_len", &self.issuer.len())
            .field("subject_len", &self.subject.len())
            .field("auth_time_ms", &self.auth_time_ms)
            .field("aal", &self.aal)
            .field("factors", &self.factors)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl Response {
    /// A response holding `outcome`.
    #[must_use]
    pub fn of(outcome: Outcome) -> Self {
        Self {
            outcome: Some(outcome),
        }
    }

    /// A failure.
    #[must_use]
    pub fn failed(kind: FailureKind) -> Self {
        Self::of(Outcome::Failed(kind as i32))
    }
}

/// Decodes `bytes` as `M` and refuses it unless it re-encodes to exactly `bytes`: an unknown field, a repeated
/// scalar, a default value written out or any other non-canonical form is refused (INV-AUZ-08).
///
/// # Errors
/// [`crate::error::AuthError::InvalidInput`].
pub fn decode_strict<M: Message + Default>(bytes: &[u8]) -> Result<M, crate::error::AuthError> {
    let m = M::decode(bytes).map_err(|_| crate::error::AuthError::InvalidInput)?;
    if m.encode_to_vec() != bytes {
        return Err(crate::error::AuthError::InvalidInput);
    }
    Ok(m)
}

/// The domain tag of [`ref_keypair_message`].
pub const REF_KEYPAIR_DOMAIN: &[u8] = b"nv-stx/authn/ref-keypair/v1";

/// The bytes a `ref-keypair` client signs with its Ed25519 key: the domain tag, `0x00`, then the transaction (16),
/// the state nonce (32), the realm (16), the audience's length (u16 big-endian) and bytes, and the provider's
/// challenge (32). Every pinned fact is in it, so a signature answers one transaction for one realm and audience only.
///
/// # Errors
/// [`crate::error::AuthError::InvalidInput`] when a fixed-size field has another length or the audience is longer
/// than 65,535 bytes.
pub fn ref_keypair_message(
    inv: &Invocation,
    challenge: &[u8],
) -> Result<Vec<u8>, crate::error::AuthError> {
    let bad = || crate::error::AuthError::InvalidInput;
    if inv.transaction.len() != 16
        || inv.state_nonce.len() != 32
        || inv.realm.len() != 16
        || challenge.len() != 32
    {
        return Err(bad());
    }
    let aud = u16::try_from(inv.audience.len()).map_err(|_| bad())?;
    let mut m = Vec::with_capacity(
        REF_KEYPAIR_DOMAIN.len() + 1 + 16 + 32 + 16 + 2 + inv.audience.len() + 32,
    );
    m.extend_from_slice(REF_KEYPAIR_DOMAIN);
    m.push(0);
    m.extend_from_slice(&inv.transaction);
    m.extend_from_slice(&inv.state_nonce);
    m.extend_from_slice(&inv.realm);
    m.extend_from_slice(&aud.to_be_bytes());
    m.extend_from_slice(inv.audience.as_bytes());
    m.extend_from_slice(challenge);
    Ok(m)
}

/// A `ref-keypair` step response: the subject's length (one byte, 1-255), the subject, and the 64-byte Ed25519
/// signature over [`ref_keypair_message`].
#[must_use]
pub fn ref_keypair_response(subject: &[u8], signature: &[u8; 64]) -> Option<Vec<u8>> {
    let n = u8::try_from(subject.len()).ok().filter(|n| *n > 0)?;
    let mut r = Vec::with_capacity(1 + subject.len() + 64);
    r.push(n);
    r.extend_from_slice(subject);
    r.extend_from_slice(signature);
    Some(r)
}

/// Whether `signature` is `public_key`'s Ed25519 signature of `message`.
#[must_use]
pub fn verify_ref_keypair(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, public_key)
        .verify(message, signature)
        .is_ok()
}

/// A fresh 32-byte `ref-keypair` challenge from the system CSPRNG.
///
/// # Errors
/// [`crate::error::AuthError::DependencyUnavailable`] when the CSPRNG fails.
pub fn new_challenge() -> Result<[u8; 32], crate::error::AuthError> {
    use aws_lc_rs::rand::SecureRandom as _;
    let mut c = [0u8; 32];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut c)
        .map_err(|_| crate::error::AuthError::DependencyUnavailable)?;
    Ok(c)
}

/// SHA-256 of a `ref-keypair` step's evidence: the signed message, then the signature.
#[must_use]
pub fn ref_keypair_evidence_digest(message: &[u8], signature: &[u8; 64]) -> [u8; 32] {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(message);
    ctx.update(signature);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// The subject and signature of a `ref-keypair` step response, or `None` for any other shape.
#[must_use]
pub fn parse_ref_keypair_response(r: &[u8]) -> Option<(&[u8], &[u8; 64])> {
    let (&n, rest) = r.split_first()?;
    let n = usize::from(n);
    if n == 0 || rest.len() != n + 64 {
        return None;
    }
    let (subject, sig) = rest.split_at(n);
    Some((subject, sig.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inv() -> Invocation {
        Invocation {
            api_major: 1,
            api_minor: 0,
            provider_instance: vec![1; 16],
            provider_generation: 1,
            realm: vec![2; 16],
            audience: "node:nd_test".to_owned(),
            transaction: vec![3; 16],
            state_nonce: vec![4; 32],
            config_generation: 1,
            deadline_ms: 10_000,
            now_ms: 1_800_000_000_000,
        }
    }

    /// ALLOW: a canonical body round-trips. DENY: an unknown field appended, and a default value written out.
    #[test]
    fn decode_strict_refuses_unknown_and_non_canonical_fields() {
        let r = Response::failed(FailureKind::Replay);
        let b = r.encode_to_vec();
        assert_eq!(decode_strict::<Response>(&b).ok(), Some(r));
        let mut unknown = b.clone();
        unknown.extend_from_slice(&[0x50, 0x01]); // field 10, varint 1
        assert!(decode_strict::<Response>(&unknown).is_err());
        // field 3 (step) written out as 0, which canonical proto3 omits
        assert!(decode_strict::<Request>(&[0x18, 0x00]).is_err());
    }

    /// The signed message binds every pinned fact: changing any one changes it; wrong lengths are refused.
    #[test]
    fn ref_keypair_message_binds_every_pinned_fact() {
        let base = ref_keypair_message(&inv(), &[9; 32]).unwrap_or_default();
        assert!(base.starts_with(REF_KEYPAIR_DOMAIN));
        let mut changed = Vec::new();
        for f in [
            |i: &mut Invocation| i.transaction[0] ^= 1,
            |i: &mut Invocation| i.state_nonce[0] ^= 1,
            |i: &mut Invocation| i.realm[0] ^= 1,
            |i: &mut Invocation| i.audience.push('x'),
        ] {
            let mut i = inv();
            f(&mut i);
            changed.push(ref_keypair_message(&i, &[9; 32]).unwrap_or_default());
        }
        changed.push(ref_keypair_message(&inv(), &[8; 32]).unwrap_or_default());
        assert!(changed.iter().all(|m| *m != base && !m.is_empty()));
        let mut short = inv();
        short.state_nonce.pop();
        assert!(ref_keypair_message(&short, &[9; 32]).is_err());
        assert!(ref_keypair_message(&inv(), &[9; 31]).is_err());
    }

    #[test]
    fn debug_prints_lengths_never_credential_bytes() {
        let r = Request {
            invocation: Some(inv()),
            mechanism: REF_KEYPAIR.to_owned(),
            step: 1,
            response: b"SECRETRESPONSE".to_vec(),
        };
        let s = format!("{r:?}");
        assert!(s.contains("response_len: 14"), "{s}");
        assert!(!s.contains("SECRET") && !s.contains("state_nonce"), "{s}");
        let c = ChallengeStep {
            step: 1,
            challenge: vec![0xAB; 32],
        };
        assert!(!format!("{c:?}").contains("171"));
    }

    #[test]
    fn ref_keypair_response_round_trips_and_refuses_other_shapes() {
        let r = ref_keypair_response(b"alice", &[7; 64]).unwrap_or_default();
        assert_eq!(
            parse_ref_keypair_response(&r),
            Some((&b"alice"[..], &[7; 64]))
        );
        assert!(ref_keypair_response(b"", &[7; 64]).is_none());
        assert!(parse_ref_keypair_response(&r[..r.len() - 1]).is_none());
        assert!(parse_ref_keypair_response(&[0]).is_none());
    }
}
