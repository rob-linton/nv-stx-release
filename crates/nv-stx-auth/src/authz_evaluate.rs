//! The `internal.auz.evaluate` request and result bodies (`schemas/rpc/auz/authz-evaluate.v1.proto`; nv-stx7's SEAM-14
//! owner ruling of 15 November 2026): the hand-written prost mirror, the agent's encoder and decoder, and storage's.
//! Every byte of the format lives in this one module.
//!
//! - **Request.** [`EvaluateRequest`]: the dispatch's request ID, the verified cluster session's principal and the
//!   `state_generation` it was verified at, the action, and the route's target chain `[tenant, namespace]` from the
//!   matched path. Storage decodes it with [`decode_request`]: a body over [`MAX_BODY`], or one that does not decode
//!   whole into those types, is refused (`ERR_MALFORMED_MESSAGE`).
//! - **Result.** One of four outcomes ([`Outcome`]) with the request echoed ([`Echo`]). `CONCEALED` covers every
//!   "no" (no binding, a role without the action, another tenant's namespace, an unknown namespace) in one encoding:
//!   its echo carries `policy_generation` 0, so a namespace that exists answers byte for byte like one that does not.
//!   `DENIED` (5) is reserved for a visible 403 and refused at decode while nothing sends it.
//! - **The agent's check.** [`decode_result`] refuses anything it cannot read whole; [`Answer::checked`] compares the
//!   echo with the request it sent, and any mismatch is [`EchoMismatch`] (the caller answers `ERR_INTERNAL`, never an
//!   allow). Only [`Answer::Allow`] permits anything.
//!
//! Nothing here logs.

use core::fmt;

use nv_stx_types::action::ActionId;
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use prost::Message as _;

/// The dispatch operation.
pub const OP_EVALUATE: &str = "internal.auz.evaluate";

/// The largest request body storage reads (the ruling's fixed cap): 4 KiB.
pub const MAX_BODY: usize = 4096;

/// `AuthzEvaluateRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuthzEvaluateRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    pub principal: Option<AuthzPrincipal>,
    #[prost(string, tag = "3")]
    pub action: String,
    #[prost(message, optional, tag = "4")]
    pub target: Option<AuthzTargetWire>,
}

/// `AuthzPrincipal`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuthzPrincipal {
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub principal_state_generation: u64,
}

/// `AuthzTarget`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuthzTargetWire {
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
}

/// `AuthzEvaluateOutcome`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AuthzEvaluateOutcome {
    Unspecified = 0,
    Allow = 1,
    Concealed = 2,
    Stale = 3,
    Unavailable = 4,
    /// Reserved for a visible 403; never sent, refused at decode.
    Denied = 5,
}

/// `AuthzEvaluateResult`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuthzEvaluateResult {
    #[prost(enumeration = "AuthzEvaluateOutcome", tag = "1")]
    pub outcome: i32,
    #[prost(message, optional, tag = "2")]
    pub echo: Option<AuthzEvaluateEcho>,
    #[prost(string, tag = "3")]
    pub unavailable_code: String,
}

/// `AuthzEvaluateEcho`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct AuthzEvaluateEcho {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub principal_id: Vec<u8>,
    #[prost(string, tag = "3")]
    pub action: String,
    #[prost(bytes = "vec", tag = "4")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub namespace_id: Vec<u8>,
    #[prost(uint64, tag = "6")]
    pub policy_generation: u64,
}

/// One evaluate request, typed. The agent builds it from the verified session and the matched path only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluateRequest {
    /// The dispatch's request ID (never zero).
    pub request_id: [u8; 16],
    /// The verified session's principal.
    pub principal: PrincipalId,
    /// The `state_generation` the session was verified at.
    pub principal_state_generation: PrincipalStateGeneration,
    /// The action asked.
    pub action: ActionId,
    /// The target chain's tenant, from the matched path.
    pub tenant: TenantId,
    /// The target chain's namespace, from the matched path.
    pub namespace: NamespaceId,
}

/// A body the decoder refused (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed internal.auz.evaluate body")
    }
}

impl std::error::Error for Malformed {}

fn id16(b: &[u8]) -> Result<[u8; 16], Malformed> {
    <[u8; 16]>::try_from(b).map_err(|_| Malformed)
}

/// The request's body bytes.
#[must_use]
pub fn encode_request(r: &EvaluateRequest) -> Vec<u8> {
    AuthzEvaluateRequest {
        request_id: r.request_id.to_vec(),
        principal: Some(AuthzPrincipal {
            principal_id: r.principal.as_bytes().to_vec(),
            principal_state_generation: r.principal_state_generation.get(),
        }),
        action: r.action.as_str().to_owned(),
        target: Some(AuthzTargetWire {
            tenant_id: r.tenant.as_bytes().to_vec(),
            namespace_id: r.namespace.as_bytes().to_vec(),
        }),
    }
    .encode_to_vec()
}

/// Storage's reading of a request body.
///
/// # Errors
/// [`Malformed`]: over [`MAX_BODY`], not a protobuf `AuthzEvaluateRequest`, a missing principal or target, an ID that
/// is not 16 bytes or not of its kind, a zero `state_generation`, or an action that is not an `ActionId`.
pub fn decode_request(body: &[u8]) -> Result<EvaluateRequest, Malformed> {
    if body.len() > MAX_BODY {
        return Err(Malformed);
    }
    let r = AuthzEvaluateRequest::decode(body).map_err(|_| Malformed)?;
    let p = r.principal.ok_or(Malformed)?;
    let t = r.target.ok_or(Malformed)?;
    let request_id = id16(&r.request_id)?;
    if request_id == [0; 16] {
        return Err(Malformed);
    }
    Ok(EvaluateRequest {
        request_id,
        principal: PrincipalId::from_bytes(id16(&p.principal_id)?).map_err(|_| Malformed)?,
        principal_state_generation: PrincipalStateGeneration::new(p.principal_state_generation)
            .ok_or(Malformed)?,
        action: r.action.parse().map_err(|_| Malformed)?,
        tenant: TenantId::from_bytes(id16(&t.tenant_id)?).map_err(|_| Malformed)?,
        namespace: NamespaceId::from_bytes(id16(&t.namespace_id)?).map_err(|_| Malformed)?,
    })
}

/// Why storage answers `UNAVAILABLE` (the code it names).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// Metadata quorum loss: `MD_QUORUM_UNAVAILABLE` (SEAM-14 §6 keeps it).
    Quorum,
    /// Anything else (a store failure, no qualified time where a time-limited binding needs it, admission, a deadline):
    /// `AUZ_DEPENDENCY_UNAVAILABLE`.
    Dependency,
}

impl Unavailable {
    /// The registered code's name (`schemas/errors`; this crate links no `nv-stx-errors`, so the tests hold the two
    /// spellings equal to the registry's).
    #[must_use]
    pub const fn code_name(self) -> &'static str {
        match self {
            Self::Quorum => "MD_QUORUM_UNAVAILABLE",
            Self::Dependency => "AUZ_DEPENDENCY_UNAVAILABLE",
        }
    }

    fn of_name(name: &str) -> Option<Self> {
        [Self::Quorum, Self::Dependency]
            .into_iter()
            .find(|u| u.code_name() == name)
    }
}

/// One answer, typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Allowed, at the namespace policy generation the decision read (>= 1).
    Allow {
        /// The NsPolicy generation read.
        policy_generation: u64,
    },
    /// Concealed: rendered as an unknown namespace.
    Concealed,
    /// The principal's state generation moved: re-resolve once, ask once more.
    Stale,
    /// 503, retryable.
    Unavailable(Unavailable),
}

/// Storage's result body for `answer` to `request` (echoed whole; `policy_generation` only with `Allow`).
#[must_use]
pub fn encode_result(request: &EvaluateRequest, answer: Answer) -> Vec<u8> {
    let (outcome, policy_generation, unavailable_code) = match answer {
        Answer::Allow { policy_generation } => (
            AuthzEvaluateOutcome::Allow,
            policy_generation,
            String::new(),
        ),
        Answer::Concealed => (AuthzEvaluateOutcome::Concealed, 0, String::new()),
        Answer::Stale => (AuthzEvaluateOutcome::Stale, 0, String::new()),
        Answer::Unavailable(u) => (
            AuthzEvaluateOutcome::Unavailable,
            0,
            u.code_name().to_owned(),
        ),
    };
    AuthzEvaluateResult {
        outcome: outcome as i32,
        echo: Some(AuthzEvaluateEcho {
            request_id: request.request_id.to_vec(),
            principal_id: request.principal.as_bytes().to_vec(),
            action: request.action.as_str().to_owned(),
            tenant_id: request.tenant.as_bytes().to_vec(),
            namespace_id: request.namespace.as_bytes().to_vec(),
            policy_generation,
        }),
        unavailable_code,
    }
    .encode_to_vec()
}

/// A decoded result: the answer and its echo, not yet checked against the request.
#[derive(Clone, Debug, PartialEq)]
pub struct Decoded {
    answer: Answer,
    echo: AuthzEvaluateEcho,
}

/// The echo did not repeat the request (the agent answers `ERR_INTERNAL`, never an allow).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EchoMismatch;

impl fmt::Display for EchoMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("internal.auz.evaluate answer does not echo the request")
    }
}

impl std::error::Error for EchoMismatch {}

impl Decoded {
    /// The answer, only when the echo repeats `request` field for field.
    ///
    /// # Errors
    /// [`EchoMismatch`] on any difference.
    pub fn checked(self, request: &EvaluateRequest) -> Result<Answer, EchoMismatch> {
        let e = &self.echo;
        // SEAM-14 INV-AUZ-15: (nv-stx7's ruling) an answer is only for the request it echoes; anything else fails closed
        let same = e.request_id.as_slice() == request.request_id.as_slice()
            && e.principal_id.as_slice() == request.principal.as_bytes().as_slice()
            && e.action == request.action.as_str()
            && e.tenant_id.as_slice() == request.tenant.as_bytes().as_slice()
            && e.namespace_id.as_slice() == request.namespace.as_bytes().as_slice();
        if same {
            Ok(self.answer)
        } else {
            Err(EchoMismatch)
        }
    }
}

/// The agent's reading of a result body.
///
/// # Errors
/// [`Malformed`]: not a protobuf `AuthzEvaluateResult`, an unset, unknown or reserved (`DENIED`) outcome, no echo, an
/// `ALLOW` without a policy generation, a policy generation on any other outcome, an `UNAVAILABLE` without a known
/// code, or a code on any other outcome.
pub fn decode_result(body: &[u8]) -> Result<Decoded, Malformed> {
    let r = AuthzEvaluateResult::decode(body).map_err(|_| Malformed)?;
    let echo = r.echo.ok_or(Malformed)?;
    let outcome = AuthzEvaluateOutcome::try_from(r.outcome).map_err(|_| Malformed)?;
    let unavailable = (!r.unavailable_code.is_empty()).then_some(r.unavailable_code.as_str());
    let answer = match (outcome, echo.policy_generation, unavailable) {
        (AuthzEvaluateOutcome::Allow, g, None) if g != 0 => Answer::Allow {
            policy_generation: g,
        },
        (AuthzEvaluateOutcome::Concealed, 0, None) => Answer::Concealed,
        (AuthzEvaluateOutcome::Stale, 0, None) => Answer::Stale,
        (AuthzEvaluateOutcome::Unavailable, 0, Some(c)) => {
            Answer::Unavailable(Unavailable::of_name(c).ok_or(Malformed)?)
        }
        _ => return Err(Malformed),
    };
    Ok(Decoded { answer, echo })
}

#[cfg(test)]
#[path = "authz_evaluate_tests.rs"]
mod tests;
