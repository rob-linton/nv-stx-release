//! The CP-019 nv-stx-lb metadata adapter server (SEAM-03 §3.16; SEAM-08 C2), D36 D12 part 2a: `LookupCredential`.
//!
//! The adapter answers SEAM-03's closed operation set over the logical messages of `md-lb-adapter.v1.proto`
//! (`nv_stx_metadata::lb_adapter::wire`). SEAM-08's `meta.proto` and its transport carry them, and they hand the
//! adapter the **authenticated** peer (`ServiceInstanceRef`); the adapter never trusts a request field for the
//! caller's identity.
//!
//! This slice serves `LookupCredential` only. `ReadPolicyState` and `ResolveRead` wait on their prerequisites
//! (SEAM-03 §3.16 "Single-node skeleton subset", OD-MD-29).
//!
//! The §3.16 acceptance rule needs two facts with no record codec yet: an endpoint's namespace at its current
//! generation (EndpointRecord `0x19`, SEAM-12) and the LB member's ServiceAssignment (`0x0E`, SEAM-11). Here they are
//! the ports [`EndpointDirectory`] and [`ServiceAssignments`]. In the single-node skeleton they are fixtures; the
//! record-backed implementations come with those seams' bodies. The credential itself comes from SEAM-14's
//! [`CredentialAuthority`], which alone opens the sealed secret.

use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::CredentialAuthority;
use nv_stx_errors::{NvStxError, auz, err};
use nv_stx_metadata::lb_adapter::wire;
use nv_stx_metadata::lb_adapter::{CredentialAnswer, SigningKey};
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::EndpointId;
use nv_stx_types::{NamespaceScope, ServiceInstanceRef, ServiceRole};
use zeroize::Zeroizing;

/// An endpoint's namespace at its current generation (SEAM-12 §3.8 EndpointRecord; SEAM-03 §3.16 acceptance rule).
// SEAM-03 INV-MD-61 OD-MD-29: a skeleton port; its only implementations are sealed test-doubles fixtures until the
// EndpointRecord body (owner SEAM-12) replaces them
pub trait EndpointDirectory: Send + Sync {
    /// The `(tenant, namespace)` of `endpoint` if `generation` is its current generation; `None` for an unknown
    /// endpoint or any other generation. Never a guess and never a fallback.
    fn namespace_of(
        &self,
        endpoint: &EndpointId,
        generation: EndpointGeneration,
    ) -> Option<NamespaceScope>;
}

/// Whether an LB member is assigned to a namespace (SEAM-11 ServiceAssignment; SEAM-03 §3.16 acceptance rule).
// SEAM-03 INV-MD-61 OD-MD-29: a skeleton port; its only implementations are sealed test-doubles fixtures until the
// ServiceAssignment body (owner SEAM-11) replaces them
pub trait ServiceAssignments: Send + Sync {
    /// True only when `peer` holds a current assignment for `scope`.
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool;
}

/// The adapter server over its ports.
pub struct LbAdapter<E, S, C> {
    endpoints: E,
    assignments: S,
    credentials: C,
}

fn error(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

fn not_assigned() -> NvStxError {
    error(auz::AUZ_SERVICE_NOT_ASSIGNED)
}

/// SEAM-14 `AuthError` to its registered code. `InvalidInput` (a date or region outside SEAM-07's bounds) is a
/// malformed request.
fn auth_error(e: AuthError) -> NvStxError {
    error(match e {
        AuthError::CredentialUnknown => auz::AUZ_CREDENTIAL_UNKNOWN,
        AuthError::CredentialRevoked => auz::AUZ_CREDENTIAL_REVOKED,
        AuthError::ServiceNotAssigned => auz::AUZ_SERVICE_NOT_ASSIGNED,
        AuthError::TimeUntrusted => auz::AUZ_TIME_UNTRUSTED,
        AuthError::DependencyUnavailable => auz::AUZ_DEPENDENCY_UNAVAILABLE,
        AuthError::LoginFailed => auz::AUZ_LOGIN_FAILED,
        AuthError::InvalidInput => err::ERR_MALFORMED_MESSAGE,
        // SEAM-20 INV-ERR-01: an AuthError this adapter does not know yet fails closed as an internal error, never as
        // an answer
        _ => err::ERR_INTERNAL,
    })
}

impl<E: EndpointDirectory, S: ServiceAssignments, C: CredentialAuthority> LbAdapter<E, S, C> {
    /// Composes the adapter.
    pub fn new(endpoints: E, assignments: S, credentials: C) -> Self {
        Self {
            endpoints,
            assignments,
            credentials,
        }
    }

    /// C2 `LookupCredential` (SEAM-08 method 4): the encoded `CredentialAnswer` for one encoded
    /// `LookupCredentialRequest` from the authenticated `peer`. The bytes hold the signing key and are wiped on drop.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: the request is outside its fixed §3.16 shape (refused before any lookup), or its date
    ///   or region is outside SEAM-07's bounds.
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: the peer is not nv-stx-lb, the endpoint is unknown or not at that generation, or
    ///   the peer is not assigned to the endpoint's namespace. All three give the same answer.
    /// - `AUZ_CREDENTIAL_UNKNOWN`: the access key is unknown in that namespace, whether it exists elsewhere or nowhere.
    /// - `AUZ_CREDENTIAL_REVOKED`, `AUZ_TIME_UNTRUSTED`, `AUZ_DEPENDENCY_UNAVAILABLE`: from the credential authority.
    pub fn lookup_credential(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any lookup
        let req = wire::decode_lookup_credential(request)
            .map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        // SEAM-14 INV-AUZ-19: only nv-stx-lb receives date-scoped signing keys; checked before any lookup
        if peer.role != ServiceRole::Lb {
            return Err(not_assigned());
        }
        // SEAM-14 INV-AUZ-18: the credential is looked up only under the namespace of the named endpoint at its
        // current generation; an unknown endpoint and a stale generation answer like an unassigned one
        let scope = self
            .endpoints
            .namespace_of(&req.endpoint, req.endpoint_generation)
            .ok_or_else(not_assigned)?;
        // SEAM-03 INV-MD-61 OD-MD-29: a namespace-scoped request needs the LB member's ServiceAssignment for that
        // namespace
        if !self.assignments.is_assigned(peer, &scope) {
            return Err(not_assigned());
        }
        let derived = self
            .credentials
            .derive(scope, &req.access_key_id, req.date, &req.region, peer)
            .map_err(auth_error)?;
        let answer = CredentialAnswer {
            // borrowed from the authority's Zeroizing key; no by-value temporary of the key (nv-stx review on #493)
            k_signing: SigningKey::from_bytes(&derived.k_signing),
            credential: derived.credential,
            principal: derived.principal,
            namespace_id: derived.namespace_id,
            restriction: derived.restriction.map(|r| {
                (
                    r.buckets().to_vec(),
                    r.actions().iter().map(|a| a.as_str().to_string()).collect(),
                )
            }),
            not_after_ms: derived.not_after_ms,
        };
        // SEAM-03 INV-MD-34: an answer never crosses into another namespace's endpoint
        if answer.check_namespace(&scope.namespace).is_err() {
            // the authority answered for a namespace other than the one it was asked for: an invariant broke. The
            // record names the endpoint and both namespaces, never the key
            tracing::error!(
                endpoint = ?req.endpoint,
                endpoint_namespace = ?scope.namespace,
                answer_namespace = ?answer.namespace_id,
                "md.lb_adapter: credential answer for another namespace refused"
            );
            return Err(not_assigned());
        }
        encode_answer(&answer)
    }
}

/// The encoded answer. A failure here is an answer the authority should never have produced (its restriction lists
/// are bounded at the source), so it is an internal error, not a malformed request (nv-stx review on #493).
fn encode_answer(answer: &CredentialAnswer) -> Result<Zeroizing<Vec<u8>>, NvStxError> {
    wire::encode_credential_answer(answer).map_err(|_| error(err::ERR_INTERNAL))
}

#[cfg(test)]
#[path = "lb_adapter_tests.rs"]
mod tests;
