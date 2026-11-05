//! The lb's C2 META client (WP-D0-16 P5-3d-1; plan `PLANS/implementation/notes/WP-D0-16-P5-3d-s3-pipeline.md` §3
//! P5-3d-1): `LookupCredential` (method 4), `ReadPolicyState` (method 8, only with feature bit 15 negotiated) and
//! `ResolveRead` (method 1), each one unary stream on the storage session ([`crate::session::streams`]).
//!
//! Each call, in order, through the owners' code and never a second copy of it:
//! 1. the body: SEAM-03's `nv_stx_metadata::lb_adapter::wire::encode_*` (its shape check first);
//! 2. the envelope: the caller's [`MetaHeader`] (SEAM-08 §3.4; the generation fields are the caller's: this module
//!    invents none), checked with `nv_stx_rpc::meta::validate_meta_envelope` against the negotiated features before it
//!    is sent, so method 8 without bit 15 is refused here and never sent (SEAM-08 INV-RPC-05);
//! 3. one REQUEST with END_STREAM, then the stream's RESPONSE within the envelope's own `budget_ms` (SEAM-08
//!    INV-RPC-27); a unary call's RESPONSE is terminal, so it must carry END_STREAM;
//! 4. `nv_stx_rpc::meta::take_response_body`: an `OK` answer's own body, within its bound, into a zeroizing buffer; a
//!    non-`OK` answer without a body is its `ErrorStatus`, classified by SEAM-20's `map::rpc` decoder as a read and
//!    returned with its code unchanged (SEAM-08 §3.28 "Responses"); anything else is refused;
//! 5. SEAM-03's strict `decode_*` (the credential answer against the endpoint's namespace, the policy answer against
//!    its request, the read plan against its window).
//!
//! The signing key of a `CredentialAnswer` stays in `Zeroizing` buffers and SEAM-03's `SigningKey`; nothing here logs a
//! body, a key or an object key (SEAM-08 INV-RPC-19).

use core::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use nv_stx_errors::map::rpc::{Call, DecodedStatus, decode_missing, decode_status};
use nv_stx_errors::{ErrorCode, NvStxError, auz};
use nv_stx_metadata::lb_adapter::wire;
use nv_stx_metadata::lb_adapter::{
    CredentialAnswer, LbReadPlan, LookupCredential, PolicyStateAnswer, ReadPolicyState, ResolveRead,
};
use nv_stx_rpc::exec::service;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::meta::{self as rpc_meta, method};
use nv_stx_rpc::proto;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::id::{NamespaceId, RequestId};
use prost::Message as _;
use zeroize::Zeroizing;

use crate::session::streams::{Client, Ending, Inbound, OpenError};
use crate::signing::CredentialFetch;

/// The request header of one META call (SEAM-08 §3.4, §3.5). Every value is the caller's: the `RequestId` from the lb
/// kernel's minter, the scope and generations from the endpoint and namespace view (plan §6 Q1), the budget left of
/// the client request's deadline, its `TraceContext` and the configuration generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetaHeader {
    /// SEAM-02 `RequestId`.
    pub(crate) request_id: RequestId,
    /// SEAM-08 `EnvelopeScope`: the namespace this stream binds (INV-RPC-01).
    pub(crate) scope: proto::EnvelopeScope,
    /// The relative budget, in milliseconds: sent as `budget_ms`, and the lb's own wait for the answer.
    pub(crate) budget_ms: NonZeroU32,
    /// SEAM-18 `TraceContext` v1.
    pub(crate) trace: [u8; 32],
    /// SEAM-19 `ConfigGeneration`.
    pub(crate) config_generation: NonZeroU64,
}

/// Why a META call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MetaError {
    /// Refused by the lb before anything was sent: `status` names the SEAM-08 rule.
    Refused {
        /// The status of the rule.
        status: RpcStatus,
        /// The rule.
        rule: &'static str,
    },
    /// Storage answered non-`OK`: its status and its `ErrorStatus` as SEAM-20 classified it, code unchanged.
    Peer {
        /// The answer's `RpcStatus` (`None` for an unknown number).
        status: Option<RpcStatus>,
        /// The decoded `ErrorStatus`.
        error: Box<DecodedStatus>,
    },
    /// The answer broke a carriage or SEAM-03 shape rule: it is never used.
    Malformed {
        /// The rule.
        rule: &'static str,
    },
    /// No answer within the call's budget.
    Timeout,
    /// The stream ended without an answer.
    Lost(Ending),
}

impl MetaError {
    /// A stable class name for logs.
    pub(crate) fn class(&self) -> &'static str {
        match self {
            MetaError::Refused { .. } => "refused",
            MetaError::Peer { .. } => "peer",
            MetaError::Malformed { .. } => "malformed",
            MetaError::Timeout => "timeout",
            MetaError::Lost(_) => "lost",
        }
    }

    /// The SEAM-20 code of a credential lookup that failed this way (the signing path's codes): storage's own code
    /// unchanged; an answer outside its shape `AUZ_PROVIDER_UNAVAILABLE` (as the cache's own shape check); no answer
    /// `AUZ_DEPENDENCY_UNAVAILABLE` (the uncached path's 503 in an outage).
    pub(crate) fn credential_code(&self) -> ErrorCode {
        match self {
            MetaError::Peer { error, .. } => error.code,
            MetaError::Malformed { .. } => auz::AUZ_PROVIDER_UNAVAILABLE,
            MetaError::Refused { .. } | MetaError::Timeout | MetaError::Lost(_) => {
                auz::AUZ_DEPENDENCY_UNAVAILABLE
            }
        }
    }
}

fn refused(status: RpcStatus, rule: &'static str) -> MetaError {
    MetaError::Refused { status, rule }
}

fn malformed(rule: &'static str) -> MetaError {
    MetaError::Malformed { rule }
}

impl From<OpenError> for MetaError {
    fn from(e: OpenError) -> MetaError {
        match e {
            // SEAM-08 INV-RPC-16: a full stream table refuses the call; it never evicts an open stream
            OpenError::TooManyStreams => refused(
                RpcStatus::ResourceExhausted,
                "the session's max_streams are open",
            ),
            OpenError::IdsExhausted => refused(
                RpcStatus::ResourceExhausted,
                "the session's stream ids are spent",
            ),
            OpenError::NotReady => refused(RpcStatus::Draining, "the session is draining"),
            OpenError::TooLarge => refused(
                RpcStatus::ProtocolViolation,
                "the envelope is over max_frame_body",
            ),
            OpenError::Lost => MetaError::Lost(Ending::Lost),
        }
    }
}

/// The C2 META client over the storage session.
#[derive(Clone, Debug)]
pub(crate) struct MetaClient {
    session: Client,
}

impl MetaClient {
    /// A client on `session`.
    pub(crate) fn new(session: Client) -> MetaClient {
        MetaClient { session }
    }

    /// C2 `LookupCredential` (method 4): the date- and region-scoped signing key of one access key, checked against
    /// the endpoint's namespace.
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn lookup_credential(
        &self,
        h: &MetaHeader,
        req: &LookupCredential,
        endpoint_namespace: &NamespaceId,
    ) -> Result<CredentialAnswer, MetaError> {
        // SEAM-08 INV-RPC-01: the stream binds the endpoint's namespace, the one the answer is checked against
        if h.scope.namespace.as_slice() != endpoint_namespace.as_bytes().as_slice() {
            return Err(refused(
                RpcStatus::NamespaceMismatch,
                "the envelope scope is not the endpoint's namespace",
            ));
        }
        let body = wire::encode_lookup_credential(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the LookupCredential request is outside its SEAM-03 shape",
            )
        })?;
        let bytes = self
            .call(
                h,
                method::LOOKUP_CREDENTIAL,
                proto::envelope::Body::LookupCredential(body),
            )
            .await?;
        // SEAM-03 INV-MD-34: the answer's shape and its namespace (the endpoint's), else it is never used
        wire::decode_credential_answer(&bytes, endpoint_namespace).map_err(|_| {
            fail(
                method::LOOKUP_CREDENTIAL,
                malformed("the CredentialAnswer is outside its SEAM-03 shape or namespace"),
            )
        })
    }

    /// C2 `ReadPolicyState` (method 8): the guard generations, bucket context, bucket policy and owners at one read
    /// timestamp. Refused locally, never sent, without feature bit 15 negotiated.
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn read_policy_state(
        &self,
        h: &MetaHeader,
        req: &ReadPolicyState,
    ) -> Result<PolicyStateAnswer, MetaError> {
        let body = wire::encode_read_policy_state(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ReadPolicyState request is outside its SEAM-03 shape",
            )
        })?;
        let bytes = self
            .call(
                h,
                method::READ_POLICY_STATE,
                proto::envelope::Body::ReadPolicyState(body),
            )
            .await?;
        wire::decode_policy_state_answer(&bytes, req).map_err(|_| {
            fail(
                method::READ_POLICY_STATE,
                malformed("the PolicyStateAnswer is outside its SEAM-03 shape or does not answer the request"),
            )
        })
    }

    /// C2 `ResolveRead` (method 1): the GET's authoritative lookup, as an `LbReadPlan`.
    ///
    /// # Errors
    /// [`MetaError`].
    pub(crate) async fn resolve_read(
        &self,
        h: &MetaHeader,
        req: &ResolveRead,
    ) -> Result<LbReadPlan, MetaError> {
        // SEAM-08 INV-RPC-01: the stream binds the namespace of the verified context it carries
        let s = &req.ctx.scope;
        if h.scope.namespace.as_slice() != s.namespace.as_bytes().as_slice()
            || h.scope.tenant.as_slice() != s.tenant.as_bytes().as_slice()
        {
            return Err(refused(
                RpcStatus::NamespaceMismatch,
                "the envelope scope is not the verified context's namespace",
            ));
        }
        let body = wire::encode_resolve_read(req).map_err(|_| {
            refused(
                RpcStatus::ProtocolViolation,
                "the ResolveRead request is outside its SEAM-03 shape",
            )
        })?;
        let bytes = self
            .call(
                h,
                method::RESOLVE_READ,
                proto::envelope::Body::ResolveRead(body),
            )
            .await?;
        wire::decode_lb_read_plan(&bytes, req.window_pages).map_err(|_| {
            fail(
                method::RESOLVE_READ,
                malformed("the LbReadPlan is outside its SEAM-03 shape or window"),
            )
        })
    }

    /// One unary META call: the envelope checked and sent, the answer's body handed over (module documentation, steps
    /// 2-4).
    async fn call(
        &self,
        h: &MetaHeader,
        method: u32,
        body: proto::envelope::Body,
    ) -> Result<Zeroizing<Vec<u8>>, MetaError> {
        let negotiated = self.session.features();
        let mut required = FeatureSet::EMPTY.with(Feature::CORE_V1);
        if method == method::READ_POLICY_STATE {
            required = required.with(Feature::META_POLICY_STATE);
        }
        let e = proto::Envelope {
            service: service::META,
            method,
            required: Some(required.into()),
            ids: Some(proto::RequestIds {
                request_id: h.request_id.as_bytes().to_vec(),
                route_attempt: 1,
                // SEAM-08 INV-RPC-08: lb to storage is depth 1
                delegation_depth: 1,
                commit_id: Vec::new(),
            }),
            scope: Some(h.scope.clone()),
            budget_ms: h.budget_ms.get(),
            trace: h.trace.to_vec(),
            config_generation: h.config_generation.get(),
            ext: Vec::new(),
            body: Some(body),
        };
        // SEAM-08 INV-RPC-05: the receiver's own structural rules, before anything is sent; method 8 needs bit 15 in
        // the negotiated set (and in `required`), so without it the call is refused here and never sent
        rpc_meta::validate_meta_envelope(&e, negotiated)
            .map_err(|x| refused(x.status(), x.name()))?;
        let mut stream = self
            .session
            .open(Zeroizing::new(e.encode_to_vec()), true)
            .await?;
        // SEAM-08 INV-RPC-27: the wait is the relative budget the envelope carries, on this node's monotonic clock
        let budget = Duration::from_millis(u64::from(h.budget_ms.get()));
        let first = tokio::time::timeout(budget, stream.recv())
            .await
            .map_err(|_| MetaError::Timeout)?
            .map_err(MetaError::Lost)?;
        let Inbound::Response { body, end } = first else {
            return Err(fail(
                method,
                malformed("a META stream carried a frame other than its RESPONSE"),
            ));
        };
        // The terminal RESPONSE of a unary call carries END_STREAM (SEAM-08 §3.3)
        if !end {
            return Err(fail(
                method,
                malformed("a META RESPONSE without END_STREAM"),
            ));
        }
        let mut r = proto::ResponseEnvelope::decode(body.as_slice())
            .map_err(|_| fail(method, malformed("a META RESPONSE that does not decode")))?;
        drop(body);
        // SEAM-08 INV-RPC-05: a response relying on a feature outside the session's set is refused, never stripped
        if let Some(req) = r.required
            && !FeatureSet::from(req).is_subset_of(negotiated)
        {
            return Err(fail(
                method,
                malformed("a META RESPONSE requires a feature outside the session's"),
            ));
        }
        match rpc_meta::take_response_body(&mut r, method) {
            Ok(b) => Ok(b),
            // SEAM-20 INV-ERR-01: the decoder never yields success; a non-OK answer carries no body, and its ErrorStatus
            // is authoritative (SEAM-08 §3.28)
            Err(_) if r.status != RpcStatus::Ok.to_wire() && r.body.is_none() => {
                let error = match r.error.take() {
                    Some(s) => {
                        let len = s.encoded_len();
                        decode_status(&s.into(), len, Call::Read)
                    }
                    None => decode_missing(Call::Read),
                };
                Err(MetaError::Peer {
                    status: RpcStatus::from_wire(r.status),
                    error: Box::new(error),
                })
            }
            Err(x) => Err(fail(method, malformed(x.name()))),
        }
    }
}

/// Logs a refused answer (rule and method only, never bytes) and returns it.
fn fail(method: u32, e: MetaError) -> MetaError {
    if let MetaError::Malformed { rule } = &e {
        tracing::warn!(method, rule, "a storage META answer was refused");
    }
    e
}

/// The signing path's C2 read through this client ([`crate::signing::LbSigningKeyProvider::grant_for`]).
#[derive(Debug)]
pub(crate) struct MetaCredentialFetch<'a> {
    /// The client.
    pub(crate) client: &'a MetaClient,
    /// The call's header.
    pub(crate) header: &'a MetaHeader,
}

impl CredentialFetch for MetaCredentialFetch<'_> {
    async fn fetch(
        &self,
        req: &LookupCredential,
        namespace: &NamespaceId,
    ) -> Result<CredentialAnswer, NvStxError> {
        self.client
            .lookup_credential(self.header, req, namespace)
            .await
            .map_err(|e| NvStxError::builder(e.credential_code()).build())
    }
}

// The session tests build their envelopes from these tests' golden readers.
#[cfg(test)]
pub(crate) mod tests;
