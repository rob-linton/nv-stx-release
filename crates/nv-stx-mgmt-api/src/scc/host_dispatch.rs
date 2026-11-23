//! The agent's own product dispatch over one SCC session (SEAM-17 §3.2.1): `Hello`, the role's `HelloAck` checked
//! against the current launch, the encoded [`DispatchRequest`] in `ProductDispatch` parts with a host origin, then the
//! role's `ProductDispatchResult` parts reassembled and decoded. A sibling of [`super::relay_kms_admin`] over the same
//! [`SccTransport`]; first caller: the agent's `agent.mgmt.cluster` session verifier (S1.18), which sends
//! `internal.auz.session_resolve` to storage's Authorization role.
//!
//! - **Before the session.** The request passes [`check_request`] and is split into packets first, so a malformed or
//!   oversize request is refused before anything is sent.
//! - **Launch proof.** The `HelloAck` must pass [`check_hello_ack`] for the role service that links `handler` and
//!   offer `mgmt-handler.v1:<handler>` ([`may_product_dispatch`]); else no part is sent.
//! - **Answer.** Only `ProductDispatchResult` parts of this request, in order, at most
//!   [`MAX_RESPONSE_ENCODED_BYTES`] reassembled and at most [`MAX_RESULT_PARTS`] parts; anything else, a close or a
//!   socket error is [`ProductDispatchError::Unavailable`]. The response is decoded only after its last part.
//!
//! No I/O and no logging here; nothing of the body is ever printed (the errors carry no byte of it).

use core::fmt;

use nv_stx_config::instance_token::InstanceToken;
use prost::Message as _;

use super::{
    AdoptAnswer, AdoptRefusal, CheckedHelloAck, DispatchAssembler, DispatchOrigin, HandlerRole,
    Hello, HostOrigin, MAX_FRAGMENT_BYTES, OriginFrom, ProviderOrigin, ReportRefusal, Role, ScBody,
    SccRefusal, SccTransport, StorageDiscoveryQuery, StorageDiscoveryReport, StoragePoolAdopt,
    check_adopt, check_adopt_result, check_hello_ack, check_report, decode_packet, encode_packet,
    may_product_dispatch, split_dispatch,
};
use crate::dispatch::{
    DispatchRefusal, DispatchRequest, DispatchResponse, MAX_REQUEST_ENCODED_BYTES,
    MAX_RESPONSE_ENCODED_BYTES, check_request, decode_response,
};

/// The most `ProductDispatchResult` parts one answer may take: a full [`MAX_RESPONSE_ENCODED_BYTES`] answer in
/// [`MAX_FRAGMENT_BYTES`] fragments, plus one. More parts (an empty-fragment stream, say) fail the dispatch.
pub const MAX_RESULT_PARTS: usize = MAX_RESPONSE_ENCODED_BYTES.div_ceil(MAX_FRAGMENT_BYTES) + 1;

/// Why [`product_dispatch`] got no answer. Carries no body or token byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductDispatchError {
    /// The request breaks a field rule or its bound; nothing was sent.
    Malformed(DispatchRefusal),
    /// The role's `HelloAck` failed [`check_hello_ack`]; no part was sent.
    Refused(SccRefusal),
    /// The checked role does not link `handler` or did not offer it; no part was sent.
    NotOffered,
    /// The socket failed or timed out, the role closed, or it answered with another message, another request's parts,
    /// too many parts or a response that does not decode.
    Unavailable,
    /// The role answered a storage discovery query with a report that breaks a field rule ([`check_report`]); the
    /// session itself is still in step.
    ReportRefused(ReportRefusal),
    /// The role answered a storage pool adoption with a result that breaks a field rule ([`check_adopt_result`]),
    /// or the request itself broke one (nothing sent).
    AdoptRefused(AdoptRefusal),
}

impl fmt::Display for ProductDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(r) => write!(f, "the dispatch request was refused before sending: {r}"),
            Self::Refused(r) => write!(f, "the role's HelloAck was refused: {r}"),
            Self::NotOffered => f.write_str("the role did not offer the handler"),
            Self::Unavailable => f.write_str("the SCC session failed or got no dispatch result"),
            Self::ReportRefused(r) => write!(f, "the role's discovery report was refused: {r}"),
            Self::AdoptRefused(r) => write!(f, "the pool adoption exchange was refused: {r}"),
        }
    }
}

impl std::error::Error for ProductDispatchError {}

/// The agent's own dispatch of `request` to `handler` over a fresh SCC session `t` (module docs), checked against
/// `token`, the current launch's instance token of the role service behind `t`. The origin is always the host's.
///
/// # Errors
/// [`ProductDispatchError`]; every error before the first `ProductDispatch` send means nothing of `request` left this
/// process.
pub fn product_dispatch<T: SccTransport + ?Sized>(
    t: &mut T,
    token: &InstanceToken,
    handler: HandlerRole,
    request: &DispatchRequest,
) -> Result<DispatchResponse, ProductDispatchError> {
    // the request is judged before the session opens, so a malformed one sends nothing at all
    check_request(request).map_err(ProductDispatchError::Malformed)?;
    SccSession::open(t, token, handler.service())?.dispatch(handler, request)
}

/// One SCC session with a role service, opened once (`Hello`, its `HelloAck` checked against the current launch) and
/// then used for any number of dispatches, one at a time (KMS 2e (ii-a2): the agent keeps one serialised session to
/// storage instead of dialling per request; the role serves a session's dispatches in order, §3.2.1 rules 1-3).
///
/// A session whose exchange failed after its first part was sent is broken: the role may still answer, so a later
/// answer could be read as the next request's. [`SccSession::broken`] says so, and every later call fails
/// [`ProductDispatchError::Unavailable`] without sending; the owner drops it and opens another.
pub struct SccSession<T> {
    // pub(super): the namespace metrics pull (`super::ns_metrics`) runs on the same session
    pub(super) t: T,
    pub(super) ack: CheckedHelloAck,
    pub(super) broken: bool,
}

impl<T> fmt::Debug for SccSession<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SccSession")
            .field("role", &self.ack.role())
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

impl<T: SccTransport> SccSession<T> {
    /// Sends `Hello` on `t` and checks the role's `HelloAck` against `token` for the role service `service`.
    ///
    /// # Errors
    /// [`ProductDispatchError::Unavailable`] on a socket failure or another answer; [`ProductDispatchError::Refused`]
    /// when the `HelloAck` fails [`check_hello_ack`].
    pub fn open(
        mut t: T,
        token: &InstanceToken,
        service: super::Role,
    ) -> Result<Self, ProductDispatchError> {
        let hello = encode_packet(ScBody::Hello(Hello::current()))
            .map_err(|_| ProductDispatchError::Unavailable)?;
        t.send(&hello)
            .map_err(|_| ProductDispatchError::Unavailable)?;
        let ack = match next(&mut t)? {
            ScBody::HelloAck(ack) => ack,
            _ => return Err(ProductDispatchError::Unavailable),
        };
        let ack = check_hello_ack(token, service, &ack).map_err(ProductDispatchError::Refused)?;
        Ok(Self {
            t,
            ack,
            broken: false,
        })
    }

    /// Whether an earlier exchange failed after sending (the session must not be used again).
    #[must_use]
    pub fn broken(&self) -> bool {
        self.broken
    }

    /// The agent's own dispatch of `request` to `handler`: the origin is the host's.
    ///
    /// # Errors
    /// [`ProductDispatchError`]; an error before the first part was sent means nothing of `request` left this process.
    pub fn dispatch(
        &mut self,
        handler: HandlerRole,
        request: &DispatchRequest,
    ) -> Result<DispatchResponse, ProductDispatchError> {
        check_request(request).map_err(ProductDispatchError::Malformed)?;
        let id = <[u8; 16]>::try_from(request.request_id.as_slice())
            .map_err(|_| ProductDispatchError::Malformed(DispatchRefusal::RequestId))?;
        // the agent's own dispatch (§3.2.1), so the origin is the host's; every part carries it
        let origin = DispatchOrigin {
            from: Some(OriginFrom::Host(HostOrigin {})),
        };
        self.exchange(handler, &id, &origin, &request.encode_to_vec())
    }

    /// Forwards a provider's encoded request `encoded` (its `request_id` `id`, read from its field 1) to `handler` byte
    /// for byte, marked with the provider's origin (SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rule 5): the
    /// agent adds no authority and rewrites nothing; the role decodes and judges the body.
    ///
    /// # Errors
    /// [`ProductDispatchError`]; an error before the first part was sent means nothing was forwarded.
    pub fn forward(
        &mut self,
        handler: HandlerRole,
        id: &[u8; 16],
        encoded: &[u8],
        origin: ProviderOrigin,
    ) -> Result<DispatchResponse, ProductDispatchError> {
        if id.iter().all(|b| *b == 0) {
            return Err(ProductDispatchError::Malformed(DispatchRefusal::RequestId));
        }
        let origin = DispatchOrigin {
            from: Some(OriginFrom::Provider(origin)),
        };
        self.exchange(handler, id, &origin, encoded)
    }

    /// One storage discovery query (S1.6 task 5): `StorageDiscoveryQuery { request_id }` to the storage role, then its
    /// one `StorageDiscoveryReport`, which must carry the same `request_id` and pass [`check_report`]. A report naming
    /// an error is returned as it is: the caller answers it as unavailable.
    ///
    /// # Errors
    /// [`ProductDispatchError::Malformed`] for a `request_id` of 0 and [`ProductDispatchError::NotOffered`] when the
    /// session's role is not storage, both before anything is sent; [`ProductDispatchError::Unavailable`] for a socket
    /// failure, a close or any other answer (the session is then broken); [`ProductDispatchError::ReportRefused`] for a
    /// report that breaks a field rule.
    pub fn storage_discovery(
        &mut self,
        request_id: u64,
    ) -> Result<StorageDiscoveryReport, ProductDispatchError> {
        if self.broken {
            return Err(ProductDispatchError::Unavailable);
        }
        if request_id == 0 {
            return Err(ProductDispatchError::Malformed(DispatchRefusal::RequestId));
        }
        // only nv-stx-storage runs the discovery pass (SEAM-17 §3.21.1)
        if self.ack.role() != Role::Storage {
            return Err(ProductDispatchError::NotOffered);
        }
        let query = encode_packet(ScBody::StorageDiscoveryQuery(StorageDiscoveryQuery {
            request_id,
        }))
        .map_err(|_| ProductDispatchError::Unavailable)?;
        // from the send on, a failure leaves the session in an unknown state
        self.broken = true;
        self.t
            .send(&query)
            .map_err(|_| ProductDispatchError::Unavailable)?;
        let ScBody::StorageDiscoveryReport(report) = next(&mut self.t)? else {
            return Err(ProductDispatchError::Unavailable);
        };
        // only this query's report; another one ends the session
        if report.request_id != request_id {
            return Err(ProductDispatchError::Unavailable);
        }
        self.broken = false;
        check_report(&report).map_err(ProductDispatchError::ReportRefused)?;
        Ok(report)
    }

    /// One storage pool adoption (q192 G5 PR2): `StoragePoolAdopt { request_id, mount, fs_uuid }` to the storage role,
    /// then its one `StoragePoolAdoptResult`, which must carry the same `request_id` and pass
    /// [`check_adopt_result`]. Storage decides; a refusal is returned as [`AdoptAnswer::Refused`] with its code.
    ///
    /// # Errors
    /// [`ProductDispatchError::AdoptRefused`] for a request that breaks [`check_adopt`] and
    /// [`ProductDispatchError::NotOffered`] when the session's role is not storage, both before anything is sent;
    /// [`ProductDispatchError::Unavailable`] for a socket failure, a close or any other answer (the session is then
    /// broken); [`ProductDispatchError::AdoptRefused`] for a result that breaks a field rule.
    pub fn storage_pool_adopt(
        &mut self,
        request_id: u64,
        mount: &str,
        fs_uuid: [u8; 16],
    ) -> Result<AdoptAnswer, ProductDispatchError> {
        if self.broken {
            return Err(ProductDispatchError::Unavailable);
        }
        let req = StoragePoolAdopt {
            request_id,
            mount: mount.to_owned(),
            fs_uuid: fs_uuid.to_vec(),
        };
        check_adopt(&req).map_err(ProductDispatchError::AdoptRefused)?;
        // only nv-stx-storage writes pools (SEAM-04 §2; SEAM-17 §3.21.1)
        if self.ack.role() != Role::Storage {
            return Err(ProductDispatchError::NotOffered);
        }
        let packet = encode_packet(ScBody::StoragePoolAdopt(req))
            .map_err(|_| ProductDispatchError::Unavailable)?;
        // from the send on, a failure leaves the session in an unknown state
        self.broken = true;
        self.t
            .send(&packet)
            .map_err(|_| ProductDispatchError::Unavailable)?;
        let ScBody::StoragePoolAdoptResult(result) = next(&mut self.t)? else {
            return Err(ProductDispatchError::Unavailable);
        };
        // only this request's result; another one ends the session
        if result.request_id != request_id {
            return Err(ProductDispatchError::Unavailable);
        }
        // a result that breaks a field rule leaves the session broken: storage may have adopted
        let answer =
            check_adopt_result(&result, request_id).map_err(ProductDispatchError::AdoptRefused)?;
        self.broken = false;
        Ok(answer)
    }

    fn exchange(
        &mut self,
        handler: HandlerRole,
        id: &[u8; 16],
        origin: &DispatchOrigin,
        encoded: &[u8],
    ) -> Result<DispatchResponse, ProductDispatchError> {
        if self.broken {
            return Err(ProductDispatchError::Unavailable);
        }
        if encoded.len() > MAX_REQUEST_ENCODED_BYTES {
            return Err(ProductDispatchError::Malformed(DispatchRefusal::Oversize {
                len: encoded.len(),
                max: MAX_REQUEST_ENCODED_BYTES,
            }));
        }
        // only to the role service that links the handler and offered it on this session (§3.2.1)
        if !may_product_dispatch(&self.ack, handler) {
            return Err(ProductDispatchError::NotOffered);
        }
        // every packet encoded first, so a part that cannot be sent is refused before any is
        let parts = split_dispatch(id, handler, origin, encoded)
            .into_iter()
            .map(encode_packet)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                ProductDispatchError::Malformed(DispatchRefusal::Oversize {
                    len: encoded.len(),
                    max: MAX_REQUEST_ENCODED_BYTES,
                })
            })?;
        // from the first send on, a failure leaves the session in an unknown state
        self.broken = true;
        for p in &parts {
            self.t
                .send(p)
                .map_err(|_| ProductDispatchError::Unavailable)?;
        }
        let mut assembler = DispatchAssembler::new(MAX_RESPONSE_ENCODED_BYTES);
        for _ in 0..MAX_RESULT_PARTS {
            let ScBody::ProductDispatchResult(r) = next(&mut self.t)? else {
                return Err(ProductDispatchError::Unavailable);
            };
            // only this request's parts; one of another request ends the session
            if r.request_id.as_slice() != id.as_slice() {
                return Err(ProductDispatchError::Unavailable);
            }
            match assembler.push(&r.request_id, &[], r.part, r.last, &r.fragment) {
                Ok(None) => {}
                Ok(Some(a)) => {
                    let answer = decode_response(&a.encoded)
                        .map_err(|_| ProductDispatchError::Unavailable)?;
                    self.broken = false;
                    return Ok(answer);
                }
                Err(_) => return Err(ProductDispatchError::Unavailable),
            }
        }
        Err(ProductDispatchError::Unavailable)
    }
}

impl<T: SccTransport + ?Sized> SccTransport for &mut T {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        (**self).send(packet)
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        (**self).recv()
    }
}

impl<T: SccTransport + ?Sized> SccTransport for Box<T> {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        (**self).send(packet)
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        (**self).recv()
    }
}

/// The next packet of `t`, decoded; a close, a socket error or an undecodable packet is
/// [`ProductDispatchError::Unavailable`].
fn next<T: SccTransport + ?Sized>(t: &mut T) -> Result<ScBody, ProductDispatchError> {
    let packet = t
        .recv()
        .map_err(|_| ProductDispatchError::Unavailable)?
        .ok_or(ProductDispatchError::Unavailable)?;
    decode_packet(&packet).map_err(|_| ProductDispatchError::Unavailable)
}

#[cfg(test)]
#[path = "host_dispatch_tests.rs"]
mod tests;
