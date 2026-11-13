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
    DispatchAssembler, DispatchOrigin, HandlerRole, Hello, HostOrigin, MAX_FRAGMENT_BYTES,
    OriginFrom, ScBody, SccRefusal, SccTransport, check_hello_ack, decode_packet, encode_packet,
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
}

impl fmt::Display for ProductDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(r) => write!(f, "the dispatch request was refused before sending: {r}"),
            Self::Refused(r) => write!(f, "the role's HelloAck was refused: {r}"),
            Self::NotOffered => f.write_str("the role did not offer the handler"),
            Self::Unavailable => f.write_str("the SCC session failed or got no dispatch result"),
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
    check_request(request).map_err(ProductDispatchError::Malformed)?;
    let id = <[u8; 16]>::try_from(request.request_id.as_slice())
        .map_err(|_| ProductDispatchError::Malformed(DispatchRefusal::RequestId))?;
    let encoded = request.encode_to_vec();
    if encoded.len() > MAX_REQUEST_ENCODED_BYTES {
        return Err(ProductDispatchError::Malformed(DispatchRefusal::Oversize {
            len: encoded.len(),
            max: MAX_REQUEST_ENCODED_BYTES,
        }));
    }
    // SEAM-17 §3.2.1: the agent's own dispatch, so the origin is the host's; every part carries it
    let origin = DispatchOrigin {
        from: Some(OriginFrom::Host(HostOrigin {})),
    };
    // every packet encoded first, so a part that cannot be sent is refused before the session opens
    let parts = split_dispatch(&id, handler, &origin, &encoded)
        .into_iter()
        .map(encode_packet)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            ProductDispatchError::Malformed(DispatchRefusal::Oversize {
                len: encoded.len(),
                max: MAX_REQUEST_ENCODED_BYTES,
            })
        })?;
    let hello = encode_packet(ScBody::Hello(Hello::current()))
        .map_err(|_| ProductDispatchError::Unavailable)?;
    t.send(&hello)
        .map_err(|_| ProductDispatchError::Unavailable)?;
    let ack = match next(t)? {
        ScBody::HelloAck(ack) => ack,
        _ => return Err(ProductDispatchError::Unavailable),
    };
    let checked =
        check_hello_ack(token, handler.service(), &ack).map_err(ProductDispatchError::Refused)?;
    // SEAM-17 §3.2.1: only to the role service that links the handler and offered it on this session
    if !may_product_dispatch(&checked, handler) {
        return Err(ProductDispatchError::NotOffered);
    }
    for p in &parts {
        t.send(p).map_err(|_| ProductDispatchError::Unavailable)?;
    }
    let mut assembler = DispatchAssembler::new(MAX_RESPONSE_ENCODED_BYTES);
    for _ in 0..MAX_RESULT_PARTS {
        let ScBody::ProductDispatchResult(r) = next(t)? else {
            return Err(ProductDispatchError::Unavailable);
        };
        // only this request's parts; one of another request ends the session
        if r.request_id.as_slice() != id.as_slice() {
            return Err(ProductDispatchError::Unavailable);
        }
        match assembler.push(&r.request_id, &[], r.part, r.last, &r.fragment) {
            Ok(None) => {}
            Ok(Some(a)) => {
                return decode_response(&a.encoded).map_err(|_| ProductDispatchError::Unavailable);
            }
            Err(_) => return Err(ProductDispatchError::Unavailable),
        }
    }
    Err(ProductDispatchError::Unavailable)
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
