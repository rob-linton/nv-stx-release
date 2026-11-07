//! The card's `dev.*` operations over `nvcc/1` (WP-D1-01 T6c; SEAM-17 §3.18.4; nv-stx3's T6c rulings of 8 November
//! 2026). [`DEV_OPS`] is the one table: [`super::delegation::SessionAuth::authorize`] dispatches only an op it lists,
//! and `dev.capabilities.get` answers its names, so an op is served exactly when it is listed.
//!
//! The §3.12 checks run before any of these (checks 6 and 8 in `authorize`): `channel.dev` negotiated on the session,
//! the binding's own `console_role` (`0x8021` key 16) `pdk`, group `dev` delegated, and the request's development
//! binding (key 14) naming this card, this binding generation, and the node's current mode `Development` at its
//! current epoch, within the shorter of the two TTLs. Reads are exempt from check 9 (`operation_key`): a key a read
//! carries is ignored and no idempotency record is written. No dev read is audited (nv-stx3's ruling).

use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelResponse, DEV_CAPABILITIES_GET_OP, DevCapabilities,
};
use nv_stx_errors::err;
use nv_stx_types::id::RequestId;

use super::delegation::refusal;

/// What serves a listed op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Handler {
    /// [`capabilities`].
    Capabilities,
}

/// One `dev.*` operation this card build serves.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DevOp {
    pub(crate) name: &'static str,
    /// A read: exempt from §3.12 check 9.
    pub(crate) read: bool,
    pub(crate) handler: Handler,
}

/// Every `dev.*` operation this card build serves (the one table).
pub(crate) const DEV_OPS: &[DevOp] = &[DevOp {
    name: DEV_CAPABILITIES_GET_OP,
    read: true,
    handler: Handler::Capabilities,
}];

/// The listed op named `name`.
pub(crate) fn lookup(name: &str) -> Option<&'static DevOp> {
    DEV_OPS.iter().find(|o| o.name == name)
}

/// The `dev.capabilities.get` answer: the listed ops, sorted; no debug capability or failpoint is served yet.
pub(crate) fn capabilities() -> DevCapabilities {
    let mut ops: Vec<String> = DEV_OPS.iter().map(|o| o.name.to_owned()).collect();
    ops.sort();
    DevCapabilities {
        ops,
        ..DevCapabilities::default()
    }
}

/// The RESPONSE of `request_id` for `op`, which passed the §3.12 checks.
pub(crate) fn answer(op: &DevOp, request_id: RequestId) -> ChannelResponse {
    let body = match op.handler {
        Handler::Capabilities => capabilities().encode(),
    };
    match body {
        Ok(b) => ChannelResponse {
            request_id,
            http_status: 200,
            error: None,
            headers: Vec::new(),
            operation_id: None,
            body: BodyDescriptor::Inline(b),
            critical_keys: Vec::new(),
        },
        Err(_) => refusal(request_id, err::ERR_INTERNAL),
    }
}
