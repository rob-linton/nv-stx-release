//! The card routes a console may call over the channel (SEAM-23 §3.12; SEAM-17 §3.2 `channel_delegable`).
//!
//! [`super::delegation::SessionAuth::authorize`] admits a `ChannelOp::Http` only when its compiled registry row is
//! node authority, `channel_delegable` and tagged with the request's group, and hands this dispatcher the row's
//! operation name. Each operation runs the same handler body as the local route, as the binding's console (the
//! group is its authority; there is no session). A delegable operation with no handler here answers
//! `ERR_UNSUPPORTED`: nothing is served by default. Today one row is delegable: `system.trust.get` in `observe`
//! (CT-MGT-69, off-card half); `system.trust.update` is not, so a channel `PUT` never reaches a handler.

use std::sync::Arc;

use nv_stx_console_proto::envelope::{BodyDescriptor, ChannelResponse, ResponseHeader};
use nv_stx_errors::err;
use nv_stx_types::id::RequestId;

use super::delegation::refusal;
use crate::mgmt::package::{self, PackageHost};

/// What the channel's route handlers read: the packages store (the trust policy), when the agent has one.
#[derive(Default)]
pub(crate) struct ChannelRoutes {
    packages: Option<Arc<PackageHost>>,
}

impl ChannelRoutes {
    /// The dispatcher over `packages`.
    pub(crate) fn new(packages: Option<Arc<PackageHost>>) -> Self {
        Self { packages }
    }

    /// The answer to the admitted card route `operation` (a name `authorize` returned in `ConsoleOp::Route`).
    pub(crate) fn answer(&self, request_id: RequestId, operation: &str) -> ChannelResponse {
        match operation {
            "system.trust.get" => match package::trust_body(self.packages.as_deref()) {
                Ok((body, generation)) => {
                    let mut headers =
                        vec![(ResponseHeader::ContentType, "application/json".to_owned())];
                    if let Some(g) = generation {
                        headers.push((ResponseHeader::Etag, format!("\"{g}\"")));
                    }
                    ChannelResponse {
                        request_id,
                        http_status: 200,
                        error: None,
                        headers,
                        operation_id: None,
                        body: BodyDescriptor::Inline(body),
                        critical_keys: Vec::new(),
                    }
                }
                Err(code) => refusal(request_id, code),
            },
            // SEAM-23 INV-CON-14: a delegable row with no handler here is never served
            _ => refusal(request_id, err::ERR_UNSUPPORTED),
        }
    }
}
