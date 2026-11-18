//! Broker egress (S4.23 slice 2 piece A; SEAM-16 §3.12.4 host method 0x0011 `egress_request`, §3.24): a worker has no
//! network interface, so an outbound call is a host call the broker makes for it, under a grant the worker never sees.
//!
//! - [`Egress`] is what a session calls (`BrokerSession::set_egress`): one per binding, so it knows the binding and its
//!   namespace, and the worker can name only a destination, never a URL, address or key.
//! - Under the feature `webhook-egress`, [`WebhookEgress`] is the one implementation: the profile `https-webhook-v1`
//!   (Standard Webhooks v1, OD-EXT-22; [`super::webhook`]). The operator configures each destination
//!   ([`WebhookDestination`]): a name, an `https://` URL, the namespace it serves and its signing key. A binding reaches
//!   only its own namespace's destinations; any other name is `EXT_CAPABILITY_DENIED`. Each request builds a SEAM-12
//!   E-12 grant owned by the binding, dials through `nv_stx_net::egress::connect` (every resolved address judged by
//!   the policy), runs TLS 1.3 against the operator's trust anchors and POSTs the body with the three signature headers
//!   the broker adds itself (`Injected` mode). A redirect is never followed: a 3xx is the answer.
//!
//! Each call is one attempt. Retry and dead-letter are the host's (S4.23 piece C): an `object.committed` delivery
//! whose egress got anything but a 2xx is answered undelivered by the session (`BrokerSession::notify`), and storage's
//! committed feed retries the event's job on the `ext.job` backoff and dead-letters it after its attempts.

use nv_stx_extension_api::errors::ExtError;

/// The one egress profile: Standard Webhooks v1 over HTTPS (SEAM-16 OD-EXT-22).
pub const PROFILE_HTTPS_WEBHOOK_V1: &str = "https-webhook-v1";
/// The most body bytes one `egress_request` may send.
pub const MAX_BODY: usize = 32 * 1024;
/// The most bytes `egress_request`'s args may have, checked before they are read: the body and 8 KiB for the other
/// fields.
pub const MAX_ARGS: usize = MAX_BODY + 8 * 1024;
/// The most `egress_request` calls served per invocation.
pub const CALLS_PER_INVOCATION: u32 = 4;
/// The longest destination name.
pub const MAX_NAME: usize = 64;

/// The outbound requests one binding's worker may make (SEAM-16 INV-EXT-60: the only way out of a worker).
pub trait Egress: Send {
    /// Sends `body` as delivery `delivery_id` to the destination named `destination`, under `profile`, for the binding
    /// this egress serves, and returns the destination's HTTP status. Nothing is dialled, sent or awaited past
    /// `deadline` (S4.23 piece B: the session passes part of what its invocation has left, so a slow destination ends
    /// as `EXT_DEPENDENCY_UNAVAILABLE` the worker can count, never as the invocation's timeout).
    ///
    /// # Errors
    /// - `EXT_CAPABILITY_DENIED`: an unknown profile, or a destination that is not configured or serves another
    ///   namespace (the session counts it as a denial);
    /// - `EXT_WORKER_RESOURCE_EXCEEDED`: a `delivery_id` outside `[A-Za-z0-9_-]{1,128}` or a body over [`MAX_BODY`];
    /// - `EXT_DEPENDENCY_UNAVAILABLE`: no answer (the address refused by the egress policy, a dial, TLS or I/O failure,
    ///   a timeout, an answer that is not HTTP).
    fn request(
        &self,
        profile: &str,
        destination: &str,
        delivery_id: &str,
        body: &[u8],
        deadline: std::time::Instant,
    ) -> Result<u16, ExtError>;
}

/// Whether `s` is a destination name: `[a-z0-9][a-z0-9._-]{0,63}`.
pub fn name_ok(s: &str) -> bool {
    let mut b = s.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.len() <= MAX_NAME
        && b.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

#[cfg(feature = "webhook-egress")]
mod webhook_egress;

#[cfg(feature = "webhook-egress")]
pub use webhook_egress::{
    DestinationError, EgressNet, IO_TIMEOUT, MAX_DESTINATIONS, MAX_RESPONSE_HEAD, MAX_URL,
    TRUST_ANCHOR, WebhookDestination, WebhookDestinations, WebhookEgress, wall_s,
};

/// The key and trust-anchor files a webhook configuration names (S4.23 piece B).
#[cfg(feature = "webhook-egress")]
pub mod webhook_files;
