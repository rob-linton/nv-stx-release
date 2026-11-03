//! The provider side of an `nvpv/1` session (SEAM-16 §3.19.5), over the codec in
//! `nv-stx-extension-api::provider_channel`.
//!
//! A provider process takes one connected stream from its host (accepted on its systemd socket unit), checks the
//! host's account (`SO_PEERCRED`, SEAM-12 0x0062), sends `HELLO`, reads `HELLO_ACK`, then answers each `DISPATCH`
//! through the handler until `SHUTDOWN` or the host closes the stream. The 0.17 increment carries one request at a
//! time with bodies of at most the negotiated `max_body`.

use std::io;
use std::os::unix::net::UnixStream;

use nv_stx_extension_api::provider_channel::frame::{self, FrameType};
use nv_stx_extension_api::provider_channel::proto::{
    self, Dispatch, DispatchResult, FamilyOffer, Hello, HelloAck, SessionError,
};
use nv_stx_extension_api::provider_channel::{ReadError, read_frame, write_frame};
use prost::Message;

/// What the provider announces in its `HELLO`.
#[derive(Clone, Debug)]
pub struct ProviderHello {
    /// The release digest of the provider's admitted release (32 bytes).
    pub release_digest: [u8; 32],
    /// The families it offers, in order: (id, major, minor). The index is the dispatch `family` number.
    pub families: Vec<(String, u32, u32)>,
    /// Its admitted service identity reference (SEAM-13).
    pub service_identity_ref: String,
}

/// How a served session ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServeEnd {
    /// The host sent `SHUTDOWN`.
    Shutdown,
    /// The host closed the stream.
    HostClosed,
    /// The host sent `SESSION_ERROR` with this status.
    HostError(String),
}

/// Why serving stopped with an error. The provider has told the host, where it could.
#[derive(Debug)]
pub enum ServeError {
    /// The peer is not the expected host account.
    WrongHost(String),
    /// The host broke the protocol.
    Protocol(String),
    /// The stream failed.
    Io(io::Error),
}

/// A handler's answer: the family body, or a registered SEAM-20 code name.
pub type HandlerResult = Result<Vec<u8>, &'static str>;

/// The host's `SESSION_ERROR` status, bounded to 64 characters with control characters replaced, before the SDK hands
/// it to provider code that may log it.
fn bounded(status: &str) -> String {
    status
        .chars()
        .take(64)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn protocol(stream: &mut UnixStream, why: &str) -> ServeError {
    let body = SessionError {
        status: "protocol_violation".into(),
        detail: why.chars().take(256).collect(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let _ = write_frame(stream, FrameType::SessionError, 0, 0, &body);
    ServeError::Protocol(why.to_owned())
}

/// Serves one host session on `stream`.
///
/// `host_uid` is the account the host must run as (`None` skips the check; production always sets it).
/// `handler(family, method, body)` answers each dispatch with a body or a registered code name; it is called only
/// for a family the host accepted.
pub fn serve(
    stream: &mut UnixStream,
    hello: &ProviderHello,
    host_uid: Option<u32>,
    mut handler: impl FnMut(u16, u16, &[u8]) -> HandlerResult,
) -> Result<ServeEnd, ServeError> {
    if let Some(uid) = host_uid {
        let cred = rustix::net::sockopt::socket_peercred(&*stream)
            .map_err(|e| ServeError::Io(e.into()))?;
        if cred.uid.as_raw() != uid {
            return Err(ServeError::WrongHost(format!(
                "host uid {}, expected {uid}",
                cred.uid.as_raw()
            )));
        }
    }
    let h = Hello {
        release_digest: hello.release_digest.to_vec(),
        families: hello
            .families
            .iter()
            .map(|(id, major, minor)| FamilyOffer {
                id: id.clone(),
                major: *major,
                minor: *minor,
            })
            .collect(),
        service_identity_ref: hello.service_identity_ref.clone(),
        abi_min: 1,
        abi_max: 1,
        features_required: 0,
        features_optional: 0,
        extensions: Default::default(),
    };
    write_frame(stream, FrameType::Hello, 0, 0, &h.encode_to_vec()).map_err(ServeError::Io)?;
    // HELLO_ACK
    let (hdr, body) = match read_frame(stream, frame::HELLO_MAX) {
        Ok(x) => x,
        Err(ReadError::Eof) => return Ok(ServeEnd::HostClosed),
        Err(ReadError::Io(e)) => return Err(ServeError::Io(e)),
        Err(ReadError::Frame(f)) => return Err(protocol(stream, &format!("bad frame: {f:?}"))),
    };
    if hdr.frame_type == FrameType::SessionError {
        let e = SessionError::decode(body.as_slice()).unwrap_or_default();
        return Ok(ServeEnd::HostError(bounded(&e.status)));
    }
    if hdr.frame_type != FrameType::HelloAck || hdr.stream_id != 0 || hdr.flags != 0 {
        return Err(protocol(stream, "expected HELLO_ACK"));
    }
    let ack = HelloAck::decode(body.as_slice())
        .map_err(|e| protocol(stream, &format!("HELLO_ACK body: {e}")))?;
    let offered = hello.families.len();
    if ack.abi != 1
        || ack.max_body == 0
        || ack.max_body > frame::HARD_MAX_BODY
        || ack.accepted_families.is_empty()
        || ack.accepted_families.iter().any(|i| *i as usize >= offered)
        || proto::has_critical(&ack.extensions)
    {
        return Err(protocol(stream, "HELLO_ACK out of range"));
    }
    let accepted: Vec<u32> = ack.accepted_families;
    let max_body = ack.max_body;
    loop {
        let (hdr, body) = match read_frame(stream, max_body) {
            Ok(x) => x,
            Err(ReadError::Eof) => return Ok(ServeEnd::HostClosed),
            Err(ReadError::Io(e)) => return Err(ServeError::Io(e)),
            Err(ReadError::Frame(f)) => return Err(protocol(stream, &format!("bad frame: {f:?}"))),
        };
        match hdr.frame_type {
            FrameType::Shutdown => return Ok(ServeEnd::Shutdown),
            FrameType::SessionError => {
                let e = SessionError::decode(body.as_slice()).unwrap_or_default();
                return Ok(ServeEnd::HostError(bounded(&e.status)));
            }
            // host-opened streams are odd; BODY_FOLLOWS and the other flags are not in the 0.17 increment
            FrameType::Dispatch if hdr.stream_id % 2 == 1 && hdr.flags == 0 => {}
            other => {
                return Err(protocol(
                    stream,
                    &format!("{other:?} is not served in nvpv/1 0.17"),
                ));
            }
        }
        let d = Dispatch::decode(body.as_slice())
            .map_err(|e| protocol(stream, &format!("DISPATCH body: {e}")))?;
        if d.body_total != d.body.len() as u64 || proto::has_critical(&d.extensions) {
            return Err(protocol(
                stream,
                "DISPATCH body_total or extensions invalid",
            ));
        }
        let (Ok(family), Ok(method)) = (u16::try_from(d.family), u16::try_from(d.method)) else {
            return Err(protocol(stream, "family or method out of the u16 range"));
        };
        if !accepted.contains(&d.family) {
            return Err(protocol(
                stream,
                "DISPATCH for a family the host did not accept",
            ));
        }
        let (status, out) = match handler(family, method, &d.body) {
            Ok(b) => (String::new(), b),
            Err(code) => (code.to_owned(), Vec::new()),
        };
        let mut result = DispatchResult {
            status,
            body_total: out.len() as u64,
            body: out,
            extensions: Default::default(),
        }
        .encode_to_vec();
        if result.len() > max_body as usize {
            // an answer that cannot fit is reported, never truncated
            result = DispatchResult {
                status: "ERR_LIMIT_EXCEEDED".into(),
                body_total: 0,
                body: Vec::new(),
                extensions: Default::default(),
            }
            .encode_to_vec();
        }
        write_frame(stream, FrameType::DispatchResult, 0, hdr.stream_id, &result)
            .map_err(ServeError::Io)?;
    }
}
