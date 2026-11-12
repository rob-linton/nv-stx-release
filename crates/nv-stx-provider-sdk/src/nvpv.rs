//! The provider side of an `nvpv/1` session (SEAM-16 §3.19.5), over the codec in
//! `nv-stx-extension-api::provider_channel`.
//!
//! A provider process takes one connected stream from its host (accepted on its systemd socket unit), checks the
//! host's account (`SO_PEERCRED`, SEAM-12 0x0062; only in the initial pid namespace, SEAM-16 0.23 INV-EXT-85), sends
//! `HELLO`, reads `HELLO_ACK`, then answers each `DISPATCH` through the handler until `SHUTDOWN` or the host closes the
//! stream. The 0.17 increment carries one request at a time with bodies of at most the negotiated `max_body`.
//!
//! [`serve_session`] (S4.22 S2b-2) serves a family with configuration and host methods: it also takes `CONFIG_APPLY`
//! ([`Session::config_apply`]) and carries the provider's unary `REQUEST`s to its host ([`Requester`], OD-EXT-29 (a)).

use std::io;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::time::Duration;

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
    /// The host's account cannot be checked safely: this process is not in the initial pid namespace, or that cannot
    /// be established. `SO_PEERCRED` is never called then (SEAM-16 0.23 §3.19.5, INV-EXT-85); nothing was sent, so
    /// the host sees end of file.
    PidNamespace(String),
}

/// The nsfs inode of the initial pid namespace: the kernel's `PROC_PID_INIT_INO`, UAPI `linux/nsfs.h`
/// `PID_NS_INIT_INO` (`0xEFFFFFFC`, 4026531836).
pub const PID_NS_INIT_INO: u64 = 0xEFFF_FFFC;

/// Whether `ns_inode`, the inode of `/proc/self/ns/pid`, is the initial pid namespace's.
pub fn pid_ns_is_initial(ns_inode: u64) -> bool {
    ns_inode == PID_NS_INIT_INO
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

/// Sends `HELLO` with this process's own credentials attached (`SCM_CREDENTIALS`: pid, effective uid and gid), which
/// the kernel checks against the sender, on its first bytes. The host proves the provider's account from them: under
/// socket activation the socket's `SO_PEERCRED` names systemd, which called `listen()`, not this process.
fn send_hello(stream: &mut UnixStream, h: &Hello) -> io::Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, UCred};
    use std::io::Write;
    let mut frame = Vec::new();
    write_frame(&mut frame, FrameType::Hello, 0, 0, &h.encode_to_vec())?;
    let cred = UCred {
        pid: rustix::process::getpid(),
        uid: rustix::process::geteuid(),
        gid: rustix::process::getegid(),
    };
    let mut space = [std::mem::MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmCredentials(cred)) {
        return Err(io::Error::other("no room for SCM_CREDENTIALS"));
    }
    // SEAM-16 INV-EXT-80: the credentials travel with the HELLO's first bytes; the rest of the frame follows plainly
    let sent = rustix::net::sendmsg(
        &*stream,
        &[io::IoSlice::new(&frame)],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    let rest = frame
        .get(sent..)
        .ok_or_else(|| io::Error::other("sendmsg reported more bytes than were given"))?;
    stream.write_all(rest)
}

/// Serves one host session on `stream`.
///
/// `host_uid` is the account the host must run as (`None` skips the check; production always sets it). The check
/// reads `SO_PEERCRED`, which is safe only in the initial pid namespace, so with `host_uid` set `serve` first reads
/// the inode of `/proc/self/ns/pid` and refuses with [`ServeError::PidNamespace`] unless it is [`PID_NS_INIT_INO`].
/// `handler(family, method, body)` answers each dispatch with a body or a registered code name; it is called only
/// for a family the host accepted.
pub fn serve(
    stream: &mut UnixStream,
    hello: &ProviderHello,
    host_uid: Option<u32>,
    handler: impl FnMut(u16, u16, &[u8]) -> HandlerResult,
) -> Result<ServeEnd, ServeError> {
    serve_with_ns(stream, hello, host_uid, handler, || {
        std::fs::metadata("/proc/self/ns/pid").map(|m| m.ino())
    })
}

/// What `HELLO_ACK` settled: the accepted family indices and `max_body`.
struct Negotiated {
    accepted: Vec<u32>,
    max_body: u32,
}

/// [`serve`] with the pid-namespace probe injected (the real one reads the inode of `/proc/self/ns/pid`).
fn serve_with_ns(
    stream: &mut UnixStream,
    hello: &ProviderHello,
    host_uid: Option<u32>,
    mut handler: impl FnMut(u16, u16, &[u8]) -> HandlerResult,
    ns_probe: impl FnOnce() -> io::Result<u64>,
) -> Result<ServeEnd, ServeError> {
    let Negotiated { accepted, max_body } = match open_session(stream, hello, host_uid, ns_probe)? {
        Ok(n) => n,
        Err(end) => return Ok(end),
    };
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
        let result = match answer_dispatch(&body, &accepted, max_body, &mut handler) {
            Ok(r) => r,
            Err(why) => return Err(protocol(stream, why)),
        };
        write_frame(stream, FrameType::DispatchResult, 0, hdr.stream_id, &result)
            .map_err(ServeError::Io)?;
    }
}

/// Decodes one `DISPATCH` body, runs `handler` and encodes the `DISPATCH_RESULT`. An answer that cannot fit
/// `max_body` is `ERR_LIMIT_EXCEEDED`, never truncated.
///
/// # Errors
/// The protocol violation's detail.
fn answer_dispatch(
    body: &[u8],
    accepted: &[u32],
    max_body: u32,
    handler: &mut impl FnMut(u16, u16, &[u8]) -> HandlerResult,
) -> Result<Vec<u8>, &'static str> {
    let d = Dispatch::decode(body).map_err(|_| "DISPATCH body does not decode")?;
    if d.body_total != d.body.len() as u64 || proto::has_critical(&d.extensions) {
        return Err("DISPATCH body_total or extensions invalid");
    }
    let (Ok(family), Ok(method)) = (u16::try_from(d.family), u16::try_from(d.method)) else {
        return Err("family or method out of the u16 range");
    };
    if !accepted.contains(&d.family) {
        return Err("DISPATCH for a family the host did not accept");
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
    Ok(result)
}

/// The host check, `HELLO` and `HELLO_ACK` of a session. `Ok(Err(end))` when the host closed or refused before the
/// session was negotiated.
fn open_session(
    stream: &mut UnixStream,
    hello: &ProviderHello,
    host_uid: Option<u32>,
    ns_probe: impl FnOnce() -> io::Result<u64>,
) -> Result<Result<Negotiated, ServeEnd>, ServeError> {
    if let Some(uid) = host_uid {
        // SEAM-16 INV-EXT-85: SO_PEERCRED reports pid 0 for a peer outside this pid namespace, which rustix reads
        // into a NonZeroI32 unchecked (a hypothesis from source and the kernel's documentation); outside the initial
        // namespace, or when that cannot be established, the credentials are never read
        match ns_probe() {
            Ok(ino) if pid_ns_is_initial(ino) => {}
            Ok(ino) => {
                return Err(ServeError::PidNamespace(format!(
                    "pid namespace inode {ino:#x} is not the initial namespace's; the host account cannot be checked"
                )));
            }
            Err(e) => {
                return Err(ServeError::PidNamespace(format!(
                    "the pid namespace cannot be read ({e}); the host account cannot be checked"
                )));
            }
        }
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
    send_hello(stream, &h).map_err(ServeError::Io)?;
    // HELLO_ACK
    let (hdr, body) = match read_frame(stream, frame::HELLO_MAX) {
        Ok(x) => x,
        Err(ReadError::Eof) => return Ok(Err(ServeEnd::HostClosed)),
        Err(ReadError::Io(e)) => return Err(ServeError::Io(e)),
        Err(ReadError::Frame(f)) => return Err(protocol(stream, &format!("bad frame: {f:?}"))),
    };
    if hdr.frame_type == FrameType::SessionError {
        let e = SessionError::decode(body.as_slice()).unwrap_or_default();
        return Ok(Err(ServeEnd::HostError(bounded(&e.status))));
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
    Ok(Ok(Negotiated {
        accepted: ack.accepted_families,
        max_body: ack.max_body,
    }))
}

/// A provider whose family has configuration and host methods (S4.22 S2b-2): what [`serve_session`] calls.
pub trait Session {
    /// Answers one `DISPATCH`, as [`serve`]'s handler does.
    fn dispatch(&mut self, family: u16, method: u16, body: &[u8]) -> HandlerResult;
    /// Takes one `CONFIG_APPLY`: the family's configuration `body`, pinned to `generation` (at least 1). No answer
    /// frame is sent; the provider reports what it applied in its family's own bodies, and refuses a body or an older
    /// generation by keeping what it had.
    fn config_apply(&mut self, family: u16, generation: u64, body: &[u8]);
}

/// A host method's answer (`RESPONSE`): `status` `""` is success, otherwise a registered SEAM-20 code name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// `""`, or the code name.
    pub status: String,
    /// The family body.
    pub body: Vec<u8>,
}

/// Why a [`Requester::request`] got no [`Reply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// No session is being served.
    NoSession,
    /// The family index was not accepted on the session.
    UnknownFamily,
    /// The request does not fit `max_body`; nothing was sent.
    TooLarge,
    /// No `RESPONSE` within the deadline; a late one is ignored.
    Timeout,
    /// The session ended before the `RESPONSE`.
    SessionEnded,
    /// The write failed.
    Io(io::ErrorKind),
}

/// The live session's write half, shared by the serve loop and the requesting threads, so frames never interleave.
struct Link {
    stream: UnixStream,
    max_body: u32,
    accepted: Vec<u32>,
    next_stream: u64,
    next_request: u64,
}

#[derive(Default)]
struct Shared {
    link: std::sync::Mutex<Option<Link>>,
    pending: std::sync::Mutex<std::collections::BTreeMap<u64, std::sync::mpsc::Sender<Reply>>>,
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The provider's handle for its host methods (`REQUEST`, SEAM-16 §3.19.5; OD-EXT-29 (a)): cloneable, usable from
/// any thread while [`serve_session`] serves a session, and [`RequestError::NoSession`] otherwise.
#[derive(Clone, Default)]
pub struct Requester {
    shared: std::sync::Arc<Shared>,
}

impl std::fmt::Debug for Requester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Requester").finish_non_exhaustive()
    }
}

impl Requester {
    /// A handle with no session yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Calls host method `method` of the negotiated family `family` with `body` and waits up to `within` for its
    /// `RESPONSE`. One unary request per call; calls from several threads run concurrently on their own streams.
    ///
    /// # Errors
    /// [`RequestError`].
    pub fn request(
        &self,
        family: u16,
        method: u16,
        body: &[u8],
        within: Duration,
    ) -> Result<Reply, RequestError> {
        let (tx, rx) = std::sync::mpsc::channel();
        let stream_id = {
            let mut link = lock(&self.shared.link);
            let l = link.as_mut().ok_or(RequestError::NoSession)?;
            if !l.accepted.contains(&u32::from(family)) {
                return Err(RequestError::UnknownFamily);
            }
            let request_id = l.next_request;
            let header = Dispatch {
                family: u32::from(family),
                method: u32::from(method),
                request_id,
                deadline_ms: u32::try_from(within.as_millis()).unwrap_or(u32::MAX).max(1),
                // a provider-opened request's correlation is its request number, never all zero (SEAM-16 §3.19.5)
                correlation: u128::from(request_id).to_be_bytes().to_vec(),
                trace: vec![0; 32],
                body_total: body.len() as u64,
                body: body.to_vec(),
                extensions: Default::default(),
            }
            .encode_to_vec();
            if header.len() > l.max_body as usize {
                return Err(RequestError::TooLarge);
            }
            // provider-opened streams are even and never 0
            let stream_id = l.next_stream;
            l.next_stream = l.next_stream.saturating_add(2);
            l.next_request = l.next_request.saturating_add(1);
            lock(&self.shared.pending).insert(stream_id, tx);
            if let Err(e) = write_frame(&mut l.stream, FrameType::Request, 0, stream_id, &header) {
                lock(&self.shared.pending).remove(&stream_id);
                return Err(RequestError::Io(e.kind()));
            }
            stream_id
        };
        match rx.recv_timeout(within) {
            Ok(r) => Ok(r),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                lock(&self.shared.pending).remove(&stream_id);
                Err(RequestError::Timeout)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(RequestError::SessionEnded),
        }
    }

    fn attach(&self, stream: UnixStream, n: &Negotiated) {
        *lock(&self.shared.link) = Some(Link {
            stream,
            max_body: n.max_body,
            accepted: n.accepted.clone(),
            next_stream: 2,
            next_request: 1,
        });
    }

    /// Ends the session's half: every waiting request gets [`RequestError::SessionEnded`].
    fn detach(&self) {
        *lock(&self.shared.link) = None;
        lock(&self.shared.pending).clear();
    }

    fn write(&self, ty: FrameType, stream_id: u64, body: &[u8]) -> io::Result<()> {
        let mut link = lock(&self.shared.link);
        let l = link
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        write_frame(&mut l.stream, ty, 0, stream_id, body)
    }

    /// Hands a `RESPONSE` to its waiting request. `false` when the stream was never opened by this session.
    fn deliver(&self, stream_id: u64, reply: Reply) -> bool {
        if let Some(tx) = lock(&self.shared.pending).remove(&stream_id) {
            // the requester may have given up a moment ago; the reply is then dropped
            let _ = tx.send(reply);
            return true;
        }
        // a late answer to a request that timed out is ignored; one for a stream never opened is a violation
        lock(&self.shared.link)
            .as_ref()
            .is_some_and(|l| stream_id < l.next_stream)
    }

    fn protocol(&self, why: &str) -> ServeError {
        let body = SessionError {
            status: "protocol_violation".into(),
            detail: why.chars().take(256).collect(),
            extensions: Default::default(),
        }
        .encode_to_vec();
        let _ = self.write(FrameType::SessionError, 0, &body);
        ServeError::Protocol(why.to_owned())
    }
}

/// Serves one host session on `stream` for a provider with configuration and host methods (S4.22 S2b-2), with the
/// host check and handshake of [`serve`]. It answers `DISPATCH` through `session.dispatch`, hands each `CONFIG_APPLY`
/// to `session.config_apply`, and routes each `RESPONSE` to the [`Requester::request`] waiting on its stream;
/// `requester` serves this session until it ends. Any other frame is a protocol violation.
pub fn serve_session(
    stream: &mut UnixStream,
    hello: &ProviderHello,
    host_uid: Option<u32>,
    session: &mut impl Session,
    requester: &Requester,
) -> Result<ServeEnd, ServeError> {
    serve_session_with_ns(stream, hello, host_uid, session, requester, || {
        std::fs::metadata("/proc/self/ns/pid").map(|m| m.ino())
    })
}

fn serve_session_with_ns(
    stream: &mut UnixStream,
    hello: &ProviderHello,
    host_uid: Option<u32>,
    session: &mut impl Session,
    requester: &Requester,
    ns_probe: impl FnOnce() -> io::Result<u64>,
) -> Result<ServeEnd, ServeError> {
    let n = match open_session(stream, hello, host_uid, ns_probe)? {
        Ok(n) => n,
        Err(end) => return Ok(end),
    };
    requester.attach(stream.try_clone().map_err(ServeError::Io)?, &n);
    let r = session_loop(stream, &n, session, requester);
    requester.detach();
    r
}

fn session_loop(
    stream: &mut UnixStream,
    n: &Negotiated,
    session: &mut impl Session,
    requester: &Requester,
) -> Result<ServeEnd, ServeError> {
    loop {
        let (hdr, body) = match read_frame(stream, n.max_body) {
            Ok(x) => x,
            Err(ReadError::Eof) => return Ok(ServeEnd::HostClosed),
            Err(ReadError::Io(e)) => return Err(ServeError::Io(e)),
            Err(ReadError::Frame(f)) => {
                return Err(requester.protocol(&format!("bad frame: {f:?}")));
            }
        };
        match hdr.frame_type {
            FrameType::Shutdown => return Ok(ServeEnd::Shutdown),
            FrameType::SessionError => {
                let e = SessionError::decode(body.as_slice()).unwrap_or_default();
                return Ok(ServeEnd::HostError(bounded(&e.status)));
            }
            FrameType::Dispatch if hdr.stream_id % 2 == 1 && hdr.flags == 0 => {
                let mut dispatch = |f: u16, m: u16, b: &[u8]| session.dispatch(f, m, b);
                let result = answer_dispatch(&body, &n.accepted, n.max_body, &mut dispatch)
                    .map_err(|why| requester.protocol(why))?;
                requester
                    .write(FrameType::DispatchResult, hdr.stream_id, &result)
                    .map_err(ServeError::Io)?;
            }
            FrameType::ConfigApply if hdr.stream_id == 0 && hdr.flags == 0 => {
                let c = proto::ConfigApply::decode(body.as_slice())
                    .map_err(|_| requester.protocol("CONFIG_APPLY body does not decode"))?;
                let family = u16::try_from(c.family)
                    .ok()
                    .filter(|_| n.accepted.contains(&c.family));
                // configuration arrives only pinned to a generation, for a negotiated family (SEAM-16 §3.19.5)
                let (Some(family), false, false) = (
                    family,
                    c.generation == 0,
                    proto::has_critical(&c.extensions),
                ) else {
                    return Err(
                        requester.protocol("CONFIG_APPLY family, generation or extensions invalid")
                    );
                };
                session.config_apply(family, c.generation, &c.body);
            }
            FrameType::Response
                if hdr.stream_id != 0 && hdr.stream_id % 2 == 0 && hdr.flags == 0 =>
            {
                let r = DispatchResult::decode(body.as_slice())
                    .ok()
                    .filter(|r| {
                        r.body_total == r.body.len() as u64 && !proto::has_critical(&r.extensions)
                    })
                    .ok_or_else(|| requester.protocol("RESPONSE body invalid"))?;
                let reply = Reply {
                    status: bounded(&r.status),
                    body: r.body,
                };
                if !requester.deliver(hdr.stream_id, reply) {
                    return Err(
                        requester.protocol("RESPONSE on a stream this provider never opened")
                    );
                }
            }
            other => {
                return Err(requester.protocol(&format!("{other:?} is not served on this session")));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! CT-EXT-98 (SEAM-16 0.23 §3.19.5, INV-EXT-85): `serve` reads `SO_PEERCRED` only in the initial pid namespace.
    use std::io::Read;
    use std::thread;
    use std::time::Duration;

    use nv_stx_extension_api::provider_channel::host::{
        FamilyRef, HostSession, Incoming, ProviderExpectation, Timeouts,
    };

    use super::*;

    const DIGEST: [u8; 32] = [7; 32];
    const FAMILY: &str = "nv-stx.test.echo.v1";
    /// A child pid namespace's nsfs inode, of the kind `lsns -t pid` lists for a container.
    const CHILD_NS: u64 = 4_026_532_500;

    fn hello() -> ProviderHello {
        ProviderHello {
            release_digest: DIGEST,
            families: vec![(FAMILY.into(), 1, 0)],
            service_identity_ref: "svc:test".into(),
        }
    }

    fn echo(_f: u16, _m: u16, body: &[u8]) -> HandlerResult {
        Ok(body.to_vec())
    }

    fn euid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// The host half on `stream`: the handshake, then `SHUTDOWN`; returns whether the handshake completed.
    fn host(stream: UnixStream) -> thread::JoinHandle<bool> {
        thread::spawn(move || {
            let expect = ProviderExpectation {
                admitted_digest: DIGEST,
                families: vec![FamilyRef {
                    id: FAMILY.into(),
                    major: 1,
                }],
                peer_uid: None,
            };
            match HostSession::handshake(stream, &expect, Timeouts::default()) {
                Ok(s) => {
                    let _ = s.shutdown(Duration::from_secs(5));
                    true
                }
                Err(_) => false,
            }
        })
    }

    /// Serves `a` with the injected probe; returns the result and every byte `serve` wrote to the peer.
    fn serve_probe(
        host_uid: Option<u32>,
        probe: impl FnOnce() -> io::Result<u64>,
    ) -> (Result<ServeEnd, ServeError>, Vec<u8>) {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let r = serve_with_ns(&mut a, &hello(), host_uid, echo, probe);
        drop(a);
        let mut written = Vec::new();
        b.read_to_end(&mut written).unwrap();
        (r, written)
    }

    #[test]
    fn ct_ext_98_only_the_initial_pid_namespace_inode_passes() {
        // the constant is the documented decimal value (`stat -L -c %i /proc/self/ns/pid` on a host)
        assert_eq!(PID_NS_INIT_INO, 4_026_531_836);
        assert!(pid_ns_is_initial(0xEFFF_FFFC));
        for deny in [0xEFFF_FFFB, 0xEFFF_FFFD, 0, CHILD_NS, u64::MAX] {
            assert!(!pid_ns_is_initial(deny), "{deny:#x}");
        }
    }

    /// DENY: outside the initial namespace, and when the probe fails, `serve` refuses with `PidNamespace` before
    /// `SO_PEERCRED`. The expected uid is wrong on purpose: had the credentials been read first, the result would be
    /// `WrongHost`. Nothing is written. Paired positive: the same call in the initial namespace reaches the uid check.
    #[test]
    fn ct_ext_98_serve_refuses_before_peercred_outside_the_initial_namespace() {
        let wrong = Some(euid().wrapping_add(1));
        let (r, written) = serve_probe(wrong, || Ok(CHILD_NS));
        assert!(matches!(r, Err(ServeError::PidNamespace(_))), "{r:?}");
        assert!(written.is_empty(), "serve wrote {} bytes", written.len());
        let (r, written) = serve_probe(wrong, || Err(io::ErrorKind::PermissionDenied.into()));
        assert!(matches!(r, Err(ServeError::PidNamespace(_))), "{r:?}");
        assert!(written.is_empty(), "serve wrote {} bytes", written.len());
        // paired: the initial namespace reads the credentials, and the wrong uid is then refused as WrongHost
        let (r, written) = serve_probe(wrong, || Ok(PID_NS_INIT_INO));
        assert!(matches!(r, Err(ServeError::WrongHost(_))), "{r:?}");
        assert!(written.is_empty());
    }

    /// PRESERVE (injected): in the initial namespace, the right uid completes the handshake and the session ends on
    /// `SHUTDOWN`. `host_uid: None` never consults the probe.
    #[test]
    fn ct_ext_98_serve_in_the_initial_namespace_completes_the_handshake() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let h = host(b);
        let r = serve_with_ns(&mut a, &hello(), Some(euid()), echo, || Ok(PID_NS_INIT_INO));
        drop(a);
        assert!(matches!(r, Ok(ServeEnd::Shutdown)), "{r:?}");
        assert!(h.join().unwrap());
        let (mut a, b) = UnixStream::pair().unwrap();
        let h = host(b);
        let r = serve_with_ns(&mut a, &hello(), None, echo, || -> io::Result<u64> {
            panic!("the probe ran without a host uid")
        });
        drop(a);
        assert!(matches!(r, Ok(ServeEnd::Shutdown)), "{r:?}");
        assert!(h.join().unwrap());
    }

    /// What a [`Recorder`] was configured with: `(family, generation, body)` per `CONFIG_APPLY`.
    type Applied = std::sync::Arc<std::sync::Mutex<Vec<(u16, u64, Vec<u8>)>>>;

    /// A session that records what it is given and answers dispatches with `ERR_FEATURE_PLANNED`.
    #[derive(Default)]
    struct Recorder {
        applied: Applied,
    }

    impl Session for Recorder {
        fn dispatch(&mut self, _f: u16, _m: u16, _b: &[u8]) -> HandlerResult {
            Err("ERR_FEATURE_PLANNED")
        }
        fn config_apply(&mut self, family: u16, generation: u64, body: &[u8]) {
            self.applied
                .lock()
                .unwrap()
                .push((family, generation, body.to_vec()));
        }
    }

    /// S4.22 S2b-2 (SEAM-16 §3.19.5, OD-EXT-29 (a)): `CONFIG_APPLY` reaches the session with its generation; a
    /// provider `REQUEST` for a declared host method reaches the host and its `RESPONSE` the requester; a method the
    /// host does not declare is answered `ERR_UNSUPPORTED` and never reaches the host's handler (DENY), and the
    /// session goes on. A host `CONFIG_APPLY` of generation 0 is refused before anything is sent.
    #[test]
    fn serve_session_carries_config_apply_and_host_methods() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let requester = Requester::new();
        assert_eq!(
            requester.request(0, 1, b"x", Duration::from_millis(10)),
            Err(RequestError::NoSession)
        );
        let host = thread::spawn(move || {
            let expect = ProviderExpectation {
                admitted_digest: DIGEST,
                families: vec![FamilyRef {
                    id: FAMILY.into(),
                    major: 1,
                }],
                peer_uid: None,
            };
            let mut s = HostSession::handshake(b, &expect, Timeouts::default()).unwrap();
            let fam = s.family_index(FAMILY, 1).unwrap();
            assert!(s.config_apply(fam, 0, b"zero").is_err());
            s.config_apply(fam, 7, b"sinks").unwrap();
            let mut served = Vec::new();
            // two requests: method 1 (declared) and method 9 (not declared)
            while served.len() < 2 {
                match s
                    .next_request(Duration::from_secs(5), Duration::from_secs(5), &[(fam, 1)])
                    .unwrap()
                {
                    Incoming::Idle => {}
                    Incoming::Request(r) => {
                        assert_eq!((r.family, r.method), (fam, 1));
                        let echo = [b"re:".as_slice(), &r.body].concat();
                        served.push(r.method);
                        s.respond(r, Ok(echo)).unwrap();
                    }
                    Incoming::Unsupported { method, .. } => served.push(method),
                }
            }
            let _ = s.shutdown(Duration::from_secs(5));
            served
        });
        let rec = Recorder::default();
        let applied = std::sync::Arc::clone(&rec.applied);
        let r2 = requester.clone();
        let caller = thread::spawn(move || {
            // wait for the session to be up
            let mut tries = 0;
            let ok = loop {
                match r2.request(0, 1, b"status", Duration::from_secs(5)) {
                    Err(RequestError::NoSession) if tries < 500 => {
                        tries += 1;
                        thread::sleep(Duration::from_millis(10));
                    }
                    other => break other,
                }
            };
            let refused = r2.request(0, 9, b"other", Duration::from_secs(5));
            (ok, refused)
        });
        let mut rec = rec;
        let end = serve_session(&mut a, &hello(), None, &mut rec, &requester);
        assert!(matches!(end, Ok(ServeEnd::Shutdown)), "{end:?}");
        let (ok, refused) = caller.join().unwrap();
        assert_eq!(
            ok,
            Ok(Reply {
                status: String::new(),
                body: b"re:status".to_vec()
            })
        );
        assert_eq!(refused.unwrap().status, "ERR_UNSUPPORTED");
        assert_eq!(host.join().unwrap(), vec![1, 9]);
        assert_eq!(*applied.lock().unwrap(), vec![(0, 7, b"sinks".to_vec())]);
        // the session ended: the requester has none
        assert_eq!(
            requester.request(0, 1, b"x", Duration::from_millis(10)),
            Err(RequestError::NoSession)
        );
    }

    /// DENY: plain [`serve`] (no configuration, no host methods) still refuses `CONFIG_APPLY` as a protocol violation.
    #[test]
    fn plain_serve_refuses_config_apply() {
        let (mut a, b) = UnixStream::pair().unwrap();
        let host = thread::spawn(move || {
            let expect = ProviderExpectation {
                admitted_digest: DIGEST,
                families: vec![FamilyRef {
                    id: FAMILY.into(),
                    major: 1,
                }],
                peer_uid: None,
            };
            let mut s = HostSession::handshake(b, &expect, Timeouts::default()).unwrap();
            s.config_apply(0, 1, b"x").unwrap();
            // the provider answers SESSION_ERROR and closes
            s.next_request(Duration::from_secs(5), Duration::from_secs(5), &[])
                .is_err()
        });
        let r = serve(&mut a, &hello(), None, echo);
        assert!(matches!(r, Err(ServeError::Protocol(_))), "{r:?}");
        drop(a);
        assert!(host.join().unwrap());
    }

    /// PRESERVE (real probe): `serve` itself, in the namespace this test runs in. In the initial namespace the
    /// right uid completes the handshake. On a builder in a child namespace that half is NO DATA, never a pass, and
    /// the test checks the DENY side instead: the real probe refuses.
    #[test]
    #[allow(clippy::print_stderr)] // reports the namespace and the NO DATA case in the run log
    fn ct_ext_98_real_probe() {
        let ino = std::fs::metadata("/proc/self/ns/pid").unwrap().ino();
        let initial = ino == PID_NS_INIT_INO;
        eprintln!("CT-EXT-98 real probe: /proc/self/ns/pid inode {ino} initial={initial}");
        let (mut a, b) = UnixStream::pair().unwrap();
        let h = host(b);
        let r = serve(&mut a, &hello(), Some(euid()), echo);
        drop(a);
        let completed = h.join().unwrap();
        if initial {
            assert!(matches!(r, Ok(ServeEnd::Shutdown)), "{r:?}");
            assert!(completed);
            eprintln!("CT-EXT-98 real-probe PRESERVE: PASS");
        } else {
            assert!(matches!(r, Err(ServeError::PidNamespace(_))), "{r:?}");
            assert!(!completed);
            eprintln!("CT-EXT-98 real-probe PRESERVE: NO DATA (not the initial pid namespace)");
        }
    }
}
