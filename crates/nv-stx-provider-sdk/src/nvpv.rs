//! The provider side of an `nvpv/1` session (SEAM-16 §3.19.5), over the codec in
//! `nv-stx-extension-api::provider_channel`.
//!
//! A provider process takes one connected stream from its host (accepted on its systemd socket unit), checks the
//! host's account (`SO_PEERCRED`, SEAM-12 0x0062; only in the initial pid namespace, SEAM-16 0.23 INV-EXT-85), sends
//! `HELLO`, reads `HELLO_ACK`, then answers each `DISPATCH` through the handler until `SHUTDOWN` or the host closes the
//! stream. The 0.17 increment carries one request at a time with bodies of at most the negotiated `max_body`.

use std::io;
use std::os::unix::fs::MetadataExt;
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

/// [`serve`] with the pid-namespace probe injected (the real one reads the inode of `/proc/self/ns/pid`).
fn serve_with_ns(
    stream: &mut UnixStream,
    hello: &ProviderHello,
    host_uid: Option<u32>,
    mut handler: impl FnMut(u16, u16, &[u8]) -> HandlerResult,
    ns_probe: impl FnOnce() -> io::Result<u64>,
) -> Result<ServeEnd, ServeError> {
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

#[cfg(test)]
mod tests {
    //! CT-EXT-98 (SEAM-16 0.23 §3.19.5, INV-EXT-85): `serve` reads `SO_PEERCRED` only in the initial pid namespace.
    use std::io::Read;
    use std::thread;
    use std::time::Duration;

    use nv_stx_extension_api::provider_channel::host::{
        FamilyRef, HostSession, ProviderExpectation, Timeouts,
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
