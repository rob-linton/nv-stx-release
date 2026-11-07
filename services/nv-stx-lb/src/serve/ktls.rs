//! kTLS for the lb's client connections (operator q44 R-C, 7 Nov 20:07): the handshake stays in rustls, so the
//! private key never leaves the lb process; once it completes, the session's traffic keys go to the kernel
//! (`TCP_ULP` "tls", `TLS_TX`, `TLS_RX`) and the connection is a plain socket for the rest of its life: heads and bodies
//! are read with `read(2)`, which the kernel decrypts, and responses written with `write(2)`, which it encrypts.
//!
//! Where kTLS is unavailable the connection stays on userspace TLS, decided per connection before rustls gives up any
//! state ([`switch`]):
//! - the lb was started with `NVSTX_KTLS=0`, or the configuration does not allow secret extraction;
//! - rustls still has a record to send, or plaintext not yet read, or a record partly handed to it (the switch happens
//!   only at a record boundary with nothing buffered, so no byte is decrypted twice or lost);
//! - the cipher suite has no kernel form;
//! - the kernel refuses the `tls` ULP (the module is absent).
//!
//! What changes on a kTLS connection:
//! - a client `KeyUpdate`, alert or any other non-data record makes the kernel fail the read (`EIO`): the connection
//!   closes, and the client retries on a new one;
//! - the lb's close sends `close_notify` as an alert record (`sendmsg` with a `TLS_SET_RECORD_TYPE` control message,
//!   [`close_notify`], this crate's one `unsafe` call; RFC 8446 §6.1), then a TCP FIN;
//! - SEAM-07 §3.3's held-bytes bound (rustls's receive buffer before the SigV4 verdict) has nothing to bound: the
//!   kernel's TLS receive queue is bounded by `SO_RCVBUF`, and the head buffer by `HEAD_MAX`.

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::pin::Pin;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use nix::libc;
use nix::sys::socket::setsockopt;
use nix::sys::socket::sockopt::{TcpTlsRx, TcpTlsTx, TcpUlp, TlsCryptoInfo};
use rustls::{CipherSuite, ConnectionTrafficSecrets, ExtractedSecrets};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, Interest, ReadBuf};
use tokio::net::TcpStream;
use zeroize::Zeroize as _;

use super::hello::tls_side;
use super::respond::{HeadSource, Tls};
use crate::serve::LB_S3_NAME;

/// The kTLS connection's read buffer: one TLS record's plaintext (16 KiB), the most rustls's own buffer holds of one
/// record.
const KERNEL_READ_BUF: usize = 16 * 1024;

// Per SEAM-07 §3.3, the held-bytes bound on kTLS: the kernel holds the record and the lb's user space holds at most this
// buffer of unparsed client bytes, so the bound holds by construction (`HeldBytes`, which follows rustls's records,
// does not run on this path)
const _: () = assert!(KERNEL_READ_BUF < super::held::HELD_BELOW);

/// Whether this lb offers kTLS at all: `NVSTX_KTLS=0` turns it off (read once).
pub(crate) fn offered() -> bool {
    static OFFERED: OnceLock<bool> = OnceLock::new();
    *OFFERED.get_or_init(|| std::env::var_os("NVSTX_KTLS").is_none_or(|v| v != "0"))
}

/// An `lb.s3` connection after its handshake: still on rustls, or on the kernel's TLS.
pub(crate) enum S3Stream {
    /// Userspace TLS (rustls), as before R-C.
    User(Tls),
    /// kTLS: the kernel encrypts and decrypts; the lb sees plaintext. The flag: `close_notify` was sent (or its send
    /// failed), so a repeated shutdown never sends a second one.
    Kernel(BufReader<TcpStream>, bool),
}

/// Why a connection stayed on userspace TLS, or how its switch ended (a log field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Switch {
    /// The traffic keys are in the kernel.
    Kernel,
    /// Not offered: `NVSTX_KTLS=0`, or the configuration does not allow secret extraction.
    NotOffered,
    /// rustls holds state the kernel cannot take over: a record to send, plaintext not read, a partial record.
    Buffered,
    /// The cipher suite has no kernel form.
    Suite,
    /// The kernel refused the `tls` ULP.
    Unavailable,
}

impl Switch {
    /// The log value.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Switch::Kernel => "kernel",
            Switch::NotOffered => "not_offered",
            Switch::Buffered => "buffered",
            Switch::Suite => "suite",
            Switch::Unavailable => "unavailable",
        }
    }
}

/// The kernel's form of a TLS 1.3 suite rustls may negotiate on `tls.s3`: its index in [`REFUSED`].
fn kernel_suite(s: CipherSuite) -> Option<usize> {
    match s {
        CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(0),
        CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(1),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => Some(2),
        _ => None,
    }
}

/// The suites whose keys the kernel refused (`TLS_TX` or `TLS_RX` after the ULP was set, which resets that
/// connection): each stays on rustls for the rest of the process, so a kernel that cannot set up one AEAD resets one
/// connection of that suite, never every one (nv-stx4's review M1).
static REFUSED: [AtomicBool; 3] = [const { AtomicBool::new(false) }; 3];

/// Hands `tls` to the kernel's TLS when `allowed` (the lb offers kTLS and its configuration allows secret extraction)
/// and every precondition holds; otherwise returns it unchanged, on rustls. `Err` only when the keys were taken out of
/// rustls and the kernel then refused them: the connection is lost and has been reset.
///
/// # Errors
/// The kernel refused `TLS_TX` or `TLS_RX` after the ULP was set.
pub(crate) fn switch(mut tls: Tls, allowed: bool) -> Result<(S3Stream, Switch), io::Error> {
    if !allowed {
        return Ok((S3Stream::User(tls), Switch::NotOffered));
    }
    let mut suite = None;
    let ready = tls.get_mut().map(|s| {
        let (replay, conn) = s.get_mut();
        if !replay.at_record_boundary() || conn.is_handshaking() || conn.wants_write() {
            return Switch::Buffered;
        }
        // rustls's received plaintext: none may be left behind, the kernel never sees it again
        match tls_side(|| conn.process_new_packets()) {
            Ok(st) if st.plaintext_bytes_to_read() == 0 => {}
            _ => return Switch::Buffered,
        }
        let Some(i) = conn
            .negotiated_cipher_suite()
            .and_then(|s| kernel_suite(s.suite()))
        else {
            return Switch::Suite;
        };
        if REFUSED[i].load(Ordering::Relaxed) {
            return Switch::Unavailable;
        }
        suite = Some(i);
        // a socket with the ULP and no keys yet still passes bytes through unchanged, so the connection can stay on
        // rustls if the ULP is refused
        match setsockopt(replay.get_ref(), TcpUlp::default(), b"tls") {
            Ok(()) => Switch::Kernel,
            Err(e) => {
                tracing::debug!(listener = LB_S3_NAME, errno = %e, "lb.s3 kTLS unavailable");
                Switch::Unavailable
            }
        }
    });
    match ready {
        Some(Switch::Kernel) => {}
        Some(why) => return Ok((S3Stream::User(tls), why)),
        None => return Ok((S3Stream::User(tls), Switch::Buffered)),
    }
    let taken = tls.take(|s| {
        let (replay, conn) = s.into_inner();
        let tcp = replay.into_inner();
        // the buffered connection gives only the secrets (no post-handshake KernelConnection): a KeyUpdate closes the
        // connection instead
        (tcp, conn.dangerous_extract_secrets())
    });
    let Some((tcp, secrets)) = taken else {
        return Err(io::Error::other("the TLS side was taken"));
    };
    let installed = secrets
        .map_err(|e| io::Error::other(e.to_string()))
        .and_then(|s| install(&tcp, s));
    match installed {
        Ok(()) => Ok((
            S3Stream::Kernel(BufReader::with_capacity(KERNEL_READ_BUF, tcp), false),
            Switch::Kernel,
        )),
        Err(e) => {
            if let Some(i) = suite
                && !REFUSED[i].swap(true, Ordering::Relaxed)
            {
                tracing::warn!(listener = LB_S3_NAME, err = %e, suite = i,
                    "lb.s3 kTLS: the kernel refused this suite's keys; its connections stay on rustls from now on");
            }
            crate::serve::refuse(tcp);
            Err(e)
        }
    }
}

/// `TLS_SET_RECORD_TYPE` (linux/tls.h): the `SOL_TLS` control message naming the content type of the record a
/// `sendmsg` sends.
const TLS_SET_RECORD_TYPE: libc::c_int = 1;
/// The alert content type (RFC 8446 §5.1).
const RECORD_ALERT: u8 = 21;
/// The close_notify alert: level warning (1), description close_notify (0) (RFC 8446 §6).
const CLOSE_NOTIFY: [u8; 2] = [1, 0];

/// One `TLS_SET_RECORD_TYPE` control message laid out as `CMSG_SPACE(1)`: the header (already `CMSG_ALIGN`ed, so the
/// data starts at `CMSG_DATA`), then one byte of data padded to the header's alignment.
#[repr(C)]
struct RecordType {
    hdr: libc::cmsghdr,
    data: [u8; size_of::<libc::size_t>()],
}
const _: () = assert!(std::mem::offset_of!(RecordType, data) == size_of::<libc::cmsghdr>());
const _: () = assert!(size_of::<libc::cmsghdr>().is_multiple_of(size_of::<libc::size_t>()));
const _: () =
    assert!(size_of::<RecordType>() == size_of::<libc::cmsghdr>() + size_of::<libc::size_t>());

/// Sends one close_notify alert record on a kTLS socket: the kernel encrypts it under the TX key at the next sequence
/// number. Never blocks (`MSG_DONTWAIT`: `WouldBlock` when the send buffer is full) and never raises SIGPIPE
/// (`MSG_NOSIGNAL`: a closed or reset socket is an error). Every buffer is on this stack frame; nothing is allocated.
pub(super) fn close_notify(fd: BorrowedFd<'_>) -> io::Result<()> {
    let mut body = CLOSE_NOTIFY;
    let mut iov = libc::iovec {
        iov_base: body.as_mut_ptr().cast(),
        iov_len: body.len(),
    };
    let mut cmsg = RecordType {
        hdr: libc::cmsghdr {
            // CMSG_LEN(1)
            cmsg_len: size_of::<libc::cmsghdr>() + 1,
            cmsg_level: libc::SOL_TLS,
            cmsg_type: TLS_SET_RECORD_TYPE,
        },
        data: [0; size_of::<libc::size_t>()],
    };
    cmsg.data[0] = RECORD_ALERT;
    let msg = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &raw mut iov,
        msg_iovlen: 1,
        msg_control: (&raw mut cmsg).cast(),
        msg_controllen: size_of::<RecordType>(),
        msg_flags: 0,
    };
    let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
    // SAFETY:
    //   ownership: `fd` is borrowed for the call and stays the caller's; the kernel takes ownership of no buffer.
    //   bounds: `msg` names one iovec of `body.len()` (2) bytes and a control buffer of `size_of::<RecordType>()`
    //     bytes (CMSG_SPACE(1)) holding one header whose `cmsg_len` (CMSG_LEN(1)) ends inside it; the const asserts
    //     above pin that layout, and the kernel reads nothing beyond either length.
    //   aliasing: `body`, `iov`, `cmsg` and `msg` are locals no other reference touches during the call, and the
    //     kernel only reads them.
    //   lifetime: all four live on this stack frame until `sendmsg` returns; nothing keeps a pointer past it.
    let sent = unsafe { libc::sendmsg(fd.as_raw_fd(), &raw const msg, flags) };
    match usize::try_from(sent) {
        Ok(n) if n == CLOSE_NOTIFY.len() => Ok(()),
        Ok(_) => Err(io::Error::from(io::ErrorKind::WriteZero)),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

/// Sets `TLS_TX` and `TLS_RX` on `tcp` from `secrets`; every copy of a key is wiped before it returns.
fn install(tcp: &TcpStream, secrets: ExtractedSecrets) -> io::Result<()> {
    let ExtractedSecrets { tx, rx } = secrets;
    for (dir, (seq, s)) in [(Dir::Tx, tx), (Dir::Rx, rx)] {
        let mut info = crypto_info(seq, &s).ok_or_else(|| io::Error::other("cipher"))?;
        let set = match dir {
            Dir::Tx => setsockopt(tcp, TcpTlsTx, &info),
            Dir::Rx => setsockopt(tcp, TcpTlsRx, &info),
        };
        wipe(&mut info);
        set.map_err(io::Error::from)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Dir {
    Tx,
    Rx,
}

/// The kernel's `tls12_crypto_info_*` for one direction (TLS 1.3): the 12-byte IV is the 4-byte salt then the 8-byte
/// IV for AES-GCM, and the whole IV for ChaCha20-Poly1305; the record sequence number is big-endian.
fn crypto_info(seq: u64, s: &ConnectionTrafficSecrets) -> Option<TlsCryptoInfo> {
    let version = libc::TLS_1_3_VERSION;
    let rec_seq = seq.to_be_bytes();
    match s {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let mut c = libc::tls12_crypto_info_aes_gcm_128 {
                info: libc::tls_crypto_info {
                    version,
                    cipher_type: libc::TLS_CIPHER_AES_GCM_128,
                },
                iv: [0; 8],
                key: [0; 16],
                salt: [0; 4],
                rec_seq,
            };
            split_iv(iv.as_ref(), &mut c.salt, &mut c.iv)?;
            c.key.copy_from_slice(key.as_ref().get(..16)?);
            Some(TlsCryptoInfo::Aes128Gcm(c))
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let mut c = libc::tls12_crypto_info_aes_gcm_256 {
                info: libc::tls_crypto_info {
                    version,
                    cipher_type: libc::TLS_CIPHER_AES_GCM_256,
                },
                iv: [0; 8],
                key: [0; 32],
                salt: [0; 4],
                rec_seq,
            };
            split_iv(iv.as_ref(), &mut c.salt, &mut c.iv)?;
            c.key.copy_from_slice(key.as_ref().get(..32)?);
            Some(TlsCryptoInfo::Aes256Gcm(c))
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let mut c = libc::tls12_crypto_info_chacha20_poly1305 {
                info: libc::tls_crypto_info {
                    version,
                    cipher_type: libc::TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: [0; 12],
                key: [0; 32],
                salt: [],
                rec_seq,
            };
            c.iv.copy_from_slice(iv.as_ref().get(..12)?);
            c.key.copy_from_slice(key.as_ref().get(..32)?);
            Some(TlsCryptoInfo::Chacha20Poly1305(c))
        }
        _ => None,
    }
}

/// The 12-byte TLS 1.3 IV as the kernel's AES-GCM salt (the first 4 bytes) and IV (the last 8).
fn split_iv(iv: &[u8], salt: &mut [u8; 4], rest: &mut [u8; 8]) -> Option<()> {
    salt.copy_from_slice(iv.get(..4)?);
    rest.copy_from_slice(iv.get(4..12)?);
    Some(())
}

/// Wipes the key and IV of a crypto info copy.
fn wipe(info: &mut TlsCryptoInfo) {
    match info {
        TlsCryptoInfo::Aes128Gcm(c) => {
            c.key.zeroize();
            c.iv.zeroize();
            c.salt.zeroize();
        }
        TlsCryptoInfo::Aes256Gcm(c) => {
            c.key.zeroize();
            c.iv.zeroize();
            c.salt.zeroize();
        }
        TlsCryptoInfo::Chacha20Poly1305(c) => {
            c.key.zeroize();
            c.iv.zeroize();
        }
    }
}

impl S3Stream {
    /// (keep-alive) Re-enters the head phase before the next head: rustls's held-bytes tracker on userspace TLS;
    /// nothing to re-enter on kTLS. `false` when the userspace head phase cannot be re-entered.
    pub(crate) fn head_again(&mut self) -> bool {
        match self {
            S3Stream::User(t) => t.get_mut().is_some_and(|s| s.get_mut().0.head_again()),
            S3Stream::Kernel(..) => true,
        }
    }

    /// Ends the head phase (userspace TLS only).
    pub(crate) fn head_done(&mut self) {
        if let S3Stream::User(t) = self
            && let Some(s) = t.get_mut()
        {
            s.get_mut().0.head_done();
        }
    }

    /// The TCP socket, for a reset or the drain; `None` if the TLS side was already taken.
    pub(crate) fn into_tcp(self) -> Option<TcpStream> {
        match self {
            S3Stream::User(t) => t.take(|s| s.into_inner().0.into_inner()),
            S3Stream::Kernel(b, _) => Some(b.into_inner()),
        }
    }
}

impl HeadSource for S3Stream {
    fn returned(&mut self, n: usize) {
        if let S3Stream::User(t) = self {
            t.returned(n);
        }
    }
}

impl AsyncRead for S3Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::into_inner(self) {
            S3Stream::User(t) => Pin::new(t).poll_read(cx, buf),
            S3Stream::Kernel(b, _) => Pin::new(b).poll_read(cx, buf),
        }
    }
}

impl AsyncBufRead for S3Stream {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        match Pin::into_inner(self) {
            S3Stream::User(t) => Pin::new(t).poll_fill_buf(cx),
            S3Stream::Kernel(b, _) => Pin::new(b).poll_fill_buf(cx),
        }
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        match Pin::into_inner(self) {
            S3Stream::User(t) => Pin::new(t).consume(amt),
            S3Stream::Kernel(b, _) => Pin::new(b).consume(amt),
        }
    }
}

impl AsyncWrite for S3Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::into_inner(self) {
            S3Stream::User(t) => Pin::new(t).poll_write(cx, buf),
            S3Stream::Kernel(b, _) => Pin::new(b).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::into_inner(self) {
            S3Stream::User(t) => Pin::new(t).poll_flush(cx),
            S3Stream::Kernel(b, _) => Pin::new(b).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::into_inner(self) {
            S3Stream::User(t) => Pin::new(t).poll_shutdown(cx),
            // RFC 8446 §6.1: close_notify, then the FIN; every response byte was written before it (no write buffer)
            S3Stream::Kernel(b, notified) => {
                if !*notified {
                    let tcp = b.get_ref();
                    loop {
                        ready!(tcp.poll_write_ready(cx))?;
                        match tcp.try_io(Interest::WRITABLE, || close_notify(tcp.as_fd())) {
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            sent => {
                                *notified = true;
                                sent?;
                                break;
                            }
                        }
                    }
                }
                Pin::new(b).poll_shutdown(cx)
            }
        }
    }
}

#[cfg(test)]
#[path = "ktls_tests.rs"]
mod tests;
