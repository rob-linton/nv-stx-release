//! `AF_UNIX` `SOCK_SEQPACKET` sockets for the local nvrpc/1 control session: storage's `storage/rpc.sock` (SEAM-12
//! 0x0021) and the lb's connection to it (SEAM-08 §3.7; SEAM-09 §3.13 "SEAM-08 control over `SOCK_SEQPACKET`"). One
//! packet is one nvrpc/1 frame, so the boundaries the kernel keeps are the frame boundaries. Neither std nor tokio
//! offers `SOCK_SEQPACKET`, so this is the one place both services open, accept, send and receive it, over rustix's
//! safe wrappers (no `unsafe` here).
//!
//! A packet that does not fit the caller's buffer is refused (`SeqpacketError::Truncated`), never cut short: the
//! kernel would otherwise drop the rest of the packet silently.

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
    accept_with, bind, connect as connect_fd, listen, recv, recvmsg, send, sendmsg, socket_with,
    sockopt,
};

use super::peer::PeerCred;

/// Pending connections a listener keeps before `accept`.
const BACKLOG: i32 = 16;

/// Why a SEQPACKET operation failed.
#[derive(Debug)]
pub enum SeqpacketError {
    /// The OS refused the operation.
    Io(std::io::Error),
    /// A received packet was larger than the buffer (`len` is the packet's full size): refused, never cut short.
    Truncated {
        /// The packet's full length, as the kernel reported it.
        len: usize,
    },
    /// The peer closed the connection (a zero-length read on a SEQPACKET socket).
    Closed,
}

impl core::fmt::Display for SeqpacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "seqpacket: {e}"),
            Self::Truncated { len } => {
                write!(f, "seqpacket: a {len}-byte packet exceeds the buffer")
            }
            Self::Closed => f.write_str("seqpacket: the peer closed the connection"),
        }
    }
}

impl std::error::Error for SeqpacketError {}

impl From<rustix::io::Errno> for SeqpacketError {
    fn from(e: rustix::io::Errno) -> Self {
        Self::Io(e.into())
    }
}

impl From<std::io::Error> for SeqpacketError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// A connected SEQPACKET socket: one packet per [`send`](Self::send) and per [`recv`](Self::recv).
#[derive(Debug)]
pub struct SeqpacketSocket(OwnedFd);

impl SeqpacketSocket {
    /// Sends `packet` as one packet. SEQPACKET sends all of it or fails; a count that differs is an error anyway. An
    /// empty packet is refused: the receiver could not tell it from a close ([`SeqpacketError::Closed`]).
    pub fn send(&self, packet: &[u8]) -> Result<(), SeqpacketError> {
        if packet.is_empty() {
            return Err(SeqpacketError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seqpacket: an empty packet reads as a close",
            )));
        }
        let n = send(&self.0, packet, SendFlags::NOSIGNAL)?;
        if n != packet.len() {
            return Err(SeqpacketError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "seqpacket: short send",
            )));
        }
        Ok(())
    }

    /// [`Self::send`] that never blocks (`MSG_DONTWAIT`): `Ok(true)` when the packet was sent whole, `Ok(false)` when
    /// the socket has no room for it now and nothing was sent, so the caller may wait and send it again. An async
    /// caller sends from its own task this way and needs a blocking thread only for a full socket.
    pub fn try_send(&self, packet: &[u8]) -> Result<bool, SeqpacketError> {
        if packet.is_empty() {
            return Err(SeqpacketError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seqpacket: an empty packet reads as a close",
            )));
        }
        match send(&self.0, packet, SendFlags::NOSIGNAL | SendFlags::DONTWAIT) {
            Ok(n) if n == packet.len() => Ok(true),
            Ok(_) => Err(SeqpacketError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "seqpacket: short send",
            ))),
            Err(rustix::io::Errno::AGAIN) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// [`Self::send`] of one packet gathered from `parts` (`sendmsg`'s iovec): the kernel joins the parts into a single
    /// packet, so a caller sends a frame whose payload stays in its own buffer, with no userspace copy into a packet
    /// buffer. The packet is all of `parts` in order, or nothing; an empty total is refused as by [`Self::send`].
    pub fn send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<(), SeqpacketError> {
        match self.sendmsg_whole(parts, None, SendFlags::NOSIGNAL)? {
            true => Ok(()),
            // without MSG_DONTWAIT a full socket blocks (or times out as an `Io` error), so this is not reached
            false => Err(SeqpacketError::Io(std::io::ErrorKind::WouldBlock.into())),
        }
    }

    /// [`Self::try_send`] of one packet gathered from `parts`: `Ok(true)` when it was sent whole, `Ok(false)` when the
    /// socket has no room for it now and nothing was sent.
    pub fn try_send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<bool, SeqpacketError> {
        self.sendmsg_whole(parts, None, SendFlags::NOSIGNAL | SendFlags::DONTWAIT)
    }

    /// [`Self::send_vectored`] with `fd` passed alongside the packet (`SCM_RIGHTS`; SEAM-09 §3.13 "Loans"): the
    /// receiver gets its own descriptor for the same file with this packet and no other ([`Self::recv_with_fd`]).
    pub fn send_vectored_with_fd(
        &self,
        parts: &[IoSlice<'_>],
        fd: BorrowedFd<'_>,
    ) -> Result<(), SeqpacketError> {
        match self.sendmsg_whole(parts, Some(fd), SendFlags::NOSIGNAL)? {
            true => Ok(()),
            false => Err(SeqpacketError::Io(std::io::ErrorKind::WouldBlock.into())),
        }
    }

    /// [`Self::try_send_vectored`] with `fd` passed alongside the packet, as [`Self::send_vectored_with_fd`].
    pub fn try_send_vectored_with_fd(
        &self,
        parts: &[IoSlice<'_>],
        fd: BorrowedFd<'_>,
    ) -> Result<bool, SeqpacketError> {
        self.sendmsg_whole(parts, Some(fd), SendFlags::NOSIGNAL | SendFlags::DONTWAIT)
    }

    /// One `sendmsg` of `parts` as one packet, with `fd` as its `SCM_RIGHTS` when given: `Ok(false)` on `EAGAIN`, an
    /// error for an empty total or a short send.
    fn sendmsg_whole(
        &self,
        parts: &[IoSlice<'_>],
        fd: Option<BorrowedFd<'_>>,
        flags: SendFlags,
    ) -> Result<bool, SeqpacketError> {
        let total = parts
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(p.len()))
            .ok_or_else(|| {
                SeqpacketError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "seqpacket: the parts' total length overflows",
                ))
            })?;
        if total == 0 {
            return Err(SeqpacketError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seqpacket: an empty packet reads as a close",
            )));
        }
        let fds = fd.map(|f| [f]);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if let Some(fds) = &fds
            && !control.push(SendAncillaryMessage::ScmRights(fds))
        {
            return Err(SeqpacketError::Io(std::io::Error::other(
                "seqpacket: no room for the descriptor",
            )));
        }
        match sendmsg(&self.0, parts, &mut control, flags) {
            Ok(n) if n == total => Ok(true),
            Ok(_) => Err(SeqpacketError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "seqpacket: short send",
            ))),
            Err(rustix::io::Errno::AGAIN) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Receives one packet into `buf` and returns its length. A packet larger than `buf` is
    /// [`SeqpacketError::Truncated`]; a closed peer is [`SeqpacketError::Closed`].
    ///
    /// The kernel consumes a truncated packet, so the next call returns the packet after it: a caller must treat
    /// `Truncated` as fatal for the session (one nvrpc/1 frame is gone), never read on. An interrupted call comes back
    /// as `Io` with [`std::io::ErrorKind::Interrupted`] and is safe to retry.
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, SeqpacketError> {
        let cap = buf.len();
        // MSG_TRUNC makes the kernel report the packet's full length, so an oversized packet is detected
        let (got, full) = recv(&self.0, buf, RecvFlags::TRUNC)?;
        if full > cap {
            return Err(SeqpacketError::Truncated { len: full });
        }
        if full == 0 {
            return Err(SeqpacketError::Closed);
        }
        Ok(got)
    }

    /// [`Self::recv`] that also takes the descriptor passed with the packet, if any (`SCM_RIGHTS`, received
    /// close-on-exec; SEAM-09 §3.13 "Loans"). A packet that carried more than one descriptor (`MSG_CTRUNC`: they did not
    /// fit) is refused as `InvalidData` after the ones received are closed, as is a non-descriptor control message.
    pub fn recv_with_fd(&self, buf: &mut [u8]) -> Result<(usize, Option<OwnedFd>), SeqpacketError> {
        let cap = buf.len();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let got = recvmsg(
            &self.0,
            &mut [IoSliceMut::new(buf)],
            &mut control,
            RecvFlags::TRUNC | RecvFlags::CMSG_CLOEXEC,
        )?;
        let mut fd = None;
        let mut extra = false;
        for m in control.drain() {
            match m {
                RecvAncillaryMessage::ScmRights(fds) => {
                    for f in fds {
                        if fd.is_none() {
                            fd = Some(f);
                        } else {
                            // dropped, so closed
                            extra = true;
                        }
                    }
                }
                _ => extra = true,
            }
        }
        if extra || got.flags.contains(ReturnFlags::CTRUNC) {
            return Err(SeqpacketError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "seqpacket: a packet's control data is not one descriptor",
            )));
        }
        if got.bytes > cap {
            return Err(SeqpacketError::Truncated { len: got.bytes });
        }
        if got.bytes == 0 {
            return Err(SeqpacketError::Closed);
        }
        Ok((got.bytes, fd))
    }

    /// The kernel's `SO_PEERCRED` view of the peer (SEAM-08 §3.7, SEAM-09 OD-TR-05).
    pub fn peer_cred(&self) -> Result<PeerCred, SeqpacketError> {
        let c = sockopt::socket_peercred(&self.0)?;
        Ok(PeerCred {
            pid: c.pid.as_raw_pid(),
            uid: c.uid.as_raw(),
            gid: c.gid.as_raw(),
        })
    }
}

impl AsFd for SeqpacketSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Connects to the SEQPACKET listener at `path`.
pub fn connect(path: &Path) -> Result<SeqpacketSocket, SeqpacketError> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect_fd(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(SeqpacketSocket(fd))
}

/// A listening SEQPACKET socket.
#[derive(Debug)]
pub struct SeqpacketListener(OwnedFd);

impl SeqpacketListener {
    /// Binds `path` and listens, with the socket file at `mode` (SEAM-12: 0x0021 is 0660). `path` must not exist: an
    /// existing file is the caller's to judge (a stale socket of a previous instance, or someone else's), never removed
    /// here. The mode is set by path (a socket's fd mode does not change its file's mode), so `path`'s parent directory
    /// must be writable by the service alone; otherwise the file could be swapped between `bind` and the mode change.
    pub fn bind(path: &Path, mode: u32) -> Result<Self, SeqpacketError> {
        let fd = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        bind(&fd, &SocketAddrUnix::new(path)?)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        listen(&fd, BACKLOG)?;
        Ok(Self(fd))
    }

    /// Accepts one connection (blocking).
    pub fn accept(&self) -> Result<SeqpacketSocket, SeqpacketError> {
        Ok(SeqpacketSocket(accept_with(&self.0, SocketFlags::CLOEXEC)?))
    }
}

impl AsFd for SeqpacketListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(test)]
mod tests;
