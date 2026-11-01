//! Worker peer identity from kernel-attached credentials (SEAM-16 0.3 §3.12.1 check 2). Safe, on rustix.
//!
//! The broker sets `SO_PASSCRED` on its end before the worker can send. The kernel then attaches the sender's real
//! pid (its thread-group id), uid and gid to every message, translated into the receiver's namespaces. A sender
//! cannot forge them unprivileged. `SO_PEERCRED` is not used: on a socketpair it reports the pair's creator, which
//! is the broker.

use std::io;
use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::os::unix::net::UnixDatagram;

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

/// Credentials the kernel attached to one received message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCreds {
    /// Sender pid (thread-group id) in the receiver's pid namespace.
    pub pid: i32,
    /// Sender uid in the receiver's user namespace.
    pub uid: u32,
    /// Sender gid in the receiver's user namespace.
    pub gid: u32,
}

/// Who must have sent the worker's `HELLO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedPeer {
    /// The pid `clone3` returned for the worker (the pidfd's process).
    pub pid: i32,
    /// The worker's slot uid as seen from the broker's user namespace.
    pub uid: u32,
}

impl ExpectedPeer {
    /// This process: an in-process worker thread reports the process's own pid and uid (tests).
    pub fn this_process() -> ExpectedPeer {
        ExpectedPeer {
            pid: rustix::process::getpid().as_raw_nonzero().get(),
            uid: rustix::process::getuid().as_raw(),
        }
    }

    /// Whether `creds` identify this peer. Missing credentials never match.
    pub fn matches(&self, creds: Option<PeerCreds>) -> bool {
        // SEAM-16 INV-EXT-59: the session belongs to the process the supervisor launched, and to no other sender.
        creds.is_some_and(|c| c.pid == self.pid && c.uid == self.uid)
    }
}

/// Makes the kernel attach the sender's credentials to every message this end receives.
pub fn enable_passcred(s: &UnixDatagram) -> io::Result<()> {
    rustix::net::sockopt::set_socket_passcred(s, true).map_err(io::Error::from)
}

/// Receives one message and the credentials the kernel attached to it.
pub fn recv_with_creds(s: &UnixDatagram, buf: &mut [u8]) -> io::Result<(usize, Option<PeerCreds>)> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut cmsg = RecvAncillaryBuffer::new(&mut space);
    let r = recvmsg(
        s,
        &mut [IoSliceMut::new(buf)],
        &mut cmsg,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(io::Error::from)?;
    let mut creds = None;
    for m in cmsg.drain() {
        if let RecvAncillaryMessage::ScmCredentials(c) = m {
            creds = Some(PeerCreds {
                pid: c.pid.as_raw_nonzero().get(),
                uid: c.uid.as_raw(),
                gid: c.gid.as_raw(),
            });
        }
    }
    Ok((r.bytes, creds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_identify_the_sender_process() {
        let (a, b) = UnixDatagram::pair().unwrap();
        enable_passcred(&a).unwrap();
        b.send(b"x").unwrap();
        let mut buf = [0u8; 8];
        let (n, creds) = recv_with_creds(&a, &mut buf).unwrap();
        assert_eq!(n, 1);
        // positive: this process sent it
        assert!(ExpectedPeer::this_process().matches(creds));
        // negative: another pid or uid, or no credentials at all, never matches
        let me = ExpectedPeer::this_process();
        assert!(
            !ExpectedPeer {
                pid: me.pid + 1,
                ..me
            }
            .matches(creds)
        );
        assert!(
            !ExpectedPeer {
                uid: me.uid + 1,
                ..me
            }
            .matches(creds)
        );
        assert!(!me.matches(None));
    }
}
