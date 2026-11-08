//! Socket activation of a provider process (SEAM-16 OD-EXT-36 (a), the XO's ruling (i) of 8 November 2026).
//!
//! A provider's systemd socket unit (`nv-stx-provider@<cp>.socket`, SEAM-19 §3.5, OD-EXT-27 (a)) listens on its
//! `nvpv.sock` and passes the listener to the provider service as fd 3, with `LISTEN_PID`, `LISTEN_FDS` and
//! `LISTEN_FDNAMES` (`FileDescriptorName=`). [`listener`] adopts it for [`crate::nvpv::serve`] through the vetted
//! crate `listenfd`, so this crate stays `forbid(unsafe_code)`; every check below runs in safe code, before and after
//! the adoption, and a failure adopts nothing:
//! 1. `LISTEN_PID` is this process's pid (the variables were meant for it, not inherited by a child);
//! 2. `LISTEN_FDS` is exactly 1 and `LISTEN_FDNAMES` is exactly the requested name (a unit passes one socket);
//! 3. the descriptor is an `AF_UNIX` `SOCK_STREAM` socket that is listening.
//!
//! The descriptor is adopted at most once: `listenfd` removes `LISTEN_PID` and `LISTEN_FDS` when it reads them, so a
//! second call finds no activation, and the adopted descriptor is made close-on-exec. Every refusal is `EXT_PROVIDER_UNAVAILABLE` for the host (fail closed,
//! INV-EXT-39): the provider serves nothing.
use std::os::fd::AsFd;
use std::os::unix::net::UnixListener;

use nv_stx_extension_api::errors::ExtError;
use rustix::io::FdFlags;
use rustix::net::{AddressFamily, SocketType};

/// Why a socket-activated listener was not adopted. Every variant is a provider that cannot start
/// (`EXT_PROVIDER_UNAVAILABLE`); none names the descriptor's peer or path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActivationError {
    /// `LISTEN_PID` or `LISTEN_FDS` is absent: the process was not socket-activated (or already adopted).
    NotActivated,
    /// `LISTEN_PID` names another process.
    OtherProcess,
    /// `LISTEN_FDS` is not exactly 1.
    FdCount,
    /// `LISTEN_FDNAMES` is not exactly the requested name.
    Name,
    /// The descriptor fails a socket check; the text names which.
    NotAListener(&'static str),
    /// A system call failed; the text names which.
    Io(&'static str),
}

impl ActivationError {
    /// The registered code a host sees for a provider that cannot adopt its socket.
    #[must_use]
    pub fn code_name(&self) -> &'static str {
        ExtError::ProviderUnavailable.code_name()
    }
}

impl std::fmt::Display for ActivationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotActivated => f.write_str("not socket-activated (no LISTEN_PID/LISTEN_FDS)"),
            Self::OtherProcess => f.write_str("LISTEN_PID names another process"),
            Self::FdCount => f.write_str("LISTEN_FDS is not 1"),
            Self::Name => f.write_str("LISTEN_FDNAMES is not the requested name"),
            Self::NotAListener(why) => write!(f, "the passed descriptor is not a listener: {why}"),
            Self::Io(what) => write!(f, "socket activation: {what} failed"),
        }
    }
}

impl std::error::Error for ActivationError {}

/// Adopts the socket unit's listener named `name` (module doc). Call it once, first thing in `main`, before any other
/// thread is started (a runtime, a logger): `listenfd` removes `LISTEN_PID` and `LISTEN_FDS` from the environment,
/// which is sound only while no other thread can read it.
///
/// # Errors
/// [`ActivationError`]; nothing is adopted. A provider exits on it: after a `listenfd` failure the variables are
/// already gone and fd 3, owned by nothing, stays open.
pub fn listener(name: &str) -> Result<UnixListener, ActivationError> {
    let var = |k: &str| std::env::var(k).ok();
    check_env(
        var("LISTEN_PID").as_deref(),
        var("LISTEN_FDS").as_deref(),
        var("LISTEN_FDNAMES").as_deref(),
        std::process::id(),
        name,
    )?;
    let mut fds = listenfd::ListenFd::from_env();
    let l = fds
        .take_unix_listener(0)
        .map_err(|_| ActivationError::NotAListener("not a unix stream listener"))?
        .ok_or(ActivationError::NotActivated)?;
    check_listener(&l)?;
    // systemd passes the descriptor inheritable; nothing this process spawns may hold the provider's listener
    rustix::io::fcntl_setfd(&l, FdFlags::CLOEXEC).map_err(|_| ActivationError::Io("F_SETFD"))?;
    Ok(l)
}

/// Rules 1 and 2 of the module doc over the three variables as read.
///
/// # Errors
/// The first rule broken.
pub fn check_env(
    pid: Option<&str>,
    fds: Option<&str>,
    names: Option<&str>,
    own_pid: u32,
    name: &str,
) -> Result<(), ActivationError> {
    let (Some(pid), Some(fds)) = (pid, fds) else {
        return Err(ActivationError::NotActivated);
    };
    // rule 1: variables inherited by a child are not the child's descriptors
    if pid.parse::<u32>().ok() != Some(own_pid) {
        return Err(ActivationError::OtherProcess);
    }
    if fds != "1" {
        return Err(ActivationError::FdCount);
    }
    // one name, no separator: a unit passing several sockets is refused even when one is ours
    if names != Some(name) || name.is_empty() || name.contains(':') {
        return Err(ActivationError::Name);
    }
    Ok(())
}

/// Rule 3 of the module doc on `fd`.
///
/// # Errors
/// The first socket property that fails, or the failed call.
pub fn check_listener(fd: impl AsFd) -> Result<(), ActivationError> {
    let fd = fd.as_fd();
    let ty = rustix::net::sockopt::socket_type(fd).map_err(|_| ActivationError::Io("SO_TYPE"))?;
    if ty != SocketType::STREAM {
        return Err(ActivationError::NotAListener("not SOCK_STREAM"));
    }
    let addr = rustix::net::getsockname(fd).map_err(|_| ActivationError::Io("getsockname"))?;
    if addr.address_family() != AddressFamily::UNIX {
        return Err(ActivationError::NotAListener("not AF_UNIX"));
    }
    let listening = rustix::net::sockopt::socket_acceptconn(fd)
        .map_err(|_| ActivationError::Io("SO_ACCEPTCONN"))?;
    if !listening {
        return Err(ActivationError::NotAListener("not listening"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::net::{TcpListener, UdpSocket};
    use std::os::unix::net::{UnixDatagram, UnixStream};

    const PID: u32 = 4242;

    fn env(pid: &str, fds: &str, names: &str) -> Result<(), ActivationError> {
        check_env(Some(pid), Some(fds), Some(names), PID, "nvpv")
    }

    #[test]
    fn ct_ext_87_socket_activation_variables_are_checked_before_adoption() {
        // ALLOW: this pid, one descriptor, named nvpv
        assert_eq!(env("4242", "1", "nvpv"), Ok(()));
        // DENY, one per rule
        assert_eq!(
            check_env(None, Some("1"), Some("nvpv"), PID, "nvpv"),
            Err(ActivationError::NotActivated)
        );
        assert_eq!(
            check_env(Some("4242"), None, Some("nvpv"), PID, "nvpv"),
            Err(ActivationError::NotActivated)
        );
        assert_eq!(env("4243", "1", "nvpv"), Err(ActivationError::OtherProcess));
        assert_eq!(env("x", "1", "nvpv"), Err(ActivationError::OtherProcess));
        assert_eq!(env("4242", "2", "nvpv:nvpv"), Err(ActivationError::FdCount));
        assert_eq!(env("4242", "0", ""), Err(ActivationError::FdCount));
        assert_eq!(env("4242", "1", "mgmt"), Err(ActivationError::Name));
        assert_eq!(env("4242", "1", "nvpv:mgmt"), Err(ActivationError::Name));
        assert_eq!(
            check_env(Some("4242"), Some("1"), None, PID, "nvpv"),
            Err(ActivationError::Name)
        );
        assert_eq!(
            ActivationError::OtherProcess.code_name(),
            "EXT_PROVIDER_UNAVAILABLE"
        );
    }

    #[test]
    fn ct_ext_87_only_a_listening_unix_stream_socket_is_adopted() {
        let dir = std::env::temp_dir().join(format!("nvstx-activation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        // ALLOW: a listening AF_UNIX SOCK_STREAM socket
        let l = UnixListener::bind(dir.join("nvpv.sock")).unwrap();
        assert_eq!(check_listener(&l), Ok(()));
        // DENY: connected (not listening), SOCK_DGRAM, AF_INET stream, AF_INET datagram
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(
            check_listener(&a),
            Err(ActivationError::NotAListener("not listening"))
        );
        let d = UnixDatagram::unbound().unwrap();
        assert_eq!(
            check_listener(&d),
            Err(ActivationError::NotAListener("not SOCK_STREAM"))
        );
        let t = TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            check_listener(&t),
            Err(ActivationError::NotAListener("not AF_UNIX"))
        );
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            check_listener(&u),
            Err(ActivationError::NotAListener("not SOCK_STREAM"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ct_ext_87_without_activation_variables_nothing_is_adopted() {
        // the test harness is never socket-activated
        assert!(
            std::env::var("LISTEN_FDS").is_err(),
            "harness: LISTEN_FDS is set"
        );
        assert_eq!(listener("nvpv").unwrap_err(), ActivationError::NotActivated);
    }
}
