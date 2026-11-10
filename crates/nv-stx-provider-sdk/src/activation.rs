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
//!
//! A provider hosted by nv-stx-lb or nv-stx-storage that declares `nv-stx.mgmt-handler.v1` has a second socket unit,
//! `nv-stx-provider-mgmt@<cp>.socket` on `provider-mgmt/<cp>/mgmt.sock` (SEAM-16 §3.19.5, OD-EXT-27 (a); SEAM-19
//! §3.5), so its service is passed two descriptors. [`listeners`] adopts every requested name at once under the same
//! rules, with rule 2 read as: `LISTEN_FDS` is exactly the number of requested names and `LISTEN_FDNAMES` holds each
//! requested name exactly once, in any order (systemd orders the descriptors by socket unit, not by name).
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
    /// `LISTEN_FDS` does not match the requested descriptor count (1 for [`listener`], the number of names for
    /// [`listeners`]; extra descriptors are refused as well as missing ones), or no descriptor was requested.
    FdCount,
    /// `LISTEN_FDNAMES` is not exactly the requested names, each once, or the requested names themselves are
    /// malformed (an empty name, a name holding `:`, or a name requested twice).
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
            Self::FdCount => {
                f.write_str("LISTEN_FDS does not match the requested descriptor count")
            }
            Self::Name => f.write_str("LISTEN_FDNAMES does not match the requested names"),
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

/// Adopts the socket units' listeners named `names`, all of them or none (module doc, the two-socket form). The
/// listeners come back in the order of `names`, whatever order the descriptors were passed in. Call it once, first
/// thing in `main`, before any other thread is started, as [`listener`].
///
/// # Errors
/// [`ActivationError`]; nothing is adopted, whether a variable or a descriptor is wrong, and a provider exits on any
/// error.
pub fn listeners(names: &[&str]) -> Result<Vec<UnixListener>, ActivationError> {
    let var = |k: &str| std::env::var(k).ok();
    let order = check_env_names(
        var("LISTEN_PID").as_deref(),
        var("LISTEN_FDS").as_deref(),
        var("LISTEN_FDNAMES").as_deref(),
        std::process::id(),
        names,
    )?;
    let mut fds = listenfd::ListenFd::from_env();
    adopt_in_order(&order, |idx| {
        fds.take_unix_listener(idx)
            .map_err(|_| ActivationError::NotAListener("not a unix stream listener"))?
            .ok_or(ActivationError::NotActivated)
    })
}

/// The adoption half of [`listeners`]: takes the descriptor at each index of `order` through `take`, then checks every
/// one, then makes every one close-on-exec, and only then returns them, in `order`'s order.
///
/// # Errors
/// The first failure; every descriptor already taken is closed (dropped) and none is returned.
fn adopt_in_order(
    order: &[usize],
    mut take: impl FnMut(usize) -> Result<UnixListener, ActivationError>,
) -> Result<Vec<UnixListener>, ActivationError> {
    // SEAM-16 INV-EXT-39: all or nothing; one bad descriptor adopts none, so the provider serves neither listener
    let taken = order
        .iter()
        .map(|&idx| take(idx))
        .collect::<Result<Vec<_>, _>>()?;
    for l in &taken {
        check_listener(l)?;
    }
    for l in &taken {
        // systemd passes the descriptors inheritable; nothing this process spawns may hold a provider's listener
        rustix::io::fcntl_setfd(l, FdFlags::CLOEXEC).map_err(|_| ActivationError::Io("F_SETFD"))?;
    }
    Ok(taken)
}

/// Rules 1 and 2 of the module doc's two-socket form over the three variables as read. Returns, for each of `names`
/// in order, the index of its descriptor in the passed set.
///
/// # Errors
/// The first rule broken, in this order: [`NotActivated`], [`OtherProcess`], then a malformed request (a name that
/// is empty, holds `:` or is requested twice) as [`Name`], then `names` empty or `LISTEN_FDS` other than
/// `names.len()` as [`FdCount`], then `LISTEN_FDNAMES` other than the requested names, each once, as [`Name`].
///
/// [`NotActivated`]: ActivationError::NotActivated
/// [`OtherProcess`]: ActivationError::OtherProcess
/// [`FdCount`]: ActivationError::FdCount
/// [`Name`]: ActivationError::Name
pub fn check_env_names(
    pid: Option<&str>,
    fds: Option<&str>,
    passed: Option<&str>,
    own_pid: u32,
    names: &[&str],
) -> Result<Vec<usize>, ActivationError> {
    let (Some(pid), Some(fds)) = (pid, fds) else {
        return Err(ActivationError::NotActivated);
    };
    // rule 1: variables inherited by a child are not the child's descriptors
    if pid.parse::<u32>().ok() != Some(own_pid) {
        return Err(ActivationError::OtherProcess);
    }
    // a malformed request is Name whatever LISTEN_FDS says: a name asked for twice can never match one descriptor
    let bad_request = names.iter().enumerate().any(|(i, n)| {
        n.is_empty() || n.contains(':') || names.get(..i).is_some_and(|seen| seen.contains(n))
    });
    if bad_request {
        return Err(ActivationError::Name);
    }
    // exactly the requested count: an extra descriptor is refused as well as a missing one
    if fds != names.len().to_string() || names.is_empty() {
        return Err(ActivationError::FdCount);
    }
    let passed: Vec<&str> = passed.ok_or(ActivationError::Name)?.split(':').collect();
    // SEAM-16 INV-EXT-39: one descriptor per requested name and nothing else; a set that differs adopts nothing
    if passed.len() != names.len() {
        return Err(ActivationError::Name);
    }
    names
        .iter()
        .map(|n| {
            let mut at = passed.iter().enumerate().filter(|(_, p)| *p == n);
            match (at.next(), at.next()) {
                (Some((i, _)), None) => Ok(i),
                _ => Err(ActivationError::Name),
            }
        })
        .collect()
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

    /// The two-socket form (a data-service-hosted `nv-stx.mgmt-handler.v1` provider). ALLOW: both names, in either
    /// passed order, map to their own descriptor index. DENY: a missing, extra, repeated or foreign name, a count
    /// other than the requested one, and a malformed request each adopt nothing.
    #[test]
    fn ct_ext_87_two_named_listeners_are_matched_by_name() {
        let two = ["nvpv", "mgmt"];
        let env2 = |fds: &str, names: Option<&str>| {
            check_env_names(Some("4242"), Some(fds), names, PID, &two)
        };
        assert_eq!(env2("2", Some("nvpv:mgmt")), Ok(vec![0, 1]));
        assert_eq!(env2("2", Some("mgmt:nvpv")), Ok(vec![1, 0]));
        // the one-name request is the single-socket rule
        assert_eq!(
            check_env_names(Some("4242"), Some("1"), Some("nvpv"), PID, &["nvpv"]),
            Ok(vec![0])
        );
        assert_eq!(env2("1", Some("nvpv")), Err(ActivationError::FdCount));
        assert_eq!(
            env2("3", Some("nvpv:mgmt:x")),
            Err(ActivationError::FdCount)
        );
        assert_eq!(env2("2", Some("nvpv")), Err(ActivationError::Name));
        assert_eq!(env2("2", Some("nvpv:nvpv")), Err(ActivationError::Name));
        assert_eq!(env2("2", Some("nvpv:other")), Err(ActivationError::Name));
        assert_eq!(env2("2", Some("nvpv:mgmt:x")), Err(ActivationError::Name));
        assert_eq!(env2("2", None), Err(ActivationError::Name));
        assert_eq!(
            check_env_names(Some("4243"), Some("2"), Some("nvpv:mgmt"), PID, &two),
            Err(ActivationError::OtherProcess)
        );
        assert_eq!(
            check_env_names(None, Some("2"), Some("nvpv:mgmt"), PID, &two),
            Err(ActivationError::NotActivated)
        );
        for bad in [&["nvpv", "nvpv"][..], &["nvpv", ""], &["a:b", "mgmt"]] {
            assert_eq!(
                check_env_names(Some("4242"), Some("2"), Some("nvpv:mgmt"), PID, bad),
                Err(ActivationError::Name),
                "{bad:?}"
            );
        }
        // a name requested twice is Name whatever LISTEN_FDS says, never a count mismatch
        for fds in ["1", "3"] {
            assert_eq!(
                check_env_names(
                    Some("4242"),
                    Some(fds),
                    Some("nvpv:nvpv:mgmt"),
                    PID,
                    &["nvpv", "nvpv"]
                ),
                Err(ActivationError::Name),
                "LISTEN_FDS={fds}"
            );
        }
        assert_eq!(
            check_env_names(Some("4242"), Some("0"), Some(""), PID, &[]),
            Err(ActivationError::FdCount)
        );
        // the harness is never socket-activated: nothing is adopted
        assert_eq!(listeners(&two).unwrap_err(), ActivationError::NotActivated);
    }

    /// The adoption half of the two-socket form. ALLOW: the descriptors come back in the requested order, each made
    /// close-on-exec. DENY (all or nothing): one descriptor that fails the socket check returns none, and every
    /// descriptor was taken, so none is left behind half-adopted.
    #[test]
    fn ct_ext_87_two_listeners_are_adopted_all_or_nothing_in_the_requested_order() {
        let dir = std::env::temp_dir().join(format!("nvstx-adopt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let bind = |name: &str| {
            let l = UnixListener::bind(dir.join(name)).unwrap();
            // as systemd passes it: inheritable
            rustix::io::fcntl_setfd(&l, FdFlags::empty()).unwrap();
            l
        };
        let mut passed = [Some(bind("nvpv.sock")), Some(bind("mgmt.sock"))];
        let got = adopt_in_order(&[1, 0], |i| {
            passed[i].take().ok_or(ActivationError::NotActivated)
        })
        .unwrap();
        let path = |l: &UnixListener| l.local_addr().unwrap().as_pathname().unwrap().to_owned();
        assert_eq!(path(&got[0]), dir.join("mgmt.sock"));
        assert_eq!(path(&got[1]), dir.join("nvpv.sock"));
        for l in &got {
            assert!(
                rustix::io::fcntl_getfd(l)
                    .unwrap()
                    .contains(FdFlags::CLOEXEC)
            );
        }
        drop(got);
        // DENY: the first descriptor in order is a datagram socket; the good one after it is taken and dropped too
        let dgram =
            UnixListener::from(std::os::fd::OwnedFd::from(UnixDatagram::unbound().unwrap()));
        let mut passed = [Some(dgram), Some(bind("nvpv2.sock"))];
        let mut taken = Vec::new();
        let r = adopt_in_order(&[0, 1], |i| {
            taken.push(i);
            passed[i].take().ok_or(ActivationError::NotActivated)
        });
        assert_eq!(
            r.unwrap_err(),
            ActivationError::NotAListener("not SOCK_STREAM")
        );
        assert_eq!(taken, [0, 1]);
        assert!(passed.iter().all(Option::is_none));
        let _ = std::fs::remove_dir_all(dir);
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
