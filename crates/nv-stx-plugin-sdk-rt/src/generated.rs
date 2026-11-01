//! Allowlisted `unsafe` module `generated` (schemas/workspace/unsafe-allowlist.toml). Every unsafe block here
//! needs a `// SAFETY:` comment covering ownership, bounds, aliasing and lifetime (INV-WS-04).
//!
//! The one unsafe operation is adopting the worker's end of the socket pair, which the supervisor passes as fd 3
//! (SEAM-16 §3.12.1 "Local channel").

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, Ordering};

/// The descriptor the supervisor passes the worker end on (SEAM-16 §3.12.1).
pub const WORKER_FD: RawFd = 3;

static ADOPTED: AtomicBool = AtomicBool::new(false);

/// Takes ownership of fd 3 as the worker's message socket. It succeeds at most once per process, and only when fd 3
/// is an open socket. [DESIGN] The socket type (`SOCK_SEQPACKET`) is set by the supervisor; checking it here needs
/// `getsockopt` and arrives with spawn (WP-M0-15 slice 3).
pub fn adopt_worker_socket() -> io::Result<UnixDatagram> {
    if ADOPTED.swap(true, Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the worker socket was already adopted",
        ));
    }
    // Safe preconditions, checked before the unsafe adoption: fd 3 is open and refers to a socket.
    let target = std::fs::read_link(format!("/proc/self/fd/{WORKER_FD}"))?;
    if !target.to_string_lossy().starts_with("socket:[") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fd 3 is not a socket",
        ));
    }
    // SAFETY: ownership: the launch contract (SEAM-16 §3.12.1) hands fd 3 to this process as the worker end of the
    // pair, and nothing else in the process owns it: the SDK adopts it before any author code runs. bounds: fd 3
    // is open and is a socket, checked just above while the process is still single-threaded. aliasing: the
    // `ADOPTED` guard makes this the only `OwnedFd` for fd 3, and author crates are `#![forbid(unsafe_code)]`, so
    // they cannot create a second owner from the raw number. lifetime: the `OwnedFd` moves into the returned
    // socket, which closes fd 3 exactly once when it is dropped.
    let fd = unsafe { OwnedFd::from_raw_fd(WORKER_FD) };
    Ok(UnixDatagram::from(fd))
}
