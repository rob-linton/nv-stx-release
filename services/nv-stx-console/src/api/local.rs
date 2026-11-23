//! `console.pdk.local` (SEAM-12 0x0051; WP-D1-01 T7; PDE §4 L74 "stdio or authenticated local connection"): the PDK
//! console's local socket for the MCP adapter and local tools on the PDK host.
//!
//! - **Socket.** `<state_dir>/run/pdk.sock`, mode 0600, bound through `nv_stx_net::bind::bind_unix` (SEAM-12 §3.4
//!   order: nothing reachable before the mode is final; an existing path is replaced only when it is a dead socket of
//!   this process's uid, anything else is refused and left untouched). Bound only by a `role = pdk` console.
//! - **Runtime directory.** `<state_dir>/run`, created 0700; the console refuses to start unless it is a directory
//!   owned by the console's uid with no group or other bits at all (the XO's condition, 8 November 2026), on top of
//!   `bind_unix`'s own checks of every directory down from the state directory.
//! - **Peer.** A connection is served only when the kernel's `SO_PEERCRED` uid (the sealed `PeerCred` of the accept,
//!   SEAM-12 INV-NET-39) is the console's own; any other is closed with nothing read or written.
//! - **Authentication.** The peer check is in addition to the session, never instead of it: the same routes as
//!   `console.api` with the same bearer rules, so a same-uid connection without a valid bearer is still 401 (the XO's
//!   condition). HTTP/1.1 only, no TLS (the kernel authenticates the endpoint) and no card channel.

use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_net::bind::{BindPlan, UnixListenerHandle, bind_unix};
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};

use super::{Console, REQUEST_DEADLINE};

/// The runtime directory under the state directory.
pub(crate) const RUN_DIR: &str = "run";
/// The socket, relative to the state directory (SEAM-12 0x0051 `default_socket`, relative to its runtime directory).
pub(crate) const SOCKET: &str = "run/pdk.sock";
/// The throttle's source key of a local connection (no address: one key for the console's own uid).
const LOCAL_SOURCE: [u8; 1] = [0];

/// SEAM-12 row 0x0051 `console.pdk.local`: an `AF_UNIX` stream, mode 0600, the binder's own group.
pub(crate) fn spec() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0051),
        name: "console.pdk.local",
        service: ServiceKind::Console,
        plane: NetworkPlane::Local,
        transport: ListenerTransport::UnixStream,
        default_port: None,
        default_socket: Some(SOCKET),
        socket_mode: Some(0o600),
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::ProfileSelected("pdk"),
    }
}

/// The bound socket and the uid it admits (its owner: this process's euid, as `bind_unix` verified).
pub(crate) struct LocalListener {
    handle: UnixListenerHandle,
    uid: u32,
}

/// Why the local socket was not bound.
#[derive(Debug)]
pub(crate) enum LocalError {
    /// The state directory has no absolute plain form.
    Path,
    /// The runtime directory is not a 0700 directory of this process's uid.
    RuntimeDir(&'static str),
    /// `bind_unix`'s refusal.
    Bind(nv_stx_net::error::NetError),
}

impl std::fmt::Display for LocalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Path => f.write_str("the state directory has no absolute form"),
            Self::RuntimeDir(why) => {
                write!(f, "the runtime directory {RUN_DIR}/ is refused: {why}")
            }
            Self::Bind(e) => write!(f, "bind refused: {e:?}"),
        }
    }
}

/// This process's uid, as the owner of a directory it created (no FFI: the kernel stamps a new inode with the euid).
fn own_uid(state_dir: &Path) -> Result<u32, LocalError> {
    std::fs::metadata(state_dir)
        .map(|m| m.uid())
        .map_err(|_| LocalError::RuntimeDir("state directory unreadable"))
}

/// Checks the runtime directory: a directory (not a symlink), owned by `uid`, mode exactly 0700 in its group and
/// other bits (no group or other access at all).
pub(crate) fn check_run_dir(dir: &Path, uid: u32) -> Result<(), LocalError> {
    let m = std::fs::symlink_metadata(dir).map_err(|_| LocalError::RuntimeDir("missing"))?;
    if !m.file_type().is_dir() {
        return Err(LocalError::RuntimeDir("not a directory"));
    }
    if m.uid() != uid {
        return Err(LocalError::RuntimeDir("owned by another uid"));
    }
    if m.permissions().mode() & 0o077 != 0 {
        return Err(LocalError::RuntimeDir("group or other access"));
    }
    Ok(())
}

/// Binds `<state_dir>/run/pdk.sock`, creating `run/` 0700 when absent; refuses a runtime directory that is not 0700
/// and this process's.
///
/// # Errors
/// [`LocalError`]: the path, the runtime directory or `bind_unix`'s refusal.
pub(crate) fn bind(state_dir: &Path) -> Result<LocalListener, LocalError> {
    // bind_unix wants the runtime directory absolute and in plain form
    let state_dir: PathBuf = std::fs::canonicalize(state_dir).map_err(|_| LocalError::Path)?;
    let uid = own_uid(&state_dir)?;
    let run = state_dir.join(RUN_DIR);
    match std::fs::DirBuilder::new().mode(0o700).create(&run) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(LocalError::RuntimeDir("cannot be created")),
    }
    check_run_dir(&run, uid)?;
    // SEAM-12 INV-NET-05: the registry row's path and mode, through the binder
    let handle = bind_unix(&spec(), &BindPlan::Unix { path: SOCKET }, &state_dir, None)
        .map_err(LocalError::Bind)?;
    // the socket's owner is this process's euid (bind_unix verified it): it must be the uid admitted
    let socket_uid = std::fs::symlink_metadata(state_dir.join(SOCKET))
        .map(|m| m.uid())
        .map_err(|_| LocalError::RuntimeDir("socket unreadable"))?;
    if socket_uid != uid {
        return Err(LocalError::RuntimeDir(
            "state directory owned by another uid",
        ));
    }
    Ok(LocalListener { handle, uid })
}

/// Whether a connection of `peer_uid` is served by a listener admitting `own_uid`.
pub(crate) const fn admits(peer_uid: u32, own_uid: u32) -> bool {
    peer_uid == own_uid
}

/// Serves the socket on the calling (blocking) thread until the process ends: each admitted connection is answered on
/// `rt` like a `console.api` request, within [`REQUEST_DEADLINE`].
pub(crate) fn serve(l: &LocalListener, console: &Arc<Console>, rt: &tokio::runtime::Handle) {
    loop {
        let (stream, cred) = match l.handle.accept() {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(listener = "console.pdk.local", error = ?e, "accept failed");
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
        };
        // SEAM-12 INV-NET-39: the peer is the kernel's SO_PEERCRED of this connection, sealed at accept
        if !admits(cred.uid(), l.uid) {
            tracing::warn!(
                listener = "console.pdk.local",
                f.peer_uid = cred.uid(),
                "a connection from another uid is closed"
            );
            drop(stream);
            continue;
        }
        if stream.set_nonblocking(true).is_err() {
            continue;
        }
        let _enter = rt.enter();
        let Ok(mut s) = tokio::net::UnixStream::from_std(stream) else {
            continue;
        };
        let console = Arc::clone(console);
        rt.spawn(async move {
            // the connection's deadline, fixed at accept: the request's hash-permit wait ends before it
            let deadline = tokio::time::Instant::now() + REQUEST_DEADLINE;
            let _ = tokio::time::timeout_at(
                deadline,
                super::respond_from(&mut s, LOCAL_SOURCE.to_vec(), &console, deadline.into_std()),
            )
            .await;
        });
    }
}
