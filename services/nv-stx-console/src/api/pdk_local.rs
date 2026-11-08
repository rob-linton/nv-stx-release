//! `console.pdk.local` (SEAM-12 `0x0051`; WP-D1-01 T7): the PDK console's local listener for the MCP adapter, an
//! `AF_UNIX` stream socket in a directory the console user owns. It is an "authenticated local connection" (PDE §4
//! L74), the plan's rule (WP-D1-01 plan notes §4.1):
//!
//! - **Directory.** `--pdk-socket <dir>` must already exist as a real directory (never a symlink), mode exactly 0700
//!   and owned by the console's own uid; anything else refuses `serve` before a byte is bound.
//! - **Socket.** `<dir>/console.sock`, 0600. A path that is absent is bound; one that is a socket owned by the
//!   console's uid with nothing listening (a stale socket of an earlier run) is replaced; anything else (a file, a
//!   symlink, another uid's socket, a socket a live process still serves) refuses `serve` and is left as it is.
//! - **Peer.** Every connection's `SO_PEERCRED` uid must be the console's uid; another uid is closed without a byte read
//!   or written.
//! - **Requests.** The same HTTP/1.1 router as `console.api`, one request per connection, so every route still needs
//!   its session (the socket authenticates the process, never the administrator). The card channel (h2) is never
//!   served here.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use super::{Console, MAX_CONNECTIONS, REQUEST_DEADLINE, respond_from};

/// The socket's name in its directory.
pub(crate) const SOCKET_NAME: &str = "console.sock";
/// The pre-authentication source key of every local connection (one local client class, SEAM-12 `local`).
const LOCAL_SOURCE: &[u8] = b"local";

/// The console's effective uid: the owner of `/proc/self` (Linux; no `unsafe`).
pub(crate) fn own_uid() -> io::Result<u32> {
    fs::metadata("/proc/self").map(|m| m.uid())
}

/// Why the listener was not opened.
#[derive(Debug)]
pub(crate) struct Refused(pub(crate) String);

/// Opens `console.pdk.local` in `dir` (module doc): the bound listener and the uid its peers must have.
///
/// # Errors
/// [`Refused`] with the reason; nothing at the path is changed then.
pub(crate) fn bind(dir: &Path) -> Result<(std::os::unix::net::UnixListener, u32), Refused> {
    let refuse = |why: String| Err(Refused(why));
    let uid = own_uid().map_err(|e| Refused(format!("own uid: {}", e.kind())))?;
    let d = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) => return refuse(format!("{}: {}", dir.display(), e.kind())),
    };
    if !d.file_type().is_dir() {
        return refuse(format!(
            "{} is not a directory (or is a symlink)",
            dir.display()
        ));
    }
    if d.mode() & 0o7777 != 0o700 || d.uid() != uid {
        return refuse(format!(
            "{} must be mode 0700 and owned by uid {uid} (is {:o}, uid {})",
            dir.display(),
            d.mode() & 0o7777,
            d.uid()
        ));
    }
    let path: PathBuf = dir.join(SOCKET_NAME);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return refuse(format!("{}: {}", path.display(), e.kind())),
        Ok(m) => {
            if !m.file_type().is_socket() || m.uid() != uid {
                return refuse(format!(
                    "{} exists and is not a socket of uid {uid}; left as it is",
                    path.display()
                ));
            }
            // a live console still serves it: never taken over
            if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                return refuse(format!("{} is served by a running process", path.display()));
            }
            fs::remove_file(&path)
                .map_err(|e| Refused(format!("{}: {}", path.display(), e.kind())))?;
        }
    }
    let l = std::os::unix::net::UnixListener::bind(&path)
        .map_err(|e| Refused(format!("bind {}: {}", path.display(), e.kind())))?;
    // the directory is 0700, so no other uid can reach the socket between the bind and the chmod
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .and_then(|()| l.set_nonblocking(true))
        .map_err(|e| Refused(format!("{}: {}", path.display(), e.kind())))?;
    Ok((l, uid))
}

/// Whether `peer` (a connection's `SO_PEERCRED` uid) may be served by a console running as `uid`.
pub(crate) fn peer_allowed(peer: Option<u32>, uid: u32) -> bool {
    peer == Some(uid)
}

/// Serves `listener` until the task is dropped: each connection whose peer is `uid`, one request each.
pub(crate) async fn serve(listener: UnixListener, uid: u32, console: Arc<Console>) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let peer = stream.peer_cred().ok().map(|c| c.uid());
        if !peer_allowed(peer, uid) {
            tracing::warn!(f.peer_uid = ?peer, "console.pdk.local: a connection from another uid refused");
            drop(stream);
            continue;
        }
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            continue;
        };
        let console = Arc::clone(&console);
        tokio::spawn(async move {
            let _permit = permit;
            let mut s: UnixStream = stream;
            let _ = tokio::time::timeout(
                REQUEST_DEADLINE,
                respond_from(&mut s, LOCAL_SOURCE.to_vec(), &console),
            )
            .await;
        });
    }
}
