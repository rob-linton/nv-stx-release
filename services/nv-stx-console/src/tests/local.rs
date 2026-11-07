//! WP-D1-01 T7: `console.pdk.local` (SEAM-12 0x0051), the PDK console's local socket, with the XO's two conditions
//! (8 November 2026).
//!
//! - (1) The peer check is in addition to the session: ALLOW a same-uid connection signs in and reads `/v1/me` with its
//!   bearer; DENY the same-uid connection without a bearer, or with a node's token, is 401. A peer of another uid is
//!   never admitted (`admits`; another uid cannot be produced without privileges here).
//! - (2) The runtime directory: ALLOW a fresh `run/` is created 0700 and the socket 0600; DENY a `run/` with any group
//!   or other bit, or of another uid, refuses the bind. A path that is not a dead socket of ours is refused and left
//!   untouched (a regular file, a live listener); ALLOW a dead socket of ours is replaced.

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use nv_stx_auth::local::PasswordPolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{PASSWORD, code, login, me, node_token};
use crate::api::local::{self, LocalError, RUN_DIR, SOCKET};
use crate::store::tests::scratch;
use crate::{init, prepare};

/// A scratch state directory as `init` makes it (0700: the scratch helper follows the umask, and `bind_unix` refuses a
/// runtime directory with a group or other write bit).
fn state_dir(tag: &str) -> std::path::PathBuf {
    let d = scratch(tag);
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// One request over the local socket: the status and the body.
async fn ask_local(path: &std::path::Path, req: String) -> (u16, String) {
    let mut s = tokio::net::UnixStream::connect(path).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    let text = String::from_utf8(out).unwrap();
    let status = text[9..12].parse().unwrap();
    (status, text.split_once("\r\n\r\n").unwrap().1.to_owned())
}

#[test]
fn pdk_local_serves_its_own_uid_with_a_bearer_and_nothing_less() {
    let d = state_dir("pdk-local");
    let (_, principal) =
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (console, _) = prepare(
        &d,
        "127.0.0.1:9".parse().unwrap(),
        None,
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    let l = local::bind(&d).unwrap();
    // (2) ALLOW: run/ is 0700, the socket 0600
    let run = std::fs::metadata(d.join(RUN_DIR)).unwrap();
    assert_eq!(run.permissions().mode() & 0o777, 0o700);
    assert_eq!(
        std::fs::symlink_metadata(d.join(SOCKET))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let handle = rt.handle().clone();
    std::thread::spawn(move || local::serve(&l, &console, &handle));
    let path = d.join(SOCKET);
    rt.block_on(async {
        // (1) DENY: the same uid without a bearer, or with a node's token, is 401
        let (st, body) = ask_local(&path, me(None)).await;
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{body}"
        );
        let (st, body) = ask_local(&path, me(Some(&format!("Bearer {}", node_token())))).await;
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{body}"
        );
        // (1) ALLOW: sign in over the socket, then /v1/me with the bearer
        let (st, body) = ask_local(&path, login("root-admin", PASSWORD)).await;
        assert_eq!(st, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let bearer = format!("Bearer {}", v["access_token"].as_str().unwrap());
        let (st, body) = ask_local(&path, me(Some(&bearer))).await;
        assert_eq!(st, 200, "{body}");
        let m: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(m["principal_id"], principal.to_text().as_str());
    });
    // (1) DENY: only the console's own uid is admitted
    assert!(local::admits(1000, 1000));
    assert!(!local::admits(0, 1000) && !local::admits(1001, 1000));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn pdk_local_refuses_an_unsafe_runtime_dir_and_never_takes_a_path_that_is_not_its_dead_socket() {
    let d = state_dir("pdk-local-dir");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let run = d.join(RUN_DIR);
    let own = std::fs::metadata(&d).unwrap().uid();
    std::fs::create_dir(&run).unwrap();
    // (2) DENY: any group or other bit on run/
    for mode in [0o750, 0o705, 0o770, 0o711] {
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            matches!(local::bind(&d), Err(LocalError::RuntimeDir(_))),
            "{mode:o}"
        );
    }
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
    // (2) DENY: a run/ of another uid (the check itself: another uid's directory cannot be made here)
    assert!(matches!(
        local::check_run_dir(&run, own.wrapping_add(1)),
        Err(LocalError::RuntimeDir("owned by another uid"))
    ));
    assert!(local::check_run_dir(&run, own).is_ok());
    // DENY: a regular file at the socket path is refused and left untouched
    let path = d.join(SOCKET);
    std::fs::write(&path, b"not a socket").unwrap();
    assert!(matches!(local::bind(&d), Err(LocalError::Bind(_))));
    assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
    std::fs::remove_file(&path).unwrap();
    // DENY: a live listener is never stolen
    let live = std::os::unix::net::UnixListener::bind(&path).unwrap();
    assert!(matches!(local::bind(&d), Err(LocalError::Bind(_))));
    drop(live);
    // ALLOW: the dead socket it left (ours) is replaced
    assert!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_socket_like()
    );
    let l = local::bind(&d).unwrap();
    drop(l);
    // (2) DENY: a group-writable state directory above run/ (bind_unix's walk from the state directory down)
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(local::bind(&d), Err(LocalError::Bind(_))));
    let _ = std::fs::remove_dir_all(&d);
}

/// A socket inode.
trait SocketLike {
    fn is_socket_like(&self) -> bool;
}

impl SocketLike for std::fs::FileType {
    fn is_socket_like(&self) -> bool {
        std::os::unix::fs::FileTypeExt::is_socket(self)
    }
}
