//! WP-D1-01 T7: `console.pdk.local` (SEAM-12 `0x0051`; the plan's "authenticated local connection" rule).
//!
//! - ALLOW: the console's own uid logs in over the socket and gets a real `GET /dev/v1/sessions` listing; a route
//!   still needs its session (no bearer is 401).
//! - DENY: a peer whose `SO_PEERCRED` uid is not the console's is closed with no byte served.
//! - DENY at start (the XO's ruling): a directory that is a symlink, not 0700, or missing refuses; a path that is a
//!   file, a symlink or a socket a live process serves refuses and is left as it is; a stale socket of ours is
//!   replaced; the bound socket is 0600.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use nv_stx_auth::local::PasswordPolicy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{PASSWORD, code, login};
use crate::api::pdk_local::{self, SOCKET_NAME, bind, own_uid, peer_allowed};
use crate::store::tests::scratch;
use crate::{init, prepare};

fn private_dir(p: &Path, mode: u32) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

async fn ask(path: &Path, req: String) -> (u16, String) {
    let mut s = tokio::net::UnixStream::connect(path).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    let text = String::from_utf8(out).unwrap();
    if text.is_empty() {
        return (0, String::new());
    }
    let status = text[9..12].parse().unwrap();
    (status, text.split_once("\r\n\r\n").unwrap().1.to_owned())
}

#[test]
fn the_console_user_is_served_over_the_local_socket_and_another_uid_is_refused() {
    let d = scratch("pdk-local");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let (console, _) = prepare(
        &d,
        "127.0.0.1:1".parse().unwrap(),
        None,
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    let run = d.join("pdk");
    private_dir(&run, 0o700);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let path = run.join(SOCKET_NAME);
    rt.block_on(async {
        let (l, uid) = bind(&run).unwrap();
        assert_eq!(uid, own_uid().unwrap());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let server = tokio::spawn(pdk_local::serve(
            tokio::net::UnixListener::from_std(l).unwrap(),
            uid,
            std::sync::Arc::clone(&console),
        ));
        // ALLOW: a session, then a real /dev/v1 listing
        let (st, body) = ask(&path, login("root-admin", PASSWORD)).await;
        assert_eq!(st, 201, "{body}");
        let token = serde_json::from_str::<serde_json::Value>(&body).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let (st, body) = ask(
            &path,
            format!(
                "GET /dev/v1/sessions HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        assert!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["items"].is_array(),
            "{body}"
        );
        // the socket authenticates the process, never the administrator
        let (st, body) = ask(
            &path,
            "GET /dev/v1/sessions HTTP/1.1\r\nhost: localhost\r\n\r\n".to_owned(),
        )
        .await;
        assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        server.abort();

        // DENY: a console running as another uid closes this peer without a byte
        let other = tokio::spawn(pdk_local::serve(
            {
                std::fs::remove_file(&path).unwrap();
                tokio::net::UnixListener::from_std(bind(&run).unwrap().0).unwrap()
            },
            uid.wrapping_add(1),
            std::sync::Arc::clone(&console),
        ));
        assert_eq!(ask(&path, login("root-admin", PASSWORD)).await, (0, String::new()));
        other.abort();
    });
    assert!(peer_allowed(Some(7), 7));
    assert!(!peer_allowed(Some(8), 7));
    assert!(!peer_allowed(None, 7));
}

#[test]
fn the_listener_refuses_a_directory_or_path_that_is_not_the_consoles_own() {
    let d = scratch("pdk-local-start");
    // a directory that is not 0700, a symlink to one that is, and one that is missing
    let open = d.join("open");
    private_dir(&open, 0o755);
    assert!(bind(&open).is_err());
    let real = d.join("real");
    private_dir(&real, 0o700);
    let link = d.join("link");
    symlink(&real, &link).unwrap();
    assert!(bind(&link).is_err());
    assert!(!real.join(SOCKET_NAME).exists());
    assert!(bind(&d.join("missing")).is_err());

    // a regular file and a symlink at the socket path refuse and are left as they are
    let file = real.join(SOCKET_NAME);
    std::fs::write(&file, b"keep").unwrap();
    assert!(bind(&real).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    std::fs::remove_file(&file).unwrap();
    symlink(d.join("elsewhere"), &file).unwrap();
    assert!(bind(&real).is_err());
    assert!(
        std::fs::symlink_metadata(&file)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    std::fs::remove_file(&file).unwrap();

    // a socket a live listener still serves refuses; once that listener is gone, the stale socket is replaced
    let live = bind(&real).unwrap().0;
    assert!(bind(&real).is_err());
    drop(live);
    let again = bind(&real);
    assert!(again.is_ok(), "{again:?}");
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
}
