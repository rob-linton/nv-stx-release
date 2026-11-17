//! WP-D0-10 slice 1, end to end over loopback: `init`, then `console.api` over TLS 1.3 with the written certificate
//! pinned. ALLOW: the first administrator logs in and `GET /v1/me` with its console session answers 200 for
//! `ConsoleMgmt(<this console>)`. DENY: a node's `NodeMgmt` token, a missing or non-bearer credential and a wrong
//! password are refused (401). (TLS 1.3 only is the server config's: this workspace's rustls has no TLS 1.2 client.)

use std::net::SocketAddr;
use std::sync::Arc;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, MemSessionStore, NodeLifetimes, PrincipalStanding, Sessions,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NodeId, PrincipalId, RealmId};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Command, TLS_CERT_FILE, init, parse, prepare};
use crate::store::tests::scratch;

const PASSWORD: &str = "correct horse battery staple";

fn client(
    cert: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(cert.to_vec())).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// One request; the status and the body (or `None` if no TLS session was established).
async fn ask(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    req: String,
) -> Option<(u16, String)> {
    let (status, _, body) = ask_typed(c, addr, req).await?;
    Some((status, body))
}

/// One request; the status, the one `content-type` header's value (empty if none) and the body (or `None` if no TLS
/// session was established).
async fn ask_typed(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    req: String,
) -> Option<(u16, String, String)> {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = c
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .ok()?;
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    let text = String::from_utf8(out).unwrap();
    let status = text.get(9..12)?.parse().ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let types: Vec<&str> = head
        .split("\r\n")
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.trim())
        .collect();
    let content_type = match types.as_slice() {
        [] => String::new(),
        [one] => (*one).to_owned(),
        more => panic!("{} content-type headers", more.len()),
    };
    Some((status, content_type, body.to_owned()))
}

fn login(user: &str, password: &str) -> String {
    let body = serde_json::json!({"mechanism": "local", "username": user, "password": password})
        .to_string();
    format!(
        "POST /v1/auth/sessions HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn me(authorization: Option<&str>) -> String {
    let auth = authorization.map_or_else(String::new, |a| format!("authorization: {a}\r\n"));
    format!("GET /v1/me HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n")
}

fn logout(bearer: &str) -> String {
    format!(
        "DELETE /v1/auth/sessions/current HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {bearer}\r\n\
         content-length: 0\r\n\r\n"
    )
}

fn code(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body).unwrap()["detail_code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A `NodeMgmt` access token of some node, from that node's own `Sessions`.
fn node_token() -> String {
    let node = NodeId::from_bytes([7; 16]).unwrap();
    let s = Sessions::new(
        MemSessionStore::default(),
        node,
        [1; 16],
        NodeLifetimes::DEFAULT,
    );
    s.issue(
        CredentialId::from_bytes([8; 16]).unwrap(),
        PrincipalId::from_bytes([9; 16]).unwrap(),
        RealmId::from_bytes([10; 16]).unwrap(),
        Audience::NodeMgmt(node),
        Assurance::new(1, 1).unwrap(),
        PrincipalStanding {
            credential_generation: CredentialGeneration::FIRST,
            policy_generation: 0,
        },
        0,
    )
    .unwrap()
    .access
    .text()
    .to_owned()
}

#[test]
fn console_api_issues_console_sessions_and_refuses_a_node_token() {
    let d = scratch("api");
    let (console_id, principal) =
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    // a second init never overwrites the console
    assert!(init(&d, "other", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).is_err());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let c = client(&cert, &[&rustls::version::TLS13]);

        // ALLOW: the first administrator's login is a ConsoleMgmt session of this console
        let (st, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let audience = format!("nv-stx-mgmt:console:{}", console_id.to_text());
        assert_eq!(v["session"]["audience"], audience.as_str());
        assert_eq!(
            v["session"]["principal"]["principal_id"],
            principal.to_text().as_str()
        );
        let access = v["access_token"].as_str().unwrap().to_owned();
        assert!(access.starts_with("nvx1a_"));
        // ... and GET /v1/me with it answers the administrator
        let (st, body) = ask(&c, addr, me(Some(&format!("Bearer {access}"))))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let m: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(m["principal_id"], principal.to_text().as_str());
        assert_eq!(m["login"], "root-admin");
        assert_eq!(m["audience"], audience.as_str());
        assert_eq!(m["roles"], serde_json::json!(["console.admin"]));

        // ALLOW then DENY (WP-D1-14 task 2): logout revokes only the presented session, which is refused from then on,
        // and a second session of the same administrator stays live
        let (_, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let other = v["access_token"].as_str().unwrap().to_owned();
        let (st, body) = ask(&c, addr, logout(&other)).await.unwrap();
        assert_eq!((st, body.as_str()), (204, ""));
        for req in [me(Some(&format!("Bearer {other}"))), logout(&other)] {
            let (st, body) = ask(&c, addr, req).await.unwrap();
            assert_eq!(st, 401, "{body}");
            assert_eq!(code(&body), "AUZ_SESSION_REVOKED");
        }
        let (st, body) = ask(&c, addr, me(Some(&format!("Bearer {access}"))))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");

        // DENY: a node's NodeMgmt token is no console credential (SEAM-14 INV-AUZ-49)
        let (st, body) = ask(&c, addr, me(Some(&format!("Bearer {}", node_token()))))
            .await
            .unwrap();
        assert_eq!(st, 401, "{body}");
        assert_eq!(code(&body), "AUZ_TOKEN_INVALID");
        // DENY: no credential, or another scheme
        for a in [
            None,
            Some("Basic cm9vdDpwdw=="),
            Some(&*format!("Token {access}")),
        ] {
            let (st, body) = ask(&c, addr, me(a)).await.unwrap();
            assert_eq!(st, 401, "{a:?}: {body}");
            assert_eq!(code(&body), "AUZ_TOKEN_INVALID");
        }
        // DENY: a wrong password and an unknown login are the one login failure
        for (u, p) in [
            ("root-admin", "not the password at all"),
            ("nobody-here", PASSWORD),
        ] {
            let (st, body) = ask(&c, addr, login(u, p)).await.unwrap();
            assert_eq!(st, 401, "{u}: {body}");
            assert_eq!(code(&body), "AUZ_LOGIN_FAILED");
            assert!(!body.contains("access_token"));
        }
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn argv_is_exactly_one_of_the_three_forms() {
    let a = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    assert_eq!(parse(&a(&["--version"])), Some(Command::Version));
    assert_eq!(
        parse(&a(&["pin", "--state-dir", "/s"])),
        Some(Command::Pin {
            state_dir: "/s".into()
        })
    );
    assert!(matches!(
        parse(&a(&["init", "--state-dir", "/s", "--admin", "root-admin"])),
        Some(Command::Init { .. })
    ));
    assert!(matches!(
        parse(&a(&[
            "serve",
            "--listen",
            "127.0.0.1:8443",
            "--state-dir",
            "/s"
        ])),
        Some(Command::Serve { .. })
    ));
    for bad in [
        &["init", "--state-dir", "/s"][..],
        &[
            "init",
            "--state-dir",
            "/s",
            "--admin",
            "a",
            "--password",
            "p",
        ],
        &["serve", "--state-dir", "/s", "--listen", "not-an-address"],
        &["serve", "--state-dir", "/s", "--listen", "127.0.0.1:0"],
        &["serve", "--state-dir", "/s", "--state-dir", "/t"],
        &[
            "serve",
            "--state-dir",
            "/s",
            "--listen",
            "127.0.0.1:1",
            "--port",
            "2",
        ],
        &["--version", "x"],
        &["pin"],
        &["pin", "--state-dir", "/s", "--name", "c.lab"],
        &["keys"],
        &["keys", "show"],
        &["keys", "--state-dir", "/s"],
        &["keys", "list", "--state-dir", "/s"],
        &["keys", "show", "--state-dir"],
        &["keys", "show", "--state-dir", "/s", "--state-dir", "/t"],
        &["keys", "show", "--state-dir", "/s", "--output", "json"],
        &["show", "--state-dir", "/s"],
        &[],
    ] {
        assert_eq!(parse(&a(bad)), None, "{bad:?}");
    }
    assert_eq!(
        parse(&a(&["keys", "show", "--state-dir", "/s"])),
        Some(Command::KeysShow {
            state_dir: "/s".into()
        })
    );
    assert!(
        super::USAGE.contains("nv-stx-console keys show --state-dir <dir>\n"),
        "the usage names keys show"
    );
    assert_eq!(
        parse(&a(&[
            "serve",
            "--state-dir",
            "/s",
            "--listen",
            "127.0.0.1:1",
            "--name",
            "c.lab"
        ])),
        Some(Command::Serve {
            state_dir: "/s".into(),
            listen: "127.0.0.1:1".parse().unwrap(),
            name: Some("c.lab".into()),
            reconnect_timeout_s: 600,
        })
    );
}

/// SEAM-19 §3.5 (CT-DEP-28): the console's usage and store-damaged exits are the shared runtime codes the shipped
/// unit's `RestartPreventExitStatus=` lists, so neither loops.
#[test]
fn the_never_restarted_exits_are_the_runtime_codes() {
    assert_eq!(super::EX_USAGE, nv_stx_runtime::exit::USAGE);
    assert_eq!(super::EX_CONFIG, nv_stx_runtime::exit::CONFIG);
}

/// The shipped unit's `ExecStart` (packaging/console, WP-D3-29 task 8) is accepted by this binary's own parser as
/// `serve` on the unit's state directory; the oracle is `parse`, not a copy of its grammar.
#[test]
fn the_shipped_unit_exec_start_parses_as_serve() {
    let unit = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/console/systemd/nv-stx-console.service"),
    )
    .unwrap_or_else(|e| panic!("harness: the console unit is not readable (NO DATA): {e}"));
    let value = |key: &str| {
        unit.lines()
            .find_map(|l| l.trim().strip_prefix(key))
            .unwrap_or_else(|| panic!("harness: no {key} in the unit (NO DATA)"))
    };
    let argv: Vec<String> = value("ExecStart=")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert_eq!(argv[0], "/usr/lib/nv-stx/console/bin/nv-stx-console");
    let state = format!("/var/lib/{}", value("StateDirectory="));
    match parse(&argv[1..]) {
        Some(Command::Serve {
            state_dir, listen, ..
        }) => {
            assert_eq!(state_dir, std::path::PathBuf::from(state));
            assert_eq!(listen.port(), 443, "SEAM-12 0x0050");
        }
        other => panic!("ExecStart is not a serve command: {other:?}"),
    }
}

/// SEAM-23 §3.26 `core_upgrade.reconnect_timeout_s` (WP-D1-02 task 6). DENY: below 60, above 3 600, a non-canonical
/// or non-numeric value, and a repeated flag are refused (usage), never clamped. ALLOW: 60, 3 600 and a value between
/// are taken as given; no flag is the 600 s default.
#[test]
fn serve_takes_a_reconnect_timeout_in_range_and_refuses_one_outside() {
    let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let serve = |t: &str| {
        parse(&a(&[
            "serve",
            "--state-dir",
            "/s",
            "--listen",
            "127.0.0.1:1",
            "--core-upgrade-reconnect-timeout-s",
            t,
        ]))
    };
    for bad in [
        "0",
        "59",
        "3601",
        "060",
        "+90",
        "ten",
        "",
        "18446744073709551616",
    ] {
        assert_eq!(serve(bad), None, "{bad:?}");
    }
    assert_eq!(
        parse(&a(&[
            "serve",
            "--state-dir",
            "/s",
            "--listen",
            "127.0.0.1:1",
            "--core-upgrade-reconnect-timeout-s",
            "90",
            "--core-upgrade-reconnect-timeout-s",
            "90",
        ])),
        None
    );
    for (good, want) in [("60", 60), ("3600", 3600), ("900", 900)] {
        assert!(
            matches!(serve(good), Some(Command::Serve { reconnect_timeout_s, .. }) if reconnect_timeout_s == want),
            "{good}"
        );
    }
    assert!(matches!(
        parse(&a(&[
            "serve",
            "--state-dir",
            "/s",
            "--listen",
            "127.0.0.1:1"
        ])),
        Some(Command::Serve {
            reconnect_timeout_s: 600,
            ..
        })
    ));
}

/// SEAM-23 §3.1: `--name` is the console's identity (the cards' `console_url` host) and the origin of its
/// `verification_uri`; only a DNS name or an IP address is accepted.
#[test]
fn the_public_name_is_the_url_host_and_origin_or_refused() {
    for (name, identity, origin) in [
        ("console.lab", "console.lab", "https://console.lab:9443"),
        (
            "192.168.100.1",
            "192.168.100.1",
            "https://192.168.100.1:9443",
        ),
        ("fd00::1", "fd00::1", "https://[fd00::1]:9443"),
    ] {
        let (_, p) = crate::public_name(name, 9443).unwrap();
        assert_eq!((p.identity.as_str(), p.origin.as_str()), (identity, origin));
    }
    for bad in [
        "",
        "Console.lab",
        "-x.lab",
        "a..b",
        "x/y",
        "a b",
        &"a".repeat(64),
    ] {
        assert!(crate::public_name(bad, 9443).is_none(), "{bad:?}");
    }
}

mod admins;
mod audit_lookup;
mod c1_sites;
mod cache_evict;
mod channel;
mod custody;
mod desired;
mod dev;
mod dev_deployments;
mod dev_openapi;
mod dev_ssh_recovery;
mod enroll;
mod grants;
mod groups;
mod import;
mod import_op;
mod keys;
mod local;
mod outcome;
mod password;
mod reauth;
mod registry;
mod release_keys;
mod restart;
mod role;
mod roles;
mod signin;
mod signout;
mod sources;
mod trust;
