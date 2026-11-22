//! WP-D1-14 slice 1, end to end: the shipping `nv-stxctl` binary runs `--authority console … console devices list`
//! against the REAL `nv-stx-console serve` (its own state directory, `init`ed with an administrator), pinned by the
//! `ca_sha256` that `nv-stx-console pin` prints.
//!
//! - ALLOW: with the administrator's token, the CLI exits 0 and prints exactly the body the console gives the same
//!   request over this test's own pinned client (an independent oracle, not the CLI's code).
//! - DENY: another anchor pin refuses the handshake (13, nothing on stdout); no token is the console's 401 (3).
//! - WP-D1-04 `console dev sessions`: ALLOW `list` equals the console's own answer; DENY `create` on a card the
//!   console never registered, and `show`/`stop` of a session the caller does not own, are its concealed 404 (5).
//! - WP-D1-04 `console dev os-actions`: DENY `report` and `list` on a session the console does not hold are its
//!   concealed 404 (5).
//! - WP-D1-04 `console dev artifacts`: DENY `record`, `list` and `show` on a session the console does not hold are its
//!   concealed 404 (5).
//! - WP-D1-04 `console dev bundles`: DENY `create`, `list` and `show` on a session the console does not hold are its
//!   concealed 404 (5), each equal to the console's own answer to the same request.
//! - WP-D1-04 `console dev core-bootstraps`: DENY `record`, `list` and `show` on a session the console does not hold
//!   are its concealed 404 (5), each equal to the console's own answer to the same request.
//! - WP-D1-04 `console dev builds`: DENY `request`, `list`, `show` and `cancel` on a session the console does not
//!   hold are its concealed 404 (5), each equal to the console's own answer to the same request.
//! - WP-D1-04 `console dev runs`: DENY `submit`, `list`, `show` and `cancel` on a session the console does not hold
//!   are its concealed 404 (5), each equal to the console's own answer to the same request. There is no real ALLOW: a
//!   live session needs an enrolled card that delegates `dev`.
//! - S2.13 `console dev faults`: DENY `create`, `list`, `show` and `remove` (a DELETE with no body) on a session the
//!   console does not hold are its concealed 404 (5), each equal to the console's own answer to the same request.
//!   No real ALLOW, for the same reason.
//! - S2.6 `console dev deployments`: DENY `create` (with its `Idempotency-Key`), `list` and `show` on a session the
//!   console does not hold are its concealed 404 (5), each equal to the console's own answer to the same request. No
//!   real ALLOW, for the same reason.
//! - S2.19 plan slice 6 `console dev sessions start`, `capabilities` and `state`: DENY each on a session the console
//!   does not hold is its concealed 404 (5), equal to the console's own answer to the same request. No real ALLOW, for
//!   the same reason; on a `created` session of a registered card that delegates `dev`, start is the console's 504
//!   `CON_CHANNEL_DISCONNECTED` (13, nothing written) and both card reads the concealed 404 (5)
//!   (`dev_sessions_start_and_card_reads_on_an_unstarted_session_on_the_real_console`).
//! - S2.19 plan slice 7 `console dev checkpoints|explain|traces|logs|events …` and `console dev bundles restore`: on
//!   the caller's own session each is the console's planned-row 501 `ERR_FEATURE_PLANNED` (9), and on a session the
//!   console does not hold the concealed 404 (5), equal to the console's own answers; nothing is written
//!   (`dev_planned_rows_answer_unsupported_feature_to_the_owner_on_the_real_console`).
//! - S2.15 (EX-D1-04): `console dev sessions` through `nv-stxctl` and through `nv-stx-pdk-mcp` give the same outcome
//!   and the same error kind, the console's own (`cli_and_mcp_give_the_same_outcome_and_kind_against_the_real_console`).
//! - S2.19 plan slice 14: `console me show`, `console me login-credentials set`, `console audit lookup`, `console
//!   metrics`, `console authorizations show`, `console profile list` and `console packages uploads delete`, each ALLOW
//!   and DENY against the real console, the read-only and `must_change` refusals included
//!   (`slice14_console_routes_through_nv_stxctl_on_the_real_console`).
//!
//! The console binary: both packages are binary-only, so the test builds it with the cargo that runs the tests
//! (`$CARGO`, same target directory) and takes the executable from cargo's own `compiler-artifact` message, as the
//! agent's `real_console_e2e` does. A failed or stalled build PANICS (never a skip).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // an integration-test file; SEAM-01 §3.11

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_identity::tls::console::{ConsolePin, console_client_config};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

/// The nested build's bound: a cold build of `nv-stx-console` on the builder.
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// How long `serve` may take to listen.
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);
const ADMIN: &str = "console-admin";
const PW: &str = "correct horse battery staple";
/// The name the console is reached by (`serve --name`): its leaf carries it as an IP SAN.
const NAME: &str = "127.0.0.1";

fn build_console() -> PathBuf {
    build_bin("nv-stx-console", "nv-stx-console")
}

/// Builds binary `bin` of `package` with the cargo that runs the tests and returns its path, from cargo's own
/// `compiler-artifact` message. A failed or stalled build PANICS.
fn build_bin(package: &str, bin: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut child = Command::new(&cargo)
        .current_dir(&root)
        .args([
            "build",
            "--offline",
            "--locked",
            "-p",
            package,
            "--bin",
            bin,
            "--message-format=json-render-diagnostics",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run {cargo:?} build: {e}"));
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let started = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > BUILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "the nested {bin} build passed {BUILD_TIMEOUT:?}: {}",
                err_t.join().unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(status.success(), "the nested {bin} build failed: {stderr}");
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == bin)
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| panic!("cargo named no {bin} executable"))
}

/// Whether process `pid` holds the socket listening on `127.0.0.1:port` (the `/proc/net/tcp` LISTEN row's inode is one
/// of `/proc/<pid>/fd`'s sockets), so another process that took the port is never mistaken for the console.
fn listens_on(pid: u32, port: u16) -> bool {
    let local = format!("0100007F:{port:04X}");
    let Ok(tcp) = std::fs::read_to_string("/proc/net/tcp") else {
        return false;
    };
    let sockets: Vec<String> = tcp
        .lines()
        .skip(1)
        .filter_map(|row| {
            let f: Vec<&str> = row.split_whitespace().collect();
            (f.get(1) == Some(&local.as_str()) && f.get(3) == Some(&"0A"))
                .then(|| f.get(9).map(|inode| format!("socket:[{inode}]")))
                .flatten()
        })
        .collect();
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    fds.filter_map(Result::ok)
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .any(|t| sockets.iter().any(|s| t.as_os_str() == s.as_str()))
}

/// A port for `serve --listen` on `NAME` (127.0.0.1), claimed and held until this test binary exits
/// (`nv_stx_testkit::ports`): a `:0` probe's port could be handed to any parallel `:0` bind or connect once the probe
/// closed. A port something that does not claim has taken is still retried by the caller.
fn free_port() -> u16 {
    nv_stx_testkit::ports::claim_port()
        .unwrap_or_else(|e| panic!("harness: no port for serve --listen (NO DATA): {e}"))
        .keep()
}

/// A running `nv-stx-console serve`, killed and its directory removed on drop.
struct RealConsole {
    child: Child,
    dir: PathBuf,
    bin: PathBuf,
    port: u16,
}

impl Drop for RealConsole {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl RealConsole {
    fn start() -> Self {
        Self::start_in("list")
    }

    /// [`RealConsole::start`] in a directory of its own per `tag`, so two tests of this binary never share one.
    fn start_in(tag: &str) -> Self {
        let bin = build_console();
        let dir =
            std::env::temp_dir().join(format!("nvstxctl-console-e2e-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("state");
        // the password on stdin, never argv
        let mut init = Command::new(&bin)
            .args(["init", "--state-dir"])
            .arg(&state)
            .args(["--admin", ADMIN])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        init.stdin
            .take()
            .unwrap()
            .write_all(format!("{PW}\n").as_bytes())
            .unwrap();
        let o = init.wait_with_output().unwrap();
        assert!(
            o.status.success(),
            "console init: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        for _ in 0..8 {
            let port = free_port();
            let log = std::fs::File::create(dir.join("serve.log")).unwrap();
            let mut child = Command::new(&bin)
                .args(["serve", "--state-dir"])
                .arg(&state)
                .args(["--listen", &format!("{NAME}:{port}"), "--name", NAME])
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone().unwrap()))
                .stderr(Stdio::from(log))
                .spawn()
                .unwrap();
            let deadline = Instant::now() + SERVE_TIMEOUT;
            loop {
                if let Some(st) = child.try_wait().unwrap() {
                    let log = std::fs::read_to_string(dir.join("serve.log")).unwrap_or_default();
                    assert!(
                        log.contains("address in use"),
                        "console serve exited ({st}): {log}"
                    );
                    break;
                }
                if state.join("console-tls.der").is_file() && listens_on(child.id(), port) {
                    return Self {
                        child,
                        dir,
                        bin,
                        port,
                    };
                }
                assert!(
                    Instant::now() < deadline,
                    "console serve did not listen on {port}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        panic!("console serve found 8 ports taken");
    }

    /// `nv-stx-console pin`: the operator's `ca_sha256`, checked against this test's own hash of the anchor file.
    fn pin_hex(&self) -> String {
        let o = Command::new(&self.bin)
            .args(["pin", "--state-dir"])
            .arg(self.dir.join("state"))
            .output()
            .unwrap();
        assert!(o.status.success(), "console pin: {}", o.status);
        let printed = String::from_utf8(o.stdout).unwrap();
        let hex = printed
            .strip_prefix("ca_sha256 ")
            .and_then(|s| s.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("console pin printed {printed:?}"))
            .to_owned();
        assert_eq!(
            hex,
            to_hex(&self.anchor()),
            "pin = SHA-256 of console-tls.der"
        );
        hex
    }

    fn anchor(&self) -> [u8; 32] {
        let der = std::fs::read(self.dir.join("state").join("console-tls.der")).unwrap();
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der)
            .as_ref()
            .try_into()
            .unwrap()
    }

    fn url(&self) -> String {
        format!("https://{NAME}:{}", self.port)
    }

    /// One HTTP/1.1 request over this test's own pinned `console-tls-v1` client: status and body.
    fn ask(&self, req: &str) -> (u16, String) {
        let pin = ConsolePin {
            anchor_sha256: self.anchor(),
            spki_sha256: None,
            identity: NAME.to_owned(),
        };
        let conn = ClientConnection::new(
            Arc::new(console_client_config(pin).unwrap()),
            ServerName::try_from(NAME).unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, TcpStream::connect((NAME, self.port)).unwrap());
        tls.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out);
        let text = String::from_utf8(out).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (head[9..12].parse().unwrap(), body.to_owned())
    }

    fn admin_token(&self) -> String {
        let body = serde_json::json!({"mechanism": "local", "username": ADMIN, "password": PW})
            .to_string();
        let (st, body) = self.ask(&format!(
            "POST /v1/auth/sessions HTTP/1.1\r\nhost: {NAME}:{}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            self.port,
            body.len()
        ));
        assert_eq!(st, 201, "console login: {body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The shipping `nv-stxctl` with `args`, its profile and state directories under `dir` (empty: flags only).
fn ctl(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nv-stxctl"))
        .args(args)
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn console_devices_list_reaches_the_real_console_pinned_by_its_anchor() {
    let console = RealConsole::start();
    let url = console.url();
    let pin = format!("sha256:{}", console.pin_hex());
    let token_file = console.dir.join("token");
    // created 0600, never readable by others even for a moment
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap()
        .write_all(format!("{}\n", console.admin_token()).as_bytes())
        .unwrap();
    let tf = token_file.to_str().unwrap();
    let list = |pin: &str, token: Option<&str>| {
        let mut a = vec!["--authority", "console", "--endpoint", &url, "--pin", pin];
        if let Some(t) = token {
            a.extend(["--token-file", t]);
        }
        a.extend(["--output", "json", "console", "devices", "list"]);
        ctl(&console.dir, &a)
    };

    // ALLOW: verified by the anchor pin, authorised by the token; stdout is the console's own answer, byte for byte
    let o = list(&pin, Some(tf));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("verified: console-tls-v1"), "{stderr}");
    let (st, oracle) = console.ask(&format!(
        "GET /v1/system/registered-devices HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
         connection: close\r\n\r\n",
        console.port,
        std::fs::read_to_string(&token_file).unwrap().trim_end()
    ));
    assert_eq!(st, 200, "{oracle}");
    assert_eq!(String::from_utf8(o.stdout).unwrap(), oracle);
    assert!(serde_json::from_str::<serde_json::Value>(&oracle).unwrap()["items"].is_array());

    // DENY: another anchor refuses the handshake; no request reaches the console, nothing on stdout
    let mut other = console.anchor();
    other[0] ^= 0xff;
    let o = list(&format!("sha256:{}", to_hex(&other)), Some(tf));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(13), "{stderr}");
    assert!(stderr.contains("no verified connection"), "{stderr}");
    assert!(o.stdout.is_empty());

    // DENY: the right pin without a token is the console's 401, exit 3 (unauthenticated)
    let o = list(&pin, None);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("HTTP 401"), "{stderr}");

    // slice 2, ALLOW: `authorizations list` is the console's own pending list, byte for byte
    let token = std::fs::read_to_string(&token_file).unwrap();
    let auth = |verb: &[&str]| {
        let mut a = vec!["--authority", "console", "--endpoint", &url, "--pin", &pin];
        a.extend(["--token-file", tf, "--output", "json"]);
        a.extend(verb);
        ctl(&console.dir, &a)
    };
    let o = auth(&["console", "authorizations", "list"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{stderr}");
    let (st, oracle) = console.ask(&format!(
        "GET /v1/system/device-authorizations?state=pending HTTP/1.1\r\nhost: {NAME}:{}\r\n\
         authorization: Bearer {}\r\nconnection: close\r\n\r\n",
        console.port,
        token.trim_end()
    ));
    assert_eq!(st, 200, "{oracle}");
    assert_eq!(String::from_utf8(o.stdout).unwrap(), oracle);

    // slice 2, DENY: approving a user code the console holds no pending authorization for approves nothing (5)
    let fp = format!("nvfp1:{}", ["0000"; 13].join("-"));
    let o = auth(&[
        "console",
        "authorizations",
        "approve",
        "ZZZZ-ZZZZ",
        "--fingerprint",
        &fp,
        "--request-nonce-sha256",
        &"0".repeat(64),
    ]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(5), "{stderr}");
    assert!(stderr.contains("nothing approved"), "{stderr}");

    // slice 3, DENY: a card the console has not registered is its concealed 404, exit 5
    let o = auth(&[
        "console",
        "devices",
        "show",
        "nd_00000000000000000000000001",
    ]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(5), "{stderr}");
    assert!(stderr.contains("HTTP 404"), "{stderr}");

    // slice 4, DENY: denying a user code the console holds no pending authorization for denies nothing (5)
    let o = auth(&["console", "authorizations", "deny", "ZZZZ-ZZZZ"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(5), "{stderr}");
    assert!(stderr.contains("nothing denied"), "{stderr}");

    // WP-D1-04, ALLOW: `console dev sessions list` is the real PDK console's own list of this administrator's
    // sessions, byte for byte
    let sessions = || {
        console.ask(&format!(
            "GET /dev/v1/sessions HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
             connection: close\r\n\r\n",
            console.port,
            token.trim_end()
        ))
    };
    let o = auth(&["console", "dev", "sessions", "list"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{stderr}");
    let (st, oracle) = sessions();
    assert_eq!(st, 200, "{oracle}");
    assert_eq!(String::from_utf8(o.stdout).unwrap(), oracle);

    // WP-D1-04, DENY: a session on a card the console has not registered is refused by session admission with the
    // concealed 404 (exit 5), and the console created nothing
    let o = auth(&[
        "console",
        "dev",
        "sessions",
        "create",
        "--card",
        "nd_00000000000000000000000001",
        "--workspace",
        "ws-e2e",
        "--operations",
        "builds",
    ]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(5), "{stderr}");
    assert!(stderr.contains("HTTP 404"), "{stderr}");
    let (st, after) = sessions();
    assert_eq!(
        (st, after.as_str()),
        (200, oracle.as_str()),
        "nothing created"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&after).unwrap()["items"],
        serde_json::json!([])
    );

    // WP-D1-04, DENY: show and stop of a session that is not the caller's (none here; another administrator's is
    // answered alike by the router's owner rule) are the concealed 404, exit 5
    for verb in ["show", "stop"] {
        let o = auth(&[
            "console",
            "dev",
            "sessions",
            verb,
            "ds_00000000000000000000000001",
        ]);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb}: {stderr}");
    }

    // the filters, ALLOW: the real console parses the query `devices list --label … --group …` sends (a malformed one
    // would be its 400 `ERR_MALFORMED_MESSAGE`), and stdout is its own filtered answer, byte for byte
    let gp = "gp_00000000000000000000000001";
    let o = auth(&[
        "console", "devices", "list", "--label", "env:lab", "--group", gp, "--label", "rack:",
    ]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{stderr}");
    let (st, oracle) = console.ask(&format!(
        "GET /v1/system/registered-devices?label=env:lab&group={gp}&label=rack: HTTP/1.1\r\nhost: {NAME}:{}\r\n\
         authorization: Bearer {}\r\nconnection: close\r\n\r\n",
        console.port,
        token.trim_end()
    ));
    assert_eq!(st, 200, "{oracle}");
    assert_eq!(String::from_utf8(o.stdout).unwrap(), oracle);
    // the oracle discriminates: the same console refuses a key outside its rule
    let (st, refused) = console.ask(&format!(
        "GET /v1/system/registered-devices?label=Env:lab HTTP/1.1\r\nhost: {NAME}:{}\r\n\
         authorization: Bearer {}\r\nconnection: close\r\n\r\n",
        console.port,
        token.trim_end()
    ));
    assert_eq!(st, 400, "{refused}");
    assert!(refused.contains("ERR_MALFORMED_MESSAGE"), "{refused}");

    // slice 5, DENY: revoking or removing a card the console has not registered is its concealed 404 (5)
    for verb in ["revoke", "remove"] {
        let o = auth(&["console", "devices", verb, "nd_00000000000000000000000001"]);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb}: {stderr}");
    }

    // slice 7, ALLOW: an unsigned dev artifact uploads to this PDK console (the node's upload flow, the console's
    // routes) and is cached with visibility `development`; steps 5-8 are left to the card, never shown as passed
    let (nvx, digest) = artifact(MARKER);
    let good = console.dir.join("good.nvx");
    std::fs::write(&good, &nvx).unwrap();
    let o = auth(&["console", "packages", "upload", good.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("verified: console-tls-v1"), "{stderr}");
    let session: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(session["state"], "verified", "{session}");
    let cache = || {
        let o = auth(&["console", "packages", "cache"]);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["items"]
            .as_array()
            .unwrap()
            .clone()
    };
    let items = cache();
    assert_eq!(items.len(), 1, "{items:?}");
    let e = &items[0];
    assert_eq!(e["artifact"], digest.to_string());
    assert_eq!(e["visibility"], "development");
    assert_eq!(e["size"], nvx.len());
    for s in e["steps"].as_array().unwrap() {
        let n = s["step"].as_u64().unwrap();
        // 5-8 need the card's facts; 12-13 a trust policy the PDK console does not hold: the card decides them
        if (5..=8).contains(&n) || n == 12 || n == 13 {
            assert_eq!(
                (&s["result"], &s["decided_on"]),
                (&"not_evaluated".into(), &"card".into())
            );
        } else {
            assert_eq!(s["result"], "pass", "{s}");
        }
    }
    // the same artifact again: verified, still one entry (the cached bytes are kept)
    let o = auth(&["console", "packages", "upload", good.to_str().unwrap()]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(cache().len(), 1);

    // slice 7, DENY: another artifact (its own digest, so its own reservation key: the same digest would replay the
    // verified session above) with one byte of its packed binary changed fails the precheck at step 4; nothing more
    // is cached
    let (mut bad, _) = artifact(b"console e2e entrypoint, the tampered one");
    let at = bad
        .windows(MARKER.len())
        .position(|w| w == MARKER)
        .expect("the binary is stored as is");
    bad[at] ^= 1;
    let tampered = console.dir.join("bad.nvx");
    std::fs::write(&tampered, &bad).unwrap();
    let o = auth(&["console", "packages", "upload", tampered.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_ne!(o.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("failed: DEP_ARTIFACT_DIGEST_MISMATCH"),
        "{stderr}"
    );
    assert_eq!(cache().len(), 1);

    // WP-D1-04 `console dev os-actions`, DENY: report and list on a session the console does not hold (another
    // administrator's is answered alike by the router's owner rule) are its concealed 404, exit 5, and nothing is
    // recorded. No ALLOW here: a live session needs a registered card whose binding delegates `dev`, which this test
    // cannot enroll without a card
    let ds = "ds_00000000000000000000000001";
    let sessions_before = console.ask(&format!(
        "GET /dev/v1/sessions HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
         connection: close\r\n\r\n",
        console.port,
        token.trim_end()
    ));
    assert_eq!(sessions_before.0, 200, "{}", sessions_before.1);
    for verb in [
        &[
            "console",
            "dev",
            "os-actions",
            "report",
            ds,
            "--card",
            "nd_00000000000000000000000001",
            "--action",
            "restart",
            "--unit",
            "nv-stx-agent.service",
        ][..],
        &["console", "dev", "os-actions", "list", ds][..],
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        let problem: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(problem["code"], "not_found", "{problem}");
        assert!(problem.get("detail_code").is_none(), "concealed: {problem}");
    }
    // the console's own answer for the same list, over this test's client, is the same concealed 404
    let (st, oracle) = console.ask(&format!(
        "GET /dev/v1/sessions/{ds}/os-actions HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
         connection: close\r\n\r\n",
        console.port,
        token.trim_end()
    ));
    assert_eq!(st, 404, "{oracle}");
    let o = auth(&["console", "dev", "os-actions", "list", ds]);
    let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
    assert_eq!(
        (&ours["code"], &ours["status"], &ours["detail"]),
        (&theirs["code"], &theirs["status"], &theirs["detail"])
    );
    let sessions_after = console.ask(&format!(
        "GET /dev/v1/sessions HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
         connection: close\r\n\r\n",
        console.port,
        token.trim_end()
    ));
    assert_eq!(sessions_after, sessions_before, "nothing created");

    // WP-D1-04 `console dev artifacts`, DENY: record, list and show on a session the console does not hold (another
    // administrator's is answered alike by the router's owner rule) are its concealed 404, exit 5, and nothing is
    // recorded. The record carries every optional member: the console parses and checks the whole body before it
    // looks the session up, so its 404 (not a 400 `protocol_violation`, exit 2) also shows the body the CLI built
    // passes the console's own rules. No ALLOW here: a live session needs a registered card whose binding delegates
    // `dev`, which this test cannot enroll without a card
    let ds = "ds_00000000000000000000000002";
    let digest = format!("sha256:{}", "0123456789abcdef".repeat(4));
    let hex = "fedcba9876543210".repeat(4);
    let get = |path: &str| {
        console.ask(&format!(
            "GET {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
             connection: close\r\n\r\n",
            console.port,
            token.trim_end()
        ))
    };
    let sessions_before = get("/dev/v1/sessions");
    assert_eq!(sessions_before.0, 200, "{}", sessions_before.1);
    let record = [
        "console",
        "dev",
        "artifacts",
        "record",
        ds,
        "--artifact-digest",
        &digest,
        "--package",
        "hello-plugin",
        "--artifact-target",
        "aarch64-unknown-linux-gnu",
        "--abi",
        "nvx-abi-1",
        "--source-digest",
        &hex,
        "--symbol-digest",
        &hex,
        "--build-seq",
        "1",
    ];
    let list = ["console", "dev", "artifacts", "list", ds];
    let show = ["console", "dev", "artifacts", "show", ds, &digest];
    for (verb, path) in [
        (&record[..], None),
        (&list[..], Some(format!("/dev/v1/sessions/{ds}/artifacts"))),
        (
            &show[..],
            Some(format!("/dev/v1/sessions/{ds}/artifacts/{digest}")),
        ),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        // the console's own answer for the same read, over this test's client, is the same concealed 404
        if let Some(path) = path {
            let (st, oracle) = get(&path);
            assert_eq!(st, 404, "{oracle}");
            let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
            assert_eq!(
                (&ours["code"], &ours["status"], &ours["detail"]),
                (&theirs["code"], &theirs["status"], &theirs["detail"])
            );
        }
    }
    assert_eq!(get("/dev/v1/sessions"), sessions_before, "nothing created");

    // WP-D1-04 `console dev bundles`, DENY: create, list and show on a session the console does not hold (another
    // administrator's is answered alike) are its concealed 404, exit 5, and nothing is recorded. The router's owner
    // rule answers before the handler reads the body, so this proves the refusal, not the body's shape (the double
    // tests pin that). Each verb's answer equals the console's own answer to the same request over this test's
    // client. No ALLOW here: a live session needs a registered card whose binding delegates `dev`, which this test
    // cannot enroll without a card
    let ds = "ds_00000000000000000000000003";
    let bundle_body = serde_json::json!({
        "label": "repro-e2e",
        "cards": ["nd_00000000000000000000000001"],
        "artifact_digests": [digest],
    })
    .to_string();
    let create = [
        "console",
        "dev",
        "bundles",
        "create",
        ds,
        "--bundle-label",
        "repro-e2e",
        "--bundle-card",
        "nd_00000000000000000000000001",
        "--bundle-artifact",
        &digest,
    ];
    let list = ["console", "dev", "bundles", "list", ds];
    let show = ["console", "dev", "bundles", "show", ds, "1"];
    for (verb, oracle_req) in [
        (
            &create[..],
            format!(
                "POST /dev/v1/sessions/{ds}/bundles HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
                 content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{bundle_body}",
                console.port,
                token.trim_end(),
                bundle_body.len()
            ),
        ),
        (&list[..], {
            let p = format!("/dev/v1/sessions/{ds}/bundles");
            format!(
                "GET {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
                console.port,
                token.trim_end()
            )
        }),
        (&show[..], {
            let p = format!("/dev/v1/sessions/{ds}/bundles/1");
            format!(
                "GET {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
                console.port,
                token.trim_end()
            )
        }),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        assert!(!stderr.contains("may have recorded"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        let (st, oracle) = console.ask(&oracle_req);
        assert_eq!(st, 404, "{oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"])
        );
    }
    assert_eq!(get("/dev/v1/sessions"), sessions_before, "nothing created");

    // WP-D1-04 `console dev core-bootstraps`, DENY: record, list and show on a session the console does not hold
    // (another administrator's is answered alike) are its concealed 404, exit 5, and nothing is written. The router's
    // owner rule answers before the handler reads the body, so this proves the refusal, not the body's shape (the
    // double tests pin that). Each verb's answer equals the console's own answer to the same request over this test's
    // client. No ALLOW here: a live session needs a registered card whose binding delegates `dev`, which this test
    // cannot enroll without a card
    let ds = "ds_00000000000000000000000004";
    let host_key = format!("SHA256:{}", "AbCdEfGh+/".repeat(4) + "xyz");
    let bootstrap_body = serde_json::json!({
        "host_key_fingerprint": host_key,
        "account": "ubuntu",
        "artifact_digest": digest,
        "verification": "verified",
        "trust_anchors": ["nv-stx-dev-root"],
    })
    .to_string();
    let record = [
        "console",
        "dev",
        "core-bootstraps",
        "record",
        ds,
        "--host-key",
        &host_key,
        "--bootstrap-account",
        "ubuntu",
        "--bootstrap-artifact",
        &digest,
        "--verification",
        "verified",
        "--trust-anchor",
        "nv-stx-dev-root",
    ];
    let list = ["console", "dev", "core-bootstraps", "list", ds];
    let show = ["console", "dev", "core-bootstraps", "show", ds, "1"];
    for (verb, oracle_req) in [
        (
            &record[..],
            format!(
                "POST /dev/v1/sessions/{ds}/core-bootstraps HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
                 content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{bootstrap_body}",
                console.port,
                token.trim_end(),
                bootstrap_body.len()
            ),
        ),
        (&list[..], {
            let p = format!("/dev/v1/sessions/{ds}/core-bootstraps");
            format!(
                "GET {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
                console.port,
                token.trim_end()
            )
        }),
        (&show[..], {
            let p = format!("/dev/v1/sessions/{ds}/core-bootstraps/1");
            format!(
                "GET {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
                console.port,
                token.trim_end()
            )
        }),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        assert!(!stderr.contains("may have written"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        let (st, oracle) = console.ask(&oracle_req);
        assert_eq!(st, 404, "{oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"])
        );
    }
    assert_eq!(get("/dev/v1/sessions"), sessions_before, "nothing created");

    // WP-D1-04 `console dev builds`, DENY: request, list, show and cancel on a session the console does not hold
    // (another administrator's is answered alike) are its concealed 404, exit 5, and nothing is requested or
    // cancelled. The router's owner rule answers before the handler reads the body, so this proves the refusal, not
    // the body's shape (the double tests pin that). Each verb's answer equals the console's own answer to the same
    // request over this test's client. No ALLOW here: a live session needs a registered card whose binding delegates
    // `dev`, which this test cannot enroll without a card
    let ds = "ds_00000000000000000000000005";
    let build_body =
        serde_json::json!({"package": "nv-stx-plugin-hello", "profile": "dev"}).to_string();
    let request = [
        "console",
        "dev",
        "builds",
        "request",
        ds,
        "--build-package",
        "nv-stx-plugin-hello",
        "--build-profile",
        "dev",
    ];
    let list = ["console", "dev", "builds", "list", ds];
    let show = ["console", "dev", "builds", "show", ds, "1"];
    let cancel = ["console", "dev", "builds", "cancel", ds, "1"];
    let post = |p: &str, body: &str| {
        format!(
            "POST {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            console.port,
            token.trim_end(),
            body.len()
        )
    };
    let get_req = |p: &str| {
        format!(
            "GET {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
            console.port,
            token.trim_end()
        )
    };
    for (verb, oracle_req) in [
        (
            &request[..],
            post(&format!("/dev/v1/sessions/{ds}/builds"), &build_body),
        ),
        (&list[..], get_req(&format!("/dev/v1/sessions/{ds}/builds"))),
        (
            &show[..],
            get_req(&format!("/dev/v1/sessions/{ds}/builds/1")),
        ),
        (
            &cancel[..],
            post(&format!("/dev/v1/sessions/{ds}/builds/1/cancel"), "{}"),
        ),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        assert!(!stderr.contains("may have"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        let (st, oracle) = console.ask(&oracle_req);
        assert_eq!(st, 404, "{oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"])
        );
    }
    assert_eq!(get("/dev/v1/sessions"), sessions_before, "nothing created");

    // WP-D1-04 `console dev runs`, DENY: submit (every option given, a card included), list, show and cancel on a
    // session the console does not hold (another administrator's is answered alike) are its concealed 404, exit 5,
    // and nothing is submitted or cancelled. The router's owner rule answers before the handler reads the body, so this
    // proves the refusal, not the body's shape (the double tests pin that byte for byte). Each verb's answer equals the
    // console's own answer to the same request over this test's client. No ALLOW, and no real `CON_TARGET_MISMATCH`
    // for an unpinned card: both need a live session, so a registered card whose binding delegates `dev`, which this
    // test cannot enroll without a card (the double tests pin the 403's exit, 4)
    let ds = "ds_00000000000000000000000006";
    let nd = "nd_00000000000000000000000001";
    let run_body = format!(
        r#"{{"scenario":"mgt/login","seed":7,"cards":["{nd}"],"heartbeat":{{"source":"session","timeout_s":15}},"run_cap_s":600}}"#
    );
    let runs_submit = [
        "console",
        "dev",
        "runs",
        "submit",
        ds,
        "--scenario",
        "mgt/login",
        "--seed",
        "7",
        "--run-card",
        nd,
        "--heartbeat",
        "session",
        "--heartbeat-timeout",
        "15",
        "--run-cap",
        "600",
    ];
    let runs_list = ["console", "dev", "runs", "list", ds];
    let runs_show = ["console", "dev", "runs", "show", ds, "1"];
    let runs_cancel = ["console", "dev", "runs", "cancel", ds, "1"];
    for (verb, oracle_req) in [
        (
            &runs_submit[..],
            post(&format!("/dev/v1/sessions/{ds}/runs"), &run_body),
        ),
        (
            &runs_list[..],
            get_req(&format!("/dev/v1/sessions/{ds}/runs")),
        ),
        (
            &runs_show[..],
            get_req(&format!("/dev/v1/sessions/{ds}/runs/1")),
        ),
        (
            &runs_cancel[..],
            post(&format!("/dev/v1/sessions/{ds}/runs/1/cancel"), "{}"),
        ),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        assert!(!stderr.contains("may have"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        let (st, oracle) = console.ask(&oracle_req);
        assert_eq!(st, 404, "{oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"])
        );
    }
    assert_eq!(get("/dev/v1/sessions"), sessions_before, "nothing created");

    // S2.13 `console dev faults`, DENY: create (every option given), list, show and remove on a session the console
    // does not hold (another administrator's is answered alike) are its concealed 404, exit 5, and nothing is armed
    // or removed. The body is the shape the console parses (`p` and `seed` strings), so a 404 here is the session
    // refusal, never ERR_MALFORMED_MESSAGE (the double tests pin the body byte for byte). Each verb's answer equals the console's own answer to
    // the same request over this test's client, remove's oracle a DELETE with no body as the CLI sends it. No ALLOW, and
    // no real `CON_TARGET_MISMATCH` for an unpinned card: both need a live session, so a registered card whose binding
    // delegates `dev`, which this test cannot enroll without a card (the double tests pin the 403's exit, 4)
    let ds = "ds_00000000000000000000000007";
    let fault_body = format!(
        r#"{{"failpoint":"io.put.before_publish","target":{{"node_id":"{nd}","service":"nv-stx-storage","instance":"w1"}},"action":{{"error":{{"code":"ERR_INJECTED"}}}},"trigger":{{"probability":{{"p":"0.5","seed":"7"}}}},"lifetime":{{"max_hits":3,"expires_ms":60000}},"cleanup":"on_session_stop","selector":{{"namespace_id":"ns_00000000000000000000000001","bucket_id":"bk_00000000000000000000000001","key_prefix":"fp-"}}}}"#
    );
    let faults_create = [
        "console",
        "dev",
        "faults",
        "create",
        ds,
        "--failpoint",
        "io.put.before_publish",
        "--fault-card",
        nd,
        "--fault-service",
        "nv-stx-storage",
        "--fault-instance",
        "w1",
        "--fault-action",
        "error:ERR_INJECTED",
        "--fault-trigger",
        "probability:0.5:7",
        "--fault-max-hits",
        "3",
        "--fault-expires",
        "60000",
        "--fault-cleanup",
        "on_session_stop",
        "--fault-selector-namespace",
        "ns_00000000000000000000000001",
        "--fault-selector-bucket",
        "bk_00000000000000000000000001",
        "--fault-selector-key-prefix",
        "fp-",
    ];
    let faults_list = ["console", "dev", "faults", "list", ds];
    let faults_show = ["console", "dev", "faults", "show", ds, "1"];
    let faults_remove = ["console", "dev", "faults", "remove", ds, "1"];
    let delete_req = |p: &str| {
        format!(
            "DELETE {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
            console.port,
            token.trim_end()
        )
    };
    let faults_before = get_req(&format!("/dev/v1/sessions/{ds}/faults"));
    for (verb, oracle_req) in [
        (
            &faults_create[..],
            post(&format!("/dev/v1/sessions/{ds}/faults"), &fault_body),
        ),
        (
            &faults_list[..],
            get_req(&format!("/dev/v1/sessions/{ds}/faults")),
        ),
        (
            &faults_show[..],
            get_req(&format!("/dev/v1/sessions/{ds}/faults/1")),
        ),
        (
            &faults_remove[..],
            delete_req(&format!("/dev/v1/sessions/{ds}/faults/1")),
        ),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        assert!(!stderr.contains("may have"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        let (st, oracle) = console.ask(&oracle_req);
        assert_eq!(st, 404, "{oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"])
        );
    }
    let (st, _) = console.ask(&faults_before);
    assert_eq!(st, 404, "still no such session's faults");
    assert_eq!(get("/dev/v1/sessions"), sessions_before, "nothing created");

    // S2.6 `console dev deployments`, DENY: create (with its Idempotency-Key), list and show on a session the console
    // does not hold (another administrator's is answered alike) are its concealed 404, exit 5, and nothing is
    // deployed. Each verb's answer equals the console's own answer to the same request over this test's client, the
    // create's oracle carrying the same three members and a key. No ALLOW, and no real `CON_TARGET_MISMATCH`: both
    // need a live session, so a registered card whose binding delegates `dev`, which this test cannot enroll without a
    // card (the double tests pin the 403's exit, 4)
    let ds = "ds_00000000000000000000000008";
    let dj = "dj_00000000000000000000000001";
    let key = "e2e-dev-deployment-key-0001";
    let deployment_body =
        serde_json::json!({"artifact_digest": digest, "artifact_kind": "core", "target": nd})
            .to_string();
    let deployments_create = [
        "console",
        "dev",
        "deployments",
        "create",
        ds,
        &digest,
        "--target",
        nd,
        "--idempotency-key",
        key,
    ];
    let deployments_list = ["console", "dev", "deployments", "list", ds];
    let deployments_show = ["console", "dev", "deployments", "show", ds, dj];
    let keyed_post = |p: &str, body: &str| {
        format!(
            "POST {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nidempotency-key: {key}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            console.port,
            token.trim_end(),
            body.len()
        )
    };
    for (verb, oracle_req) in [
        (
            &deployments_create[..],
            keyed_post(
                &format!("/dev/v1/sessions/{ds}/deployments"),
                &deployment_body,
            ),
        ),
        (
            &deployments_list[..],
            get_req(&format!("/dev/v1/sessions/{ds}/deployments")),
        ),
        (
            &deployments_show[..],
            get_req(&format!("/dev/v1/sessions/{ds}/deployments/{dj}")),
        ),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        assert!(!stderr.contains("may have"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        let (st, oracle) = console.ask(&oracle_req);
        assert_eq!(st, 404, "{oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"])
        );
    }
    assert_eq!(get("/dev/v1/sessions"), sessions_before, "nothing created");

    // S2.19 plan slice 6 `console dev sessions start|capabilities|state`, DENY: start (its `{}` body), and the card
    // reads capabilities and state, on a session the console does not hold (another administrator's is answered
    // alike) are its concealed 404, exit 5, and nothing is started or relayed. Each verb's answer equals the console's
    // own answer to the same request over this test's client. No real ALLOW, for the same reason: a started session
    // pins each card's epoch from its live channel, so it needs an enrolled card that delegates `dev`
    // (`dev_sessions_start_and_card_reads_on_an_unstarted_session_on_the_real_console` takes the session as far as
    // this harness can: created, its start refused)
    let ds = "ds_00000000000000000000000009";
    let sessions_start = ["console", "dev", "sessions", "start", ds];
    let sessions_capabilities = ["console", "dev", "sessions", "capabilities", ds, nd];
    let sessions_state = ["console", "dev", "sessions", "state", ds, nd];
    for (verb, oracle_req) in [
        (
            &sessions_start[..],
            post(&format!("/dev/v1/sessions/{ds}/start"), "{}"),
        ),
        (
            &sessions_capabilities[..],
            get_req(&format!("/dev/v1/sessions/{ds}/cards/{nd}/capabilities")),
        ),
        (
            &sessions_state[..],
            get_req(&format!("/dev/v1/sessions/{ds}/cards/{nd}/state")),
        ),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        assert!(!stderr.contains("may have"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        let (st, oracle) = console.ask(&oracle_req);
        assert_eq!(st, 404, "{oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"])
        );
    }
    assert_eq!(get("/dev/v1/sessions"), sessions_before, "nothing created");
}

/// Standard base64 with padding (the console's `b64(_, false)`), for the card's create and redeem bodies.
fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(char::from(A[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The console's device-authorization collection.
const AUTHS: &str = "/v1/system/device-authorizations";

/// A card that has sent its create (SEAM-23 §3.4.2) to the real console: its `MK` (a key store of its own), its node,
/// request nonce and fingerprint, and the console's 201 (dz, user code, `device_code`).
struct CreatedCard {
    keys: nv_stx_identity::keystore::FileKeyStore,
    node: nv_stx_types::id::NodeId,
    nonce: [u8; 32],
    fingerprint: String,
    dz: String,
    user_code: String,
    device_code: String,
}

/// An anonymous `POST` of `body` to `console`: status and body.
fn post_anon(console: &RealConsole, path: &str, body: &str) -> (u16, String) {
    console.ask(&format!(
        "POST {path} HTTP/1.1\r\nhost: {NAME}:{}\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        console.port,
        body.len()
    ))
}

impl CreatedCard {
    /// Card `b` (node 16 bytes of `b`, nonce 32 bytes of `b`, keys under `card-keys-<b>`) sends its create,
    /// requesting `observe` only.
    fn create(console: &RealConsole, b: u8) -> Self {
        Self::create_requesting(console, b, &["observe"])
    }

    /// [`CreatedCard::create`] requesting the action groups `requested`.
    fn create_requesting(console: &RealConsole, b: u8, requested: &[&str]) -> Self {
        use nv_stx_identity::cert::{enroll_request_digest, enrollment_csr};
        use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
        use nv_stx_identity::node::{MK_KEY_NAME, NodeFingerprint};
        use nv_stx_types::id::NodeId;

        let keys = FileKeyStore::create(console.dir.join(format!("card-keys-{b:02x}"))).unwrap();
        let spki = keys.generate(MK_KEY_NAME).unwrap();
        let node = NodeId::from_bytes([b; 16]).unwrap();
        let nonce = [b; 32];
        let fingerprint = NodeFingerprint::compute(node.as_bytes(), &spki)
            .unwrap()
            .display();
        let csr = enrollment_csr(&keys, &node, &enroll_request_digest(&nonce, 0)).unwrap();
        let create = serde_json::json!({
            "schema": "nv-stx.device-authorization-request.v1",
            "request_id": "rq-card-1",
            "node_id": node.to_text(),
            "key_epoch": 1,
            "csr_der_b64": b64(&csr),
            "request_nonce_b64": b64(&nonce),
            "binding_floor": 0,
            "fingerprint": fingerprint,
            "expected_console_identity": NAME,
            "requested_actions": requested,
        })
        .to_string();
        let (st, body) = post_anon(console, AUTHS, &create);
        assert_eq!(st, 201, "the card's create: {body}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        let field = |k: &str| created[k].as_str().unwrap().to_owned();
        Self {
            keys,
            node,
            nonce,
            fingerprint,
            dz: field("device_authorization_id"),
            user_code: field("user_code"),
            device_code: field("device_code"),
        }
    }

    /// The SHA-256 of the card's request nonce, lowercase hex: what the card's register answer shows the operator.
    fn nonce_sha256(&self) -> String {
        to_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.nonce).as_ref())
    }

    /// The card's MK-signed redeem at `poll_seq`: status and body.
    fn redeem(&self, console: &RealConsole, poll_seq: u64) -> (u16, String) {
        use nv_stx_identity::cert::redeem_digest;
        use nv_stx_identity::keystore::ServiceKeyStore;
        use nv_stx_identity::node::MK_KEY_NAME;
        use nv_stx_types::id::DeviceAuthorizationId;

        let dz_id = DeviceAuthorizationId::parse_text(&self.dz).unwrap();
        let sig = self
            .keys
            .sign(
                MK_KEY_NAME,
                &redeem_digest(dz_id.as_bytes(), &self.nonce, poll_seq),
            )
            .unwrap();
        let redeem = serde_json::json!({
            "device_code": self.device_code,
            "poll_seq": poll_seq,
            "pop": {"alg": "ecdsa-p256-sha256", "sig_b64": b64(&sig)},
        })
        .to_string();
        post_anon(console, &format!("{AUTHS}/{}/redeem", self.dz), &redeem)
    }
}

/// Registers a card with `console` through its real ceremony (SEAM-23 §3.4): the card's create (its `MK` in a key
/// store of its own, a CSR over the request digest), `nv-stxctl console authorizations approve` by the administrator,
/// and the card's MK-signed redeem. Returns the card's node ID.
fn register_card(console: &RealConsole, auth: &dyn Fn(&[&str]) -> Output) -> String {
    register_card_delegating(console, auth, 0x31, None)
}

/// [`register_card`] for card `b`; with `actions`, the card requests exactly those action groups and the
/// administrator's approve delegates them (`--actions`), else it requests `observe` and the approve sends the CLI's
/// default set.
fn register_card_delegating(
    console: &RealConsole,
    auth: &dyn Fn(&[&str]) -> Output,
    b: u8,
    actions: Option<&[&str]>,
) -> String {
    let card = actions.map_or_else(
        || CreatedCard::create(console, b),
        |a| CreatedCard::create_requesting(console, b, a),
    );
    // the administrator approves it with the CLI, by the user code, the fingerprint and the request nonce digest the
    // card shows
    let nonce_sha256 = card.nonce_sha256();
    let joined = actions.map(|a| a.join(","));
    let mut approve = vec![
        "console",
        "authorizations",
        "approve",
        &card.user_code,
        "--fingerprint",
        &card.fingerprint,
        "--request-nonce-sha256",
        &nonce_sha256,
    ];
    if let Some(j) = &joined {
        approve.extend(["--actions", j]);
    }
    let o = auth(&approve);
    assert_eq!(
        o.status.code(),
        Some(0),
        "approve: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let (st, body) = card.redeem(console, 1);
    assert_eq!(st, 200, "the card's redeem: {body}");
    card.node.to_text()
}

/// SEAM-23 §3.4.3, EX-D0-05 (nv-stx3's ruling, 21 November 2026): `nv-stxctl console authorizations approve` against
/// the REAL console checks the card's request nonce digest as well as its fingerprint.
///
/// - DENY (CLI): without `--request-nonce-sha256` the CLI exits 2 and sends nothing: the console still lists the
///   authorization pending.
/// - DENY (wrong digest): the right fingerprint with another nonce's digest is the console's `CON_FINGERPRINT_MISMATCH`
///   (exit 4, the same answer a wrong fingerprint gets), nothing approved, and the card's redeem stays
///   `CON_AUTHORIZATION_PENDING`.
/// - DENY (malformed, on the wire): an approve without the member, or with an uppercase digest, is the console's 400
///   `ERR_MALFORMED_MESSAGE` and is not counted: after two counted mismatches and three malformed bodies the right
///   approval still succeeds (a third counted mismatch would have expired it).
/// - ALLOW: the right digest approves (exit 0) and the card's redeem succeeds end to end.
/// - DENY (expiry): on a second card, the third wrong digest expires the authorization: the CLI then finds no pending
///   authorization (5) and the card's redeem is 410 `CON_AUTHORIZATION_EXPIRED`.
#[test]
fn apn_approve_needs_the_cards_request_nonce_digest_on_the_real_console() {
    let console = RealConsole::start_in("apn");
    let url = console.url();
    let pin = format!("sha256:{}", console.pin_hex());
    let token_file = console.dir.join("token");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap()
        .write_all(format!("{}\n", console.admin_token()).as_bytes())
        .unwrap();
    let tf = token_file.to_str().unwrap();
    let token = std::fs::read_to_string(&token_file).unwrap();
    let token = token.trim_end().to_owned();
    let auth = |verb: &[&str]| {
        let mut a = vec!["--authority", "console", "--endpoint", &url, "--pin", &pin];
        a.extend(["--token-file", tf, "--output", "json"]);
        a.extend(verb);
        ctl(&console.dir, &a)
    };
    // the oracle: the console's own view of the card's authorization, over this test's client
    let state_of = |dz: &str| {
        let (st, body) = console.ask(&format!(
            "GET {AUTHS}/{dz} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\n\
             connection: close\r\n\r\n",
            console.port
        ));
        assert_eq!(st, 200, "{body}");
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let approve = |card: &CreatedCard, digest: Option<&str>| {
        let mut v = vec![
            "console",
            "authorizations",
            "approve",
            card.user_code.as_str(),
            "--fingerprint",
            card.fingerprint.as_str(),
            "--actions",
            "observe",
        ];
        if let Some(d) = digest {
            v.extend(["--request-nonce-sha256", d]);
        }
        auth(&v)
    };
    let other_digest =
        to_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &[0u8; 32]).as_ref());

    let card = CreatedCard::create(&console, 0x41);
    // DENY (CLI): no digest, nothing sent
    let o = approve(&card, None);
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--request-nonce-sha256"), "{stderr}");
    assert!(o.stdout.is_empty());
    assert_eq!(state_of(&card.dz), "pending");
    // DENY (wrong digest): counted, nothing approved, the redeem stays pending
    for _ in 0..2 {
        let o = approve(&card, Some(&other_digest));
        let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
        assert_eq!(
            o.status.code(),
            Some(4),
            "{stdout}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(stdout.contains("CON_FINGERPRINT_MISMATCH"), "{stdout}");
        assert_eq!(state_of(&card.dz), "pending");
    }
    let (st, body) = card.redeem(&console, 1);
    assert_eq!(st, 400, "{body}");
    assert!(body.contains("CON_AUTHORIZATION_PENDING"), "{body}");
    // DENY (malformed on the wire): 400, not counted
    let approve_path = format!("{AUTHS}/{}/approve", card.dz);
    let right = card.nonce_sha256();
    for member in [
        None,
        Some(right.to_ascii_uppercase()),
        Some(right[..63].to_owned()),
    ] {
        let mut body = serde_json::json!({
            "expected_fingerprint": card.fingerprint,
            "delegated_actions": ["observe"],
            "reason": "e2e",
        });
        if let Some(m) = &member {
            body["expected_request_nonce_sha256"] = serde_json::json!(m);
        }
        let body = body.to_string();
        let (st, answer) = console.ask(&format!(
            "POST {approve_path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            console.port,
            body.len()
        ));
        assert_eq!(st, 400, "{member:?}: {answer}");
        assert!(answer.contains("ERR_MALFORMED_MESSAGE"), "{answer}");
        assert_eq!(state_of(&card.dz), "pending");
    }
    // ALLOW: the right digest approves, and the redeem succeeds end to end
    let o = approve(&card, Some(&right));
    assert_eq!(
        o.status.code(),
        Some(0),
        "approve: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(state_of(&card.dz), "approved");
    let (st, body) = card.redeem(&console, 2);
    assert_eq!(st, 200, "the card's redeem: {body}");

    // DENY (expiry): the third wrong digest expires a second card's authorization
    let second = CreatedCard::create(&console, 0x42);
    for _ in 0..3 {
        let o = approve(&second, Some(&other_digest));
        assert_eq!(o.status.code(), Some(4));
    }
    assert_eq!(state_of(&second.dz), "expired");
    let o = approve(&second, Some(&second.nonce_sha256()));
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(5), "{stderr}");
    assert!(stderr.contains("nothing approved"), "{stderr}");
    let (st, body) = second.redeem(&console, 1);
    assert_eq!(st, 410, "{body}");
    assert!(body.contains("CON_AUTHORIZATION_EXPIRED"), "{body}");
}

/// S2.1 task 5, end to end: `console devices desired-state get|put` against the REAL console's §3.15.2 routes, for a
/// card registered through the real ceremony.
///
/// - ALLOW: `get` prints the console's own view (byte for byte the oracle's answer to the same GET over this test's
///   client) at revision 0 and names its ETag `"r0"`; `put --if-match r0 --file …` exits 0 with revision 1 and ETag
///   `"r1"`; a second `get` shows the new document and the new ETag.
/// - DENY: a `put` at the now-stale `"r0"` is the console's 412 `ERR_REVISION_CONFLICT`, exit 6, and a later `get` (and
///   the oracle) still shows revision 1 with the first document, unchanged.
#[test]
fn console_devices_desired_state_get_and_put_with_if_match_on_the_real_console() {
    const A1: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B2: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let console = RealConsole::start_in("desired");
    let url = console.url();
    let pin = format!("sha256:{}", console.pin_hex());
    let token_file = console.dir.join("token");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap()
        .write_all(format!("{}\n", console.admin_token()).as_bytes())
        .unwrap();
    let tf = token_file.to_str().unwrap();
    let token = std::fs::read_to_string(&token_file).unwrap();
    let auth = |verb: &[&str]| {
        let mut a = vec!["--authority", "console", "--endpoint", &url, "--pin", &pin];
        a.extend(["--token-file", tf, "--output", "json"]);
        a.extend(verb);
        ctl(&console.dir, &a)
    };
    let nd = register_card(&console, &auth);
    let item = format!("/v1/system/registered-devices/{nd}/desired-state");
    // the oracle: the same GET over this test's own pinned client
    let oracle = || {
        let (st, body) = console.ask(&format!(
            "GET {item} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
            console.port,
            token.trim_end()
        ));
        assert_eq!(st, 200, "{body}");
        body
    };
    let get = || {
        let o = auth(&["console", "devices", "desired-state", "get", &nd]);
        let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(o.status.code(), Some(0), "get: {stderr}");
        let stdout = String::from_utf8(o.stdout).unwrap();
        assert_eq!(stdout, oracle(), "get prints the console's own view");
        (
            serde_json::from_str::<serde_json::Value>(&stdout).unwrap(),
            stderr,
        )
    };
    let put = |if_match: &str, doc: &serde_json::Value, name: &str| {
        let f = console.dir.join(name);
        std::fs::write(&f, doc.to_string()).unwrap();
        auth(&[
            "console",
            "devices",
            "desired-state",
            "put",
            &nd,
            "--if-match",
            if_match,
            "--file",
            f.to_str().unwrap(),
        ])
    };

    // ALLOW: a card no PUT has written is at revision 0, ETag "r0"
    let (v, stderr) = get();
    assert_eq!(v["node_id"], nd.as_str());
    assert_eq!(v["revision"], 0, "{v}");
    assert_eq!(v["staged"], serde_json::json!([]), "{v}");
    assert!(stderr.contains("etag \"r0\""), "{stderr}");

    // ALLOW: the PUT at that ETag replaces the document; the answer is revision 1, ETag "r1"
    let o = put("r0", &serde_json::json!({ "staged": [A1] }), "first.json");
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "put: {stderr}");
    assert!(stderr.contains("etag \"r1\""), "{stderr}");
    let answered: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(answered["revision"], 1, "{answered}");
    assert_eq!(answered["staged"], serde_json::json!([A1]), "{answered}");

    // ALLOW: a second get shows the new document and the new ETag
    let (v, stderr) = get();
    assert_eq!(v["revision"], 1, "{v}");
    assert_eq!(v["staged"], serde_json::json!([A1]), "{v}");
    assert!(stderr.contains("etag \"r1\""), "{stderr}");
    let after_first = oracle();

    // DENY: the stale ETag "r0" is the console's 412, exit 6 by its problem, no ETag named
    let o = put("r0", &serde_json::json!({ "staged": [B2] }), "stale.json");
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(6), "stale put: {stderr}");
    assert!(stderr.contains("HTTP 412"), "{stderr}");
    assert!(!stderr.contains("etag"), "{stderr}");
    let problem = String::from_utf8(o.stdout).unwrap();
    assert!(problem.contains("ERR_REVISION_CONFLICT"), "{problem}");

    // DENY: the state is unchanged: still revision 1 with the first document, byte for byte
    let (v, stderr) = get();
    assert_eq!(v["revision"], 1, "{v}");
    assert_eq!(v["staged"], serde_json::json!([A1]), "{v}");
    assert!(stderr.contains("etag \"r1\""), "{stderr}");
    assert_eq!(oracle(), after_first, "the refused PUT changed nothing");
}

/// S2.19 plan slice 6, `console dev sessions start|capabilities|state` on the REAL console, as far as it goes with no
/// card on a live `nvcc/1` channel:
///
/// - ALLOW (setup): a card registered through the real ceremony, `dev` requested and delegated; `console dev sessions
///   create` on it is the console's 201, a `created` session pinning no epoch, and `show` prints the console's own
///   view, byte for byte.
/// - DENY (start): the session's card has no live channel, so start is the console's 504 `CON_CHANNEL_DISCONNECTED`,
///   exit 13 (`transport_failure` with effect `none`, SEAM-20 §3.26), equal to the console's own answer to the same
///   request; the session is unchanged, byte for byte (still `created`, no epoch pinned).
/// - DENY (card reads): capabilities and state of the session's own card on the unstarted session are the concealed
///   404, exit 5, equal to the console's own answer.
///
/// No real ALLOW of start or the reads: both need the card's live channel in development mode.
#[test]
fn dev_sessions_start_and_card_reads_on_an_unstarted_session_on_the_real_console() {
    let console = RealConsole::start_in("devstart");
    let url = console.url();
    let pin = format!("sha256:{}", console.pin_hex());
    let token_file = console.dir.join("token");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap()
        .write_all(format!("{}\n", console.admin_token()).as_bytes())
        .unwrap();
    let tf = token_file.to_str().unwrap();
    let token = std::fs::read_to_string(&token_file).unwrap();
    let auth = |verb: &[&str]| {
        let mut a = vec!["--authority", "console", "--endpoint", &url, "--pin", &pin];
        a.extend(["--token-file", tf, "--output", "json"]);
        a.extend(verb);
        ctl(&console.dir, &a)
    };
    let nd = register_card_delegating(&console, &auth, 0x33, Some(&["observe", "dev"]));

    // ALLOW (setup): the session admission passes (registered here, `dev` delegated); the session is `created`
    let o = auth(&[
        "console",
        "dev",
        "sessions",
        "create",
        "--card",
        &nd,
        "--workspace",
        "ws-e2e",
        "--operations",
        "builds",
    ]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "create: {stderr}");
    let created: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(created["state"], "created", "{created}");
    assert_eq!(created["cards"], serde_json::json!([nd]), "{created}");
    assert_eq!(
        created["development_epochs"],
        serde_json::json!([]),
        "{created}"
    );
    let ds = created["session_id"].as_str().unwrap().to_owned();
    let get_req = |p: &str| {
        format!(
            "GET {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
            console.port,
            token.trim_end()
        )
    };
    let item = format!("/dev/v1/sessions/{ds}");
    let (st, before) = console.ask(&get_req(&item));
    assert_eq!(st, 200, "{before}");
    let o = auth(&["console", "dev", "sessions", "show", &ds]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "show: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(String::from_utf8(o.stdout).unwrap(), before);

    // DENY (start): no live channel for the session's card refuses the whole start, nothing written
    let o = auth(&["console", "dev", "sessions", "start", &ds]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(13), "start: {stderr}");
    assert!(stderr.contains("HTTP 504"), "start: {stderr}");
    assert!(!stderr.contains("may have"), "start: {stderr}");
    let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(ours["detail_code"], "CON_CHANNEL_DISCONNECTED", "{ours}");
    let body = "{}";
    let (st, oracle) = console.ask(&format!(
        "POST {item}/start HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        console.port,
        token.trim_end(),
        body.len()
    ));
    assert_eq!(st, 504, "{oracle}");
    let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
    assert_eq!(
        (
            &ours["code"],
            &ours["status"],
            &ours["detail"],
            &ours["detail_code"],
            &ours["effect"]
        ),
        (
            &theirs["code"],
            &theirs["status"],
            &theirs["detail"],
            &theirs["detail_code"],
            &theirs["effect"]
        )
    );
    assert_eq!(
        console.ask(&get_req(&item)),
        (200, before.clone()),
        "start wrote nothing"
    );

    // DENY (card reads): the session pins no epoch until it starts, so its own card's reads are the concealed 404
    let capabilities = ["console", "dev", "sessions", "capabilities", &ds, &nd];
    let state = ["console", "dev", "sessions", "state", &ds, &nd];
    for (verb, path) in [
        (&capabilities[..], format!("{item}/cards/{nd}/capabilities")),
        (&state[..], format!("{item}/cards/{nd}/state")),
    ] {
        let o = auth(verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(5), "{verb:?}: {stderr}");
        assert!(stderr.contains("HTTP 404"), "{verb:?}: {stderr}");
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(ours["code"], "not_found", "{ours}");
        assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
        let (st, oracle) = console.ask(&get_req(&path));
        assert_eq!(st, 404, "{oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"])
        );
    }
    assert_eq!(
        console.ask(&get_req(&item)),
        (200, before),
        "the reads changed nothing"
    );
}

/// S2.19's `/dev/v1` test-clock row (SEAM-06 test-clock slice (c)): `console dev sessions test-clock get|set` on the
/// REAL console, as far as it goes with no card on a live `nvcc/1` channel, each CLI answer equal to the console's own
/// answer to the same request over this test's pinned client:
///
/// - ALLOW (setup): a card registered through the real ceremony, `dev` requested and delegated; a session created on
///   it (201, `created`) and `show` byte for byte the console's view.
/// - DENY (no development authority): get and set with no session token are the console's 401, exit 3, before any
///   session or card is looked at.
/// - DENY (unstarted session, its own card): get and set are the concealed 404, exit 5 (the session pins no epoch until
///   it starts, so it holds no card for `dev.test_clock.*`); set gets an answer, so stderr never says "may have".
/// - DENY (wrong card): a card the session does not pin is the same concealed 404, exit 5.
/// - DENY (wrong session): a session the console does not hold is the same concealed 404, exit 5.
/// - Nothing changed: the session is byte for byte what it was.
///
/// No real ALLOW of the relay itself: it needs the card's live channel in development mode. The console's own test
/// (`services/nv-stx-console` `dev_test_clock_relays_to_the_pinned_card_and_renders_its_answer`) covers that half,
/// and the CLI's ALLOW against a scripted console is `dev_sessions_test_clock_{get_reads_the_cards_script,
/// set_sends_the_files_script}`.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_sessions_test_clock_on_an_unstarted_session_on_the_real_console() {
    let console = RealConsole::start_in("devclock");
    let url = console.url();
    let pin = format!("sha256:{}", console.pin_hex());
    let token_file = console.dir.join("token");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap()
        .write_all(format!("{}\n", console.admin_token()).as_bytes())
        .unwrap();
    let tf = token_file.to_str().unwrap();
    let token = std::fs::read_to_string(&token_file).unwrap();
    let run = |with_token: bool, verb: &[&str]| {
        let mut a = vec!["--authority", "console", "--endpoint", &url, "--pin", &pin];
        if with_token {
            a.extend(["--token-file", tf]);
        }
        a.extend(["--output", "json"]);
        a.extend(verb);
        ctl(&console.dir, &a)
    };
    let auth = |verb: &[&str]| run(true, verb);
    let nd = register_card_delegating(&console, &auth, 0x35, Some(&["observe", "dev"]));

    // ALLOW (setup): the session admission passes (registered here, `dev` delegated); the session is `created`
    let o = auth(&[
        "console",
        "dev",
        "sessions",
        "create",
        "--card",
        &nd,
        "--workspace",
        "ws-clock",
        "--operations",
        "builds",
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "create: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let created: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(created["state"], "created", "{created}");
    assert_eq!(created["cards"], serde_json::json!([nd]), "{created}");
    let ds = created["session_id"].as_str().unwrap().to_owned();
    let get_req = |p: &str| {
        format!(
            "GET {p} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\r\n",
            console.port,
            token.trim_end()
        )
    };
    let item = format!("/dev/v1/sessions/{ds}");
    let (st, before) = console.ask(&get_req(&item));
    assert_eq!(st, 200, "{before}");
    let o = auth(&["console", "dev", "sessions", "show", &ds]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(String::from_utf8(o.stdout).unwrap(), before);

    // the script `set` sends, in the console's form, and the compact body the CLI sends for it
    let script = r#"{"offset_ms":"-1500","uncertainty_ms":250,"steps":[{"at_ms":"1000","jump_ms":"60000"}]}"#;
    let script_path = console.dir.join("script.json");
    std::fs::write(&script_path, script).unwrap();
    let sp = script_path.to_str().unwrap();
    let put_req = |p: &str, bearer: bool| {
        let bearer_line = if bearer {
            format!("authorization: Bearer {}\r\n", token.trim_end())
        } else {
            String::new()
        };
        format!(
            "PUT {p} HTTP/1.1\r\nhost: {NAME}:{}\r\n{bearer_line}content-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{script}",
            console.port,
            script.len()
        )
    };
    let other_card = if nd == "nd_00000000000000000000000001" {
        "nd_00000000000000000000000002"
    } else {
        "nd_00000000000000000000000001"
    };
    let other_session = "ds_00000000000000000000000001";
    assert_ne!(ds, other_session);

    // DENY: each case through the CLI (its exit and stderr) against the console's own answer to the same request
    let cases: Vec<(&str, bool, String, String, u16, i32)> = vec![
        // no development authority: no session token
        ("get, no token", false, ds.clone(), nd.clone(), 401, 3),
        ("set, no token", false, ds.clone(), nd.clone(), 401, 3),
        // the session's own card, on the unstarted session
        ("get, unstarted", true, ds.clone(), nd.clone(), 404, 5),
        ("set, unstarted", true, ds.clone(), nd.clone(), 404, 5),
        // a card the session does not pin
        (
            "get, wrong card",
            true,
            ds.clone(),
            other_card.to_owned(),
            404,
            5,
        ),
        (
            "set, wrong card",
            true,
            ds.clone(),
            other_card.to_owned(),
            404,
            5,
        ),
        // a session the console does not hold
        (
            "get, wrong session",
            true,
            other_session.to_owned(),
            nd.clone(),
            404,
            5,
        ),
        (
            "set, wrong session",
            true,
            other_session.to_owned(),
            nd.clone(),
            404,
            5,
        ),
    ];
    for (what, with_token, s, card, status, exit) in &cases {
        let is_set = what.starts_with("set");
        let mut verb = vec![
            "console",
            "dev",
            "sessions",
            "test-clock",
            if is_set { "set" } else { "get" },
            s.as_str(),
            card.as_str(),
        ];
        if is_set {
            verb.extend(["--file", sp]);
        }
        let o = run(*with_token, &verb);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(*exit), "{what}: {stderr}");
        assert!(
            stderr.contains(&format!("HTTP {status}")),
            "{what}: {stderr}"
        );
        assert!(
            !stderr.contains("may have"),
            "{what}: an answer came: {stderr}"
        );
        let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        let path = format!("/dev/v1/sessions/{s}/cards/{card}/test-clock");
        let req = match (is_set, *with_token) {
            (true, b) => put_req(&path, b),
            (false, true) => get_req(&path),
            (false, false) => format!(
                "GET {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nconnection: close\r\n\r\n",
                console.port
            ),
        };
        let (st, oracle) = console.ask(&req);
        assert_eq!(st, *status, "{what}: {oracle}");
        let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
        assert_eq!(
            (
                &ours["code"],
                &ours["status"],
                &ours["detail"],
                &ours["detail_code"],
                &ours["effect"]
            ),
            (
                &theirs["code"],
                &theirs["status"],
                &theirs["detail"],
                &theirs["detail_code"],
                &theirs["effect"]
            ),
            "{what}"
        );
        if *status == 404 {
            assert_eq!(ours["code"], "not_found", "{what}: {ours}");
            assert!(
                ours.get("detail_code").is_none(),
                "{what}: concealed: {ours}"
            );
        }
    }
    assert_eq!(
        console.ask(&get_req(&item)),
        (200, before),
        "the test-clock calls changed nothing"
    );
}

/// S2.19 plan slice 7 (`console dev checkpoints|explain|traces|logs|events …`, `console dev bundles restore`): the PDK
/// console's planned `/dev/v1` rows through the real console, each CLI answer equal to the console's own answer to
/// the same request.
///
/// - ALLOW (setup): a card registered through the real ceremony with `dev` delegated, and a session created on it.
/// - DENY (planned): each of the eleven verbs on the caller's own session is the console's 501 `unsupported_feature`
///   with `ERR_FEATURE_PLANNED`, exit 9 (SEAM-17 INV-MGT-34: a planned row is never a concealed 404 or a silent no-op
///   for a caller past the owner check); the session is unchanged, byte for byte.
/// - DENY (owner): the same verbs on a session the console does not hold are the concealed 404, exit 5, with no
///   `detail_code`, so a caller without the session never learns the planned surface exists.
///
/// No ALLOW of the rows themselves: the console serves none of them yet.
#[test]
fn dev_planned_rows_answer_unsupported_feature_to_the_owner_on_the_real_console() {
    let console = RealConsole::start_in("devplanned");
    let url = console.url();
    let pin = format!("sha256:{}", console.pin_hex());
    let token_file = console.dir.join("token");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap()
        .write_all(format!("{}\n", console.admin_token()).as_bytes())
        .unwrap();
    let tf = token_file.to_str().unwrap();
    let token = std::fs::read_to_string(&token_file).unwrap();
    let auth = |verb: &[&str]| {
        let mut a = vec!["--authority", "console", "--endpoint", &url, "--pin", &pin];
        a.extend(["--token-file", tf, "--output", "json"]);
        a.extend(verb);
        ctl(&console.dir, &a)
    };
    let nd = register_card_delegating(&console, &auth, 0x34, Some(&["observe", "dev"]));
    let o = auth(&[
        "console",
        "dev",
        "sessions",
        "create",
        "--card",
        &nd,
        "--workspace",
        "ws-e2e",
        "--operations",
        "builds",
    ]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "create: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let created: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let ds = created["session_id"].as_str().unwrap().to_owned();
    let ask = |method: &str, path: &str| {
        let body = if method == "POST" {
            "content-length: 0\r\n"
        } else {
            ""
        };
        console.ask(&format!(
            "{method} {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {}\r\n{body}connection: close\r\n\r\n",
            console.port,
            token.trim_end()
        ))
    };
    let item = format!("/dev/v1/sessions/{ds}");
    let (st, before) = ask("GET", &item);
    assert_eq!(st, 200, "{before}");

    let rq = "rq_0123456789abcdefghjkmnpqrs";
    // (verb words after `console dev`, method, path after the session)
    let rows: [(Vec<&str>, &str, String); 11] = [
        (
            vec!["bundles", "restore", "@", "1"],
            "POST",
            "/bundles/1/restore".to_owned(),
        ),
        (
            vec!["checkpoints", "create", "@"],
            "POST",
            "/checkpoints".to_owned(),
        ),
        (
            vec!["checkpoints", "list", "@"],
            "GET",
            "/checkpoints".to_owned(),
        ),
        (
            vec!["checkpoints", "show", "@", "dc_1"],
            "GET",
            "/checkpoints/dc_1".to_owned(),
        ),
        (
            vec!["checkpoints", "restore", "@", "dc_1"],
            "POST",
            "/checkpoints/dc_1/restore".to_owned(),
        ),
        (
            vec!["checkpoints", "export", "@", "dc_1"],
            "POST",
            "/checkpoints/dc_1/export".to_owned(),
        ),
        (
            vec!["explain", "request", "@", rq],
            "GET",
            format!("/requests/{rq}/explanation"),
        ),
        (
            vec!["explain", "job", "@", "dj_1"],
            "GET",
            "/jobs/dj_1/explanation".to_owned(),
        ),
        (vec!["traces", "query", "@"], "GET", "/traces".to_owned()),
        (vec!["logs", "query", "@"], "GET", "/logs".to_owned()),
        (vec!["events", "query", "@"], "GET", "/events".to_owned()),
    ];
    let foreign = "ds_0000000000000000000000000a";
    for (words, method, tail) in &rows {
        for (session, want_status, want_exit) in [(ds.as_str(), 501, 9), (foreign, 404, 5)] {
            let mut verb = vec!["console", "dev"];
            verb.extend(words.iter().map(|w| if *w == "@" { session } else { w }));
            let o = auth(&verb);
            let stderr = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(want_exit), "{verb:?}: {stderr}");
            assert!(
                stderr.contains(&format!("HTTP {want_status}")),
                "{verb:?}: {stderr}"
            );
            let ours: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
            let (st, oracle) = ask(method, &format!("/dev/v1/sessions/{session}{tail}"));
            assert_eq!(st, want_status, "{verb:?}: {oracle}");
            let theirs: serde_json::Value = serde_json::from_str(&oracle).unwrap();
            assert_eq!(
                (
                    &ours["code"],
                    &ours["status"],
                    &ours["detail"],
                    &ours["detail_code"],
                    &ours["effect"]
                ),
                (
                    &theirs["code"],
                    &theirs["status"],
                    &theirs["detail"],
                    &theirs["detail_code"],
                    &theirs["effect"]
                ),
                "{verb:?}"
            );
            if want_status == 501 {
                assert_eq!(ours["code"], "unsupported_feature", "{verb:?}: {ours}");
                assert_eq!(
                    ours["detail_code"], "ERR_FEATURE_PLANNED",
                    "{verb:?}: {ours}"
                );
            } else {
                assert_eq!(ours["code"], "not_found", "{verb:?}: {ours}");
                assert!(ours.get("detail_code").is_none(), "concealed: {ours}");
            }
        }
    }
    assert_eq!(
        ask("GET", &item),
        (200, before),
        "the planned rows changed nothing"
    );
}

/// The packed binary's tail, to find it in the `.nvx` (the writer stores files uncompressed).
const MARKER: &[u8] = b"console e2e entrypoint";

/// An unsigned `dev-local` core artifact as `nv-stx-plugin pack` makes one, and its digest.
fn artifact(marker: &[u8]) -> (Vec<u8>, nv_stx_package::ArtifactDigest) {
    use nv_stx_package::assemble::{DevPackOptions, DistInputs, dev_package_from_dist};
    use nv_stx_package::{ArtifactWriter, WriterFile, sha256};
    let mut bin = vec![0u8; 64];
    bin[..4].copy_from_slice(b"\x7fELF");
    bin[4] = 2;
    bin[5] = 1;
    bin[6] = 1;
    bin[16..18].copy_from_slice(&2u16.to_le_bytes());
    bin[18..20].copy_from_slice(&183u16.to_le_bytes());
    bin.extend_from_slice(marker);
    let rec = serde_json::json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "nv-stxctl", "package": "nv-stxctl",
        "version": "0.1.0", "artifact_class": "card", "profile": "release", "target": "aarch64-unknown-linux-gnu",
        "cpu_baseline": "neon", "features": [],
        "source": {"revision": "0123456789abcdef0123456789abcdef01234567", "dirty": false, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo": "cargo 1.98.1",
                      "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
        "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
        "binary": {"sha256": nv_stx_package::digest::hex(&sha256(&bin)), "size_bytes": bin.len(),
                   "build_id": "44".repeat(20), "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34",
                   "needed": ["libc.so.6", "libgcc_s.so.1"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)},
        "checks": {"elf": "pass"}
    });
    let rec = serde_json::to_vec(&rec).unwrap();
    let (sbom, inv) = (
        b"{\"bomFormat\":\"CycloneDX\"}".to_vec(),
        b"{\"blocks\":[]}".to_vec(),
    );
    let o = DevPackOptions {
        artifact_kind: "core".into(),
        execution_class: "core".into(),
        entry_kind: "tool".into(),
        kernel_min: "6.8".into(),
        memory_bytes: 64 << 20,
        cpu_milli: 100,
        security_version: 0,
        license_spdx: "LicenseRef-nv-stx-development".into(),
        force_development_only: false,
    };
    let d = DistInputs {
        artifact: "nv-stxctl",
        binary: &bin,
        build_record: &rec,
        sbom: &sbom,
        unsafe_inventory: &inv,
    };
    let p = dev_package_from_dist(&d, &o).unwrap();
    let files: Vec<WriterFile<'_>> = p
        .files
        .iter()
        .map(|(path, mode, b)| WriterFile {
            path: path.clone(),
            mode: *mode,
            source: b,
        })
        .collect();
    let w = ArtifactWriter::new(p.manifest, files).unwrap();
    let mut out = Vec::new();
    w.write_to(&mut out, &[]).unwrap();
    (out, w.artifact_digest())
}

/// One `nv-stx-pdk-mcp` session over real stdio: every request line is written, stdin closed, and the answers are
/// returned by id once the adapter exits (bounded). No `initialize` is needed for `tools/list` or `tools/call`.
fn mcp_session(
    mcp: &Path,
    env: &[(&str, &Path)],
    requests: &[serde_json::Value],
) -> serde_json::Value {
    let mut cmd = Command::new(mcp);
    cmd.args([
        "--nv-stxctl",
        env!("CARGO_BIN_EXE_nv-stxctl"),
        "--timeout",
        "60",
    ])
    .env_clear()
    .env("PATH", std::env::var_os("PATH").unwrap_or_default())
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let mut out = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let mut stdin = child.stdin.take().unwrap();
    for r in requests {
        stdin.write_all(format!("{r}\n").as_bytes()).unwrap();
    }
    drop(stdin);
    let started = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > Duration::from_secs(120) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("nv-stx-pdk-mcp did not exit within 120 s of EOF");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0), "nv-stx-pdk-mcp exit");
    let mut by_id = serde_json::Map::new();
    for l in reader.join().unwrap().lines() {
        // every stdout line is one JSON-RPC message
        let v: serde_json::Value =
            serde_json::from_str(l).unwrap_or_else(|_| panic!("not JSON: {l}"));
        by_id.insert(v["id"].to_string(), v);
    }
    serde_json::Value::Object(by_id)
}

/// S2.15 (WP-D1-15, EX-D1-04 "one API, three clients"; SEAM-20 CT-ERR-34): the same `console dev sessions`
/// operations run through `nv-stxctl` and through `nv-stx-pdk-mcp` (which runs that CLI under the same profile)
/// against the real PDK console give the same outcome and the same error kind, and the kind is the console's own.
///
/// - ALLOW: `list` is the console's own answer through both clients: CLI stdout byte for byte, MCP
///   `untrusted_stdout_json` as JSON, both exit 0 (`kind` `ok`).
/// - DENY: `show` and `stop` of a session the caller does not own, and `create` on a card the console never
///   registered: the console answers a problem document whose `code` and `effect` give, through nv-stx-errors'
///   SEAM-20 CLI table (an oracle neither client's code holds), the exit code both clients report, and the MCP `kind`
///   is that same `code`. Nothing was created.
/// - DENY: no MCP tool changes development mode (that stays a local root action, SEAM-17 INV-MGT).
#[test]
fn cli_and_mcp_give_the_same_outcome_and_kind_against_the_real_console() {
    use nv_stx_errors::map::cli::exit_code;
    use nv_stx_errors::{Effect, ErrorKind};
    use serde_json::{Value, json};

    let console = RealConsole::start_in("parity");
    let mcp = build_bin("nv-stx-pdk-mcp", "nv-stx-pdk-mcp");
    let token = console.admin_token();
    let (config, state, home) = (
        console.dir.join("xdg-config"),
        console.dir.join("xdg-state"),
        console.dir.join("home"),
    );
    for d in [&config.join("nv-stxctl"), &state.join("nv-stxctl"), &home] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(
        config.join("nv-stxctl/config.toml"),
        format!(
            "version = 1\n\n[profiles.c]\nauthority = \"console\"\nendpoint = \"{}\"\npin = \"sha256:{}\"\n",
            console.url(),
            console.pin_hex()
        ),
    )
    .unwrap();
    // the profile's token, created 0600
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(state.join("nv-stxctl/c.token"))
        .unwrap()
        .write_all(format!("{token}\n").as_bytes())
        .unwrap();
    let env: [(&str, &Path); 3] = [
        ("HOME", home.as_path()),
        ("XDG_CONFIG_HOME", config.as_path()),
        ("XDG_STATE_HOME", state.as_path()),
    ];
    let cli = |words: &[&str]| {
        let mut a = vec!["--output", "json", "--profile", "c"];
        a.extend(words);
        ctl(&console.dir, &a)
    };
    let ask = |method: &str, path: &str, body: Option<&str>| {
        let body_head = body.map_or(String::new(), |b| {
            format!(
                "content-type: application/json\r\ncontent-length: {}\r\n",
                b.len()
            )
        });
        console.ask(&format!(
            "{method} {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\n{body_head}\
             connection: close\r\n\r\n{}",
            console.port,
            body.unwrap_or("")
        ))
    };

    let ds = "ds_00000000000000000000000001";
    let nd = "nd_00000000000000000000000001";
    let create_body = json!({
        "cards": [nd],
        "workspace": "ws-e2e",
        "permitted_operations": ["builds"],
        "external_test_endpoints": [],
    })
    .to_string();
    let call = |id: u64, name: &str, args: Value| {
        let params = json!({"name": name, "arguments": args});
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
    };
    let answers = mcp_session(
        &mcp,
        &env,
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            call(2, "dev_sessions_list", json!({"profile": "c"})),
            call(
                3,
                "dev_sessions_show",
                json!({"profile": "c", "session_id": ds}),
            ),
            call(
                4,
                "dev_sessions_stop",
                json!({"profile": "c", "session_id": ds}),
            ),
            call(
                5,
                "dev_sessions_create",
                json!({"profile": "c", "cards": [nd], "workspace": "ws-e2e", "operations": ["builds"]}),
            ),
        ],
    );
    let sc = |id: u64| answers[id.to_string()]["result"]["structuredContent"].clone();

    // ALLOW: `list`, the console's own answer through both clients
    let (st, oracle) = ask("GET", "/dev/v1/sessions", None);
    assert_eq!(st, 200, "{oracle}");
    let o = cli(&["console", "dev", "sessions", "list"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(String::from_utf8(o.stdout).unwrap(), oracle);
    let m = sc(2);
    assert_eq!(
        (m["exit_code"].clone(), m["kind"].clone()),
        (json!(0), json!("ok")),
        "{m}"
    );
    assert_eq!(answers["2"]["result"]["isError"], false);
    assert_eq!(
        m["untrusted_stdout_json"],
        serde_json::from_str::<Value>(&oracle).unwrap()
    );

    // DENY: show, stop and create, each the same outcome and kind through both clients as the console's own answer
    let show_path = format!("/dev/v1/sessions/{ds}");
    let stop_path = format!("/dev/v1/sessions/{ds}/stop");
    for (id, words, method, path, body) in [
        (
            3,
            vec!["console", "dev", "sessions", "show", ds],
            "GET",
            show_path.as_str(),
            None,
        ),
        (
            4,
            vec!["console", "dev", "sessions", "stop", ds],
            "POST",
            stop_path.as_str(),
            Some("{}"),
        ),
        (
            5,
            vec![
                "console",
                "dev",
                "sessions",
                "create",
                "--card",
                nd,
                "--workspace",
                "ws-e2e",
                "--operations",
                "builds",
            ],
            "POST",
            "/dev/v1/sessions",
            Some(create_body.as_str()),
        ),
    ] {
        let (st, problem) = ask(method, path, body);
        let p: Value = serde_json::from_str(&problem).unwrap();
        assert_eq!(st, 404, "{id}: {problem}");
        let code = p["code"].as_str().unwrap();
        let kind = ErrorKind::ALL
            .into_iter()
            .find(|k| k.public_code() == code)
            .unwrap_or_else(|| panic!("{id}: the console's code {code} is no SEAM-20 kind"));
        let effect: Effect = serde_json::from_value(p["effect"].clone()).unwrap();
        let expected =
            exit_code(kind, effect).unwrap_or_else(|| panic!("{id}: {code} has no exit code"));
        let o = cli(&words);
        assert_eq!(
            o.status.code(),
            Some(i32::from(expected)),
            "{id}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let m = sc(id);
        assert_eq!(m["exit_code"], json!(expected), "{id}: {m}");
        assert_eq!(m["kind"], json!(code), "{id}: {m}");
        assert!(
            m["kinds"].as_array().unwrap().contains(&json!(code)),
            "{id}: {m}"
        );
        assert_eq!(answers[id.to_string()]["result"]["isError"], true, "{id}");
    }
    let (st, after) = ask("GET", "/dev/v1/sessions", None);
    assert_eq!(
        (st, after.as_str()),
        (200, oracle.as_str()),
        "nothing created"
    );

    // DENY: no MCP tool switches development mode; ALLOW: the session tools above are listed
    let names: Vec<&str> = answers["1"]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(
        names
            .iter()
            .all(|n| !n.contains("development") && !n.contains("enable")),
        "{names:?}"
    );
    for t in [
        "dev_sessions_list",
        "dev_sessions_show",
        "dev_sessions_stop",
        "dev_sessions_create",
    ] {
        assert!(names.contains(&t), "{t}: {names:?}");
    }
}

/// A read-only administrator's first password (`administrators create`), and the one its own change sets.
const RO_PW1: &str = "a read-only first passphrase";
const RO_PW2: &str = "the reader's second passphrase";
const RO_LOGIN: &str = "ro-reader";

/// S2.19 plan slice 14: the console routes the D6 (b) hand list lacked, each through the shipping `nv-stxctl` against
/// the REAL console, the console's own answer to the same request over this test's pinned client the oracle.
///
/// - `console me show` (`GET /v1/me`): ALLOW for the admin and, after its change, the read-only administrator (its
///   own login and role); DENY without a token (401, 3), and for a `must_change` session (403, 4).
/// - `console authorizations show <dz>` (`GET …/device-authorizations/{dz}`, `console:devices.approve`): ALLOW for a
///   card's pending authorization (never its `device_code`); DENY an unknown one (concealed 404, 5) and a read-only
///   administrator (403, 4).
/// - `console metrics` (`GET /v1/system/metrics`, `console.admin` only): ALLOW the exposition byte for byte, counting
///   the card's redeem poll; DENY a read-only administrator (403, 4).
/// - `console profile list` and `console packages uploads delete <pu>`: ALLOW for the admin (the reserved upload is
///   `aborted` afterwards); DENY an unknown upload (5) and a read-only administrator (4).
/// - `console me login-credentials set` (`POST /v1/me/login-credentials`, the authn route): DENY a wrong current password
///   (`AUZ_LOGIN_FAILED`, 3) and no token (3); ALLOW the reader's own change from its `must_change` session: 0, the old
///   session is ended (3), the old password no longer logs in (3) and the new one does (0). Neither password is ever on
///   stdout or stderr.
/// - `console audit lookup <rq>` (`GET /v1/system/audit?request_id=…`, `console:audit.read`): DENY a `must_change`
///   session (4) and no token (3); ALLOW for the read-only administrator and the admin, on the request ID of a refused
///   read (`found: false`: a refusal writes no C1 record).
#[test]
#[allow(clippy::too_many_lines)]
fn slice14_console_routes_through_nv_stxctl_on_the_real_console() {
    let console = RealConsole::start_in("slice14");
    let url = console.url();
    let pin = format!("sha256:{}", console.pin_hex());
    // a 0600 file under the console's directory, created that way (never readable by others even for a moment)
    let secret = |name: &str, text: &str| -> PathBuf {
        let p = console.dir.join(name);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        p
    };
    let admin_tf = secret("admin.token", &format!("{}\n", console.admin_token()));
    let admin_token = std::fs::read_to_string(&admin_tf)
        .unwrap()
        .trim_end()
        .to_owned();
    // the reader's token file, written by `login`: in a directory it creates 0700 itself, whatever the umask
    let ro_tf = console.dir.join("ro-state").join("ro.token");
    let run = |tf: Option<&Path>, verb: &[&str]| -> Output {
        let mut a = vec!["--authority", "console", "--endpoint", &url, "--pin", &pin];
        if let Some(t) = tf {
            a.extend(["--token-file", t.to_str().unwrap()]);
        }
        a.extend(["--output", "json"]);
        a.extend(verb);
        ctl(&console.dir, &a)
    };
    let admin = |verb: &[&str]| run(Some(admin_tf.as_path()), verb);
    let ro = |verb: &[&str]| run(Some(ro_tf.as_path()), verb);
    // the oracle: one GET of `path` with `token` over this test's own pinned client
    let oracle = |path: &str, token: &str| -> String {
        let (st, body) = console.ask(&format!(
            "GET {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n",
            console.port
        ));
        assert_eq!(st, 200, "oracle {path}: {body}");
        body
    };
    let exit = |o: &Output, want: i32, what: &str| -> (String, String) {
        let stdout = String::from_utf8(o.stdout.clone()).unwrap();
        let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(o.status.code(), Some(want), "{what}: {stderr} {stdout}");
        // no password of this test ever reaches the CLI's output
        for pw in [PW, RO_PW1, RO_PW2] {
            assert!(
                !stdout.contains(pw) && !stderr.contains(pw),
                "{what} printed a password"
            );
        }
        (stdout, stderr)
    };

    // `console me show`, ALLOW: the admin's own view, byte for byte the console's
    let (out, _) = exit(&admin(&["console", "me", "show"]), 0, "admin me show");
    assert_eq!(out, oracle("/v1/me", &admin_token));
    let me: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(me["login"], ADMIN, "{me}");
    assert_eq!(me["roles"], serde_json::json!(["console.admin"]), "{me}");
    // DENY: no token is the console's 401, exit 3
    let (_, err) = exit(
        &run(None, &["console", "me", "show"]),
        3,
        "me show, no token",
    );
    assert!(err.contains("HTTP 401"), "{err}");

    // `console authorizations show`, ALLOW: a card's pending authorization by its ID, never its device_code
    let card = CreatedCard::create(&console, 0x41);
    let (out, _) = exit(
        &admin(&["console", "authorizations", "show", &card.dz]),
        0,
        "authorizations show",
    );
    assert_eq!(out, oracle(&format!("{AUTHS}/{}", card.dz), &admin_token));
    assert!(out.contains(&card.dz), "{out}");
    assert!(
        !out.contains(&card.device_code),
        "the device_code is never shown"
    );
    // DENY: an authorization the console never created is its concealed 404, exit 5
    let (_, err) = exit(
        &admin(&[
            "console",
            "authorizations",
            "show",
            "dz_00000000000000000000000001",
        ]),
        5,
        "authorizations show, unknown",
    );
    assert!(err.contains("HTTP 404"), "{err}");

    // `console metrics`, ALLOW: the card's redeem poll while it is pending is counted, and the exposition is the
    // console's own, byte for byte
    let (st, body) = card.redeem(&console, 1);
    assert_ne!(st, 200, "a pending authorization redeems nothing: {body}");
    let (out, _) = exit(&admin(&["console", "metrics"]), 0, "admin metrics");
    assert_eq!(out, oracle("/v1/system/metrics", &admin_token));
    let polls: u64 = out
        .lines()
        .filter(|l| l.starts_with("nvstx_console_enrollment_polls_total{"))
        .map(|l| l.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
        .sum();
    assert!(polls >= 1, "the redeem poll is counted: {out}");

    // `console profile list`, ALLOW: the console's own list
    let (out, _) = exit(&admin(&["console", "profile", "list"]), 0, "profile list");
    assert_eq!(out, oracle("/v1/system/profile-deployments", &admin_token));

    // `console packages uploads delete`, ALLOW: an open upload the admin reserved is aborted
    let reservation = serde_json::json!({
        "artifact_kind": "plugin",
        "release": {"package_id": "e2e-abort", "release_id": "r1", "version": "1.0.0"},
        "expected_digest": format!("sha256:{}", "ab".repeat(32)),
        "total_size": 4096,
    })
    .to_string();
    let (st, body) = console.ask(&format!(
        "POST /v1/system/plugin-packages/uploads HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {admin_token}\r\n\
         idempotency-key: e2e-slice14-abort-0001\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{reservation}",
        console.port,
        reservation.len()
    ));
    assert_eq!(st, 201, "the reservation: {body}");
    let pu = serde_json::from_str::<serde_json::Value>(&body).unwrap()["upload_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (out, _) = exit(
        &admin(&["console", "packages", "uploads", "delete", &pu]),
        0,
        "uploads delete",
    );
    let aborted: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(aborted["state"], "aborted", "{aborted}");
    let after: serde_json::Value = serde_json::from_str(&oracle(
        &format!("/v1/system/plugin-packages/uploads/{pu}"),
        &admin_token,
    ))
    .unwrap();
    assert_eq!(after["state"], "aborted", "{after}");
    // DENY: an upload the console never reserved is its concealed 404, exit 5
    let (_, err) = exit(
        &admin(&[
            "console",
            "packages",
            "uploads",
            "delete",
            "pu_00000000000000000000000001",
        ]),
        5,
        "uploads delete, unknown",
    );
    assert!(err.contains("HTTP 404"), "{err}");

    // a read-only administrator, created with the CLI; its first session is under must_change
    let ro_pw1 = secret("ro.pw1", &format!("{RO_PW1}\n"));
    let ro_pw2 = secret("ro.pw2", &format!("{RO_PW2}\n"));
    let wrong = secret("ro.wrong", "not the reader's current passphrase\n");
    let (p1, p2, pw_wrong) = (
        ro_pw1.to_str().unwrap(),
        ro_pw2.to_str().unwrap(),
        wrong.to_str().unwrap(),
    );
    exit(
        &admin(&[
            "console",
            "administrators",
            "create",
            RO_LOGIN,
            "--role",
            "console.read-only",
            "--password-file",
            p1,
        ]),
        0,
        "administrators create",
    );
    let login = |pw_file: &str| ro(&["login", "--username", RO_LOGIN, "--password-file", pw_file]);
    exit(&login(p1), 0, "reader's first login");

    // DENY under must_change: `me show` and `audit lookup` are refused (403, 4); only the change and logout pass
    let rq_unused = "rq_0123456789abcdefghjkmnpqrs";
    let (_, err) = exit(&ro(&["console", "me", "show"]), 4, "must_change me show");
    assert!(err.contains("HTTP 403"), "{err}");
    let (_, err) = exit(
        &ro(&["console", "audit", "lookup", rq_unused]),
        4,
        "must_change audit lookup",
    );
    assert!(err.contains("HTTP 403"), "{err}");

    // `console me login-credentials set`, DENY: a wrong current password is the sign-in's AUZ_LOGIN_FAILED (3)
    fn set<'a>(cur: &'a str, new: &'a str) -> [&'a str; 8] {
        [
            "console",
            "me",
            "login-credentials",
            "set",
            "--current-password-file",
            cur,
            "--new-password-file",
            new,
        ]
    }
    let (out, err) = exit(&ro(&set(pw_wrong, p2)), 3, "change, wrong current");
    assert!(err.contains("HTTP 401"), "{err}");
    assert!(out.contains("AUZ_LOGIN_FAILED"), "{out}");
    // DENY: no token is the console's 401 (3)
    let right_set = set(p1, p2);
    let (_, err) = exit(&run(None, &right_set), 3, "change, no token");
    assert!(err.contains("HTTP 401"), "{err}");
    // ALLOW: the reader's own change from its must_change session (204, exit 0, nothing on stdout)
    let (out, err) = exit(&ro(&right_set), 0, "change");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("log in again"), "{err}");
    // the console ended the old session, the old password no longer logs in, the new one does
    let (_, err) = exit(&ro(&["console", "me", "show"]), 3, "the ended session");
    assert!(err.contains("HTTP 401"), "{err}");
    exit(&login(p1), 3, "the old password");
    exit(&login(p2), 0, "the new password");
    let ro_token = std::fs::read_to_string(&ro_tf)
        .unwrap()
        .trim_end()
        .to_owned();

    // `console me show`, ALLOW for the reader: its own login and role
    let (out, _) = exit(&ro(&["console", "me", "show"]), 0, "reader me show");
    assert_eq!(out, oracle("/v1/me", &ro_token));
    let me: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(me["login"], RO_LOGIN, "{me}");
    assert_eq!(
        me["roles"],
        serde_json::json!(["console.read-only"]),
        "{me}"
    );

    // DENY for the reader (403, 4): metrics (console.admin only), authorizations show (console:devices.approve),
    // profile list (console:jobs.run) and uploads delete (console:packages.import)
    let (out, err) = exit(&ro(&["console", "metrics"]), 4, "reader metrics");
    assert!(err.contains("HTTP 403"), "{err}");
    assert!(!out.contains("nvstx_console"), "{out}");
    let refused_rq = serde_json::from_str::<serde_json::Value>(&out).unwrap()["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for verb in [
        vec!["console", "authorizations", "show", card.dz.as_str()],
        vec!["console", "profile", "list"],
        vec!["console", "packages", "uploads", "delete", pu.as_str()],
    ] {
        let (_, err) = exit(&ro(&verb), 4, &format!("reader {verb:?}"));
        assert!(err.contains("HTTP 403"), "{verb:?}: {err}");
    }

    // `console audit lookup`, ALLOW for the reader and the admin: the refused metrics read's request ID has no record
    let target = format!("/v1/system/audit?request_id={refused_rq}");
    let (out, _) = exit(
        &ro(&["console", "audit", "lookup", &refused_rq]),
        0,
        "reader audit lookup",
    );
    assert_eq!(out, oracle(&target, &ro_token));
    let lookup: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(lookup["request_id"], refused_rq.as_str(), "{lookup}");
    assert_eq!(lookup["found"], false, "{lookup}");
    assert_eq!(lookup["records"], serde_json::json!([]), "{lookup}");
    let (out, _) = exit(
        &admin(&["console", "audit", "lookup", &refused_rq]),
        0,
        "admin audit lookup",
    );
    assert_eq!(out, oracle(&target, &admin_token));
    // DENY: no token is the console's 401 (3)
    let (_, err) = exit(
        &run(None, &["console", "audit", "lookup", &refused_rq]),
        3,
        "audit lookup, no token",
    );
    assert!(err.contains("HTTP 401"), "{err}");
}
