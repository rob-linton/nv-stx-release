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
//!   concealed 404 (5). There is no real ALLOW: a live session needs an enrolled card that delegates `dev`.
//! - WP-D1-04 `console dev bundles`: DENY `create`, `list` and `show` on a session the console does not hold are its
//!   concealed 404 (5), each equal to the console's own answer to the same request. No real ALLOW, for the same reason.
//! - WP-D1-04 `console dev core-bootstraps`: DENY `record`, `list` and `show` on a session the console does not hold
//!   are its concealed 404 (5), each equal to the console's own answer to the same request. No real ALLOW, for the
//!   same reason.
//! - WP-D1-04 `console dev builds`: DENY `request`, `list`, `show` and `cancel` on a session the console does not
//!   hold are its concealed 404 (5), each equal to the console's own answer to the same request. No real ALLOW, for
//!   the same reason.
//! - WP-D1-04 `console dev runs`: DENY `submit`, `list`, `show` and `cancel` on a session the console does not hold
//!   are its concealed 404 (5), each equal to the console's own answer to the same request. No real ALLOW and no real
//!   unpinned-card refusal, for the same reason.
//! - WP-D1-04 `console dev faults`: DENY `create`, `list`, `show` and `remove` (a DELETE with no body) on a session
//!   the console does not hold are its concealed 404 (5), each equal to the console's own answer to the same request.
//!   No real ALLOW and no real unpinned-card refusal, for the same reason.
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
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut child = Command::new(&cargo)
        .current_dir(&root)
        .args([
            "build",
            "--offline",
            "--locked",
            "-p",
            "nv-stx-console",
            "--bin",
            "nv-stx-console",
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
                "the nested console build passed {BUILD_TIMEOUT:?}: {}",
                err_t.join().unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(
        status.success(),
        "the nested console build failed: {stderr}"
    );
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "nv-stx-console")
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .expect("cargo named no nv-stx-console executable")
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

/// A free port, by binding port 0 and closing it (`serve` binds it next; a lost race is retried by the caller).
fn free_port() -> u16 {
    std::net::TcpListener::bind((NAME, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
        let bin = build_console();
        let dir = std::env::temp_dir().join(format!("nvstxctl-console-e2e-{}", std::process::id()));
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

    // WP-D1-04 `console dev faults`, DENY: create (every option given), list, show and remove on a session the console
    // does not hold (another administrator's is answered alike) are its concealed 404, exit 5, and nothing is recorded
    // or removed. The router's owner rule answers before the handler reads the body, so this proves the refusal, not
    // the body's shape (the double tests pin that byte for byte). Each verb's answer equals the console's own answer to
    // the same request over this test's client, remove's oracle a DELETE with no body as the CLI sends it. No ALLOW, and
    // no real `CON_TARGET_MISMATCH` for an unpinned card: both need a live session, so a registered card whose binding
    // delegates `dev`, which this test cannot enroll without a card (the double tests pin the 403's exit, 4)
    let ds = "ds_00000000000000000000000007";
    let fault_body = format!(
        r#"{{"failpoint":"io.put.before_publish","target":{{"node_id":"{nd}","service":"nv-stx-storage","instance":"w1"}},"action":{{"error":{{"code":"ERR_INJECTED"}}}},"trigger":{{"probability":{{"p":"0.5","seed":7}}}},"lifetime":{{"max_hits":3,"expires_ms":60000}},"cleanup":"on_session_stop"}}"#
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
}
