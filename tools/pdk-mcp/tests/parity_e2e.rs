//! WP-D1-15 parity suite, host half: one operation through the shipping `nv-stxctl` and through the shipping
//! `nv-stx-pdk-mcp` gives the same result and the same error kind, against the REAL `nv-stx-console serve` (its own
//! state directory, `init`ed with an administrator, pinned by the `ca_sha256` that `nv-stx-console pin` prints). No
//! card is involved.
//!
//! Each case runs (a) `nv-stxctl --output json --profile e2e <verb…>` directly and (b) the same operation as one
//! `tools/call` of an `nv-stx-pdk-mcp` session over real stdio (`initialize`, `notifications/initialized`,
//! `tools/call`), with `--nv-stxctl` naming the same built binary and the same HOME/XDG environment. Parity is:
//! `structuredContent.exit_code` equals the CLI's exit status; `kinds` equals the row of
//! `schemas/errors/cli-exit-codes.v1.toml` for that code (the file, not the adapter's table, is the oracle) and `kind`
//! is that row's kind; `isError` equals (exit != 0); the child's JSON sits under `untrusted_stdout_json` beside
//! `stdout_is_untrusted: true`, and on exit 0 it equals the CLI's stdout parsed as JSON; on a refusal, the problem
//! document's code, status and detail agree. A read is also compared with the console's own answer to the same request
//! over this test's pinned client (an independent oracle, as nv-stxctl's console_e2e does).
//!
//! - ALLOW `dev_sessions_list` = `console dev sessions list`: exit 0, the same JSON, equal to GET /dev/v1/sessions.
//! - DENY `dev_sessions_show` of a well-formed unknown `ds_`: the console's concealed 404 both ways.
//! - DENY `dev_sessions_create` on a card the console never registered: refused both ways, and the console's session
//!   list is unchanged afterwards.
//! - DENY every records family's `list` on the unknown `ds_` (`dev_os_actions_list`, `dev_artifacts_list`,
//!   `dev_bundles_list`, `dev_core_bootstraps_list`, `dev_builds_list`, `dev_runs_list`) and every record `show`
//!   (`dev_artifacts_show` by digest; `dev_bundles_show`, `dev_core_bootstraps_show`, `dev_builds_show`,
//!   `dev_runs_show` by seq): the same exit and kind both ways, equal to the console's own answer.
//!
//! The record writes (`dev_sessions_stop`, `dev_os_actions_report`, `dev_artifacts_record`, `dev_bundles_create`,
//! `dev_core_bootstraps_record`, `dev_builds_request`, `dev_builds_cancel`, `dev_runs_submit`, `dev_runs_cancel`) and
//! the five node-authority tools are not cases here.
//!
//! There is no ALLOW write here: a live session needs a registered card whose binding delegates `dev`, which this test
//! cannot enroll without a card (the real-card half of the parity suite covers it).
//!
//! The console and nv-stxctl binaries: both are other packages' binaries, so the test builds each with the cargo that
//! runs the tests (`$CARGO`, same target directory) and takes the executable from cargo's own `compiler-artifact`
//! message, as nv-stxctl's console_e2e does. A failed or stalled build PANICS (never a skip).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // an integration-test file; SEAM-01 §3.11

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use nv_stx_identity::tls::console::{ConsolePin, console_client_config};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde_json::{Value, json};

const MCP: &str = env!("CARGO_BIN_EXE_nv-stx-pdk-mcp");
/// The nested build's bound: a cold build of `nv-stx-console` or `nv-stxctl` on the builder.
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// How long `serve` may take to listen.
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one MCP session (one tool call, the adapter's own 60 s child deadline inside) may take.
const MCP_TIMEOUT: Duration = Duration::from_secs(120);
const ADMIN: &str = "console-admin";
const PW: &str = "correct horse battery staple";
/// The name the console is reached by (`serve --name`): its leaf carries it as an IP SAN.
const NAME: &str = "127.0.0.1";
/// The nv-stxctl profile both sides run under.
const PROFILE: &str = "e2e";
/// A well-formed development session ID the console does not hold.
const UNKNOWN_DS: &str = "ds_00000000000000000000000001";
/// A well-formed node ID the console never registered.
const UNKNOWN_CARD: &str = "nd_00000000000000000000000001";
/// A well-formed artifact digest no session recorded.
const UNKNOWN_DIGEST: &str =
    "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// Reads a child's pipe to its end on its own thread.
fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = pipe.read_to_end(&mut v);
        v
    })
}

/// Waits for `child` at most `bound`, killing it (by its own handle) and panicking past it.
fn wait_bounded(child: &mut Child, bound: Duration, what: &str) -> std::process::ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return st;
        }
        if started.elapsed() > bound {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what} passed {bound:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Builds `bin` of package `pkg` with the cargo that runs the tests and returns the executable cargo names.
fn build(pkg: &str, bin: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut child = Command::new(&cargo)
        .current_dir(&root)
        .args([
            "build",
            "--offline",
            "--locked",
            "-p",
            pkg,
            "--bin",
            bin,
            "--message-format=json-render-diagnostics",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run {cargo:?} build: {e}"));
    let out_t = drain(child.stdout.take().unwrap());
    let err_t = drain(child.stderr.take().unwrap());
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
                String::from_utf8_lossy(&err_t.join().unwrap_or_default())
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = String::from_utf8(out_t.join().unwrap()).unwrap();
    let stderr = String::from_utf8_lossy(&err_t.join().unwrap()).into_owned();
    assert!(status.success(), "the nested {bin} build failed: {stderr}");
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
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

/// A free port, by binding port 0 and closing it (`serve` binds it next; a lost race is retried by the caller).
fn free_port() -> u16 {
    std::net::TcpListener::bind((NAME, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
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
    /// `init` with an administrator in a fresh state directory, then `serve` on a free port.
    fn start(bin: PathBuf) -> Self {
        let dir = std::env::temp_dir().join(format!("nvstx-pdk-mcp-parity-{}", std::process::id()));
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

    /// `GET path` with `token`, over this test's client.
    fn get(&self, path: &str, token: &str) -> (u16, String) {
        self.ask(&format!(
            "GET {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n",
            self.port
        ))
    }

    fn admin_token(&self) -> String {
        let body = json!({"mechanism": "local", "username": ADMIN, "password": PW}).to_string();
        let (st, body) = self.ask(&format!(
            "POST /v1/auth/sessions HTTP/1.1\r\nhost: {NAME}:{}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            self.port,
            body.len()
        ));
        assert_eq!(st, 201, "console login: {body}");
        serde_json::from_str::<Value>(&body).unwrap()["access_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

/// The HOME and XDG directories both sides run under: a profile file naming the console by endpoint and pin, and the
/// profile's 0600 token store, as nv-stxctl reads them (SEAM-17 §3.24.1).
struct Env {
    home: PathBuf,
    config: PathBuf,
    state: PathBuf,
    ctl: PathBuf,
}

impl Env {
    fn new(dir: &Path, ctl: PathBuf, url: &str, pin_hex: &str, token: &str) -> Self {
        let home = dir.join("home");
        let config = dir.join("xdg-config");
        let state = dir.join("xdg-state");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(config.join("nv-stxctl")).unwrap();
        std::fs::create_dir_all(state.join("nv-stxctl")).unwrap();
        std::fs::write(
            config.join("nv-stxctl").join("config.toml"),
            format!(
                "version = 1\n\n[profiles.{PROFILE}]\nauthority = \"console\"\nendpoint = \"{url}\"\n\
                 pin = \"sha256:{pin_hex}\"\n"
            ),
        )
        .unwrap();
        // created 0600, never readable by others even for a moment
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(state.join("nv-stxctl").join(format!("{PROFILE}.token")))
            .unwrap()
            .write_all(format!("{token}\n").as_bytes())
            .unwrap();
        Self {
            home,
            config,
            state,
            ctl,
        }
    }

    /// The environment the adapter hands its child (`child::KEPT_ENV`), so the direct CLI run sees the same one.
    fn apply<'a>(&self, cmd: &'a mut Command) -> &'a mut Command {
        cmd.env_clear()
            .env("HOME", &self.home)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("XDG_CONFIG_HOME", &self.config)
            .env("XDG_STATE_HOME", &self.state)
    }

    /// (a) `nv-stxctl --output json --profile e2e <words…>`.
    fn cli(&self, words: &[&str]) -> Output {
        let mut cmd = Command::new(&self.ctl);
        self.apply(&mut cmd)
            .args(["--output", "json", "--profile", PROFILE])
            .args(words)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// (b) One `nv-stx-pdk-mcp` session over real stdio: `initialize`, `notifications/initialized`, then one
    /// `tools/call` of `tool` with `arguments` (plus `profile`). Returns the call's `result`.
    fn mcp(&self, tool: &str, mut arguments: Value) -> Value {
        arguments["profile"] = json!(PROFILE);
        let input = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "parity-e2e", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                   "params": {"name": tool, "arguments": arguments}}),
        ]
        .iter()
        .map(|m| format!("{m}\n"))
        .collect::<String>();
        let mut cmd = Command::new(MCP);
        let mut child = self
            .apply(&mut cmd)
            .arg("--nv-stxctl")
            .arg(&self.ctl)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, rx) = mpsc::channel::<String>();
        let stdout_pipe = child.stdout.take().unwrap();
        let out_t = std::thread::spawn(move || {
            for l in BufReader::new(stdout_pipe).lines() {
                let Ok(l) = l else { break };
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        let err_t = drain(child.stderr.take().unwrap());
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        // EOF cancels every call still in flight and suppresses its answer, so stdin stays open until both answers
        // (the notification is never answered: one line per request) have come
        let deadline = Instant::now() + MCP_TIMEOUT;
        let mut got = Vec::new();
        while got.len() < 2 {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(l) => got.push(l),
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "{tool}: response {} of 2 never came within {MCP_TIMEOUT:?}: {got:?}; stderr: {}",
                        got.len() + 1,
                        String::from_utf8_lossy(&err_t.join().unwrap_or_default())
                    );
                }
            }
        }
        // EOF now: nothing is in flight, so the server exits 0
        drop(stdin);
        let status = wait_bounded(&mut child, MCP_TIMEOUT, "the MCP session");
        out_t.join().unwrap();
        let stderr = String::from_utf8_lossy(&err_t.join().unwrap()).into_owned();
        assert_eq!(status.code(), Some(0), "{tool}: {stderr}");
        // the server has closed stdout, so the reader has ended: anything left is an extra line
        got.extend(rx.iter());
        let stdout = got.join("\n");
        let lines: Vec<Value> = got
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // one line per request, in order, and nothing more
        assert_eq!(lines.len(), 2, "{tool}: {stdout}");
        assert_eq!(lines[0]["id"], 1, "{tool}: {stdout}");
        assert_eq!(lines[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(lines[1]["id"], 2, "{tool}: {stdout}");
        assert!(lines[1].get("error").is_none(), "{tool}: {stdout}");
        lines[1]["result"].clone()
    }
}

/// The SEAM-20 §3.26 machine table, read from the schema file: each exit code with the union of its `kinds` and
/// `effect_kinds`, in the file's order.
fn exit_oracle() -> Vec<(i32, Vec<String>)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/errors/cli-exit-codes.v1.toml"
    );
    let text = std::fs::read_to_string(path).expect("read the SEAM-20 exit-code table");
    let list = |line: &str, key: &str| -> Vec<String> {
        let Some(at) = line.find(&format!("{key} = [")) else {
            return Vec::new();
        };
        let rest = &line[at + key.len() + 4..];
        let end = rest.find(']').expect("closed list");
        rest[..end]
            .split(',')
            .map(|s| s.trim().trim_matches('"').to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    };
    let rows: Vec<(i32, Vec<String>)> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("{ code = "))
        .map(|l| {
            let n: i32 = l["{ code = ".len()..]
                .split(',')
                .next()
                .expect("code")
                .trim()
                .parse()
                .expect("numeric code");
            let mut kinds = list(l, " kinds");
            kinds.extend(list(l, "effect_kinds"));
            (n, kinds)
        })
        .collect();
    assert!(rows.len() >= 16, "parsed too few rows: {rows:?}");
    rows
}

/// Asserts CLI/MCP parity for one case and returns the shared exit code and kind.
fn assert_parity(
    case: &str,
    cli: &Output,
    mcp: &Value,
    oracle: &[(i32, Vec<String>)],
) -> (i32, String) {
    let stderr = String::from_utf8_lossy(&cli.stderr);
    let exit = cli
        .status
        .code()
        .unwrap_or_else(|| panic!("{case}: the CLI ended by a signal: {stderr}"));
    let sc = &mcp["structuredContent"];
    assert_eq!(
        sc["exit_code"],
        json!(exit),
        "{case}: MCP exit_code vs the CLI's exit status; cli stderr: {stderr}; mcp: {mcp}"
    );
    assert_eq!(sc["timed_out"], false, "{case}: {mcp}");
    assert_eq!(sc["stdout_truncated"], false, "{case}: {mcp}");
    assert_eq!(mcp["isError"], json!(exit != 0), "{case}: {mcp}");
    assert_eq!(sc["stdout_is_untrusted"], true, "{case}: {mcp}");
    let (_, kinds) = oracle
        .iter()
        .find(|(c, _)| *c == exit)
        .unwrap_or_else(|| panic!("{case}: exit {exit} is not in cli-exit-codes.v1.toml"));
    let shown: Vec<&str> = sc["kinds"]
        .as_array()
        .unwrap_or_else(|| panic!("{case}: no kinds: {mcp}"))
        .iter()
        .map(|k| k.as_str().unwrap())
        .collect();
    assert_eq!(
        shown, *kinds,
        "{case}: MCP kinds vs the table's row for exit {exit}"
    );
    let kind = sc["kind"].as_str().unwrap().to_owned();
    match kinds.as_slice() {
        // exit 0 is no error exit: no kind maps to it
        [] if exit == 0 => assert_eq!(kind, "ok", "{case}"),
        [one] => assert_eq!(
            &kind, one,
            "{case}: MCP kind vs the table's kind for exit {exit}"
        ),
        many => assert!(many.contains(&kind), "{case}: {kind} not in {many:?}"),
    }
    let cli_json: Option<Value> = serde_json::from_slice(cli.stdout.trim_ascii()).ok();
    if exit == 0 {
        let cli_json =
            cli_json.unwrap_or_else(|| panic!("{case}: the CLI's stdout is no JSON: {stderr}"));
        assert_eq!(
            sc["untrusted_stdout_json"], cli_json,
            "{case}: MCP untrusted_stdout_json vs the CLI's stdout"
        );
    } else if let Some(ours) = cli_json {
        // a refusal's problem document: the same code, status and detail both ways, and its code is the kind
        let theirs = &sc["untrusted_stdout_json"];
        assert_eq!(
            (&ours["code"], &ours["status"], &ours["detail"]),
            (&theirs["code"], &theirs["status"], &theirs["detail"]),
            "{case}: the problem documents"
        );
        assert_eq!(
            ours["code"].as_str(),
            Some(kind.as_str()),
            "{case}: problem code vs kind"
        );
    }
    (exit, kind)
}

/// Asserts that a refusal's problem document (the CLI's stdout) equals the console's own answer to the same request.
fn assert_same_problem(case: &str, cli: &Output, (st, body): (u16, String)) {
    let ours: Value = serde_json::from_slice(&cli.stdout).unwrap();
    let theirs: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json!(st), theirs["status"], "{case}: {body}");
    assert_eq!(
        (&ours["code"], &ours["status"], &ours["detail"]),
        (&theirs["code"], &theirs["status"], &theirs["detail"]),
        "{case}: the CLI's problem vs the console's own"
    );
}

#[test]
fn one_operation_through_the_cli_and_the_mcp_adapter_gives_the_same_result_and_kind() {
    let oracle = exit_oracle();
    let console = RealConsole::start(build("nv-stx-console", "nv-stx-console"));
    let ctl = build("nv-stxctl", "nv-stxctl");
    let token = console.admin_token();
    let env = Env::new(
        &console.dir,
        ctl,
        &console.url(),
        &console.pin_hex(),
        &token,
    );
    let sessions = || console.get("/dev/v1/sessions", &token);

    // 1. ALLOW: the caller's sessions, both ways, equal to each other and to the console's own body
    let cli = env.cli(&["console", "dev", "sessions", "list"]);
    let mcp = env.mcp("dev_sessions_list", json!({}));
    let (exit, kind) = assert_parity("dev_sessions_list", &cli, &mcp, &oracle);
    assert_eq!((exit, kind.as_str()), (0, "ok"));
    let (st, before) = sessions();
    assert_eq!(st, 200, "{before}");
    assert_eq!(String::from_utf8(cli.stdout).unwrap(), before);
    assert_eq!(
        mcp["structuredContent"]["untrusted_stdout_json"],
        serde_json::from_str::<Value>(&before).unwrap()
    );

    // 2. DENY: a well-formed session ID the console does not hold is its concealed 404, both ways
    let cli = env.cli(&["console", "dev", "sessions", "show", UNKNOWN_DS]);
    let mcp = env.mcp("dev_sessions_show", json!({"session_id": UNKNOWN_DS}));
    let (exit, kind) = assert_parity("dev_sessions_show", &cli, &mcp, &oracle);
    assert_eq!((exit, kind.as_str()), (5, "not_found"));
    assert_same_problem(
        "dev_sessions_show",
        &cli,
        console.get(&format!("/dev/v1/sessions/{UNKNOWN_DS}"), &token),
    );

    // 3. DENY: a session on a card the console never registered is refused by session admission, the same way both
    // ways, and neither created anything
    let cli = env.cli(&[
        "console",
        "dev",
        "sessions",
        "create",
        "--card",
        UNKNOWN_CARD,
        "--workspace",
        "ws-parity",
        "--operations",
        "builds",
    ]);
    let mcp = env.mcp(
        "dev_sessions_create",
        json!({"cards": [UNKNOWN_CARD], "workspace": "ws-parity", "operations": ["builds"]}),
    );
    let (exit, kind) = assert_parity("dev_sessions_create", &cli, &mcp, &oracle);
    // session admission conceals an unknown card as not found (console_e2e pins the CLI half alone)
    assert_eq!((exit, kind.as_str()), (5, "not_found"));
    let (st, after) = sessions();
    assert_eq!(
        (st, after.as_str()),
        (200, before.as_str()),
        "nothing created"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&after).unwrap()["items"],
        json!([])
    );

    // 4. DENY: a records family on the session the console does not hold, both ways, equal to the console's own
    for (tool, family) in [
        ("dev_os_actions_list", "os-actions"),
        ("dev_artifacts_list", "artifacts"),
        ("dev_bundles_list", "bundles"),
        ("dev_core_bootstraps_list", "core-bootstraps"),
        ("dev_builds_list", "builds"),
        ("dev_runs_list", "runs"),
    ] {
        let cli = env.cli(&["console", "dev", family, "list", UNKNOWN_DS]);
        let mcp = env.mcp(tool, json!({"session_id": UNKNOWN_DS}));
        let (exit, kind) = assert_parity(tool, &cli, &mcp, &oracle);
        assert_eq!((exit, kind.as_str()), (5, "not_found"), "{tool}");
        assert_same_problem(
            tool,
            &cli,
            console.get(&format!("/dev/v1/sessions/{UNKNOWN_DS}/{family}"), &token),
        );
    }

    // 5. DENY: one record of a family on the session the console does not hold, by digest or by seq, both ways, equal
    // to the console's own
    let artifacts_show = [(
        "dev_artifacts_show",
        "artifacts",
        UNKNOWN_DIGEST,
        json!({"session_id": UNKNOWN_DS, "artifact_digest": UNKNOWN_DIGEST}),
    )];
    let seq_shows = [
        ("dev_bundles_show", "bundles"),
        ("dev_core_bootstraps_show", "core-bootstraps"),
        ("dev_builds_show", "builds"),
        ("dev_runs_show", "runs"),
    ]
    .map(|(tool, family)| {
        (
            tool,
            family,
            "1",
            json!({"session_id": UNKNOWN_DS, "seq": 1}),
        )
    });
    for (tool, family, which, arguments) in artifacts_show.into_iter().chain(seq_shows) {
        let cli = env.cli(&["console", "dev", family, "show", UNKNOWN_DS, which]);
        let mcp = env.mcp(tool, arguments);
        let (exit, kind) = assert_parity(tool, &cli, &mcp, &oracle);
        assert_eq!((exit, kind.as_str()), (5, "not_found"), "{tool}");
        assert_same_problem(
            tool,
            &cli,
            console.get(
                &format!("/dev/v1/sessions/{UNKNOWN_DS}/{family}/{which}"),
                &token,
            ),
        );
    }
    assert_eq!(sessions(), (200, before), "nothing created");
}
