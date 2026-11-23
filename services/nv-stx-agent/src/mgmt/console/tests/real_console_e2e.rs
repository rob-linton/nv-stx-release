//! WP-D0-09 slice 2b: `POST /v1/system/console-bindings` against the REAL `nv-stx-console serve` process, not the
//! slice-2a double. The agent half is the slice-2a path in process (the real router, host journal, key store, CSR by
//! MK, pinned TLS 1.3, §3.4.2 body, 201 checks, seal, batch 2); the console half is the shipping binary, run as a child
//! with its own state directory, so the card's exact field set meets the console's `deny_unknown_fields` parser
//! (#1123's review L5).
//!
//! The console binary: both services are binary-only packages, so neither can link the other. Each test binary builds
//! it once ([`console_bin`]) with the cargo that runs the tests (`$CARGO`), into the same target directory, and takes
//! the executable from cargo's own `compiler-artifact` message (never a guessed `target/debug` path). cargo releases
//! the build-directory lock before it runs test binaries, so the nested build does not wait on the outer one; the build
//! is bounded (`node_e2e`'s `BUILD_TIMEOUT`, shared with the node real stack's nv-stxctl build) and a timeout or
//! failure PANICS (never a skip).
//!
//! The operator path to the pin: `serve` writes its TLS anchor as DER to `<state-dir>/console-tls.der`, and
//! `nv-stx-console pin` prints its SHA-256; the tests hash that file themselves and check `pin` against it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use nv_stx_identity::tls::console::{ConsolePin as TlsPin, console_client_config};
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use super::*;

/// How long `serve` may take to answer on its port.
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);
/// The console administrator `init` creates.
const ADMIN: &str = "console-admin";
/// The name cards reach the console by (`serve --name`): an IP literal, so the card's IP-SAN path is the one proven.
const NAME: &str = "127.0.0.1";
/// How many ports a console start tries when `serve` finds the one picked taken.
const PORT_ATTEMPTS: usize = 8;

/// Whether process `pid` holds the socket listening on `127.0.0.1:port`: the inode of the `/proc/net/tcp` row in
/// state `0A` (LISTEN; the address in host byte order, the port in hex) is one of `/proc/<pid>/fd`'s sockets.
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
    fds.flatten().any(|fd| {
        std::fs::read_link(fd.path())
            .is_ok_and(|target| sockets.iter().any(|s| target.as_os_str() == s.as_str()))
    })
}

/// A port for `serve --listen`, claimed and held until this test binary exits (`nv_stx_testkit::ports`): outside the
/// kernel's ephemeral range, so no `:0` bind or connect is handed it, and flocked, so no cooperating test picks it.
/// [`RealConsole::start`] still moves to another port when something that does not claim has taken this one.
fn pick_port() -> u16 {
    nv_stx_testkit::ports::claim_port()
        .unwrap_or_else(|e| panic!("harness: no port for serve --listen (NO DATA): {e}"))
        .keep()
}

/// The `nv-stx-console` executable, built once per test binary (the node e2e's nested build).
fn console_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| crate::mgmt::node_e2e::build_bin("nv-stx-console", "nv-stx-console"))
}

/// A running `nv-stx-console serve`, killed and its directory removed on drop.
struct RealConsole {
    child: Child,
    dir: PathBuf,
    port: u16,
    cert_der: Vec<u8>,
}

impl Drop for RealConsole {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl RealConsole {
    /// `init` (the password on stdin, never argv), then `serve --listen 127.0.0.1:<free port> --name 127.0.0.1`.
    fn start(tag: &str) -> Self {
        let bin = console_bin();
        let dir = std::env::temp_dir().join(format!(
            "nvstx-real-console-{}-{}-{tag}",
            std::process::id(),
            {
                static N: AtomicU32 = AtomicU32::new(0);
                N.fetch_add(1, Ordering::Relaxed)
            }
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("state");
        let mut init = Command::new(bin)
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
            "console init: {} {}",
            o.status,
            String::from_utf8_lossy(&o.stderr)
        );
        // the console reports neither its bound port nor accepts :0 usefully (its origin carries the --listen port),
        // so a port is picked here; one another process took before serve bound it is replaced by another
        let (port, child) = (0..PORT_ATTEMPTS)
            .find_map(|_| {
                let port = pick_port();
                Self::serve_on(&dir, port).map(|child| (port, child))
            })
            .unwrap_or_else(|| {
                panic!(
                    "console serve found {PORT_ATTEMPTS} ports taken: {}",
                    Self::log_of(&dir)
                )
            });
        Self {
            child,
            dir,
            port,
            cert_der: std::fs::read(state.join("console-tls.der")).unwrap(),
        }
    }

    /// `serve --listen 127.0.0.1:<port> --name 127.0.0.1` over `<dir>/state`, its output appended to `serve.log`.
    fn spawn_serve(dir: &Path, port: u16) -> Child {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("serve.log"))
            .unwrap();
        Command::new(console_bin())
            .args(["serve", "--state-dir"])
            .arg(dir.join("state"))
            .args(["--listen", &format!("127.0.0.1:{port}"), "--name", NAME])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap()
    }

    /// Stops `serve` and starts it again over the same state directory and port (a console restart).
    fn restart(&mut self) {
        self.stop();
        self.serve_again();
    }

    /// Stops `serve` (the process dies; its connections drop).
    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Starts `serve` again over the same state directory and port, after [`Self::stop`].
    fn serve_again(&mut self) {
        // the card knows the console by this port: while another process holds it, wait for it rather than move
        let deadline = Instant::now() + SERVE_TIMEOUT;
        loop {
            if let Some(child) = Self::serve_on(&self.dir, self.port) {
                self.child = child;
                return;
            }
            assert!(
                Instant::now() < deadline,
                "port {} still taken after {SERVE_TIMEOUT:?}: {}",
                self.port,
                self.log()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// `nv-stx-console pin --state-dir <dir>`: the `ca_sha256` the operator registers a card with.
    fn pin(&self) -> String {
        let o = Command::new(console_bin())
            .args(["pin", "--state-dir"])
            .arg(self.dir.join("state"))
            .output()
            .unwrap();
        assert!(o.status.success(), "console pin: {}", o.status);
        let out = String::from_utf8(o.stdout).unwrap();
        out.strip_prefix("ca_sha256 ")
            .and_then(|s| s.strip_suffix('\n'))
            .unwrap_or_else(|| panic!("console pin printed {out:?}"))
            .to_owned()
    }

    /// Starts `serve` on `port` and waits until it has written its certificate and answers there: `None` when it
    /// exited because the port was taken (its `console.api bind …: address in use`, in the log written since this
    /// start). Any other exit panics.
    fn serve_on(dir: &Path, port: u16) -> Option<Child> {
        let from = Self::log_of(dir).len();
        let mut child = Self::spawn_serve(dir, port);
        let deadline = Instant::now() + SERVE_TIMEOUT;
        let cert = dir.join("state").join("console-tls.der");
        loop {
            if let Some(st) = child.try_wait().unwrap() {
                let log = Self::log_of(dir);
                if log
                    .get(from..)
                    .is_some_and(|l| l.contains("address in use"))
                {
                    return None;
                }
                panic!("console serve exited ({st}): {log}");
            }
            // never "something answers on the port": another process listening there answers too, before serve has
            // even reached its bind (a restart's certificate already exists)
            if cert.is_file() && listens_on(child.id(), port) {
                return Some(child);
            }
            assert!(
                Instant::now() < deadline,
                "console serve did not answer on {port}: {}",
                Self::log_of(dir)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn log(&self) -> String {
        Self::log_of(&self.dir)
    }

    fn log_of(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("serve.log")).unwrap_or_default()
    }

    fn url(&self) -> String {
        format!("https://{NAME}:{}", self.port)
    }

    /// The anchor the operator pins: SHA-256 of `console-tls.der` (the console's TLS anchor, which signs its leaf).
    fn anchor_sha256(&self) -> [u8; 32] {
        sha256(&self.cert_der)
    }

    /// The console's store journal bytes (its only durable state for authorizations).
    fn store_bytes(&self) -> Vec<u8> {
        std::fs::read(self.dir.join("state").join("console.journal")).unwrap()
    }

    /// One HTTP/1.1 request to `console.api` over the same pinned TLS 1.3 profile the card uses.
    fn ask(&self, req: String) -> (u16, String) {
        let pin = TlsPin {
            anchor_sha256: self.anchor_sha256(),
            spki_sha256: None,
            identity: NAME.to_owned(),
        };
        let port = self.port;
        rt().block_on(async move {
            let cfg = console_client_config(pin).unwrap();
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let mut tls = TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::try_from(NAME.to_owned()).unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            let _ = tls.read_to_end(&mut out).await;
            let text = String::from_utf8(out).unwrap();
            let status = text[9..12].parse().unwrap();
            let body = text.split_once("\r\n\r\n").unwrap().1.to_owned();
            (status, body)
        })
    }

    /// The console administrator's access token (`POST /v1/auth/sessions`).
    fn admin_token(&self) -> String {
        let body = serde_json::json!({"mechanism": "local", "username": ADMIN, "password": PW})
            .to_string();
        let (st, body) = self.ask(format!(
            "POST /v1/auth/sessions HTTP/1.1\r\nhost: {NAME}:{}\r\ncontent-type: application/json\r\n\
             content-length: {}\r\n\r\n{body}",
            self.port,
            body.len()
        ));
        assert_eq!(st, 201, "console login: {body}");
        json(&body)["access_token"].as_str().unwrap().to_owned()
    }

    /// The administrator's view: the pending authorizations with this user code.
    fn lookup(&self, token: &str, user_code: &str) -> serde_json::Value {
        let (st, body) = self.ask(format!(
            "GET /v1/system/device-authorizations?user_code={user_code} HTTP/1.1\r\nhost: {NAME}:{}\r\n\
             authorization: Bearer {token}\r\n\r\n",
            self.port
        ));
        assert_eq!(st, 200, "console lookup: {body}");
        json(&body)
    }

    /// The administrator approves `dz` for `fingerprint` and `nonce_sha256` (the card's register answer's
    /// `request_nonce_sha256`) with `actions` (§3.4.3).
    fn approve(
        &self,
        token: &str,
        dz: &str,
        fingerprint: &str,
        nonce_sha256: &str,
        actions: &[&str],
    ) -> (u16, String) {
        let body = serde_json::json!({
            "expected_fingerprint": fingerprint,
            "expected_request_nonce_sha256": nonce_sha256,
            "delegated_actions": actions,
            "reason": "e2e",
        })
        .to_string();
        self.approve_body(token, dz, &body)
    }

    /// `POST …/{dz}/approve` with `body` as given (a malformed one included).
    fn approve_body(&self, token: &str, dz: &str, body: &str) -> (u16, String) {
        self.ask(format!(
            "POST /v1/system/device-authorizations/{dz}/approve HTTP/1.1\r\nhost: {NAME}:{}\r\n\
             authorization: Bearer {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            self.port,
            body.len()
        ))
    }

    /// The administrator denies `dz` (§3.4.3).
    fn deny(&self, token: &str, dz: &str) -> (u16, String) {
        let body = serde_json::json!({"reason": "e2e"}).to_string();
        self.ask(format!(
            "POST /v1/system/device-authorizations/{dz}/deny HTTP/1.1\r\nhost: {NAME}:{}\r\n\
             authorization: Bearer {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            self.port,
            body.len()
        ))
    }

    /// The console's registry entry for `node`.
    fn registered_device(&self, token: &str, node: &NodeId) -> (u16, String) {
        self.ask(format!(
            "GET /v1/system/registered-devices/{} HTTP/1.1\r\nhost: {NAME}:{}\r\n\
             authorization: Bearer {token}\r\n\r\n",
            node.to_text(),
            self.port
        ))
    }

    /// `POST /v1/system/registered-devices/{node}/credentials/revoke` with a reason (the console administrator's
    /// revoke, SEAM-23 §3.6.2).
    fn revoke_device(&self, token: &str, node: &NodeId) -> (u16, String) {
        let body = r#"{"reason":"e2e revoke"}"#;
        self.ask(format!(
            "POST /v1/system/registered-devices/{}/credentials/revoke HTTP/1.1\r\nhost: {NAME}:{}\r\n\
             authorization: Bearer {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            node.to_text(),
            self.port,
            body.len()
        ))
    }

    /// `PATCH /v1/system/registered-devices/{node}` at `If-Match: "r<revision>"` with the JSON `body`.
    fn patch_device(&self, token: &str, node: &NodeId, revision: u64, body: &str) -> (u16, String) {
        self.ask(format!(
            "PATCH /v1/system/registered-devices/{} HTTP/1.1\r\nhost: {NAME}:{}\r\n\
             authorization: Bearer {token}\r\nif-match: \"r{revision}\"\r\ncontent-type: application/json\r\n\
             content-length: {}\r\n\r\n{body}",
            node.to_text(),
            self.port,
            body.len()
        ))
    }

    /// `PUT /v1/system/registered-devices/{node}/desired-state` at `If-Match: "r<revision>"` with the JSON `body`
    /// (WP-D1-01 T5).
    fn put_desired(&self, token: &str, node: &NodeId, revision: u64, body: &str) -> (u16, String) {
        self.ask(format!(
            "PUT /v1/system/registered-devices/{}/desired-state HTTP/1.1\r\nhost: {NAME}:{}\r\n\
             authorization: Bearer {token}\r\nif-match: \"r{revision}\"\r\ncontent-type: application/json\r\n\
             content-length: {}\r\n\r\n{body}",
            node.to_text(),
            self.port,
            body.len()
        ))
    }

    /// `GET /v1/system/registered-devices/{node}/desired-state` (WP-D1-01 T5).
    fn get_desired(&self, token: &str, node: &NodeId) -> (u16, String) {
        self.ask(format!(
            "GET /v1/system/registered-devices/{}/desired-state HTTP/1.1\r\nhost: {NAME}:{}\r\n\
             authorization: Bearer {token}\r\n\r\n",
            node.to_text(),
            self.port
        ))
    }

    /// The single pending authorization under `user_code`: its dz text.
    fn dz_of(&self, token: &str, user_code: &str) -> String {
        let view = self.lookup(token, user_code);
        assert_eq!(view["items"].as_array().unwrap().len(), 1, "{view}");
        view["items"][0]["device_authorization_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

/// The e2e poller: 100 ms units, so the console's 5 s interval is 500 ms.
const E2E: PollTiming = PollTiming {
    unit: Duration::from_millis(100),
    grace: Duration::from_secs(600),
};

/// The e2e channel backoff (S1.9 C1b-2): 100 ms doubling to 500 ms, so a restart is reconnected within a second.
const E2E_CHANNEL: ChannelTiming = ChannelTiming {
    backoff_base: Duration::from_millis(100),
    backoff_cap: Duration::from_millis(500),
    renew_below: None,
};

/// The console's view of `node`'s channel (R-C8): `channel.state` of its registered-devices item.
fn console_channel(console: &RealConsole, token: &str, node: &NodeId) -> String {
    let (st, body) = console.registered_device(token, node);
    assert_eq!(st, 200, "registered device: {body}");
    json(&body)["channel"]["state"]
        .as_str()
        .unwrap_or_else(|| panic!("no channel.state in {body}"))
        .to_owned()
}

/// Waits up to 30 s for `cond`.
fn wait_for(what: &str, console: &RealConsole, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond() {
        assert!(
            Instant::now() < deadline,
            "{what}: not reached in 30 s; console log: {}",
            console.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Register, approve `observe` with the card's fingerprint, and wait for the card to activate: the binding ID.
fn activate_on(card: &RealCard, console: &RealConsole, last: u8) -> String {
    activate_with(card, console, last, &["observe"])
}

/// [`activate_on`], approving `actions`.
fn activate_with(card: &RealCard, console: &RealConsole, last: u8, actions: &[&str]) -> String {
    let (st, out) = card.register(
        KEY,
        &register_body(&console.url(), &console.anchor_sha256()),
    );
    assert_eq!(st, 202, "{out}\nconsole log: {}", console.log());
    let v = json(&out);
    let binding_id = v["binding_id"].as_str().unwrap().to_owned();
    let token = console.admin_token();
    let dz = console.dz_of(&token, v["user_code"].as_str().unwrap());
    let (st, body) = console.approve(
        &token,
        &dz,
        &card.fingerprint(last),
        v["request_nonce_sha256"].as_str().unwrap(),
        actions,
    );
    assert_eq!(st, 200, "approve: {body}");
    wait_state(card, &binding_id, BindingState::Active, console);
    binding_id
}

/// Waits up to 30 s for the card's latest `0x8021` of `binding_id` to be `state`.
fn wait_state(card: &RealCard, binding_id: &str, state: BindingState, console: &RealConsole) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let latest = find_latest(card, binding_id).map(|b| b.state);
        if latest == Some(state) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the binding is {latest:?}, not {state:?}, after 30 s; console log: {}",
            console.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A card over a real journal and key store in `d`, claimed, with its node admin's bearer.
struct RealCard {
    host: Arc<ClaimHost>,
    journal: Arc<Mutex<FaultJournal>>,
    keys: Keys,
    admin: String,
}

fn real_card(d: &Path, last: u8) -> RealCard {
    real_card_timed(d, last, QUIET)
}

fn real_card_timed(d: &Path, last: u8, timing: PollTiming) -> RealCard {
    real_card_with(d, last, timing, None)
}

/// [`real_card_timed`], its channel reading the node's mode from `devmode` (T6c); its data stack reads down.
fn real_card_with(
    d: &Path,
    last: u8,
    timing: PollTiming,
    devmode: Option<Arc<crate::devmode::DevMode>>,
) -> RealCard {
    real_card_probed(
        d,
        last,
        timing,
        devmode,
        crate::mgmt::data_stack::DataStack::new(Arc::new(|| false)),
    )
}

/// [`real_card_with`], its HELLO key 20.2, its session's watch and its `GET /v1/readiness` `data` all from
/// `data_stack` (WP-D1-04 task 3), as the agent wires them.
fn real_card_probed(
    d: &Path,
    last: u8,
    timing: PollTiming,
    devmode: Option<Arc<crate::devmode::DevMode>>,
    data_stack: Arc<crate::mgmt::data_stack::DataStack>,
) -> RealCard {
    let fj = Arc::new(Mutex::new(FaultJournal {
        store: Store::open_settled(&jdir(d), *node(last).as_bytes()).unwrap(),
        fail_next: false,
        force_read_only: false,
    }));
    let j: Arc<Mutex<dyn Journal>> = fj.clone();
    let keys = keys_in(d);
    let console = open_console(&j, &keys, Arc::new(FixedEpoch(KEY_EPOCH)), WALL_MS, timing)
        .unwrap()
        .with_channel_timing(E2E_CHANNEL)
        .with_devmode(devmode)
        .with_data_stack(Arc::clone(&data_stack));
    let host = Arc::new(
        ClaimHost::open(j, node(last), WALL_MS)
            .unwrap()
            .0
            .with_console(Some(Arc::new(console)))
            .with_data_stack(Some(data_stack)),
    );
    let _restricted = local_claim(&host);
    let admin = format!("Bearer {}", login(&host));
    RealCard {
        host,
        journal: fj,
        keys,
        admin,
    }
}

impl RealCard {
    fn register(&self, key: &str, body: &str) -> (u16, String) {
        let (st, _, out) = ask_on(
            &self.host,
            Authority::Node,
            &register(Some(&self.admin), Some(key), body, None),
        );
        (st, out)
    }

    fn record_types(&self) -> Vec<u16> {
        self.journal
            .lock()
            .unwrap()
            .frames()
            .iter()
            .map(|f| f.record_type)
            .collect()
    }

    fn last_claim(&self) -> ConsoleClaim {
        self.journal
            .lock()
            .unwrap()
            .frames()
            .iter()
            .rev()
            .filter(|f| f.record_type == CLAIM_RECORD_TYPE)
            .find_map(|f| decode_console_claim(&f.payload, f.payload_version).ok())
            .unwrap()
    }

    fn fingerprint(&self, last: u8) -> String {
        let spki = self.keys.public_key_spki(MK_KEY_NAME).unwrap();
        NodeFingerprint::compute(node(last).as_bytes(), &spki)
            .unwrap()
            .display()
    }
}

fn register_body(url: &str, anchor: &[u8; 32]) -> String {
    format!(
        r#"{{"console_url":"{url}","expected_trust":{{"ca_sha256":"{}"}}}}"#,
        hex(anchor)
    )
}

fn b64url(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(char::from(A[((n >> shift) & 63) as usize]));
            }
        }
    }
    out
}

/// ALLOW, end to end: the card's register reaches the real console, which accepts the card's exact §3.4.2 body and
/// answers 201; the card checks it, seals it and answers 202 with the user code, an https verification URI on the
/// console's origin, `console_identity` = `--name` and the card's nvfp1 fingerprint; the journal holds batch 1 and
/// batch 2 (claim state 2). The console administrator, through the console's own API, finds a pending authorization
/// under that user code with this card's node, fingerprint and g; the dz the card sealed is that authorization's. The
/// device code (opened from the seal) appears nowhere in the 202.
#[test]
fn register_against_the_real_console_answers_202_and_the_console_holds_the_same_authorization() {
    let started = Instant::now();
    let console = RealConsole::start("allow");
    let d = tmp("real-allow");
    let card = real_card(&d.0, 0x31);
    let store_before = console.store_bytes();
    let before = card.record_types().len();
    let (st, out) = card.register(
        KEY,
        &register_body(&console.url(), &console.anchor_sha256()),
    );
    assert_eq!(
        st,
        202,
        "card register against the real console: {out}\nconsole log: {}",
        console.log()
    );
    let v = json(&out);
    let o = v.as_object().unwrap();
    assert_eq!(o.len(), 13, "{out}");
    assert!(!o.contains_key("device_code"), "{out}");
    assert!(o.contains_key("request_nonce_sha256"), "{out}");
    assert_eq!(
        (v["binding_generation"].as_str(), v["state"].as_str()),
        (Some("1"), Some("pending"))
    );
    let user_code = v["user_code"].as_str().unwrap().to_owned();
    let origin = console.url();
    let uri = v["verification_uri"].as_str().unwrap();
    assert!(
        uri.starts_with(&format!("{origin}/")),
        "{uri} is not on {origin}"
    );
    assert!(
        v["verification_uri_complete"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{origin}/")),
        "{out}"
    );
    assert_eq!(v["console_identity"], NAME);
    assert_eq!(v["console_role"], "pdk");
    let fp = card.fingerprint(0x31);
    assert!(fp.starts_with("nvfp1:"), "{fp}");
    assert_eq!(v["fingerprint"], fp);
    assert_eq!(v["expires_in"], 900);

    // the card's journal: batch 1 (binding, pending claim, audit), then batch 2 (the claim at rev 2, authorized, and
    // the 202's idempotency record)
    assert_eq!(
        card.record_types()[before..],
        [
            BINDING_RECORD_TYPE,
            CLAIM_RECORD_TYPE,
            AUDIT_RECORD,
            CLAIM_RECORD_TYPE,
            IDEMPOTENCY_RECORD
        ]
    );
    let claim = card.last_claim();
    assert_eq!((claim.state, claim.rev), (ClaimState::Authorized, 2));
    let sealed = claim.sealed.clone().unwrap();
    let opened = console_seal::open(
        card.keys.as_ref(),
        &console_seal::SealContext {
            kind: ConsoleClaimKind::ConsolePairing,
            node_id: *node(0x31).as_bytes(),
            claim_id: claim.claim_id,
            binding_id: claim.binding_id,
            request_id: claim.request_id,
        },
        KEY_EPOCH,
        &sealed,
    )
    .unwrap();
    // the device code never reached the 202 (base64url as the console sent it, or its standard base64 form)
    let dc = &opened.device_code[..];
    assert!(
        !out.contains(&b64url(dc)),
        "the 202 carries the device code"
    );
    assert!(!out.contains(&crate::mgmt::console_contact::b64(dc)));

    // the console's own view, as its administrator
    assert_ne!(
        console.store_bytes(),
        store_before,
        "the console journalled the authorization"
    );
    let token = console.admin_token();
    let view = console.lookup(&token, &user_code);
    let items = view["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{view}");
    let a = &items[0];
    assert_eq!(a["state"], "pending", "{view}");
    assert_eq!(a["fingerprint"], fp.as_str(), "{view}");
    assert_eq!(a["node_id"], node(0x31).to_text().as_str(), "{view}");
    assert_eq!(a["binding_generation"], 1, "{view}");
    assert_eq!(
        a["device_authorization_id"],
        nv_stx_types::id::DeviceAuthorizationId::from_bytes(opened.dz)
            .unwrap()
            .to_text()
            .as_str(),
        "the dz the card sealed is the console's authorization"
    );
    assert_eq!(
        a["requested_actions"].as_array().unwrap().len(),
        ActionGroup::DEFAULT_CEILING.len(),
        "{view}"
    );
    let view_text = view.to_string();
    assert!(
        !view_text.contains(&b64url(dc)),
        "the console's view carries the device code"
    );
    tracing::info!(
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "console e2e: allow done"
    );
}

/// DENY, paired: a wrong anchor pin (one flipped byte of the real console's `ca_sha256`) is 401
/// `ID_CERT_CHAIN_INVALID` against the same real console; the card journals batch 1 only and the console's store is
/// byte-identical (no authorization, no request reached it). ALLOW on the same card and console: the true pin is 202 at
/// the next g, the console's store grows and its administrator finds the new user code.
#[test]
fn a_wrong_pin_against_the_real_console_is_refused_and_the_console_records_nothing() {
    let console = RealConsole::start("deny");
    let d = tmp("real-deny");
    let card = real_card(&d.0, 0x32);
    let mut wrong = console.anchor_sha256();
    wrong[0] ^= 0x01;
    let store_before = console.store_bytes();
    let before = card.record_types().len();
    let (st, out) = card.register(KEY, &register_body(&console.url(), &wrong));
    assert_eq!(
        (st, detail(&out).as_str()),
        (401, "ID_CERT_CHAIN_INVALID"),
        "{out}"
    );
    assert_eq!(
        card.record_types()[before..],
        [BINDING_RECORD_TYPE, CLAIM_RECORD_TYPE, AUDIT_RECORD],
        "batch 1 only"
    );
    let claim = card.last_claim();
    assert_eq!(
        (claim.state, claim.rev, claim.sealed),
        (ClaimState::Pending, 1, None)
    );
    assert_eq!(
        console.store_bytes(),
        store_before,
        "the console recorded nothing"
    );

    // the paired ALLOW: the true pin, a new key, the next g
    let (st, out) = card.register(
        "ik_console_register_0002",
        &register_body(&console.url(), &console.anchor_sha256()),
    );
    assert_eq!(st, 202, "{out}\nconsole log: {}", console.log());
    let v = json(&out);
    assert_eq!(v["binding_generation"], "2");
    assert_ne!(
        console.store_bytes(),
        store_before,
        "the console journalled the ALLOW"
    );
    let token = console.admin_token();
    let view = console.lookup(&token, v["user_code"].as_str().unwrap());
    assert_eq!(view["items"].as_array().unwrap().len(), 1, "{view}");
    assert_eq!(view["items"][0]["binding_generation"], 2, "{view}");
    assert_eq!(
        view["items"][0]["fingerprint"],
        card.fingerprint(0x32).as_str(),
        "{view}"
    );
}

/// nv-stx3's SEAM-23 ruling on #1131 (the console keeps its leaf and reuses it while valid), end to end on the real
/// binary. ALLOW: the card registers with the pin `nv-stx-console pin` prints (checked against the file's SHA-256);
/// the console restarts (stop, serve over the same state); the same card with the pin taken before the restart
/// registers again, 202 at the next g, and the leaf on disk is byte-identical. DENY: that pin against another console
/// (a different certificate) is 401 `ID_CERT_CHAIN_INVALID`, and that console records nothing.
#[test]
fn a_card_pinned_before_a_console_restart_is_accepted_after_it_and_refused_by_another_console() {
    let mut console = RealConsole::start("restart");
    let d = tmp("real-restart");
    let card = real_card(&d.0, 0x33);
    let bound = console.anchor_sha256();
    assert_eq!(console.pin(), hex(&bound), "pin prints the file's SHA-256");
    let (st, out) = card.register(KEY, &register_body(&console.url(), &bound));
    assert_eq!(st, 202, "{out}\nconsole log: {}", console.log());

    console.restart();
    let again = std::fs::read(console.dir.join("state").join("console-tls.der")).unwrap();
    assert!(
        again == console.cert_der,
        "the restarted console re-issued its certificate"
    );
    assert_eq!(console.pin(), hex(&bound));
    let (st, out) = card.register(
        "ik_console_register_0002",
        &register_body(&console.url(), &bound),
    );
    assert_eq!(
        st,
        202,
        "after the restart: {out}\nconsole log: {}",
        console.log()
    );
    assert_eq!(json(&out)["binding_generation"], "2", "{out}");

    // DENY: the same pin against a console with a different certificate
    let other = RealConsole::start("restart-other");
    assert_ne!(other.anchor_sha256(), bound);
    let store_before = other.store_bytes();
    let (st, out) = card.register(
        "ik_console_register_0003",
        &register_body(&other.url(), &bound),
    );
    assert_eq!(
        (st, detail(&out).as_str()),
        (401, "ID_CERT_CHAIN_INVALID"),
        "{out}"
    );
    assert_eq!(
        other.store_bytes(),
        store_before,
        "the other console recorded nothing"
    );
}

/// The card's own view of `binding_id` (`GET /v1/system/console-bindings/{id}` as node.admin).
fn card_view(card: &RealCard, binding_id: &str) -> serde_json::Value {
    let req = format!(
        "GET /v1/system/console-bindings/{binding_id} HTTP/1.1\r\nhost: node\r\nauthorization: {}\r\n\r\n",
        card.admin
    );
    let (st, _, body) = ask_on(&card.host, Authority::Node, req.as_bytes());
    assert_eq!(st, 200, "card view: {body}");
    json(&body)
}

/// The latest `0x8021` of `binding_id` in the card's journal.
fn latest_binding(card: &RealCard, binding_id: &str) -> ConsoleBinding {
    find_latest(card, binding_id).unwrap()
}

fn find_latest(card: &RealCard, binding_id: &str) -> Option<ConsoleBinding> {
    card.journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .rev()
        .filter(|f| f.record_type == BINDING_RECORD_TYPE)
        .filter_map(|f| decode_binding(&f.payload, f.payload_version).ok())
        .find(|b| b.binding_id.to_text() == binding_id)
}

/// Slice 3b e2e 1, ALLOW: register against the real console, its administrator approves two groups with the card's
/// fingerprint, and the card's own poller (100 ms units, so the console's 5 s interval is 500 ms) redeems and
/// activates. The card's journal after the register's two batches holds exactly [0x8021 active, 0x8020,
/// con.binding.activated]; the active record's chain is [leaf, CA] with the leaf over the card's MK; the console's
/// registry shows this node at the same g with credential_generation 1 and the approved groups; the card's view says
/// `active`, the claim `consumed`. The poller stops (no further redeem; the console's store is unchanged after it).
#[test]
fn register_then_admin_approves_then_the_card_activates() {
    let started = Instant::now();
    let console = RealConsole::start("approve");
    let d = tmp("real-approve");
    let card = real_card_timed(&d.0, 0x34, E2E);
    let before = card.record_types().len();
    let (st, out) = card.register(
        KEY,
        &register_body(&console.url(), &console.anchor_sha256()),
    );
    assert_eq!(st, 202, "{out}\nconsole log: {}", console.log());
    let v = json(&out);
    let binding_id = v["binding_id"].as_str().unwrap().to_owned();
    let user_code = v["user_code"].as_str().unwrap().to_owned();
    let token = console.admin_token();
    let dz = console.dz_of(&token, &user_code);
    let fp = card.fingerprint(0x34);

    // the card polls a pending authorization and journals nothing while it waits
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        card.record_types().len(),
        before + 5,
        "pending: nothing journalled"
    );
    assert_eq!(
        latest_binding(&card, &binding_id).state,
        BindingState::Pending
    );

    let (st, body) = console.approve(
        &token,
        &dz,
        &fp,
        v["request_nonce_sha256"].as_str().unwrap(),
        &["observe", "packages"],
    );
    assert_eq!(st, 200, "approve: {body}");
    wait_state(&card, &binding_id, BindingState::Active, &console);
    assert_eq!(
        card.record_types()[before..],
        [
            BINDING_RECORD_TYPE,
            CLAIM_RECORD_TYPE,
            AUDIT_RECORD,
            CLAIM_RECORD_TYPE,
            IDEMPOTENCY_RECORD,
            BINDING_RECORD_TYPE,
            CONSUMED_RECORD_TYPE,
            AUDIT_RECORD
        ]
    );
    let active = latest_binding(&card, &binding_id);
    let e = active.established.clone().unwrap();
    assert_eq!(active.binding_generation, 1);
    assert_eq!((e.credential_generation, e.delegation_revision), (1, 1));
    assert_eq!(
        e.delegated_actions,
        vec![ActionGroup::Observe, ActionGroup::Packages]
    );
    assert_eq!(e.credential_chain.len(), 2);
    let mk = card.keys.public_key_spki(MK_KEY_NAME).unwrap();
    assert_eq!(
        nv_stx_identity::peer_binding::leaf_spki(&e.credential_chain[0]).unwrap(),
        mk,
        "the delivered leaf certifies the card's MK"
    );

    // the console's registry, as its administrator
    let (st, body) = console.registered_device(&token, &node(0x34));
    assert_eq!(st, 200, "registered device: {body}");
    let dev = json(&body);
    assert_eq!(dev["binding_generation"], 1, "{dev}");
    assert_eq!(dev["credential_generation"], 1, "{dev}");
    assert_eq!(dev["fingerprint"], fp.as_str(), "{dev}");
    assert_eq!(
        dev["delegated_actions"],
        serde_json::json!(["observe", "packages"]),
        "{dev}"
    );

    // the card's view
    let view = card_view(&card, &binding_id);
    assert_eq!(view["state"], "active", "{view}");
    assert_eq!(view["credential_generation"], "1", "{view}");
    assert_eq!(view["enrollment"]["state"], "consumed", "{view}");
    assert_eq!(view["console_identity"], NAME, "{view}");

    // S1.9 C1b-2 ALLOW (R-C6, R-C8, R-C9): the activated binding's channel connects to the real console, over the
    // card's management credential and pin; both views say so
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x34)) == "connected"
    });

    // polling stopped: nothing more reaches the console or the journal (the channel's first HELLO pinned the binding
    // ID in the console's store above, so the store is now quiet)
    let n = card.record_types().len();
    let store = console.store_bytes();
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(card.record_types().len(), n);
    assert_eq!(
        console.store_bytes(),
        store,
        "the stopped poller sent nothing"
    );
    assert_eq!(card.host.console.as_ref().unwrap().polling(), None);
    tracing::info!(
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "console e2e: approve done"
    );
}

/// Slice 3b e2e 2, DENY: the console's administrator denies the authorization (`/deny`), and the card's next redeem
/// gets 403 `CON_AUTHORIZATION_DENIED`: the card journals exactly [0x8021 removed, 0x8023 failed + cause,
/// con.binding.removed], never a 0x8020, and the view says `removed` with the claim `failed`/`denied`. The console
/// registers no device for this node. The paired ALLOW is e2e 1 (same console binary and card path, approve instead
/// of deny).
#[test]
fn register_then_admin_denies_then_the_claim_fails() {
    let console = RealConsole::start("deny-redeem");
    let d = tmp("real-deny-redeem");
    let card = real_card_timed(&d.0, 0x35, E2E);
    let before = card.record_types().len();
    let (st, out) = card.register(
        KEY,
        &register_body(&console.url(), &console.anchor_sha256()),
    );
    assert_eq!(st, 202, "{out}\nconsole log: {}", console.log());
    let v = json(&out);
    let binding_id = v["binding_id"].as_str().unwrap().to_owned();
    let token = console.admin_token();
    let dz = console.dz_of(&token, v["user_code"].as_str().unwrap());
    let (st, body) = console.deny(&token, &dz);
    assert_eq!(st, 200, "deny: {body}");
    wait_state(&card, &binding_id, BindingState::Removed, &console);
    assert_eq!(
        card.record_types()[before..],
        [
            BINDING_RECORD_TYPE,
            CLAIM_RECORD_TYPE,
            AUDIT_RECORD,
            CLAIM_RECORD_TYPE,
            IDEMPOTENCY_RECORD,
            BINDING_RECORD_TYPE,
            CLAIM_RECORD_TYPE,
            AUDIT_RECORD
        ]
    );
    let claim = card.last_claim();
    assert_eq!(
        (claim.state, claim.rev, claim.cause),
        (ClaimState::Failed, 3, Some(ClaimCause::Denied))
    );
    assert_eq!(claim.sealed, None, "the failed claim drops the seal");
    let removed = latest_binding(&card, &binding_id);
    assert!(removed.established.is_none() && removed.reservation.is_none());
    let view = card_view(&card, &binding_id);
    assert_eq!(view["state"], "removed", "{view}");
    assert_eq!(view["enrollment"]["state"], "failed", "{view}");
    assert_eq!(view["enrollment"]["cause"], "denied", "{view}");
    let (st, body) = console.registered_device(&token, &node(0x35));
    assert_eq!(st, 404, "a denied card is not registered: {body}");
    let n = card.record_types().len();
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(card.record_types().len(), n, "polling stopped");
}

/// The console's view of authorization `dz`: its `state`.
fn authorization_state(console: &RealConsole, token: &str, dz: &str) -> String {
    let (st, body) = console.ask(format!(
        "GET /v1/system/device-authorizations/{dz} HTTP/1.1\r\nhost: {NAME}:{}\r\n\
         authorization: Bearer {token}\r\n\r\n",
        console.port
    ));
    assert_eq!(st, 200, "authorization: {body}");
    json(&body)["state"].as_str().unwrap().to_owned()
}

/// An approval body for `fingerprint` (delegating `observe`) with `nonce` as `expected_request_nonce_sha256`, or
/// without that member.
fn approval_text(fingerprint: &str, nonce: Option<&str>) -> String {
    let mut v = serde_json::json!({
        "expected_fingerprint": fingerprint,
        "delegated_actions": ["observe"],
        "reason": "e2e",
    });
    if let Some(n) = nonce {
        v["expected_request_nonce_sha256"] = serde_json::json!(n);
    }
    v.to_string()
}

/// A well-formed digest that is no card's here: the SHA-256 of 32 zero bytes.
fn foreign_digest() -> String {
    crate::mgmt::inventory::sha256_hex(&[0u8; 32])
}

/// SEAM-23 §3.4.3, EX-D0-05 (nv-stx3's ruling, 21 November 2026), ALLOW through the real card and the real console:
/// the card's register `202` carries `request_nonce_sha256`, 64 lowercase hex characters; before it is used, two
/// approvals with a foreign digest (the right fingerprint) are the console's `CON_FINGERPRINT_MISMATCH` and three
/// malformed ones (no member, uppercase, 63 characters) its 400 `ERR_MALFORMED_MESSAGE`, the authorization stays
/// pending and the card's binding pending through one of its polls. The approval with the digest the `202` printed then
/// approves, and the card redeems and activates end to end: so the malformed bodies were not counted (a third counted
/// mismatch would have expired it).
#[test]
fn apn_the_register_answers_digest_approves_and_the_card_activates() {
    let console = RealConsole::start("apn-allow");
    let d = tmp("real-apn-allow");
    let card = real_card_timed(&d.0, 0x3a, E2E);
    let (st, out) = card.register(
        KEY,
        &register_body(&console.url(), &console.anchor_sha256()),
    );
    assert_eq!(st, 202, "{out}\nconsole log: {}", console.log());
    let v = json(&out);
    let binding_id = v["binding_id"].as_str().unwrap().to_owned();
    let digest = v["request_nonce_sha256"].as_str().unwrap().to_owned();
    assert!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "{digest}"
    );
    let token = console.admin_token();
    let dz = console.dz_of(&token, v["user_code"].as_str().unwrap());
    let fp = card.fingerprint(0x3a);
    for _ in 0..2 {
        let (st, body) =
            console.approve_body(&token, &dz, &approval_text(&fp, Some(&foreign_digest())));
        assert_eq!(st, 403, "{body}");
        assert_eq!(
            json(&body)["detail_code"],
            "CON_FINGERPRINT_MISMATCH",
            "{body}"
        );
    }
    for nonce in [
        None,
        Some(digest.to_ascii_uppercase()),
        Some(digest[..63].to_owned()),
    ] {
        let (st, body) = console.approve_body(&token, &dz, &approval_text(&fp, nonce.as_deref()));
        assert_eq!(st, 400, "{nonce:?}: {body}");
        assert_eq!(
            json(&body)["detail_code"],
            "ERR_MALFORMED_MESSAGE",
            "{body}"
        );
    }
    assert_eq!(authorization_state(&console, &token, &dz), "pending");
    // the card polls once meanwhile (500 ms units) and stays pending
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(
        latest_binding(&card, &binding_id).state,
        BindingState::Pending
    );
    let (st, body) = console.approve(&token, &dz, &fp, &digest, &["observe"]);
    assert_eq!(st, 200, "approve: {body}");
    assert_eq!(json(&body)["state"], "approved", "{body}");
    wait_state(&card, &binding_id, BindingState::Active, &console);
    let (st, body) = console.registered_device(&token, &node(0x3a));
    assert_eq!(st, 200, "{body}");
    assert_eq!(json(&body)["fingerprint"], fp.as_str(), "{body}");
}

/// SEAM-23 §3.4.3, EX-D0-05 (nv-stx3's ruling, 21 November 2026), DENY through the real card and the real console: an
/// approval with the right fingerprint and a well-formed digest that is not the card's (another nonce's digest, then
/// the hex of 32 bytes the card never sent) is `CON_FINGERPRINT_MISMATCH`, nothing is approved and the card journals
/// nothing (its binding pending, its claim authorized); the third such mismatch expires the authorization, after which
/// the right digest is `CON_AUTHORIZATION_EXPIRED` and the card's own redeem (a resumed poller) fails its claim
/// `expired` and removes the binding, with no `0x8020`. The console registers no device.
#[test]
fn apn_a_wrong_nonce_digest_is_refused_and_the_third_expires_the_cards_request() {
    let console = RealConsole::start("apn-deny");
    let d = tmp("real-apn-deny");
    let card = real_card(&d.0, 0x3b);
    let (st, out) = card.register(
        KEY,
        &register_body(&console.url(), &console.anchor_sha256()),
    );
    assert_eq!(st, 202, "{out}\nconsole log: {}", console.log());
    let v = json(&out);
    let binding_id = v["binding_id"].as_str().unwrap().to_owned();
    let digest = v["request_nonce_sha256"].as_str().unwrap().to_owned();
    let token = console.admin_token();
    let dz = console.dz_of(&token, v["user_code"].as_str().unwrap());
    let fp = card.fingerprint(0x3b);
    let n = card.record_types().len();
    for wrong in [foreign_digest(), "07".repeat(32)] {
        assert_ne!(wrong, digest);
        let (st, body) = console.approve(&token, &dz, &fp, &wrong, &["observe"]);
        assert_eq!(st, 403, "{body}");
        assert_eq!(
            json(&body)["detail_code"],
            "CON_FINGERPRINT_MISMATCH",
            "{body}"
        );
        assert_eq!(authorization_state(&console, &token, &dz), "pending");
    }
    assert_eq!(card.record_types().len(), n, "the card journals nothing");
    assert_eq!(
        latest_binding(&card, &binding_id).state,
        BindingState::Pending
    );
    assert_eq!(card.last_claim().state, ClaimState::Authorized);
    // the third mismatch expires it; the right digest then finds it expired
    let (st, body) = console.approve(&token, &dz, &fp, &foreign_digest(), &["observe"]);
    assert_eq!(
        (st, json(&body)["detail_code"].clone()),
        (403, serde_json::json!("CON_FINGERPRINT_MISMATCH")),
        "{body}"
    );
    assert_eq!(authorization_state(&console, &token, &dz), "expired");
    let (st, body) = console.approve(&token, &dz, &fp, &digest, &["observe"]);
    assert_eq!(
        (st, json(&body)["detail_code"].clone()),
        (410, serde_json::json!("CON_AUTHORIZATION_EXPIRED")),
        "{body}"
    );
    // the card's own redeem: a resumed poller (100 ms units) gets the console's 410 and fails the claim
    let dynj: Arc<Mutex<dyn Journal>> = card.journal.clone();
    let resumed = Arc::new(
        open_console(
            &dynj,
            &card.keys,
            Arc::new(FixedEpoch(KEY_EPOCH)),
            WALL_MS + 60_000,
            E2E,
        )
        .unwrap()
        .with_channel_timing(E2E_CHANNEL),
    );
    resumed.resume();
    wait_state(&card, &binding_id, BindingState::Removed, &console);
    let claim = card.last_claim();
    assert_eq!(
        (claim.state, claim.cause),
        (ClaimState::Failed, Some(ClaimCause::Expired))
    );
    assert!(!card.record_types().contains(&CONSUMED_RECORD_TYPE));
    let (st, body) = console.registered_device(&token, &node(0x3b));
    assert_eq!(st, 404, "an expired request registers no device: {body}");
}

/// Slice 3b e2e 3, resume across a restart: the first agent (its poller waits hours) registers and the administrator
/// approves; the console restarts (its device-management CA is re-issued, same key, new serial); a restarted agent
/// (a later wall clock) resumes the authorized claim and activates it once, at a poll seq above its own clock, so the
/// console never answers `CON_REPLAY_REJECTED` (the activation is the proof: a refused redeem journals nothing). A
/// third start finds the claim consumed: no poller, nothing journalled, the console's store unchanged.
#[test]
fn resume_after_restart_activates_once() {
    let mut console = RealConsole::start("resume");
    let d = tmp("real-resume");
    let card = real_card(&d.0, 0x36);
    let before = card.record_types().len();
    let (st, out) = card.register(
        KEY,
        &register_body(&console.url(), &console.anchor_sha256()),
    );
    assert_eq!(st, 202, "{out}\nconsole log: {}", console.log());
    let v = json(&out);
    let binding_id = v["binding_id"].as_str().unwrap().to_owned();
    let token = console.admin_token();
    let dz = console.dz_of(&token, v["user_code"].as_str().unwrap());
    let (st, body) = console.approve(
        &token,
        &dz,
        &card.fingerprint(0x36),
        v["request_nonce_sha256"].as_str().unwrap(),
        &["observe"],
    );
    assert_eq!(st, 200, "approve: {body}");
    console.restart();
    assert_eq!(
        card.record_types().len(),
        before + 5,
        "the first agent never polled"
    );

    let dynj: Arc<Mutex<dyn Journal>> = card.journal.clone();
    let later = WALL_MS + 60_000;
    let resumed = Arc::new(
        open_console(
            &dynj,
            &card.keys,
            Arc::new(FixedEpoch(KEY_EPOCH)),
            later,
            E2E,
        )
        .unwrap()
        .with_channel_timing(E2E_CHANNEL),
    );
    resumed.resume();
    wait_state(&card, &binding_id, BindingState::Active, &console);
    assert_eq!(
        card.record_types()[before + 5..],
        [BINDING_RECORD_TYPE, CONSUMED_RECORD_TYPE, AUDIT_RECORD]
    );
    let e = latest_binding(&card, &binding_id).established.unwrap();
    assert_eq!(e.credential_generation, 1);
    assert_eq!(e.delegated_actions, vec![ActionGroup::Observe]);
    let token = console.admin_token();
    let (st, body) = console.registered_device(&token, &node(0x36));
    assert_eq!(st, 200, "{body}");
    assert_eq!(json(&body)["credential_generation"], 1, "{body}");
    // S1.9 C1b-2: the activation opened the channel, whose first HELLO pinned the binding ID in the console's store;
    // then this agent exits (its channel with it)
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x36)) == "connected"
    });
    resumed.stop_channel();

    // a third start: the claim is consumed (its channel dials the active binding: no store write, the binding ID is
    // already the record's)
    let n = card.record_types().len();
    let store = console.store_bytes();
    let third = Arc::new(
        open_console(
            &dynj,
            &card.keys,
            Arc::new(FixedEpoch(KEY_EPOCH)),
            later + 60_000,
            E2E,
        )
        .unwrap()
        .with_channel_timing(E2E_CHANNEL),
    );
    third.resume();
    assert_eq!(
        third.polling(),
        None,
        "a consumed claim is never polled again"
    );
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(card.record_types().len(), n);
    assert_eq!(console.store_bytes(), store);
    // the start path (S1.9 C1b-2): the third agent's channel connected to the active binding at start
    wait_for("the third agent's channel view connected", &console, || {
        third
            .view(&binding_id)
            .is_ok_and(|v| v.channel == "connected")
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x36)) == "connected"
    });
}

/// S1.9 C1b-2, R-C7 across a console restart: the card's channel is up on both views; the console process stops, and
/// the card's view goes `disconnected`; a console serving again over the same state directory and port (its
/// device-management CA re-issued, same key) is redialled within the injected backoff (100 ms doubling to 500 ms),
/// and both views show `connected` again.
#[test]
fn the_channel_goes_down_with_the_console_and_reconnects_after_its_restart() {
    let mut console = RealConsole::start("chan-restart");
    let d = tmp("real-chan-restart");
    let card = real_card_timed(&d.0, 0x37, E2E);
    let binding_id = activate_on(&card, &console, 0x37);
    let token = console.admin_token();
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x37)) == "connected"
    });

    console.stop();
    wait_for("the card's channel view disconnected", &console, || {
        card_view(&card, &binding_id)["channel"] == "disconnected"
    });

    console.serve_again();
    let token = console.admin_token();
    wait_for(
        "the card's channel view connected after the restart",
        &console,
        || card_view(&card, &binding_id)["channel"] == "connected",
    );
    wait_for(
        "the console's channel view connected after the restart",
        &console,
        || console_channel(&console, &token, &node(0x37)) == "connected",
    );
}

/// The card's same-MK re-authorization of `binding_id` (`sudo nv-stxctl console renew`), node-root on
/// `agent.mgmt.local`: the status and the body.
fn local_renew(card: &RealCard, binding_id: &str) -> (u16, String) {
    let h = Arc::clone(&card.host);
    let req = format!(
        "POST {CONSOLE_BINDINGS_PATH}/{binding_id}/credentials/renew HTTP/1.1\r\nhost: localhost\r\n\
         content-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
    );
    let (status, _, body) = rt().block_on(exchange(req.as_bytes(), move |mut s| async move {
        local::respond(&mut s, 0, &h).await;
    }));
    (status, body)
}

/// S5.16 task 5, SEAM-23 §3.6.2 end to end against the real console (the channel backoff injected: 100 ms doubling to
/// 500 ms).
///
/// ALLOW (another cause keeps the binding and the backoff): with the console process stopped, the card's channel keeps
/// redialling (at least two more dials within 2 s), the binding stays active and no `0x8021` is journalled; the
/// console serving again is reconnected.
///
/// DENY: the console administrator revokes the card's credential (`POST …/registered-devices/{node}/credentials/revoke`;
/// the console ends the live session with `SESSION_ERROR(CON_CREDENTIAL_REVOKED)`). The card's handler journals exactly
/// one `0x8021`, `revoked` with key 21 = the session's credential generation 1, and its channel task ends on a close the
/// classifier counts as the console's revocation; over 2 s (four backoff caps) it makes no further dial and journals
/// nothing more.
///
/// ALLOW: after a local re-authorization (`console renew`, approved on the console) the binding is active at credential
/// generation 2 with key 21 kept at 1, and the card dials again and connects.
#[test]
fn a_console_revoke_ends_the_redials_and_records_revoked() {
    const LAST: u8 = 0x5c;
    let mut console = RealConsole::start("chan-revoke");
    let d = tmp("real-chan-revoke");
    let card = real_card_timed(&d.0, LAST, E2E);
    let binding_id = activate_on(&card, &console, LAST);
    let host = Arc::clone(card.host.console.as_ref().unwrap());
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });

    // ALLOW: a transport loss keeps the binding active and the normal backoff
    let active_frames = binding_frames(&card, &binding_id).len();
    console.stop();
    wait_for("the card's channel view disconnected", &console, || {
        card_view(&card, &binding_id)["channel"] == "disconnected"
    });
    let d0 = host.channel_dials().unwrap();
    std::thread::sleep(Duration::from_secs(2));
    let d1 = host.channel_dials().unwrap();
    assert!(d1 >= d0 + 2, "the card kept redialling: {d0} -> {d1}");
    let (_, running, last) = host.channel_probe().unwrap();
    assert!(running, "the channel task runs on; last close {last:?}");
    assert!(!last.is_some_and(console_channel::Close::console_revoked));
    assert_eq!(
        binding_frames(&card, &binding_id).len(),
        active_frames,
        "nothing journalled"
    );
    assert_eq!(
        latest_binding(&card, &binding_id).state,
        BindingState::Active
    );
    console.serve_again();
    let token_after = console.admin_token();
    wait_for(
        "the card's channel view connected after the restart",
        &console,
        || card_view(&card, &binding_id)["channel"] == "connected",
    );

    // DENY: the console revokes the credential
    let (st, body) = console.revoke_device(&token_after, &node(LAST));
    assert!(
        st == 200 || st == 204,
        "revoke: {st} {body}\nconsole log: {}",
        console.log()
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while find_latest(&card, &binding_id).map(|b| b.state) != Some(BindingState::Revoked) {
        assert!(
            Instant::now() < deadline,
            "not revoked after 30 s: the channel task (binding, running, last close) {:?}, dials {:?}, sessions \
             ended by the h2 connection first {:?}",
            host.channel_probe(),
            host.channel_dials(),
            host.channel_conn_ended()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    wait_for("the channel task ended", &console, || {
        host.channel_probe().is_some_and(|(_, running, _)| !running)
    });
    let (_, _, last) = host.channel_probe().unwrap();
    assert!(
        last.is_some_and(console_channel::Close::console_revoked),
        "the last close: {last:?}"
    );
    let after = binding_frames(&card, &binding_id);
    assert_eq!(after.len(), active_frames + 1, "one 0x8021");
    let revoked = after.last().unwrap();
    assert_eq!(revoked.state, BindingState::Revoked);
    assert_eq!(revoked.revoked_credential_floor, Some(1), "key 21");
    assert_eq!(
        revoked.established.as_ref().unwrap().credential_generation,
        1
    );
    let dials = host.channel_dials().unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        host.channel_dials().unwrap(),
        dials,
        "no dial after the revocation"
    );
    assert_eq!(
        binding_frames(&card, &binding_id).len(),
        active_frames + 1,
        "journalled once"
    );
    assert_eq!(card_view(&card, &binding_id)["state"], "revoked");

    // ALLOW: a local re-authorization brings the channel back at generation 2, the floor kept
    let (st, out) = local_renew(&card, &binding_id);
    assert_eq!(st, 202, "renew: {out}\nconsole log: {}", console.log());
    let v = json(&out);
    let dz = console.dz_of(&token_after, v["user_code"].as_str().unwrap());
    let (st, body) = console.approve(
        &token_after,
        &dz,
        &card.fingerprint(LAST),
        v["request_nonce_sha256"].as_str().unwrap(),
        &["observe"],
    );
    assert_eq!(st, 200, "approve: {body}\nconsole log: {}", console.log());
    wait_state(&card, &binding_id, BindingState::Active, &console);
    let back = latest_binding(&card, &binding_id);
    assert_eq!(back.established.as_ref().unwrap().credential_generation, 2);
    assert_eq!(back.revoked_credential_floor, Some(1), "key 21 kept");
    wait_for(
        "the card dials again and connects after the re-authorization",
        &console,
        || card_view(&card, &binding_id)["channel"] == "connected",
    );
}

/// The `0x8021` frames of `binding_id` in the card's journal.
fn binding_frames(card: &RealCard, binding_id: &str) -> Vec<ConsoleBinding> {
    card.journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == BINDING_RECORD_TYPE)
        .filter_map(|f| decode_binding(&f.payload, f.payload_version).ok())
        .filter(|b| b.binding_id.to_text() == binding_id)
        .collect()
}

/// The console's registered-devices item of `node`.
fn console_device(console: &RealConsole, token: &str, node: &NodeId) -> serde_json::Value {
    let (st, body) = console.registered_device(token, node);
    assert_eq!(st, 200, "registered device: {body}");
    json(&body)
}

/// S1.9 C2c e2e ALLOW (RN-7, RN-8), against the real console: register → approve → active, and the channel connects at
/// credential generation 1 (both views; the console's session ID recorded). The agent restarts with the test override
/// N = 2, so its first session renews at once: the card sends `con.credential.renew`, verifies and journals the
/// console's chain, closes the session with GOAWAY and reconnects with the new credential. Then: the card journal holds
/// exactly one more `0x8021` for the binding, at generation 2 with a new leaf over the card's MK; the console's
/// registered-devices item and the card's console-bindings view both say `credential_generation` 2 and `connected`;
/// the card's last close was the renewal's, and the console's session ID is a new one (a session under the new
/// credential). No second renewal follows (the override stops at N).
#[test]
fn the_card_renews_its_credential_over_the_channel_and_reconnects_with_it() {
    let console = RealConsole::start("chan-renew");
    let d = tmp("real-chan-renew");
    let card = real_card_timed(&d.0, 0x39, E2E);
    let binding_id = activate_on(&card, &console, 0x39);
    let token = console.admin_token();
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x39)) == "connected"
    });
    let dev = console_device(&console, &token, &node(0x39));
    assert_eq!(dev["credential_generation"], 1, "{dev}");
    let first_session = dev["channel"]["session_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no channel.session_id in {dev}"))
        .to_owned();
    assert_eq!(card_view(&card, &binding_id)["credential_generation"], "1");
    let before = binding_frames(&card, &binding_id);
    let old = before.last().unwrap().established.clone().unwrap();
    assert_eq!(old.credential_generation, 1);

    // the agent restarts with the override N = 2
    card.host.console.as_ref().unwrap().stop_channel();
    let dynj: Arc<Mutex<dyn Journal>> = card.journal.clone();
    let renewing = Arc::new(
        open_console(
            &dynj,
            &card.keys,
            Arc::new(FixedEpoch(KEY_EPOCH)),
            WALL_MS + 60_000,
            QUIET,
        )
        .unwrap()
        .with_channel_timing(ChannelTiming {
            renew_below: std::num::NonZeroU64::new(2),
            ..E2E_CHANNEL
        }),
    );
    renewing.resume();

    wait_for("the card journals the renewed credential", &console, || {
        binding_frames(&card, &binding_id).len() > before.len()
    });
    wait_for(
        "the console's item at credential generation 2, connected",
        &console,
        || {
            let dev = console_device(&console, &token, &node(0x39));
            dev["credential_generation"] == 2 && dev["channel"]["state"] == "connected"
        },
    );
    // the journal holds generation 2 and the view says connected from the renewal's RESPONSE on, while the renewing
    // session still runs: its GOAWAY and the reconnect follow. Wait for the close as well, so the view read is the
    // reconnected session's (u2418, 22 Nov 2026: the probe was read inside that window and saw no close yet)
    wait_for(
        "the card's view at generation 2, connected, after the renewal's close",
        &console,
        || {
            renewing
                .channel_probe()
                .is_some_and(|(_, _, last)| last == Some(console_channel::Close::Renewed))
                && renewing.view(&binding_id).is_ok_and(|v| {
                    v.channel == "connected" && v.credential_generation.as_deref() == Some("2")
                })
        },
    );
    let (bound, running, last) = renewing.channel_probe().expect("a channel task");
    assert_eq!(bound.to_text(), binding_id);
    assert!(running);
    assert_eq!(
        last,
        Some(console_channel::Close::Renewed),
        "the session closed for the renewal; console log: {}",
        console.log()
    );
    let dev = console_device(&console, &token, &node(0x39));
    let session = dev["channel"]["session_id"].as_str().unwrap().to_owned();
    assert_ne!(session, first_session, "a new session: {dev}");

    // exactly one more 0x8021 for the binding: generation 2, a new leaf over the card's MK, every other key kept
    std::thread::sleep(Duration::from_millis(1500));
    let after = binding_frames(&card, &binding_id);
    assert_eq!(after.len(), before.len() + 1, "one renewal, no second one");
    let renewed = after.last().unwrap();
    let e = renewed.established.clone().unwrap();
    assert_eq!(e.credential_generation, 2);
    assert_ne!(e.credential_chain[0], old.credential_chain[0]);
    assert_eq!(
        nv_stx_identity::peer_binding::leaf_spki(&e.credential_chain[0]).unwrap(),
        card.keys.public_key_spki(MK_KEY_NAME).unwrap()
    );
    let kept = |b: &ConsoleBinding| {
        let mut b = b.clone();
        b.established = b.established.map(|mut x| {
            x.credential_generation = 0;
            x.credential_chain.clear();
            x.credential_not_after = 0;
            x
        });
        b
    };
    assert_eq!(kept(renewed), kept(before.last().unwrap()));
    assert_eq!(
        console_device(&console, &token, &node(0x39))["channel"]["session_id"],
        session.as_str(),
        "the session under the new credential stays up"
    );
}

/// S1.9 C1b-2 DENY (keys, R-C9), paired with its own ALLOW: the active binding first connects to the real console; the
/// card then stops, and the same binding is journalled again with another console pin (one anchor byte flipped). A
/// restarted agent dials it at start and its TLS handshake is refused by the pin (`ID_CERT_CHAIN_INVALID`) on every
/// attempt: for 3 s of injected backoff the card's view stays `disconnected` and the console's view never `connected`.
/// Same console, same credential, same binding: only the pin differs.
#[test]
fn a_binding_whose_pin_does_not_match_the_console_never_connects() {
    let console = RealConsole::start("chan-pin");
    let d = tmp("real-chan-pin");
    let card = real_card_timed(&d.0, 0x38, E2E);
    let binding_id = activate_on(&card, &console, 0x38);
    let token = console.admin_token();
    // ALLOW: the right pin connects
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x38)) == "connected"
    });
    card.host.console.as_ref().unwrap().stop_channel();
    wait_for("the console's channel view disconnected", &console, || {
        console_channel(&console, &token, &node(0x38)) == "disconnected"
    });

    // the same active binding under another pin, as its latest 0x8021
    let mut b = latest_binding(&card, &binding_id);
    let TrustRef::CaSha256(mut anchor) = b.console_pin.trust else {
        panic!("a pinned anchor");
    };
    anchor[0] ^= 0xff;
    b.console_pin.trust = TrustRef::CaSha256(anchor);
    card.journal
        .lock()
        .unwrap()
        .append_batch(&[(
            BINDING_RECORD_TYPE,
            PAYLOAD_VERSION,
            binding::encode_binding(&b).unwrap(),
        )])
        .unwrap();
    let dynj: Arc<Mutex<dyn Journal>> = card.journal.clone();
    let restarted = Arc::new(
        open_console(
            &dynj,
            &card.keys,
            Arc::new(FixedEpoch(KEY_EPOCH)),
            WALL_MS + 60_000,
            QUIET,
        )
        .unwrap()
        .with_channel_timing(E2E_CHANNEL),
    );
    restarted.resume();

    // DENY: never connected on either side, across several backoff rounds
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        let Ok(v) = restarted.view(&binding_id) else {
            panic!("the restarted card's view");
        };
        assert_eq!(v.channel, "disconnected", "the card's channel view");
        assert_eq!(
            console_channel(&console, &token, &node(0x38)),
            "disconnected",
            "the console's channel view"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    // it did dial, and the pin refused the handshake
    let (bound, running, last) = restarted.channel_probe().expect("a channel task");
    assert_eq!(bound.to_text(), binding_id);
    assert!(running, "the channel task keeps retrying");
    assert_eq!(
        last,
        Some(console_channel::Close::Tls(
            nv_stx_errors::id::ID_CERT_CHAIN_INVALID
        )),
        "console log: {}",
        console.log()
    );
}

/// The port flake (XO, 8 November 2026: `console.api bind … address in use` on the builder): a port another process
/// holds makes `serve` exit with `address in use`, which [`RealConsole::serve_on`] reports as taken (so a start moves
/// to another port) even though the squatter answers the readiness probe; a restart waits for its own port to come
/// free instead of failing.
#[test]
fn a_taken_port_is_reported_taken_and_a_restart_waits_for_its_port() {
    let mut console = RealConsole::start("port-taken");
    console.stop();
    let squatter = std::net::TcpListener::bind(("127.0.0.1", console.port)).unwrap();
    assert!(RealConsole::serve_on(&console.dir, console.port).is_none());
    let freed = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        drop(squatter);
    });
    console.serve_again();
    freed.join().unwrap();
    assert!(console.child.try_wait().unwrap().is_none());
    assert!(std::net::TcpStream::connect(("127.0.0.1", console.port)).is_ok());
}

/// WP-D1-01 T5b/C3 e2e ALLOW (SEAM-23 owner rulings R-C3-2..R-C3-9), both ends real: the card is active with `observe`
/// and `packages` at delegation revision 1 and its channel is up. The console administrator narrows the set to
/// `observe` with `PATCH delegated_actions` at the item's revision; the console sends `con.delegation.update` on the
/// live session, the card runs its §3.12 checks, journals the `0x8021` update with `con.delegation.updated` and
/// answers. Then: the PATCH answers 200 at delegation revision 2 with `observe` only; the card's latest `0x8021` holds
/// revision 2 and `observe` only; no change is pending; and the channel stays up on the same session (both views
/// `connected`, the console's session ID unchanged).
#[test]
fn a_narrowing_changes_the_delegation_revision_on_both_ends_and_the_channel_stays_up() {
    let console = RealConsole::start("chan-deleg");
    let d = tmp("real-chan-deleg");
    let card = real_card_timed(&d.0, 0x3a, E2E);
    let binding_id = activate_with(&card, &console, 0x3a, &["observe", "packages"]);
    let token = console.admin_token();
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x3a)) == "connected"
    });
    let dev = console_device(&console, &token, &node(0x3a));
    assert_eq!(dev["delegation_revision"], 1, "{dev}");
    let session = dev["channel"]["session_id"].as_str().unwrap().to_owned();
    let before = latest_binding(&card, &binding_id).established.unwrap();
    assert_eq!(
        (before.delegation_revision, before.delegated_actions.clone()),
        (1, vec![ActionGroup::Observe, ActionGroup::Packages])
    );

    let (st, body) = console.patch_device(
        &token,
        &node(0x3a),
        dev["revision"].as_u64().unwrap(),
        r#"{"delegated_actions":["observe"]}"#,
    );
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    let v = json(&body);
    assert_eq!(
        (
            v["delegation_revision"].clone(),
            v["delegated_actions"].clone()
        ),
        (serde_json::json!(2), serde_json::json!(["observe"])),
        "{body}"
    );
    assert!(v.get("pending_delegation").is_none(), "{body}");
    let after = latest_binding(&card, &binding_id).established.unwrap();
    assert_eq!(
        (after.delegation_revision, after.delegated_actions),
        (2, vec![ActionGroup::Observe])
    );

    // the channel stays up on the same session
    std::thread::sleep(Duration::from_millis(1500));
    let dev = console_device(&console, &token, &node(0x3a));
    assert_eq!(
        (
            dev["channel"]["state"].as_str(),
            dev["channel"]["session_id"].as_str()
        ),
        (Some("connected"), Some(session.as_str())),
        "{dev}; console log: {}",
        console.log()
    );
    assert_eq!(card_view(&card, &binding_id)["channel"], "connected");
}

/// WP-D1-01 T5 e2e ALLOW (SEAM-23 §3.15.3, INV-CON-51), both ends real: the card is active with `observe` and its
/// channel is up (both ends negotiated `channel.desired-state-receipt`). The administrator PUTs a desired state at
/// `"r0"`; the console signs revision 1's receipt with its desired-state key and sends `con.desired_state.put` on the
/// live session; the card verifies it against the key it pinned at redeem, journals key 19 and answers 200. Then: the
/// PUT and a GET both show the receipt `delivered`; the card's latest `0x8021` holds revision 1 and the SHA-256 of the
/// `DeviceDesiredState` CBOR, which this test hand-encodes (never through either codec); and nothing executed (the
/// delegation is unchanged). After the card's channel reconnects, the console reads HELLO key 24 = 1.
#[test]
fn a_desired_state_put_reaches_the_real_card_as_a_signed_receipt_and_reads_back_delivered() {
    const CORE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let mut console = RealConsole::start("chan-receipt");
    let d = tmp("real-chan-receipt");
    let card = real_card_timed(&d.0, 0x3c, E2E);
    let binding_id = activate_with(&card, &console, 0x3c, &["observe"]);
    let token = console.admin_token();
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x3c)) == "connected"
    });
    let before = latest_binding(&card, &binding_id);
    assert_eq!(before.last_desired_revision, None);

    let (st, body) =
        console.put_desired(&token, &node(0x3c), 0, &format!(r#"{{"core":"{CORE}"}}"#));
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    let v = json(&body);
    assert_eq!(
        v["receipt"],
        serde_json::json!({"revision": 1, "state": "delivered"}),
        "{body}; console log: {}",
        console.log()
    );
    let (st, body) = console.get_desired(&token, &node(0x3c));
    assert_eq!(st, 200, "{body}");
    assert_eq!(json(&body)["receipt"], v["receipt"], "{body}");

    // the card journalled key 19: revision 1 and the digest of {1: 1, 2: "manual", 3: CORE, 4: [], 5: []}, encoded
    // by hand (RFC 8949 §4.2.1: map(5), keys 1-5 ascending, a 71-byte text head 0x78 0x47)
    let mut cbor = vec![0xa5, 0x01, 0x01, 0x02, 0x66];
    cbor.extend_from_slice(b"manual");
    cbor.extend_from_slice(&[0x03, 0x78, 0x47]);
    cbor.extend_from_slice(CORE.as_bytes());
    cbor.extend_from_slice(&[0x04, 0x80, 0x05, 0x80]);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cbor);
    let after = latest_binding(&card, &binding_id);
    let seen = after.last_desired_revision.expect("key 19");
    assert_eq!(
        (seen.revision, seen.digest.as_slice()),
        (1, digest.as_ref())
    );
    // nothing executed: every other key is the one before
    assert_eq!(
        ConsoleBinding {
            last_desired_revision: None,
            ..after
        },
        before
    );

    // the next session's HELLO reports key 24 = 1, which the console stores
    console.restart();
    // console sessions do not survive a restart: sign in again
    let token = console.admin_token();
    wait_for("the console reads HELLO key 24", &console, || {
        let (st, body) = console.get_desired(&token, &node(0x3c));
        st == 200 && json(&body)["desired_state_revision_seen"] == 1
    });
}

/// WP-D1-01 T6c e2e ALLOW, against the real console process (role `pdk`) and the real card channel: a card in
/// `Development` (enabled by node-root, epoch read from its state) registers, the administrator approves `observe` and
/// `dev`, creates a development session over it and starts it (the epoch pinned from the card's HELLO), then
/// `GET D/cards/{node}/capabilities` reaches the card over `nvcc/1`, which runs the §3.12 checks 6-8 against its own
/// binding (key 16 `pdk`) and current mode and answers from its op table: `{ops: [dev.capabilities.get], debug: [],
/// faults: []}`; T6d: `GET D/cards/{node}/state` answers the card's journal state at the request.
#[test]
fn a_pdk_session_reads_the_real_cards_dev_capabilities_over_the_channel() {
    use crate::devmode::tests::{ROOT, dev_card, request};
    let console = RealConsole::start("chan-devcaps");
    let d = tmp("real-chan-devcaps");
    let dc = dev_card(&d.0.join("devmode"), true);
    dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    let epoch = dc.dev.state().epoch.get();
    let card = real_card_with(&d.0, 0x3b, E2E, Some(Arc::clone(&dc.dev)));
    let binding_id = activate_with(&card, &console, 0x3b, &["observe", "dev"]);
    let token = console.admin_token();
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x3b)) == "connected"
    });
    let nd = node(0x3b).to_text();
    let send = |method: &str, path: &str, body: &str| {
        console.ask(format!(
            "{method} {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            console.port,
            body.len()
        ))
    };
    let create = serde_json::json!({
        "cards": [nd],
        "workspace": "ws-e2e",
        "permitted_operations": ["dev.capabilities.get"],
        "external_test_endpoints": ["https://s3.test.local:9000"],
    })
    .to_string();
    let (st, body) = send("POST", "/dev/v1/sessions", &create);
    assert_eq!(st, 201, "{body}; console log: {}", console.log());
    let ds = json(&body)["session_id"].as_str().unwrap().to_owned();
    let (st, body) = send("POST", &format!("/dev/v1/sessions/{ds}/start"), "");
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    assert_eq!(
        json(&body)["development_epochs"],
        serde_json::json!([{"node_id": nd, "development_epoch": epoch.to_string()}]),
        "{body}"
    );
    let (st, body) = send(
        "GET",
        &format!("/dev/v1/sessions/{ds}/cards/{nd}/capabilities"),
        "",
    );
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    assert_eq!(
        json(&body),
        // WP-D1-11: dev.faults.arm is listed on every build (without dev-failpoints it answers unsupported_feature)
        serde_json::json!({
            "ops": [
                "dev.bundles.capture",
                "dev.capabilities.get",
                "dev.dumps.capture",
                "dev.dumps.fetch",
                "dev.dumps.list",
                "dev.faults.arm",
                "dev.faults.disarm",
                "dev.processes.list",
                "dev.profiles.start",
                "dev.state.snapshot",
                // test-clock slice (c) of SEAM-06
                "dev.test_clock.get",
                "dev.test_clock.set",
                "dev.workspace.reseed",
                "dev.workspace.reset"
            ],
            "debug": [],
            "faults": []
        })
    );
    // T6d: the card's state as its own journal holds it (oracle: the card's latest 0x8021 and last frame seq, read
    // here, not through the channel)
    let (st, body) = send(
        "GET",
        &format!("/dev/v1/sessions/{ds}/cards/{nd}/state"),
        "",
    );
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    let b = latest_binding(&card, &binding_id);
    let e = b.established.clone().unwrap();
    let seq = card
        .journal
        .lock()
        .unwrap()
        .store
        .frames()
        .last()
        .unwrap()
        .seq;
    assert_eq!(
        json(&body),
        serde_json::json!({
            "binding_generation": b.binding_generation.to_string(),
            "credential_generation": e.credential_generation.to_string(),
            "delegation_revision": e.delegation_revision.to_string(),
            "key_epoch": e.key_epoch.to_string(),
            "mode": "development",
            "development_epoch": epoch.to_string(),
            "journal_high_seq": seq.to_string(),
            "loaded_core": null,
        })
    );
    // S2.11: the card's hosted provider processes; this card has no packages store, so no provider set, and every
    // hosted instance is not_installed with no release and no uptime
    let (st, body) = send(
        "GET",
        &format!("/dev/v1/sessions/{ds}/cards/{nd}/processes"),
        "",
    );
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    let idle = |i: &str| serde_json::json!({"instance": i, "state": "not_installed", "running_release": null, "up_for_s": null});
    assert_eq!(
        json(&body),
        serde_json::json!({
            "processes": (["cp-005", "cp-006", "cp-020", "cp-023", "nvi-06-dts", "nvi-11-bmc"].map(idle)),
        })
    );
}

/// WP-D1-04 task 5 e2e, both ends real (the console process, role `pdk`, and the card's `nvcc/1` channel), with
/// task 3's `D/readiness` over the live session first (all five states read from the card's HELLO). A started
/// development session's `D/reset` and `D/reseed` reach the card as `dev.workspace.reset|reseed`, which runs its
/// §3.12 checks against its own binding and mode.
/// - ALLOW: each answers 200 with the next workspace generation and the card's own answer, `applied` (no failpoint
///   armed on this build, no fixture set: 0 and 0). The card's state over the channel, its latest `0x8021` (binding
///   generation, credential generation, delegation, floors) and its journal's frame count are what they were before.
/// - DENY: once the administrator narrows the binding to `observe`, the next `D/reset` reaches the card, which refuses
///   it at check 7 (`CON_ACTION_NOT_DELEGATED`, its effective set lacks `dev`); the console records `refused` with that
///   code, and the card writes nothing.
#[test]
fn a_workspace_reset_reaches_the_real_card_and_a_narrowed_binding_refuses_it() {
    use crate::devmode::tests::{ROOT, dev_card, request};
    let console = RealConsole::start("chan-devws");
    let d = tmp("real-chan-devws");
    let dc = dev_card(&d.0.join("devmode"), true);
    dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    let card = real_card_with(&d.0, 0x3c, E2E, Some(Arc::clone(&dc.dev)));
    let binding_id = activate_with(&card, &console, 0x3c, &["observe", "dev"]);
    let token = console.admin_token();
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x3c)) == "connected"
    });
    let nd = node(0x3c).to_text();
    let send = |method: &str, path: &str, body: &str| {
        console.ask(format!(
            "{method} {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            console.port,
            body.len()
        ))
    };
    let create = serde_json::json!({
        "cards": [nd],
        "workspace": "ws-e2e-reset",
        "permitted_operations": ["dev.workspace.reset"],
    })
    .to_string();
    let (st, body) = send("POST", "/dev/v1/sessions", &create);
    assert_eq!(st, 201, "{body}; console log: {}", console.log());
    let ds = json(&body)["session_id"].as_str().unwrap().to_owned();
    let (st, body) = send("POST", &format!("/dev/v1/sessions/{ds}/start"), "");
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    // WP-D1-04 task 3: the readiness projection over the live channel. The card's HELLO names no role and reports
    // its data stack not ready (this card's probe reads its units down; the reverse is
    // `readiness_follows_the_real_cards_data_stack_across_a_reconnect`)
    let (st, body) = send("GET", &format!("/dev/v1/sessions/{ds}/readiness"), "");
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    let r = json(&body);
    let c = &r["cards"][0];
    assert_eq!(
        (
            r["session_id"].as_str(),
            r["cards"].as_array().map(Vec::len),
            c["node_id"].as_str(),
            c["core_installed"].as_str(),
            c["card_registered"].as_str(),
            c["development_enabled"].as_str(),
            c["development_channel_authenticated"].as_str(),
            c["data_stack_ready"].as_str(),
        ),
        (
            Some(ds.as_str()),
            Some(1),
            Some(nd.as_str()),
            Some("ready"),
            Some("ready"),
            Some("ready"),
            Some("ready"),
            Some("not_ready"),
        ),
        "{body}"
    );
    assert!(
        c["loaded_core"].is_null()
            || c["loaded_core"]
                .as_str()
                .is_some_and(|d| d.starts_with("sha256:")),
        "{body}"
    );
    let state = || {
        let (st, body) = send(
            "GET",
            &format!("/dev/v1/sessions/{ds}/cards/{nd}/state"),
            "",
        );
        assert_eq!(st, 200, "{body}; console log: {}", console.log());
        json(&body)
    };
    let frames = || card.journal.lock().unwrap().store.frames().len();
    let (state_before, binding_before, frames_before) =
        (state(), latest_binding(&card, &binding_id), frames());

    // ALLOW: reset, then reseed, applied by the card
    for (verb, generation) in [("reset", "2"), ("reseed", "3")] {
        let (st, body) = send("POST", &format!("/dev/v1/sessions/{ds}/{verb}"), "{}");
        assert_eq!(st, 200, "{verb}: {body}; console log: {}", console.log());
        let v = json(&body);
        assert_eq!(v["workspace_generation"], generation, "{body}");
        assert_eq!(
            v["workspace_reset"],
            serde_json::json!({
                "kind": verb,
                "requested_at": v["workspace_reset"]["requested_at"].clone(),
                "card_state": "applied",
                "cards": [{
                    "node_id": nd, "state": "applied", "detail_code": null,
                    "faults_cleared": "0", "fixtures_reseeded": "0",
                }],
            }),
            "{body}"
        );
    }
    assert_eq!(state(), state_before, "the card's state over the channel");
    assert_eq!(
        latest_binding(&card, &binding_id),
        binding_before,
        "the binding and its floors"
    );
    assert_eq!(frames(), frames_before, "the card journalled nothing");

    // DENY: the binding narrowed to observe; the card itself refuses the next reset
    let dev = console_device(&console, &token, &node(0x3c));
    let (st, body) = console.patch_device(
        &token,
        &node(0x3c),
        dev["revision"].as_u64().unwrap(),
        r#"{"delegated_actions":["observe"]}"#,
    );
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    let narrowed = frames();
    let (st, body) = send("POST", &format!("/dev/v1/sessions/{ds}/reset"), "{}");
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    let v = json(&body);
    assert_eq!(v["workspace_generation"], "4", "{body}");
    assert_eq!(v["workspace_reset"]["card_state"], "refused", "{body}");
    assert_eq!(
        v["workspace_reset"]["cards"],
        serde_json::json!([{
            "node_id": nd, "state": "refused", "detail_code": "CON_ACTION_NOT_DELEGATED",
            "faults_cleared": null, "fixtures_reseeded": null,
        }]),
        "{body}"
    );
    assert_eq!(frames(), narrowed, "the refused reset journalled nothing");
}

/// A started PDK session (`faults` permitted) of the real console on real card `last`, whose development mode is
/// `dc`'s: the card (kept alive by the caller, its channel with it) and the session ID.
fn faults_session(
    console: &RealConsole,
    d: &Path,
    last: u8,
    dc: &crate::devmode::tests::DevCard,
) -> (RealCard, String) {
    let card = real_card_with(d, last, E2E, Some(Arc::clone(&dc.dev)));
    let binding_id = activate_with(&card, console, last, &["observe", "dev"]);
    let token = console.admin_token();
    wait_for("the card's channel view connected", console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", console, || {
        console_channel(console, &token, &node(last)) == "connected"
    });
    let create = serde_json::json!({
        "cards": [node(last).to_text()],
        "workspace": "ws-e2e-faults",
        "permitted_operations": ["faults"],
    })
    .to_string();
    let (st, body) = console_send(console, "POST", "/dev/v1/sessions", &create);
    assert_eq!(st, 201, "{body}; console log: {}", console.log());
    let ds = json(&body)["session_id"].as_str().unwrap().to_owned();
    let (st, body) = console_send(console, "POST", &format!("/dev/v1/sessions/{ds}/start"), "");
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    (card, ds)
}

/// One request to the real console with its administrator's token.
fn console_send(console: &RealConsole, method: &str, path: &str, body: &str) -> (u16, String) {
    let token = console.admin_token();
    console.ask(format!(
        "{method} {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        console.port,
        body.len()
    ))
}

/// The fault every S2.13 e2e arms: one `delay{1}` at the journal's after-append point, on the card's agent, ended
/// after one hit.
fn journal_fault(last: u8) -> String {
    serde_json::json!({
        "failpoint": "mgt.journal.after_append_before_fsync",
        "target": {"node_id": node(last).to_text(), "service": "nv-stx-agent"},
        "action": {"delay": {"ms": 1}},
        "trigger": "always",
        "lifetime": {"max_hits": 1, "expires_ms": 60000},
    })
    .to_string()
}

/// S2.13 WP-D1-13 condition (5), both ends real (the console process, role `pdk`, and the card's `nvcc/1` channel):
/// `POST D/faults` is relayed to the card's `dev.faults.arm` and the card decides.
/// - ALLOW (`dev-failpoints` build): the card arms it (201 `armed`, the card's armed ID); one append through the agent's
///   journal store (`Store::append_batch`, the registry the card's development mode holds attached as `serve` attaches
///   it) is the hit; `DELETE D/faults/1` relays `dev.faults.disarm`, and the record is `removed` with the card's hit
///   count, 1, and its state `ended` (max_hits 1 reached).
/// - DENY (a build without `dev-failpoints`): the card refuses the arm with `ERR_UNSUPPORTED` (501), the console answers
///   that code unchanged and records the fault `refused` with it; nothing is armed.
#[test]
fn a_fault_create_is_relayed_to_the_real_card_which_arms_or_refuses_it() {
    use crate::devmode::tests::{ROOT, dev_card, request};
    let console = RealConsole::start("chan-devfault");
    let d = tmp("real-chan-devfault");
    let dc = dev_card(&d.0.join("devmode"), true);
    dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    let (_card, ds) = faults_session(&console, &d.0, 0x3e, &dc);
    let faults = format!("/dev/v1/sessions/{ds}/faults");
    let (st, body) = console_send(&console, "POST", &faults, &journal_fault(0x3e));
    #[cfg(feature = "dev-failpoints")]
    {
        assert_eq!(st, 201, "{body}; console log: {}", console.log());
        let v = json(&body);
        assert_eq!(
            (v["state"].as_str(), v["seq"].as_u64()),
            (Some("armed"), Some(1)),
            "{body}"
        );
        assert!(v["armed_id"].as_u64().is_some_and(|n| n >= 1), "{body}");
        assert_eq!(
            dc.dev.faults().len(tokio::time::Instant::now()),
            1,
            "the card holds the armed entry"
        );
        // the hit, in the agent's own journal append
        let j = tmp("real-chan-devfault-journal");
        let mut s = Store::open_settled(&j.0, *node(0x3e).as_bytes()).unwrap();
        s.set_failpoints(dc.dev.faults_handle());
        s.append_batch(&[(0x8013, 1, vec![1; 8])]).unwrap();
        let (st, body) = console_send(&console, "DELETE", &format!("{faults}/1"), "");
        assert_eq!(st, 200, "{body}; console log: {}", console.log());
        let v = json(&body);
        assert_eq!(
            (
                v["state"].as_str(),
                v["hits"].as_u64(),
                v["card_disarm"].as_str()
            ),
            (Some("removed"), Some(1), Some("ended")),
            "{body}"
        );
        assert_eq!(
            dc.dev.faults().len(tokio::time::Instant::now()),
            0,
            "the card holds no armed entry"
        );
    }
    #[cfg(not(feature = "dev-failpoints"))]
    {
        assert_eq!(
            (st, json(&body)["detail_code"].as_str()),
            (501, Some("ERR_UNSUPPORTED")),
            "{body}; console log: {}",
            console.log()
        );
        let (st, body) = console_send(&console, "GET", &format!("{faults}/1"), "");
        assert_eq!(st, 200, "{body}");
        let v = json(&body);
        assert_eq!(
            (v["state"].as_str(), v["detail_code"].as_str()),
            (Some("refused"), Some("ERR_UNSUPPORTED")),
            "{body}"
        );
    }
}

/// S2.13 condition (5) DENY, both ends real, on every build: once the card leaves development mode (a local disable,
/// the only way its mode changes) its channel reconnects with a HELLO out of `Development` (S2.4, EX-D1-02), the
/// console fences the session (`invalidated`), and a fault create on it is refused at the console (the concealed 404):
/// no fault is recorded and the card's registry holds nothing. The card's own refusal of a stale-epoch arm
/// (`CON_MODE_EPOCH_STALE`, §3.12 check 8) is the delegation tests' (`dev.faults.arm` out of `Development`).
#[test]
fn a_fault_create_on_a_card_out_of_development_is_refused_and_nothing_is_armed() {
    use crate::devmode::tests::{ROOT, dev_card, request};
    let console = RealConsole::start("chan-devfault-mode");
    let d = tmp("real-chan-devfault-mode");
    let dc = dev_card(&d.0.join("devmode"), true);
    dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    let (_card, ds) = faults_session(&console, &d.0, 0x3f, &dc);
    dc.dev.disable(ROOT, "s2.13 e2e").unwrap();
    wait_within("the session invalidated", &console, MODE_FENCE_WAIT, || {
        dev_session(&console, &ds)["state"] == "invalidated"
    });
    let faults = format!("/dev/v1/sessions/{ds}/faults");
    let (st, body) = console_send(&console, "POST", &faults, &journal_fault(0x3f));
    assert_eq!(st, 404, "{body}; console log: {}", console.log());
    let (st, body) = console_send(&console, "GET", &faults, "");
    assert_eq!(st, 200, "{body}");
    assert_eq!(json(&body)["items"], serde_json::json!([]), "{body}");
    assert_eq!(
        dc.dev.faults().len(tokio::time::Instant::now()),
        0,
        "nothing armed on the card"
    );
}

/// How long a local enable or disable may take to reach the real console as a fence (S2.4): the card closes its
/// session at once and redials without backoff; 10 s is the bound, the e2e reconnect takes milliseconds.
const MODE_FENCE_WAIT: Duration = Duration::from_secs(10);

/// Waits up to `limit` for `cond`, polling every 50 ms.
fn wait_within(what: &str, console: &RealConsole, limit: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !cond() {
        assert!(
            Instant::now() < deadline,
            "{what}: not reached in {limit:?}; console log: {}",
            console.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `GET /dev/v1/sessions/{ds}` of the real console, 200 asserted.
fn dev_session(console: &RealConsole, ds: &str) -> serde_json::Value {
    let (st, body) = console_send(console, "GET", &format!("/dev/v1/sessions/{ds}"), "");
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    json(&body)
}

/// S2.4 (WP-D1-04, EX-D1-02 "epoch change invalidates session"), both ends real (the console process, role `pdk`, and
/// the card's `nvcc/1` channel). The card is in `Development` at 2 with a started session pinned at 2.
/// - DENY: a local `development disable` (epoch 3, `ProductionIneligible`) closes the card's channel session, which
///   reconnects at once with a fresh HELLO; within 10 s the console reads the started session `invalidated`, and a new
///   session is created but its start is refused, 409 `CON_MODE_EPOCH_STALE`, and stays `created`.
/// - ALLOW: a local `development enable` (epoch 4) reaches the console the same way; the new session's start answers
///   200 pinned at 4, and the card's state read over it is accepted by the card's own checks (`development` at 4).
///   The disabled session stays `invalidated`, and a read over it is the concealed 404.
/// - No reconnect storm: by the console's own log, each transition opened exactly one new channel session (the
///   disable's two durable batches coalesce into one).
#[test]
fn a_local_disable_invalidates_the_started_session_and_an_enable_lets_a_new_one_start() {
    use crate::devmode::tests::{ROOT, dev_card, request};
    let console = RealConsole::start("chan-devepoch");
    let d = tmp("real-chan-devepoch");
    let dc = dev_card(&d.0.join("devmode"), true);
    dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    assert_eq!(dc.dev.state().epoch.get(), 2);
    let (_card, ds) = faults_session(&console, &d.0, 0x3d, &dc);
    let nd = node(0x3d).to_text();
    let pins =
        |epoch: u64| serde_json::json!([{"node_id": nd, "development_epoch": epoch.to_string()}]);
    let v = dev_session(&console, &ds);
    assert_eq!(
        (&v["state"], &v["development_epochs"]),
        (&serde_json::json!("active"), &pins(2))
    );
    // the reconnect storm guard's oracle: the sessions the console itself opened for this card (its log)
    let opens = || {
        console
            .log()
            .matches("\"msg\":\"nvcc/1 session open\"")
            .count()
    };
    let n0 = opens();
    assert!(n0 >= 1, "console log: {}", console.log());

    // DENY: the disable reaches the console as a fence; nobody reconnects by hand
    dc.dev.disable(ROOT, "s2.4 e2e").unwrap();
    assert_eq!(dc.dev.state().epoch.get(), 3);
    wait_within(
        "the started session invalidated",
        &console,
        MODE_FENCE_WAIT,
        || dev_session(&console, &ds)["state"] == "invalidated",
    );
    let create = serde_json::json!({
        "cards": [nd],
        "workspace": "ws-e2e-epoch",
        "permitted_operations": ["faults"],
    })
    .to_string();
    let (st, body) = console_send(&console, "POST", "/dev/v1/sessions", &create);
    assert_eq!(st, 201, "{body}; console log: {}", console.log());
    let ds2 = json(&body)["session_id"].as_str().unwrap().to_owned();
    let start = format!("/dev/v1/sessions/{ds2}/start");
    let (st, body) = console_send(&console, "POST", &start, "");
    assert_eq!(
        (st, json(&body)["detail_code"].as_str()),
        (409, Some("CON_MODE_EPOCH_STALE")),
        "{body}; console log: {}",
        console.log()
    );
    assert_eq!(dev_session(&console, &ds2)["state"], "created");
    wait_within(
        "the console logged the new session",
        &console,
        MODE_FENCE_WAIT,
        || opens() > n0,
    );
    assert_eq!(
        opens(),
        n0 + 1,
        "one reconnect for the disable's two batches"
    );

    // ALLOW: the enable reaches the console the same way; until its HELLO lands the start is refused as above (or the
    // channel is between sessions), never anything else
    dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    assert_eq!(dc.dev.state().epoch.get(), 4);
    let mut started = None;
    wait_within("the new session started", &console, MODE_FENCE_WAIT, || {
        let (st, body) = console_send(&console, "POST", &start, "");
        let code = json(&body)["detail_code"].as_str().map(str::to_owned);
        match (st, code.as_deref()) {
            (200, _) => {
                started = Some(json(&body));
                true
            }
            (409, Some("CON_MODE_EPOCH_STALE")) | (_, Some("CON_CHANNEL_DISCONNECTED")) => false,
            _ => panic!(
                "start answered {st}: {body}; console log: {}",
                console.log()
            ),
        }
    });
    let started = started.unwrap();
    assert_eq!(
        (&started["state"], &started["development_epochs"]),
        (&serde_json::json!("active"), &pins(4)),
        "{started}"
    );
    let (st, body) = console_send(
        &console,
        "GET",
        &format!("/dev/v1/sessions/{ds2}/cards/{nd}/state"),
        "",
    );
    assert_eq!(st, 200, "{body}; console log: {}", console.log());
    let v = json(&body);
    assert_eq!(
        (v["mode"].as_str(), v["development_epoch"].as_str()),
        (Some("development"), Some("4")),
        "{body}"
    );
    assert_eq!(dev_session(&console, &ds)["state"], "invalidated");
    let (st, body) = console_send(
        &console,
        "GET",
        &format!("/dev/v1/sessions/{ds}/cards/{nd}/state"),
        "",
    );
    assert_eq!(st, 404, "{body}");
    assert_eq!(opens(), n0 + 2, "one reconnect for the enable");
}

/// WP-D1-04 task 3, both ways over the real channel: the card's HELLO key 20.2 is its data stack as sampled before the
/// attempt, and `D/readiness` projects it. With the stack down the console reads `data_stack_ready: not_ready`; once
/// it is up, the next session (after a console restart) reads `ready`, the other states unchanged.
#[test]
fn readiness_follows_the_real_cards_data_stack_across_a_reconnect() {
    use crate::devmode::tests::{ROOT, dev_card, request};
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut console = RealConsole::start("chan-devready");
    let d = tmp("real-chan-devready");
    let dc = dev_card(&d.0.join("devmode"), true);
    dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    let up = Arc::new(AtomicBool::new(false));
    let probe = {
        let up = Arc::clone(&up);
        Arc::new(move || up.load(Ordering::SeqCst))
    };
    let card = real_card_probed(
        &d.0,
        0x3d,
        E2E,
        Some(Arc::clone(&dc.dev)),
        crate::mgmt::data_stack::DataStack::new(probe),
    );
    let binding_id = activate_with(&card, &console, 0x3d, &["observe", "dev"]);
    let token = console.admin_token();
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x3d)) == "connected"
    });
    let nd = node(0x3d).to_text();
    let send = |console: &RealConsole, token: &str, method: &str, path: &str, body: &str| {
        console.ask(format!(
            "{method} {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            console.port,
            body.len()
        ))
    };
    let create = serde_json::json!({
        "cards": [nd],
        "workspace": "ws-e2e-ready",
        "permitted_operations": ["builds"],
    })
    .to_string();
    let (st, body) = send(&console, &token, "POST", "/dev/v1/sessions", &create);
    assert_eq!(st, 201, "{body}; console log: {}", console.log());
    let ds = json(&body)["session_id"].as_str().unwrap().to_owned();
    let readiness = |console: &RealConsole, token: &str| {
        let (st, body) = send(
            console,
            token,
            "GET",
            &format!("/dev/v1/sessions/{ds}/readiness"),
            "",
        );
        assert_eq!(st, 200, "{body}; console log: {}", console.log());
        let c = json(&body)["cards"][0].clone();
        [
            "core_installed",
            "card_registered",
            "development_enabled",
            "development_channel_authenticated",
            "data_stack_ready",
        ]
        .map(|k| c[k].as_str().unwrap_or("?").to_owned())
    };
    let states = |data: &str| ["ready", "ready", "ready", "ready", data].map(str::to_owned);
    // the stack down: not_ready
    assert_eq!(readiness(&console, &token), states("not_ready"));

    // the stack comes up; the next HELLO carries it
    up.store(true, Ordering::SeqCst);
    console.stop();
    wait_for("the card's channel view disconnected", &console, || {
        card_view(&card, &binding_id)["channel"] == "disconnected"
    });
    console.serve_again();
    let token = console.admin_token();
    wait_for(
        "the console's channel view connected after the restart",
        &console,
        || console_channel(&console, &token, &node(0x3d)) == "connected",
    );
    assert_eq!(readiness(&console, &token), states("ready"));
}

/// The card's own `GET /v1/readiness` `data.ready` (as node.admin).
fn card_data_ready(card: &RealCard) -> bool {
    let req = format!(
        "GET /v1/readiness HTTP/1.1\r\nhost: node\r\nauthorization: {}\r\n\r\n",
        card.admin
    );
    let (st, _, body) = ask_on(&card.host, Authority::Node, req.as_bytes());
    assert_eq!(st, 200, "card readiness: {body}");
    json(&body)["data"]["ready"].as_bool().unwrap()
}

/// WP-D1-04 task 3 (M2, M3), both ways with no manual reconnect: the agent's sampler re-reads the data stack while the
/// session is up. When the stack stops, the card closes the session and reconnects at once, so the console's
/// `D/readiness` reads `data_stack_ready: not_ready`; when it starts again it reads `ready`. Each time the card's own
/// `GET /v1/readiness` `data.ready` gives the same verdict as its HELLO.
#[test]
fn a_data_stack_that_stops_or_starts_mid_session_reaches_the_console_and_the_cards_readiness_agrees()
 {
    use crate::devmode::tests::{ROOT, dev_card, request};
    use std::sync::atomic::{AtomicBool, Ordering};
    let console = RealConsole::start("chan-devlive");
    let d = tmp("real-chan-devlive");
    let dc = dev_card(&d.0.join("devmode"), true);
    dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    let up = Arc::new(AtomicBool::new(true));
    let ds = crate::mgmt::data_stack::DataStack::new({
        let up = Arc::clone(&up);
        Arc::new(move || up.load(Ordering::SeqCst))
    });
    // the agent's sampler, at a test's pace
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (ds, stop) = (Arc::clone(&ds), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                ds.sample();
                std::thread::sleep(Duration::from_millis(50));
            }
        })
    };
    let card = real_card_probed(&d.0, 0x3e, E2E, Some(Arc::clone(&dc.dev)), Arc::clone(&ds));
    let binding_id = activate_with(&card, &console, 0x3e, &["observe", "dev"]);
    let token = console.admin_token();
    wait_for("the card's channel view connected", &console, || {
        card_view(&card, &binding_id)["channel"] == "connected"
    });
    wait_for("the console's channel view connected", &console, || {
        console_channel(&console, &token, &node(0x3e)) == "connected"
    });
    let nd = node(0x3e).to_text();
    let send = |method: &str, path: &str, body: &str| {
        console.ask(format!(
            "{method} {path} HTTP/1.1\r\nhost: {NAME}:{}\r\nauthorization: Bearer {token}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            console.port,
            body.len()
        ))
    };
    let create = serde_json::json!({
        "cards": [nd],
        "workspace": "ws-e2e-live",
        "permitted_operations": ["builds"],
    })
    .to_string();
    let (st, body) = send("POST", "/dev/v1/sessions", &create);
    assert_eq!(st, 201, "{body}; console log: {}", console.log());
    let ds_id = json(&body)["session_id"].as_str().unwrap().to_owned();
    let data_stack_ready = || {
        let (st, body) = send("GET", &format!("/dev/v1/sessions/{ds_id}/readiness"), "");
        assert_eq!(st, 200, "{body}; console log: {}", console.log());
        json(&body)["cards"][0]["data_stack_ready"]
            .as_str()
            .unwrap_or("?")
            .to_owned()
    };
    // up at connect: ready on both ends
    wait_for("the console reads the stack ready", &console, || {
        data_stack_ready() == "ready"
    });
    assert!(
        card_data_ready(&card),
        "the card's readiness agrees with its HELLO"
    );

    // DENY: the stack stops mid-session; nobody reconnects by hand
    up.store(false, Ordering::SeqCst);
    wait_for(
        "the console reads the stopped stack not_ready",
        &console,
        || data_stack_ready() == "not_ready",
    );
    assert!(
        !card_data_ready(&card),
        "the card's readiness agrees: not ready"
    );
    wait_for(
        "the console's channel view connected again",
        &console,
        || console_channel(&console, &token, &node(0x3e)) == "connected",
    );

    // ALLOW: it starts again
    up.store(true, Ordering::SeqCst);
    wait_for(
        "the console reads the restarted stack ready",
        &console,
        || data_stack_ready() == "ready",
    );
    assert!(card_data_ready(&card), "the card's readiness agrees: ready");
    stop.store(true, Ordering::SeqCst);
    sampler.join().unwrap();
}
