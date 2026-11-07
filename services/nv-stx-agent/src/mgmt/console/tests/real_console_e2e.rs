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
//! is bounded by [`BUILD_TIMEOUT`] and a timeout or failure PANICS (never a skip).
//!
//! The operator path to the pin: `serve` writes its `console.api` leaf as DER to `<state-dir>/console-tls.der`, and
//! `nv-stx-console pin` prints its SHA-256; the tests hash that file themselves and check `pin` against it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use nv_stx_identity::tls::console::{ConsolePin as TlsPin, console_client_config};
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use super::*;

/// The nested build's bound: a cold build of `nv-stx-console` on the builder.
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// How long `serve` may take to answer on its port.
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);
/// The console administrator `init` creates.
const ADMIN: &str = "console-admin";
/// The name cards reach the console by (`serve --name`): an IP literal, so the card's IP-SAN path is the one proven.
const NAME: &str = "127.0.0.1";

/// The `nv-stx-console` executable, built once per test binary.
fn console_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(build_console)
}

fn build_console() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir.join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let started = Instant::now();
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
        .unwrap_or_else(|e| panic!("console e2e: cannot run {cargo:?} build: {e}"));
    // both pipes drained on their own threads, so a chatty build never blocks on a full pipe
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
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > BUILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            let tail = err_t.join().unwrap_or_default();
            panic!(
                "console e2e: the nested `cargo build -p nv-stx-console` passed {BUILD_TIMEOUT:?} (a deadlock on the \
                 target directory lock or a stalled build); stderr tail:\n{}",
                tail_of(&tail, 40)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(
        status.success(),
        "console e2e: the nested `cargo build -p nv-stx-console` failed ({status}):\n{}",
        tail_of(&stderr, 60)
    );
    let exe = stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "nv-stx-console")
        .filter(|m| {
            m["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"))
        })
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| {
            panic!("console e2e: cargo named no nv-stx-console executable in its compiler-artifact messages")
        });
    assert!(
        exe.is_file(),
        "console e2e: {} is not a file",
        exe.display()
    );
    tracing::info!(
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "console e2e: nested console build done"
    );
    exe
}

fn tail_of(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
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
        // so a free port is picked here
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = Self::spawn_serve(&dir, port);
        let mut c = Self {
            child,
            dir,
            port,
            cert_der: Vec::new(),
        };
        c.wait_serving();
        c.cert_der = std::fs::read(state.join("console-tls.der")).unwrap();
        c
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
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.child = Self::spawn_serve(&self.dir, self.port);
        self.wait_serving();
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

    /// Waits until `serve` has written its certificate and answers on its port.
    fn wait_serving(&mut self) {
        let deadline = Instant::now() + SERVE_TIMEOUT;
        let cert = self.dir.join("state").join("console-tls.der");
        let port = self.port;
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                panic!("console serve exited ({st}): {}", self.log());
            }
            if cert.is_file() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "console serve did not answer on {port}: {}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("serve.log")).unwrap_or_default()
    }

    fn url(&self) -> String {
        format!("https://{NAME}:{}", self.port)
    }

    /// The anchor the operator pins: SHA-256 of `console-tls.der` (the self-signed leaf is its own anchor).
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
}

/// A card over a real journal and key store in `d`, claimed, with its node admin's bearer.
struct RealCard {
    host: Arc<ClaimHost>,
    journal: Arc<Mutex<FaultJournal>>,
    keys: Keys,
    admin: String,
}

fn real_card(d: &Path, last: u8) -> RealCard {
    let fj = Arc::new(Mutex::new(FaultJournal {
        store: Store::open_settled(&jdir(d), *node(last).as_bytes()).unwrap(),
        fail_next: false,
        force_read_only: false,
    }));
    let j: Arc<Mutex<dyn Journal>> = fj.clone();
    let keys = keys_in(d);
    let console = ConsoleHost::open(
        Arc::clone(&j),
        Arc::clone(&keys),
        Arc::new(FixedEpoch(KEY_EPOCH)),
        WALL_MS,
    )
    .unwrap();
    let host = Arc::new(
        ClaimHost::open(j, node(last), WALL_MS)
            .unwrap()
            .0
            .with_console(Some(Arc::new(console))),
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
    assert_eq!(o.len(), 12, "{out}");
    assert!(!o.contains_key("device_code"), "{out}");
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

    // the card's journal: batch 1 (binding, pending claim, audit), then batch 2 (the claim at rev 2, authorized)
    assert_eq!(
        card.record_types()[before..],
        [
            BINDING_RECORD_TYPE,
            CLAIM_RECORD_TYPE,
            AUDIT_RECORD,
            CLAIM_RECORD_TYPE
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
