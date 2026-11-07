//! Test only: a console double that speaks the SEAM-23 §3.4.2 device-authorization create over `tls.console` (owner
//! ruling G6 of 7 November 2026: nv-stx-console's own route still speaks the interim body, so slice 2a tests against
//! this double). It runs on its own thread and runtime, on an ephemeral loopback port, with a self-signed
//! `console-tls-v1` leaf issued from a temporary key store. It counts TCP connections, records every request that got
//! past the handshake, and answers from a [`Script`].
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_console_tls_cert};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::console::ConsolePin;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_net::tls::{NodeCertSource, ServerIdentity, TlsPolicyId, server_config};
use nv_stx_package::sha256;
use nv_stx_types::id::{ConsoleId, DeviceAuthorizationId};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

use super::console::KeyEpochs;
use crate::identity_floors::Keys;

/// The device code every scripted `201` carries (distinctive bytes, so a leak is findable in raw journal bytes).
pub(crate) const DEVICE_CODE: [u8; 32] = [
    0xd3, 0x5c, 0x0d, 0xe5, 0xec, 0x7e, 0x77, 0x1a, 0x5e, 0xa1, 0x9b, 0x2c, 0x60, 0x33, 0xf4, 0x87,
    0x18, 0xaa, 0x4d, 0xc2, 0x7b, 0x91, 0x0f, 0xe6, 0x3a, 0x55, 0xc8, 0x2e, 0x99, 0x04, 0xb7, 0x6d,
];
/// The `dz` every scripted `201` carries.
pub(crate) const DZ: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xd7];
/// The console ID every scripted `201` carries.
pub(crate) const CONSOLE: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0];
/// The user code every scripted `201` carries.
pub(crate) const USER_CODE: &str = "BCDF-GHJK";
const TLS_KEY: &str = "console-tls";

/// A role key store with a fresh `MK`, in `dir` (created).
pub(crate) fn mk_store(dir: &Path) -> Keys {
    let s = FileKeyStore::create(dir).unwrap();
    s.generate(MK_KEY_NAME).unwrap();
    Arc::new(s)
}

/// A fixed key epoch.
pub(crate) struct FixedEpoch(pub(crate) u64);
impl KeyEpochs for FixedEpoch {
    fn key_epoch(&self) -> Option<u64> {
        Some(self.0)
    }
}

/// The system clock in Unix seconds (the double's leaf validity only).
pub(crate) fn now_s() -> u64 {
    #[allow(
        clippy::disallowed_methods,
        reason = "test double: the console.api leaf's notBefore, as nv-stx-console's own does"
    )]
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    d.as_secs()
}

/// The device code in unpadded base64url, as the console sends it.
pub(crate) fn device_code_b64url() -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in DEVICE_CODE.chunks(3) {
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

/// How the double answers the next request.
#[derive(Clone, Debug)]
pub(crate) enum Script {
    /// A `201`, its `binding_generation` the request's `binding_floor` + 1 + `g_delta`; `identity` replaces the echoed
    /// `expected_console_identity`, `verification_uri` the double's own origin.
    Created {
        g_delta: i64,
        identity: Option<String>,
        verification_uri: Option<String>,
    },
    /// A problem document with this status and `detail_code`.
    Problem { status: u16, detail_code: String },
    /// These exact response bytes.
    Raw(Vec<u8>),
}

impl Script {
    /// The conforming `201`.
    pub(crate) fn created() -> Self {
        Script::Created {
            g_delta: 0,
            identity: None,
            verification_uri: None,
        }
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);
impl NodeCertSource for Fixed {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A running console double.
pub(crate) struct Double {
    pub(crate) port: u16,
    pub(crate) cert_der: Vec<u8>,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    script: Arc<Mutex<Script>>,
    /// How long the double waits after a request before it answers.
    delay: Arc<Mutex<Duration>>,
    _dir: TmpDir,
}

impl Double {
    /// A double whose leaf names `sans` (DNS names), issued at `issued_at` (Unix seconds; 30-day lifetime).
    pub(crate) fn start(tag: &str, sans: &[&str], issued_at: u64) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nvstx-console-double-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = FileKeyStore::create(dir.join("keys")).unwrap();
        store.generate(TLS_KEY).unwrap();
        let keys: Arc<dyn ServiceKeyStore + Send + Sync> = Arc::new(store);
        let sans: Vec<MgmtSan> = sans.iter().map(|s| MgmtSan::Dns((*s).to_owned())).collect();
        let cert = issue_console_tls_cert(
            keys.as_ref(),
            TLS_KEY,
            &ConsoleId::from_bytes(CONSOLE).unwrap(),
            &sans,
            IssueTime(issued_at),
        )
        .unwrap();
        let cert_der = cert.cert.as_ref().to_vec();
        let key = KeyStoreTlsKey::new(Arc::clone(&keys), TLS_KEY).unwrap();
        let ck = CertifiedKey::new(vec![cert.cert], Arc::new(key));
        let mut cfg = server_config(
            TlsPolicyId::Console,
            ServerIdentity::Node(Arc::new(Fixed(Arc::new(ck)))),
        )
        .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(Mutex::new(Script::created()));
        let delay = Arc::new(Mutex::new(Duration::ZERO));
        let (c, r, s, dl) = (
            Arc::clone(&connections),
            Arc::clone(&requests),
            Arc::clone(&script),
            Arc::clone(&delay),
        );
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    let Ok((tcp, _)) = l.accept().await else {
                        return;
                    };
                    c.fetch_add(1, Ordering::SeqCst);
                    let (acceptor, r, s, dl) = (
                        acceptor.clone(),
                        Arc::clone(&r),
                        Arc::clone(&s),
                        Arc::clone(&dl),
                    );
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return; // a refused handshake: nothing recorded
                        };
                        let req = read_request(&mut tls).await;
                        let script = s.lock().unwrap().clone();
                        let resp = answer(&script, &req, port);
                        r.lock().unwrap().push(req);
                        let wait = *dl.lock().unwrap();
                        if !wait.is_zero() {
                            tokio::time::sleep(wait).await;
                        }
                        let _ = tls.write_all(&resp).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
        });
        Self {
            port,
            cert_der,
            connections,
            requests,
            script,
            delay,
            _dir: TmpDir(dir),
        }
    }

    /// Answers the next requests only after `d`.
    pub(crate) fn set_delay(&self, d: Duration) {
        *self.delay.lock().unwrap() = d;
    }

    /// A conforming double: a current leaf for `localhost`.
    pub(crate) fn localhost(tag: &str) -> Self {
        Self::start(tag, &["localhost"], now_s())
    }

    /// The `console_url` that reaches it.
    pub(crate) fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }

    /// SHA-256 of the leaf (its own anchor).
    pub(crate) fn anchor_sha256(&self) -> [u8; 32] {
        sha256(&self.cert_der)
    }

    /// SHA-256 of the leaf's SPKI.
    pub(crate) fn spki_sha256(&self) -> [u8; 32] {
        leaf_spki_sha256(&self.cert_der).unwrap()
    }

    /// The matching pin for identity `localhost`.
    pub(crate) fn pin(&self) -> ConsolePin {
        ConsolePin {
            anchor_sha256: self.anchor_sha256(),
            spki_sha256: Some(self.spki_sha256()),
            identity: "localhost".to_owned(),
        }
    }

    /// Answers the next requests with `s`.
    pub(crate) fn set(&self, s: Script) {
        *self.script.lock().unwrap() = s;
    }

    /// TCP connections accepted so far.
    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// The requests that got past the handshake.
    pub(crate) fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }

    /// The JSON body of request `i`.
    pub(crate) fn request_json(&self, i: usize) -> serde_json::Value {
        let req = self.requests()[i].clone();
        let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        serde_json::from_slice(&req[at + 4..]).unwrap()
    }
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..at]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse::<usize>().unwrap());
            if buf.len() >= at + 4 + len {
                return buf;
            }
        }
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return buf,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn http(status: u16, reason: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn answer(script: &Script, req: &[u8], port: u16) -> Vec<u8> {
    match script {
        Script::Raw(b) => b.clone(),
        Script::Problem {
            status,
            detail_code,
        } => {
            let body = serde_json::json!({
                "type": "about:blank",
                "title": "Refused",
                "status": status,
                "code": "state_conflict",
                "detail_code": detail_code,
                "detail": "scripted",
                "request_id": "rq_double",
            });
            http(*status, "Refused", &serde_json::to_vec(&body).unwrap())
        }
        Script::Created {
            g_delta,
            identity,
            verification_uri,
        } => {
            let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let v: serde_json::Value = serde_json::from_slice(&req[at + 4..]).unwrap();
            let floor = v["binding_floor"].as_u64().unwrap();
            let g = i128::from(floor) + 1 + i128::from(*g_delta);
            let identity = identity
                .clone()
                .unwrap_or_else(|| v["expected_console_identity"].as_str().unwrap().to_owned());
            let uri = verification_uri
                .clone()
                .unwrap_or_else(|| format!("https://localhost:{port}/device"));
            let body = serde_json::json!({
                "device_authorization_id": DeviceAuthorizationId::from_bytes(DZ).unwrap().to_text(),
                "user_code": USER_CODE,
                "verification_uri": uri,
                "verification_uri_complete": format!("{uri}?user_code={USER_CODE}"),
                "expires_in": 900,
                "interval": 5,
                "device_code": device_code_b64url(),
                "console_id": ConsoleId::from_bytes(CONSOLE).unwrap().to_text(),
                "console_identity": identity,
                "console_role": "pdk",
                "binding_generation": u64::try_from(g).unwrap_or(0),
            });
            http(201, "Created", &serde_json::to_vec(&body).unwrap())
        }
    }
}
