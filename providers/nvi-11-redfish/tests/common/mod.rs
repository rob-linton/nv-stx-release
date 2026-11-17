//! The in-test BMC: a std TCP listener on loopback with a rustls TLS 1.3 server and a self-signed certificate made per
//! run (rcgen). Never the real BMC. It records each request's method, path and authorization header, and answers by a
//! route function. Plus a tracing capture (a minimal `Subscriber`) and the test credential file.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    dead_code,
    unreachable_pub,
    clippy::missing_panics_doc
)]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_net::egress::{
    EgressOwner, EgressPermit, EgressPolicy, ProductionPolicy, ResolvedDestination,
};
use nv_stx_net::error::NetError;
use nv_stx_nvi_11_redfish::client::RedfishClient;
use nv_stx_nvi_11_redfish::config::{BaseUrl, CertPin};
use nv_stx_nvi_11_redfish::credential::read_credential_file;
use nv_stx_nvi_11_redfish::tls::{leaf_cert_sha256, leaf_spki_sha256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// The fake password the credential file holds and the mock's error bodies echo (as the real BMC does).
pub const FAKE_PASSWORD: &str = "FAKE-ECHO-hunter2";
/// The credential file's content.
pub const CREDENTIAL: &str = "reader:FAKE-ECHO-hunter2\n";
/// The basic-authentication header value of [`CREDENTIAL`] (RFC 7617; computed independently of the crate).
pub const BASIC: &str = "Basic cmVhZGVyOkZBS0UtRUNITy1odW50ZXIy";

/// How the mock answers one request.
#[derive(Clone, Debug)]
pub enum Reply {
    /// 200 with `Content-Length`.
    Json(String),
    /// 200, chunked.
    Chunked(String),
    /// 200 with no length, ended by a TLS close.
    Close(String),
    /// Any status, with a body.
    Status(u16, String),
    /// A 302 to `location`.
    Redirect(&'static str),
    /// 200 declaring `len` bytes, sent one byte per `gap`.
    Slow { len: usize, gap: Duration },
    /// 200 with `n` body bytes; `declared` sends the `Content-Length`.
    Big { n: usize, declared: bool },
}

/// One request the mock saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
}

/// The mock BMC.
pub struct Mock {
    pub addr: SocketAddr,
    pub cert_der: Vec<u8>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

type Route = Arc<dyn Fn(&str) -> Reply + Send + Sync>;

impl Mock {
    /// Starts a mock answering by `route` (a path to a reply).
    pub fn start(route: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        let _ = Capture::global();
        let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert_der = ck.cert.der().to_vec();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
        .unwrap();
        let cfg = Arc::new(cfg);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let route: Route = Arc::new(route);
        {
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                for s in listener.incoming() {
                    let Ok(s) = s else { continue };
                    let (cfg, seen, route) =
                        (Arc::clone(&cfg), Arc::clone(&seen), Arc::clone(&route));
                    std::thread::spawn(move || serve(s, &cfg, &seen, &route));
                }
            });
        }
        Self {
            addr,
            cert_der,
            seen,
        }
    }

    /// The SPKI pin of the mock's certificate.
    pub fn spki_pin(&self) -> CertPin {
        CertPin::Spki(leaf_spki_sha256(&self.cert_der).unwrap())
    }

    /// The DER pin of the mock's certificate.
    pub fn cert_pin(&self) -> CertPin {
        CertPin::Cert(leaf_cert_sha256(&self.cert_der))
    }

    /// The base URL.
    pub fn base(&self) -> BaseUrl {
        BaseUrl {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: self.addr.port(),
        }
    }

    /// The requests seen so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// A client for this mock with `pin` and the test credential, judged by [`LoopbackForTest`] (the production policy
    /// never dials loopback, where the mock listens; the grant still names only the mock's address).
    pub fn client(&self, pin: CertPin) -> RedfishClient {
        self.production_client(pin)
            .with_egress_policy(Arc::new(LoopbackForTest))
    }

    /// A client for this mock exactly as the process builds one: the production egress policy.
    pub fn production_client(&self, pin: CertPin) -> RedfishClient {
        let (_dir, path) = credential_file();
        let c = read_credential_file(&path).unwrap();
        RedfishClient::new(self.base(), pin, c).unwrap()
    }
}

/// The tests' egress policy: a literal loopback address (the mock) is admitted; every other address is judged by the
/// production policy. It never widens the grant: `connect` refuses any target but the grant's own address first.
pub struct LoopbackForTest;

impl EgressPolicy for LoopbackForTest {
    fn authorize(
        &self,
        owner: &EgressOwner,
        dest: &ResolvedDestination,
    ) -> Result<EgressPermit, NetError> {
        if dest.literal() && dest.addr().ip().is_loopback() {
            return Ok(EgressPermit::for_resolved(dest));
        }
        ProductionPolicy.authorize(owner, dest)
    }
}

fn serve(s: TcpStream, cfg: &Arc<ServerConfig>, seen: &Mutex<Vec<Seen>>, route: &Route) {
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let conn = ServerConnection::new(Arc::clone(cfg)).unwrap();
    let mut tls = StreamOwned::new(conn, s);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => return, // a handshake the client aborted: nothing was requested
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 64 * 1024 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default().to_owned();
    let path = first.next().unwrap_or_default().to_owned();
    let authorization = lines.find_map(|l| {
        l.split_once(':')
            .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.trim().to_owned())
    });
    seen.lock().unwrap().push(Seen {
        method,
        path: path.clone(),
        authorization,
    });
    let _ = respond(&mut tls, route(&path));
}

fn respond(tls: &mut StreamOwned<ServerConnection, TcpStream>, r: Reply) -> std::io::Result<()> {
    match r {
        Reply::Json(b) => write!(
            tls,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        )?,
        Reply::Chunked(b) => {
            write!(tls, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")?;
            for part in b.as_bytes().chunks(7) {
                write!(tls, "{:x}\r\n", part.len())?;
                tls.write_all(part)?;
                tls.write_all(b"\r\n")?;
                tls.flush()?;
            }
            tls.write_all(b"0\r\n\r\n")?;
        }
        Reply::Close(b) => {
            write!(tls, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{b}")?;
            tls.conn.send_close_notify();
        }
        Reply::Status(code, b) => write!(
            tls,
            "HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}",
            b.len()
        )?,
        Reply::Redirect(loc) => write!(
            tls,
            "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\n\r\n"
        )?,
        Reply::Slow { len, gap } => {
            write!(tls, "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n")?;
            tls.flush()?;
            for _ in 0..len {
                std::thread::sleep(gap);
                tls.write_all(b" ")?;
                tls.flush()?;
            }
        }
        Reply::Big { n, declared } => {
            if declared {
                write!(tls, "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n")?;
            } else {
                write!(tls, "HTTP/1.1 200 OK\r\n\r\n")?;
            }
            let block = vec![b' '; 16 * 1024];
            let mut left = n;
            while left > 0 {
                let k = left.min(block.len());
                tls.write_all(&block[..k])?;
                left -= k;
            }
            tls.conn.send_close_notify();
        }
    }
    tls.flush()
}

/// A private scratch directory holding a 0600 credential file with [`CREDENTIAL`]; the directory guard removes it.
pub fn credential_file() -> (Scratch, PathBuf) {
    let dir = Scratch::new("cred");
    let p = dir.0.join("credential");
    std::fs::write(&p, CREDENTIAL).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    (dir, p)
}

/// A scratch directory removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "nvi11-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(d)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// --- the six documents (shapes from the fsp01 BMC evidence; identifiers fake) ---

pub const ROOT: &str = r#"{"@odata.id":"/redfish/v1","Id":"RootService","Name":"Root Service","Product":"Nvidia-BMCMezz","Vendor":"Nvidia","RedfishVersion":"1.9.0","UUID":"3d65e173-9468-4d7b-927e-b074a6685e9e","Systems":{"@odata.id":"/redfish/v1/Systems"}}"#;
pub const SYSTEM: &str = r##"{"@odata.id":"/redfish/v1/Systems/Bluefield","Id":"Bluefield","Model":"BlueField-3 DPU","PowerState":"On","SerialNumber":"SN-FAKE-0001","UUID":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","Status":{"Health":"OK","HealthRollup":"OK","State":"Enabled"},"Actions":{"#ComputerSystem.Reset":{"target":"/redfish/v1/Systems/Bluefield/Actions/ComputerSystem.Reset"}},"MACAddress":"a0:88:c2:01:02:03"}"##;
// S4.28 R2b (review M1): the collections are DMTF-conformant, each member only `{"@odata.id"}`; the versions are in
// the member documents below.
pub const MANAGERS: &str = r#"{"@odata.id":"/redfish/v1/Managers","Members@odata.count":1,"Members":[{"@odata.id":"/redfish/v1/Managers/Bluefield_BMC"}]}"#;
pub const CHASSIS: &str = r#"{"@odata.id":"/redfish/v1/Chassis","Members@odata.count":2,"Members":[{"@odata.id":"/redfish/v1/Chassis/Bluefield_BMC"},{"@odata.id":"/redfish/v1/Chassis/Card1"}]}"#;
pub const FIRMWARE: &str = r#"{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory","Members@odata.count":3,"Members":[{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware"},{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/Bluefield_FW_ERoT"},{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/a088c2010203"}]}"#;
pub const TASKS: &str = r#"{"@odata.id":"/redfish/v1/TaskService/Tasks","Members@odata.count":1,"Members":[{"@odata.id":"/redfish/v1/TaskService/Tasks/0","TaskState":"Completed"}]}"#;

/// The member documents (shapes per DMTF `Manager` and `SoftwareInventory`; identifiers fake). The MAC-named firmware
/// member has none: it is never requested, and a request for it would be a 404 that stops the poll.
pub const MANAGER_BMC: &str = r#"{"@odata.id":"/redfish/v1/Managers/Bluefield_BMC","Id":"Bluefield_BMC","FirmwareVersion":"BF-24.04-5","UUID":"7c3a1e9b-0d2f-4e6a-9b8c-1d2e3f4a5b6c","ManagerType":"BMC"}"#;
pub const FW_BMC: &str = r#"{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware","Id":"BMC_Firmware","Version":"BF-24.04-5","Updateable":true}"#;
pub const FW_EROT: &str = r#"{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/Bluefield_FW_ERoT","Id":"Bluefield_FW_ERoT","Version":"00.02.0182.0000_n02","SoftwareId":"0x0018"}"#;

/// The member documents [`healthy_route`] serves and a poll reads: one manager and two firmware items.
pub const HEALTHY_MEMBER_READS: usize = 3;

/// The healthy route: the six documents (two of them in the other framings) and the member documents, 404 elsewhere.
pub fn healthy_route(path: &str) -> Reply {
    match path {
        "/redfish/v1/" => Reply::Json(ROOT.to_owned()),
        "/redfish/v1/Systems/Bluefield" => Reply::Json(SYSTEM.to_owned()),
        "/redfish/v1/Managers" => Reply::Chunked(MANAGERS.to_owned()),
        "/redfish/v1/Chassis" => Reply::Close(CHASSIS.to_owned()),
        "/redfish/v1/UpdateService/FirmwareInventory" => Reply::Json(FIRMWARE.to_owned()),
        "/redfish/v1/TaskService/Tasks" => Reply::Json(TASKS.to_owned()),
        "/redfish/v1/Managers/Bluefield_BMC" => Reply::Chunked(MANAGER_BMC.to_owned()),
        "/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware" => {
            Reply::Json(FW_BMC.to_owned())
        }
        "/redfish/v1/UpdateService/FirmwareInventory/Bluefield_FW_ERoT" => {
            Reply::Close(FW_EROT.to_owned())
        }
        _ => Reply::Status(404, "{}".to_owned()),
    }
}

/// The paths a poll of [`healthy_route`] requests, in order.
pub const HEALTHY_PATHS: [&str; 9] = [
    "/redfish/v1/",
    "/redfish/v1/Systems/Bluefield",
    "/redfish/v1/Managers",
    "/redfish/v1/Managers/Bluefield_BMC",
    "/redfish/v1/Chassis",
    "/redfish/v1/UpdateService/FirmwareInventory",
    "/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware",
    "/redfish/v1/UpdateService/FirmwareInventory/Bluefield_FW_ERoT",
    "/redfish/v1/TaskService/Tasks",
];

// --- tracing capture ---

/// Every event's fields, as text, while installed.
#[derive(Clone, Default)]
pub struct Capture(pub Arc<Mutex<String>>);

struct Visit<'a>(&'a mut String);

impl tracing::field::Visit for Visit<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, "{}={value:?} ", field.name());
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut s = self.0.lock().unwrap();
        let _ = write!(s, "{} ", e.metadata().level());
        e.record(&mut Visit(&mut s));
        s.push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

impl Capture {
    /// What was captured.
    pub fn text(&self) -> String {
        self.0.lock().unwrap().clone()
    }

    /// The process-wide capture, installed as the global default subscriber on first use (before any test polls:
    /// [`Mock::start`] calls it). Global rather than scoped, because tracing caches each callsite's interest across
    /// threads, and a callsite first hit by another test thread under no subscriber can stay disabled for a scoped one.
    /// It holds every test's events, so a secret absent from it is absent from every poll's log in this binary.
    pub fn global() -> Self {
        static GLOBAL: std::sync::OnceLock<Capture> = std::sync::OnceLock::new();
        GLOBAL
            .get_or_init(|| {
                let c = Capture::default();
                tracing::subscriber::set_global_default(c.clone()).unwrap();
                c
            })
            .clone()
    }
}
