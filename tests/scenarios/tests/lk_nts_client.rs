//! SEAM-06 CT-LK-45 (the NTS client's qualification, T1 of the TrustedTime design note, XO GO of 10 November 2026):
//! the nv-stx NTS client against a local NTS server over loopback: NTS-KE over a real TLS 1.3 session
//! (`nv_stx_net::tls::nts_ke`), then NTPv4 over UDP with the cookie, unique identifier and authenticator of
//! `nv_stx_locks::time::nts`.
//!
//! Oracles independent of the client: rcgen issues the CA and the server leaf; the server side here is written from
//! RFC 8915 against rustls's server and its own RFC 5705 export, sharing no client code except the AEAD (whose own
//! oracle is the RFC 5297 vectors in nv-stx-locks). The server's clock is a fixed instant: no clock is read anywhere
//! (SEAM-06 rule 8). ALLOW: one full exchange gives an interval around the server's transmit time, and the fresh
//! cookie works for a second query. DENY: an untrusted CA, a certificate for another name, a server without
//! `ntske/1`, a tampered reply, a reply under another key, a replayed reply and an unknown cookie (NTSN) each refuse.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use nv_stx_locks::time::nts::{
    self, C2S_CONTEXT, EXPORTER_LABEL, KeRefusal, NtpRefusal, Request, S2C_CONTEXT, SivKey, ke,
};
use nv_stx_net::tls::nts_ke::{self, NtsKeError};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{RootCertStore, ServerConfig, ServerConnection};

const NAME: &str = "nts.loopback.test";
const TIMEOUT: Duration = Duration::from_secs(5);
/// The server's fixed clock: 2026-11-10T00:00:00Z in NTP era 0 (seconds since 1900).
const SERVER_NTP_SECS: u64 = 1_794_268_800 + 2_208_988_800;
const SERVER_UNIX_NS: i64 = 1_794_268_800_000_000_000;

struct Pki {
    ca: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn pki(ca_cn: &str, names: &[&str]) -> Pki {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params.distinguished_name.push(DnType::CommonName, ca_cn);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca_params.self_signed(&ca_key).unwrap().der().clone();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    Pki {
        ca: ca.clone(),
        chain: vec![leaf.der().clone(), ca],
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

fn roots(ca: &CertificateDer<'static>) -> RootCertStore {
    let mut r = RootCertStore::empty();
    r.add(ca.clone()).unwrap();
    r
}

type Keys = ([u8; 32], [u8; 32]);

/// What the NTP side does with the next request (the test's knobs).
#[derive(Clone, Copy, Default)]
enum Mode {
    #[default]
    Honest,
    /// Flip a byte of the server's transmit timestamp after sealing (an on-path rewrite).
    Tamper,
    /// Seal with a key that is not the session's s2c.
    WrongKey,
}

/// A local NTS server: the KE listener on TCP and the NTP responder on UDP, sharing a cookie table.
struct Server {
    ke_addr: SocketAddr,
    ntp_addr: SocketAddr,
    mode: Arc<Mutex<Mode>>,
    last_reply: Arc<Mutex<Option<Vec<u8>>>>,
}

fn rec(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = (0x8000 | ty).to_be_bytes().to_vec();
    v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn ef(ty: u16, body: &[u8]) -> Vec<u8> {
    let len = (4 + body.len()).next_multiple_of(4).max(16);
    let mut v = ty.to_be_bytes().to_vec();
    v.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    v.extend_from_slice(body);
    v.resize(len, 0);
    v
}

/// The extension fields of an NTP packet from offset 48: (type, start, body).
fn efs(p: &[u8]) -> Vec<(u16, usize, Vec<u8>)> {
    let (mut at, mut out) = (48, Vec::new());
    while at + 4 <= p.len() {
        let ty = u16::from_be_bytes([p[at], p[at + 1]]);
        let len = usize::from(u16::from_be_bytes([p[at + 2], p[at + 3]]));
        out.push((ty, at, p[at + 4..at + len].to_vec()));
        at += len;
    }
    out
}

impl Server {
    fn start(pki: &Pki, alpn: bool) -> Self {
        let cookies: Arc<Mutex<HashMap<Vec<u8>, Keys>>> = Arc::default();
        let next = Arc::new(Mutex::new(0u32));
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(pki.chain.clone(), PrivateKeyDer::Pkcs8(pki.key.clone_key()))
            .unwrap();
        if alpn {
            cfg.alpn_protocols = vec![b"ntske/1".to_vec()];
        }
        let cfg = Arc::new(cfg);
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (ke_addr, ntp_addr) = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
        let mint = {
            let (cookies, next) = (Arc::clone(&cookies), Arc::clone(&next));
            move |keys: Keys| {
                let mut n = next.lock().unwrap();
                *n += 1;
                let c = format!("cookie-{:09}", *n).into_bytes(); // 16 bytes, 4-aligned like real cookies
                cookies.lock().unwrap().insert(c.clone(), keys);
                c
            }
        };
        let mint_ke = mint.clone();
        thread::spawn(move || {
            for s in tcp.incoming() {
                let Ok(mut s) = s else { continue };
                s.set_read_timeout(Some(TIMEOUT)).unwrap();
                let mut conn = ServerConnection::new(Arc::clone(&cfg)).unwrap();
                let mut req = Vec::new();
                let ok = (|| -> Option<()> {
                    while ke::end_of_message_len(&req).is_none() {
                        conn.complete_io(&mut s).ok()?;
                        let mut b = [0u8; 512];
                        match conn.reader().read(&mut b) {
                            Ok(n) => req.extend_from_slice(&b[..n]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                            Err(_) => return None,
                        }
                    }
                    Some(())
                })();
                if ok.is_none() {
                    continue;
                }
                assert_eq!(
                    req,
                    ke::request(),
                    "the client sends exactly NTPv4 + AES-SIV-CMAC-256 + EOM"
                );
                let export = |ctx: &[u8]| {
                    conn.export_keying_material([0u8; 32], EXPORTER_LABEL, Some(ctx))
                        .unwrap()
                };
                let keys = (export(&C2S_CONTEXT), export(&S2C_CONTEXT));
                let mut resp = rec(1, &[0, 0]);
                resp.extend(rec(4, &[0, 15]));
                for _ in 0..8 {
                    resp.extend(rec(5, &mint_ke(keys)));
                }
                resp.extend(rec(0, &[]));
                conn.writer().write_all(&resp).unwrap();
                conn.send_close_notify();
                let _ = conn.complete_io(&mut s);
            }
        });
        let (mode, last_reply) = (
            Arc::new(Mutex::new(Mode::Honest)),
            Arc::new(Mutex::new(None)),
        );
        {
            let (mode, last_reply, cookies) = (
                Arc::clone(&mode),
                Arc::clone(&last_reply),
                Arc::clone(&cookies),
            );
            thread::spawn(move || {
                let mut buf = [0u8; 2048];
                loop {
                    let Ok((n, peer)) = udp.recv_from(&mut buf) else {
                        return;
                    };
                    let req = &buf[..n];
                    let fields = efs(req);
                    let uid = fields.iter().find(|f| f.0 == 0x0104).unwrap();
                    let cookie = fields.iter().find(|f| f.0 == 0x0204).unwrap();
                    let auth = fields.iter().find(|f| f.0 == 0x0404).unwrap();
                    let mut out = vec![0u8; 48];
                    out[0] = (4 << 3) | 4;
                    out[24..32].copy_from_slice(&req[40..48]);
                    out.extend(ef(0x0104, &uid.2));
                    let Some(keys) = cookies.lock().unwrap().remove(&cookie.2) else {
                        // RFC 8915 §5.7: an unusable cookie gets an NTS NAK (Kiss-o'-Death NTSN), unauthenticated
                        out[12..16].copy_from_slice(b"NTSN");
                        udp.send_to(&out, peer).unwrap();
                        continue;
                    };
                    // the server checks the client's authenticator under c2s first
                    let (nl, cl) = (
                        usize::from(u16::from_be_bytes([auth.2[0], auth.2[1]])),
                        usize::from(u16::from_be_bytes([auth.2[2], auth.2[3]])),
                    );
                    let nonce = &auth.2[4..4 + nl];
                    let ct = &auth.2[4 + nl.next_multiple_of(4)..4 + nl.next_multiple_of(4) + cl];
                    SivKey::new(keys.0)
                        .open(&[&req[..auth.1], nonce], ct)
                        .expect("client authenticator");
                    out[1] = 1; // stratum 1
                    out[4..8].copy_from_slice(&(1u32 << 8).to_be_bytes()); // root delay ~3.9 ms
                    out[8..12].copy_from_slice(&(1u32 << 8).to_be_bytes()); // root dispersion ~3.9 ms
                    out[12..16].copy_from_slice(b"TEST");
                    out[32..40].copy_from_slice(&(SERVER_NTP_SECS << 32).to_be_bytes());
                    out[40..48]
                        .copy_from_slice(&((SERVER_NTP_SECS << 32) | (1 << 22)).to_be_bytes());
                    let m = *mode.lock().unwrap();
                    let s2c = if matches!(m, Mode::WrongKey) {
                        [0xEE; 32]
                    } else {
                        keys.1
                    };
                    let plain = ef(0x0204, &mint(keys));
                    let snonce = [0x42u8; 16];
                    let sealed = SivKey::new(s2c).seal(&[&out, &snonce], &plain).unwrap();
                    let mut body = 16u16.to_be_bytes().to_vec();
                    body.extend_from_slice(&u16::try_from(sealed.len()).unwrap().to_be_bytes());
                    body.extend_from_slice(&snonce);
                    body.extend_from_slice(&sealed);
                    out.extend(ef(0x0404, &body));
                    if matches!(m, Mode::Tamper) {
                        out[47] ^= 0x01;
                    }
                    *last_reply.lock().unwrap() = Some(out.clone());
                    udp.send_to(&out, peer).unwrap();
                }
            });
        }
        Self {
            ke_addr,
            ntp_addr,
            mode,
            last_reply,
        }
    }

    fn set(&self, m: Mode) {
        *self.mode.lock().unwrap() = m;
    }
}

fn key_exchange(
    server: &Server,
    ca: &CertificateDer<'static>,
    name: &str,
) -> Result<nts_ke::NtsKeSession, NtsKeError> {
    let tcp = TcpStream::connect(server.ke_addr).unwrap();
    tcp.set_read_timeout(Some(TIMEOUT)).unwrap();
    tcp.set_write_timeout(Some(TIMEOUT)).unwrap();
    nts_ke::exchange(
        nts_ke::client_config(roots(ca)).unwrap(),
        ServerName::try_from(name.to_owned()).unwrap(),
        tcp,
        &ke::request(),
        ke::end_of_message_len,
        &C2S_CONTEXT,
        &S2C_CONTEXT,
    )
}

/// One NTP query; `t1`/`t4` are scripted boottimes (no clock is read).
fn query(
    server: &Server,
    c2s: &SivKey,
    s2c: &SivKey,
    cookie: Vec<u8>,
) -> (Request, Vec<u8>, Result<nts::Reply, NtpRefusal>) {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(TIMEOUT)).unwrap();
    let req = Request::new(c2s, cookie).unwrap();
    udp.send_to(&req.bytes, server.ntp_addr).unwrap();
    let mut buf = [0u8; 2048];
    let n = udp.recv(&mut buf).unwrap();
    let reply = buf[..n].to_vec();
    let verdict = req.verify(s2c, &reply);
    (req, reply, verdict)
}

fn session(server: &Server, pki: &Pki) -> (SivKey, SivKey, Vec<Vec<u8>>) {
    let ke = key_exchange(server, &pki.ca, NAME).unwrap();
    let resp = ke::parse_response(&ke.response).unwrap();
    assert_eq!(resp.cookies.len(), 8);
    assert_eq!((resp.ntp_server.as_deref(), resp.ntp_port), (None, None));
    (SivKey::new(*ke.c2s), SivKey::new(*ke.s2c), resp.cookies)
}

#[test]
fn allow_a_full_nts_exchange_gives_a_bounded_interval() {
    let pki = pki("nts test CA", &[NAME]);
    let server = Server::start(&pki, true);
    let (c2s, s2c, mut cookies) = session(&server, &pki);
    let (_, _, verdict) = query(&server, &c2s, &s2c, cookies.pop().unwrap());
    let reply = verdict.unwrap();
    assert_eq!(reply.stratum, 1);
    assert_eq!(reply.receive_unix_ns, SERVER_UNIX_NS);
    assert_eq!(reply.cookies.len(), 1);
    // scripted boottimes: sent at 5 s, received 2 ms later
    let s = reply.sample(5_000_000_000, 5_002_000_000, 100).unwrap();
    assert!(s.lower_unix_ns < reply.transmit_unix_ns && reply.transmit_unix_ns < s.upper_unix_ns);
    assert!(s.upper_unix_ns - s.lower_unix_ns < 20_000_000, "{s:?}");
    // the fresh cookie from the encrypted part works for the next query
    let (_, _, again) = query(&server, &c2s, &s2c, reply.cookies[0].clone());
    again.unwrap();
}

#[test]
fn deny_an_untrusted_ca_or_another_name() {
    let pki = pki("nts test CA", &[NAME]);
    let server = Server::start(&pki, true);
    let other = self::pki("untrusted test CA", &[NAME]);
    match key_exchange(&server, &other.ca, NAME).unwrap_err() {
        NtsKeError::Tls(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        )) => {}
        e => panic!("untrusted CA: {e:?}"),
    }
    match key_exchange(&server, &pki.ca, "other.loopback.test").unwrap_err() {
        NtsKeError::Tls(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidForNameContext { .. },
        ))
        | NtsKeError::Tls(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidForName,
        )) => {}
        e => panic!("wrong name: {e:?}"),
    }
}

#[test]
fn deny_a_server_without_ntske_alpn() {
    let pki = pki("nts test CA", &[NAME]);
    let server = Server::start(&pki, false);
    assert!(matches!(
        key_exchange(&server, &pki.ca, NAME).unwrap_err(),
        NtsKeError::Alpn
    ));
}

#[test]
fn deny_a_tampered_reply_a_foreign_key_a_replay_and_an_unknown_cookie() {
    let pki = pki("nts test CA", &[NAME]);
    let server = Server::start(&pki, true);
    let (c2s, s2c, mut cookies) = session(&server, &pki);
    server.set(Mode::Tamper);
    let (_, _, v) = query(&server, &c2s, &s2c, cookies.pop().unwrap());
    assert_eq!(v.unwrap_err(), NtpRefusal::Authentication);
    server.set(Mode::WrongKey);
    let (_, _, v) = query(&server, &c2s, &s2c, cookies.pop().unwrap());
    assert_eq!(v.unwrap_err(), NtpRefusal::Authentication);
    server.set(Mode::Honest);
    let (_, honest, v) = query(&server, &c2s, &s2c, cookies.pop().unwrap());
    v.unwrap();
    assert_eq!(
        server.last_reply.lock().unwrap().as_deref(),
        Some(&honest[..])
    );
    // the honest reply offered to a new request: its origin timestamp is the old request's
    let fresh = Request::new(&c2s, cookies.pop().unwrap()).unwrap();
    assert_eq!(fresh.verify(&s2c, &honest).unwrap_err(), NtpRefusal::Origin);
    // a cookie the server never issued (or already spent): NTS NAK, no time
    let (_, _, v) = query(&server, &c2s, &s2c, b"cookie-never-was".to_vec());
    assert_eq!(v.unwrap_err(), NtpRefusal::Nak);
    // a KE response with no cookie is refused before any NTP query
    assert_eq!(
        ke::parse_response(&[0x80, 1, 0, 2, 0, 0, 0x80, 4, 0, 2, 0, 15, 0x80, 0, 0, 0])
            .unwrap_err(),
        KeRefusal::Cookie
    );
}

/// The CA bundle the public run trusts, read as a file into an explicit `RootCertStore` (the shape the policy's
/// `trust_anchor_ref` will take; no OS-store crate, INV-WS-53). Its SHA-256 goes into the run record.
const PUBLIC_ROOTS: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Two independent public NTS operators (the design note's "at least two"): Cloudflare and Netnod.
const PUBLIC_SERVERS: [(&str, &str); 2] = [
    ("cloudflare", "time.cloudflare.com"),
    ("netnod", "nts.netnod.se"),
];
const PUBLIC_DRIFT_PPM: u32 = 100;

/// CT-LK-45 evidence against public servers (XO GO, 10 November 2026): one NTS-KE and one NTP query to each
/// operator, never more (rerun at most once). Ignored by default: run with
/// `cargo test -p nv-stx-scenarios --test lk_nts_client -- --ignored --nocapture public_`. Prints one JSON line per
/// server and one for the intersection; the evidence run records them. The process monotonic clock times the
/// exchange; the host's realtime clock is printed beside the interval for the record only, never used (rule 8).
#[test]
#[ignore = "public network: the CT-LK-45 public-NTS evidence run; run once with --ignored"]
#[allow(clippy::print_stdout)]
fn public_nts_two_independent_operators() {
    use rustls::pki_types::pem::PemObject;
    let bundle = std::fs::read(PUBLIC_ROOTS).unwrap();
    let bundle_sha = ::aws_lc_rs::digest::digest(&::aws_lc_rs::digest::SHA256, &bundle);
    let mut roots = RootCertStore::empty();
    let (mut added, mut skipped) = (0, 0);
    for c in CertificateDer::pem_slice_iter(&bundle) {
        match roots.add(c.unwrap()) {
            Ok(()) => added += 1,
            Err(_) => skipped += 1,
        }
    }
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    println!(
        "{}",
        serde_json::json!({"roots": PUBLIC_ROOTS, "roots_sha256": hex(bundle_sha.as_ref()), "roots_added": added, "roots_skipped": skipped})
    );
    let anchor = std::time::Instant::now();
    let mono = || u64::try_from(anchor.elapsed().as_nanos()).unwrap();
    let mut samples = Vec::new();
    for (operator, host) in PUBLIC_SERVERS {
        let tcp = TcpStream::connect((host, nts::KE_PORT)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let ke_peer = tcp.peer_addr().unwrap();
        let ke_start = mono();
        let session = nts_ke::exchange(
            nts_ke::client_config(roots.clone()).unwrap(),
            ServerName::try_from(host.to_owned()).unwrap(),
            tcp,
            &ke::request(),
            ke::end_of_message_len,
            &C2S_CONTEXT,
            &S2C_CONTEXT,
        )
        .unwrap_or_else(|e| panic!("{operator}: NTS-KE {e:?}"));
        let ke_ns = mono() - ke_start;
        let resp = ke::parse_response(&session.response)
            .unwrap_or_else(|e| panic!("{operator}: KE response {e:?}"));
        let ntp_host = resp.ntp_server.clone().unwrap_or_else(|| host.to_owned());
        let ntp_port = resp.ntp_port.unwrap_or(nts::NTP_PORT);
        let (c2s, s2c) = (SivKey::new(*session.c2s), SivKey::new(*session.s2c));
        let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        udp.connect((ntp_host.as_str(), ntp_port)).unwrap();
        let ntp_peer = udp.peer_addr().unwrap();
        let req = Request::new(&c2s, resp.cookies[0].clone()).unwrap();
        let t1 = mono();
        udp.send(&req.bytes).unwrap();
        let mut buf = [0u8; 2048];
        let n = udp.recv(&mut buf).unwrap();
        let t4 = mono();
        let reply = req
            .verify(&s2c, &buf[..n])
            .unwrap_or_else(|e| panic!("{operator}: NTP reply {e:?}"));
        let s = reply.sample(t1, t4, PUBLIC_DRIFT_PPM).unwrap();
        // for the record only: where the builder's own clock stood against the qualified interval
        #[allow(clippy::disallowed_methods)]
        let host_unix_ns = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap();
        println!(
            "{}",
            serde_json::json!({
                "operator": operator, "ke_host": host, "ke_peer": ke_peer.to_string(), "ke_ms": ke_ns as f64 / 1e6,
                "ke_response_bytes": session.response.len(), "cookies": resp.cookies.len(),
                "cookie_lens": resp.cookies.iter().map(Vec::len).collect::<Vec<_>>(),
                "ntp_server": resp.ntp_server, "ntp_port": resp.ntp_port, "ntp_peer": ntp_peer.to_string(),
                "request_bytes": req.bytes.len(), "reply_bytes": n, "stratum": reply.stratum,
                "root_delay_ms": reply.root_delay_ns as f64 / 1e6, "root_dispersion_ms": reply.root_dispersion_ns as f64 / 1e6,
                "t2_unix_ns": reply.receive_unix_ns, "t3_unix_ns": reply.transmit_unix_ns,
                "rtt_local_ms": (t4 - t1) as f64 / 1e6, "fresh_cookies": reply.cookies.len(),
                "lower_unix_ns": s.lower_unix_ns, "upper_unix_ns": s.upper_unix_ns,
                "width_ms": (s.upper_unix_ns - s.lower_unix_ns) as f64 / 1e6,
                "host_clock_minus_mid_ms_informational": (host_unix_ns - (s.lower_unix_ns + s.upper_unix_ns) / 2) as f64 / 1e6,
            })
        );
        samples.push(s);
    }
    // §3.15.4 step 3 (SEAM-06) in miniature: carry the first interval to the second receipt (plus local drift) and
    // require the two operators to agree
    let (a, b) = (samples[0], samples[1]);
    let dt = i64::try_from(b.boottime_ns - a.boottime_ns).unwrap();
    let drift = dt * i64::from(PUBLIC_DRIFT_PPM) / 1_000_000;
    let (a_lo, a_hi) = (a.lower_unix_ns + dt - drift, a.upper_unix_ns + dt + drift);
    let (lo, hi) = (a_lo.max(b.lower_unix_ns), a_hi.min(b.upper_unix_ns));
    println!(
        "{}",
        serde_json::json!({"intersection_lower_unix_ns": lo, "intersection_upper_unix_ns": hi,
            "intersection_width_ms": (hi - lo) as f64 / 1e6, "carried_ms": dt as f64 / 1e6, "agree": lo <= hi})
    );
    assert!(
        lo <= hi,
        "the two operators disagree: [{a_lo}, {a_hi}] vs [{}, {}]",
        b.lower_unix_ns,
        b.upper_unix_ns
    );
}
