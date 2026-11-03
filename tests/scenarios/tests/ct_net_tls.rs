//! SEAM-12 0.5: `nv_stx_net::tls::server_config(tls.s3)` with the bed-file `CertResolver`, proven by real in-process
//! rustls handshakes (unit level, off card). CT-NET-13, -14 and -30 (unit parts) and CT-NET-46.
//!
//! Oracles independent of the code under test: rcgen issues the CA and the endpoint leaf; the rustls client verifies
//! the leaf against that CA (no nv-stx code on the client side); every DENY asserts the specific alert or handshake
//! kind the client observed, and each has a PRESERVE pair on the same fixture. The feature-gate oracle (INV-NET-37)
//! reads every Cargo manifest of the repository, not the two it expects to change.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nv_stx_net::tls::bed_file::{BedFileError, BedFileResolver};
use nv_stx_net::tls::{CertResolver, S3_KX_GROUPS, ServerIdentity, TlsPolicyId, server_config};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    AlertDescription, ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup,
    ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
};

const NAME: &str = "bucket.s3.example";
const ALIAS: &str = "alias.s3.example";
const NAMES: [&str; 2] = [NAME, ALIAS];

/// An rcgen CA and an endpoint leaf for `NAMES`, written as the lb's bed files: the chain (leaf, CA) 0644 and the key
/// 0600, in a 0700 directory.
struct Pki {
    _dir: PathBuf,
    ca: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    chain: PathBuf,
    key: PathBuf,
}

/// RFC 7468 PEM text of `der` under `label` (rcgen's `pem` feature is not enabled in the workspace).
fn pem(label: &str, der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in der.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                text.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                text.push('=');
            }
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pki(tag: &str) -> Pki {
    let dir = std::env::temp_dir().join(format!("nvstx-ct-net-tls-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(NAMES.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let chain = dir.join("s3.pem");
    let key_path = dir.join("s3.key");
    fs::write(
        &chain,
        format!(
            "{}{}",
            pem("CERTIFICATE", leaf.der()),
            pem("CERTIFICATE", ca_cert.der())
        ),
    )
    .unwrap();
    fs::set_permissions(&chain, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(
        &key_path,
        pem(concat!("PRIVATE", " KEY"), &key.serialize_der()),
    )
    .unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    Pki {
        _dir: dir,
        ca: ca_cert.der().clone(),
        leaf: leaf.der().clone(),
        chain,
        key: key_path,
    }
}

fn resolver(p: &Pki) -> Arc<BedFileResolver> {
    Arc::new(BedFileResolver::load(&p.chain, &p.key, &NAMES).unwrap())
}

fn server(r: Arc<BedFileResolver>) -> Arc<ServerConfig> {
    Arc::new(server_config(TlsPolicyId::S3, ServerIdentity::Endpoints(r)).unwrap())
}

/// A client trusting only the bed CA, offering `groups` and `alpn`.
fn client_with(p: &Pki, groups: &[&'static dyn SupportedKxGroup], alpn: &[&[u8]]) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(p.ca.clone()).unwrap();
    let provider = CryptoProvider {
        kx_groups: groups.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    cfg
}

/// A modern S3 client: hybrid first, ALPN `http/1.1`.
fn client(p: &Pki) -> ClientConfig {
    client_with(p, S3_KX_GROUPS, &[b"http/1.1"])
}

fn transfer(from: &mut rustls::Connection, to: &mut rustls::Connection) {
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).unwrap();
    }
    let mut rd = buf.as_slice();
    while !rd.is_empty() {
        to.read_tls(&mut rd).unwrap();
    }
}

/// Runs the handshake to completion, then flushes the post-handshake tickets. On failure returns what the client saw
/// (the server's alert when the server refused first).
fn drive(c: &mut rustls::Connection, s: &mut rustls::Connection) -> Result<(), Error> {
    for _ in 0..16 {
        transfer(c, s);
        if let Err(e) = s.process_new_packets() {
            transfer(s, c);
            return Err(c.process_new_packets().err().unwrap_or(e));
        }
        transfer(s, c);
        c.process_new_packets()?;
        if !c.is_handshaking() && !s.is_handshaking() {
            transfer(s, c);
            c.process_new_packets()?;
            return Ok(());
        }
    }
    Err(Error::General("handshake made no progress".into()))
}

struct Run {
    c: ClientConnection,
    s: ServerConnection,
    r: Result<(), Error>,
}

fn connect_as(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
    name: ServerName<'static>,
) -> Run {
    let mut c =
        rustls::Connection::Client(ClientConnection::new(Arc::clone(client), name).unwrap());
    let mut s = rustls::Connection::Server(ServerConnection::new(Arc::clone(server)).unwrap());
    let r = drive(&mut c, &mut s);
    match (c, s) {
        (rustls::Connection::Client(c), rustls::Connection::Server(s)) => Run { c, s, r },
        _ => unreachable!(),
    }
}

fn connect(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>, sni: &str) -> Run {
    connect_as(
        client,
        server,
        ServerName::try_from(sni.to_owned()).unwrap(),
    )
}

/// The alert the client received; panics with the actual result otherwise, so a harness failure never passes a DENY.
fn alert(r: Result<(), Error>) -> AlertDescription {
    match r {
        Err(Error::AlertReceived(a)) => a,
        other => panic!("expected a server alert, got {other:?}"),
    }
}

/// CT-NET-30 PRESERVE (unit part): the right SNI and ALPN complete TLS 1.3, hybrid first, the client sees the bed's
/// endpoint leaf, data flows; the second alias, an uppercase SNI and a classical-only client work too.
#[test]
fn ct_net_30_s3_right_sni_and_alpn_complete_tls13() {
    let p = pki("preserve");
    let r = resolver(&p);
    let srv = server(r.clone());
    let cl = Arc::new(client(&p));

    let run = connect(&cl, &srv, NAME);
    run.r.unwrap();
    assert_eq!(run.c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(run.c.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(
        run.c.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768),
        "hybrid preferred"
    );
    assert_eq!(
        run.c.peer_certificates().and_then(|c| c.first()),
        Some(&p.leaf),
        "the endpoint certificate"
    );
    assert_eq!(run.c.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(run.s.server_name(), Some(NAME));
    let (mut cc, mut sc) = (
        rustls::Connection::Client(run.c),
        rustls::Connection::Server(run.s),
    );
    cc.writer().write_all(b"GET / HTTP/1.1").unwrap();
    transfer(&mut cc, &mut sc);
    sc.process_new_packets().unwrap();
    let mut got = [0u8; 14];
    sc.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"GET / HTTP/1.1");

    // The second configured alias.
    connect(&cl, &srv, ALIAS).r.unwrap();
    // An uppercase SNI is the same alias (rustls lowercases it; the resolver also compares lowercase).
    connect(&cl, &srv, "BUCKET.S3.EXAMPLE").r.unwrap();
    assert!(r.resolve("BUCKET.S3.EXAMPLE").is_some());
    // Classical permitted: hybrid is a preference, never required of S3 clients.
    let classical = Arc::new(client_with(
        &p,
        &[aws_lc_rs::kx_group::X25519],
        &[b"http/1.1"],
    ));
    let run = connect(&classical, &srv, NAME);
    run.r.unwrap();
    assert_eq!(
        run.c.negotiated_key_exchange_group().map(|g| g.name()),
        Some(NamedGroup::X25519)
    );
}

/// CT-NET-30 DENY (unit part), INV-NET-25: no SNI (a client connecting by IP sends none) and an unknown SNI get no
/// certificate; with the pinned rustls 0.23.46 the alert is `access_denied` (SEAM-12 §3.6 M0 qualification).
#[test]
fn ct_net_30_s3_no_sni_and_unknown_sni_fail() {
    let p = pki("sni");
    let srv = server(resolver(&p));
    let cl = Arc::new(client(&p));
    // PRESERVE pair on the same server and client.
    connect(&cl, &srv, NAME).r.unwrap();

    let by_ip = connect_as(
        &cl,
        &srv,
        ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
    );
    assert_eq!(alert(by_ip.r), AlertDescription::AccessDenied);
    assert_eq!(by_ip.s.server_name(), None, "the client really sent no SNI");

    let mut no_sni = client(&p);
    no_sni.enable_sni = false;
    let r = connect(&Arc::new(no_sni), &srv, NAME).r;
    assert_eq!(alert(r), AlertDescription::AccessDenied);

    let unknown = connect(&cl, &srv, "other.s3.example");
    assert_eq!(alert(unknown.r), AlertDescription::AccessDenied);
    // A sibling of a configured name is not covered: names are whole, never suffixes.
    let sub = connect(&cl, &srv, "x.bucket.s3.example");
    assert_eq!(alert(sub.r), AlertDescription::AccessDenied);
}

/// ALPN per the §3.6 rule (OD-S3-04 (a)): no ALPN extension is tolerated as `http/1.1`; an ALPN offer without
/// `http/1.1` is refused with `no_application_protocol`; groups outside the row share nothing.
#[test]
fn ct_net_30_s3_alpn_and_groups_both_halves() {
    let p = pki("alpn");
    let srv = server(resolver(&p));
    // PRESERVE: no ALPN extension at all.
    let none = Arc::new(client_with(&p, S3_KX_GROUPS, &[]));
    let run = connect(&none, &srv, NAME);
    run.r.unwrap();
    assert_eq!(run.c.alpn_protocol(), None);
    // PRESERVE: h2 offered with http/1.1 negotiates http/1.1.
    let both = Arc::new(client_with(&p, S3_KX_GROUPS, &[b"h2", b"http/1.1"]));
    let run = connect(&both, &srv, NAME);
    run.r.unwrap();
    assert_eq!(run.c.alpn_protocol(), Some(&b"http/1.1"[..]));
    // DENY: h2 only.
    let h2 = Arc::new(client_with(&p, S3_KX_GROUPS, &[b"h2"]));
    assert_eq!(
        alert(connect(&h2, &srv, NAME).r),
        AlertDescription::NoApplicationProtocol
    );
    // DENY: a client offering only secp384r1 shares no group with the row.
    let p384 = Arc::new(client_with(
        &p,
        &[aws_lc_rs::kx_group::SECP384R1],
        &[b"http/1.1"],
    ));
    assert_eq!(
        alert(connect(&p384, &srv, NAME).r),
        AlertDescription::HandshakeFailure
    );
}

/// CT-NET-13 (unit part), INV-NET-06: a resumed client that would send 0-RTT gets no early-data allowance, and the
/// resumption itself still works.
#[test]
fn ct_net_13_s3_resumption_without_early_data() {
    let p = pki("0rtt");
    let srv = server(resolver(&p));
    let mut cfg = client(&p);
    cfg.enable_early_data = true;
    let cl = Arc::new(cfg);
    let first = connect(&cl, &srv, NAME);
    first.r.unwrap();
    assert_eq!(first.c.handshake_kind(), Some(HandshakeKind::Full));

    let mut cc =
        ClientConnection::new(Arc::clone(&cl), ServerName::try_from(NAME).unwrap()).unwrap();
    assert!(cc.early_data().is_none(), "the ticket allows no early data");
    let mut c = rustls::Connection::Client(cc);
    let mut s = rustls::Connection::Server(ServerConnection::new(Arc::clone(&srv)).unwrap());
    drive(&mut c, &mut s).unwrap();
    match (&mut c, &mut s) {
        (rustls::Connection::Client(c), rustls::Connection::Server(s)) => {
            assert_eq!(
                c.handshake_kind(),
                Some(HandshakeKind::Resumed),
                "resumption allowed"
            );
            assert!(!c.is_early_data_accepted());
            assert!(s.early_data().is_none());
        }
        _ => unreachable!(),
    }
    cc = ClientConnection::new(Arc::clone(&cl), ServerName::try_from(NAME).unwrap()).unwrap();
    assert!(cc.early_data().is_none());
}

/// A client ticket store that hands any stored ticket to any server name (to replay a ticket across names).
#[derive(Debug, Default)]
struct AnyName(Mutex<Vec<Tls13ClientSessionValue>>);

impl ClientSessionStore for AnyName {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }
    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {}
    fn insert_tls13_ticket(&self, _: ServerName<'static>, value: Tls13ClientSessionValue) {
        self.0.lock().unwrap().push(value);
    }
    fn take_tls13_ticket(&self, _: &ServerName<'_>) -> Option<Tls13ClientSessionValue> {
        self.0.lock().unwrap().pop()
    }
}

/// CT-NET-14 (unit part), INV-NET-17: a ticket resumes only under the name and the configuration that issued it.
/// PRESERVE: same name, same configuration resumes. DENY: the ticket replayed under another configured name, and a
/// ticket of one configuration (endpoint certificate generation) presented to another, each force a full handshake
/// that still completes.
#[test]
fn ct_net_14_s3_tickets_stay_with_their_name_and_configuration() {
    let p = pki("tickets");
    let r = resolver(&p);
    let gen1 = server(r.clone());
    let gen2 = server(r);

    let store = Arc::new(AnyName::default());
    let mut cfg = client(&p);
    cfg.resumption = Resumption::store(store.clone());
    let cl = Arc::new(cfg);

    // PRESERVE: issue under NAME, resume under NAME on the same configuration.
    connect(&cl, &gen1, NAME).r.unwrap();
    let again = connect(&cl, &gen1, NAME);
    again.r.unwrap();
    assert_eq!(again.c.handshake_kind(), Some(HandshakeKind::Resumed));

    // DENY: a ticket issued under NAME, presented under ALIAS (the leaf covers both, so the full handshake completes).
    store.0.lock().unwrap().clear();
    connect(&cl, &gen1, NAME).r.unwrap();
    assert!(!store.0.lock().unwrap().is_empty(), "a ticket to replay");
    let other = connect(&cl, &gen1, ALIAS);
    other.r.unwrap();
    assert_eq!(other.c.handshake_kind(), Some(HandshakeKind::Full));

    // DENY: a ticket of gen1 presented to gen2 under the same name.
    store.0.lock().unwrap().clear();
    connect(&cl, &gen1, NAME).r.unwrap();
    assert!(!store.0.lock().unwrap().is_empty(), "a ticket to replay");
    let cross = connect(&cl, &gen2, NAME);
    cross.r.unwrap();
    assert_eq!(cross.c.handshake_kind(), Some(HandshakeKind::Full));
}

/// CT-NET-46 PRESERVE and DENY with real keys: the loader accepts the bed chain and key; a key that is not the leaf's
/// is refused; `Debug` shows the names and nothing else.
#[test]
fn ct_net_46_bed_resolver_loads_matches_and_hides_the_key() {
    let a = pki("bed-a");
    let b = pki("bed-b");
    let r = resolver(&a);
    assert_eq!(r.names(), NAMES);
    assert!(r.resolve(NAME).is_some());
    assert!(r.resolve("other.s3.example").is_none());
    assert!(r.resolve("").is_none());

    assert_eq!(
        BedFileResolver::load(&a.chain, &b.key, &NAMES).unwrap_err(),
        BedFileError::KeyMismatch
    );

    let shown = format!("{r:?}");
    assert_eq!(
        shown,
        r#"BedFileResolver { names: ["bucket.s3.example", "alias.s3.example"] }"#
    );
    let key_pem = fs::read_to_string(&a.key).unwrap();
    let body: String = key_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    assert!(!shown.contains("PRIVATE"));
    assert!(!shown.contains(&body[..16.min(body.len())]));
}

// ---- INV-NET-37: the feature gate, read from every manifest of the repository ----

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn manifests(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        let name = e.file_name();
        let name = name.to_string_lossy();
        if e.file_type().unwrap().is_dir() {
            if matches!(name.as_ref(), "target" | ".git" | "vendor" | "node_modules") {
                continue;
            }
            manifests(&p, out);
        } else if name == "Cargo.toml" {
            out.push(p);
        }
    }
}

const FEATURE: &str = "bed-file-identity";

/// Whether a dependency entry turns on `nv-stx-net/bed-file-identity`.
fn enables(dep: &toml::Value) -> bool {
    dep.get("features")
        .and_then(|f| f.as_array())
        .is_some_and(|f| f.iter().any(|x| x.as_str() == Some(FEATURE)))
}

/// The dependency tables of a manifest (normal, build and dev, including `[target.*]`), as (kind, table).
fn dep_tables<'a>(m: &'a toml::Table) -> Vec<(&'static str, &'a toml::Table)> {
    let mut out = Vec::new();
    let mut push = |t: &'a toml::Table| {
        for (k, kind) in [
            ("dependencies", "normal"),
            ("build-dependencies", "build"),
            ("dev-dependencies", "dev"),
        ] {
            if let Some(d) = t.get(k).and_then(|d| d.as_table()) {
                out.push((kind, d));
            }
        }
    };
    push(m);
    if let Some(targets) = m.get("target").and_then(|t| t.as_table()) {
        for t in targets.values().filter_map(|t| t.as_table()) {
            push(t);
        }
    }
    out
}

/// The local features `start` reaches in `features`, and the `dep/feature` forwards on the way.
fn closure(features: &toml::Table, start: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![start.to_owned()];
    while let Some(f) = todo.pop() {
        if !seen.insert(f.clone()) {
            continue;
        }
        for v in features
            .get(&f)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            if let Some(s) = v.as_str() {
                if features.contains_key(s) {
                    todo.push(s.to_owned());
                } else {
                    seen.insert(s.to_owned());
                }
            }
        }
    }
    seen
}

/// CT-NET-46, INV-NET-37: only nv-stx-lb's `bed-file-identity` feature turns on nv-stx-net's resolver; no `default` or
/// `generic` feature of any package reaches it; no normal or build dependency enables it; the only dev-dependency that
/// enables it is this test package's; the root `[workspace.dependencies]` entry does not. PRESERVE: nv-stx-net
/// declares the feature off by default and nv-stx-lb forwards it.
#[test]
fn ct_net_46_bed_file_identity_is_never_a_default() {
    let root = repo_root();
    let mut found = Vec::new();
    manifests(&root, &mut found);
    assert!(
        found.len() > 50,
        "the walk found the workspace ({} manifests)",
        found.len()
    );
    let mut forwards = Vec::new();
    let mut dev_enablers = Vec::new();
    for path in &found {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let m: toml::Table = toml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        if let Some(ws) = m.get("workspace").and_then(|w| w.get("dependencies")) {
            if let Some(net) = ws.get("nv-stx-net") {
                assert!(
                    !enables(net),
                    "{rel}: [workspace.dependencies] nv-stx-net enables {FEATURE}"
                );
            }
        }
        for (kind, table) in dep_tables(&m) {
            if let Some(net) = table.get("nv-stx-net") {
                if enables(net) {
                    assert_eq!(
                        kind, "dev",
                        "{rel}: a {kind} dependency enables nv-stx-net/{FEATURE}"
                    );
                    dev_enablers.push(rel.clone());
                }
            }
        }
        let Some(features) = m.get("features").and_then(|f| f.as_table()) else {
            continue;
        };
        for (name, list) in features {
            let fwd = list.as_array().into_iter().flatten().any(|v| {
                matches!(v.as_str(), Some(s) if s == "nv-stx-net/bed-file-identity" || s == "nv-stx-net?/bed-file-identity")
            });
            if fwd {
                assert_eq!(
                    name, FEATURE,
                    "{rel}: feature {name} forwards nv-stx-net/{FEATURE}"
                );
                forwards.push(rel.clone());
            }
        }
        for start in ["default", "generic"] {
            if features.contains_key(start) {
                let reach = closure(features, start);
                assert!(
                    !reach
                        .iter()
                        .any(|f| f == FEATURE || f.ends_with("/bed-file-identity")),
                    "{rel}: `{start}` reaches {FEATURE}: {reach:?}"
                );
            }
        }
    }
    assert_eq!(
        forwards,
        ["services/nv-stx-lb/Cargo.toml"],
        "only the lb forwards it"
    );
    assert_eq!(
        dev_enablers,
        ["tests/scenarios/Cargo.toml"],
        "only this test package enables it"
    );

    let net: toml::Table =
        toml::from_str(&fs::read_to_string(root.join("crates/nv-stx-net/Cargo.toml")).unwrap())
            .unwrap();
    let nf = net["features"].as_table().unwrap();
    assert!(nf.contains_key(FEATURE), "nv-stx-net declares the feature");
    assert!(!nf.contains_key("default") || !closure(nf, "default").contains(FEATURE));
}
