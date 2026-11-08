//! `serve` end to end over a real `kms.local` socket (WP-D3-14 slice 1 PR-B): the uid allow-list refuses before any
//! byte is read (deny), an admitted `kms_client_config` client gets a `LeaseGrant` decided from the persisted state
//! (allow), and a revoked version is `KEY_REVOKED` while the active one in the same session is granted (deny from
//! state, paired). The state is built with kms-core's public APIs (the manifest codec, Shamir, the escrow
//! constructions) the way the #1429 genesis does; the PKI is run-scoped and in memory (nv-stx-identity's public mgmt
//! issuers, server SAN `kms.local`), written to PEM files for `serve`'s inputs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_errors::err;
use nv_stx_identity::cert::{
    CredentialRequest, IssueTime, MgmtSan, issue_device_mgmt_ca, issue_mgmt_chain,
    issue_mgmt_credential,
};
use nv_stx_identity::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_identity::tls::{TlsProfile, kms_client_config, verify_negotiated};
use nv_stx_kms_core::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, Id16, commitment, kwp_ctx_v1_wrap,
};
use nv_stx_kms_core::seal::manifest::{
    EscrowRecord, EscrowScope, OfficerEntry, ReleaseFloor, SecretKind, UnsealManifest,
};
use nv_stx_kms_core::seal::shamir::{self, ShamirParams};
use nv_stx_kms_proto::frame::{
    DEFAULT_MAX_BODY, Flags, FrameHeader, HEADER_LEN, decode_body, encode_frame,
};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyVersion};
use nv_stx_kms_proto::lease_types::{KeySelector, KxClass, Separation};
use nv_stx_kms_proto::messages::{
    self as wire, Message, NODE_MODE_DEVELOPMENT, NODE_MODE_PRODUCTION, ProtocolVersion,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, ReleaseMode};
use nv_stx_net::proc_ids::{self, PeerRefusal};
use nv_stx_types::id::{ConsoleId, NamespaceId, NodeId, SecurityDomainId, TenantId};
use nv_stx_types::scope::NamespaceScope;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use zeroize::Zeroizing;

use crate::dev_state::{KEY_STATE_HEADER, KEY_STATE_IDS, key_state_path, manifest_path};
use crate::serve::{self, Served, Service};
use crate::session::{Authority, Ended, wall_clock_ms};

// ---- scratch directories

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A fresh 0700 directory under the temp root, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nvkms-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        // whatever the umask
        fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}

fn random16() -> [u8; 16] {
    let mut b = [0u8; 16];
    loop {
        SystemRandom::new().fill(&mut b).unwrap();
        if b != [0u8; 16] {
            return b;
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---- the persisted state (the #1429 genesis, through kms-core's public APIs)

/// The development genesis's facts the client needs.
struct Fixture {
    ids: [[u8; 16]; KEY_STATE_IDS.len()],
    ausk_public: Vec<u8>,
}

impl Fixture {
    fn node(&self) -> [u8; 16] {
        self.ids[2]
    }
    fn instance(&self) -> [u8; 16] {
        self.ids[3]
    }
    fn scope(&self) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes(self.ids[5]).unwrap(),
            namespace: NamespaceId::from_bytes(self.ids[6]).unwrap(),
        }
    }
    fn domain(&self) -> KeyDomain {
        KeyDomain::new(
            self.scope(),
            Some(SecurityDomainId::from_bytes(self.ids[7]).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap()
    }
    fn key_id(&self) -> nv_stx_types::id::KeyId {
        nv_stx_types::id::KeyId::from_bytes(self.ids[8]).unwrap()
    }
}

/// Writes `unseal/manifest.v1` (AuSK-signed, development 1-of-1 escrow) and `feasibility/keys.v1` with `versions`.
fn genesis(state_dir: &Path, versions: &[&str], revocation_seq: u64) -> Fixture {
    let rng = SystemRandom::new();
    let key = || {
        let mut k = Zeroizing::new([0u8; 32]);
        rng.fill(k.as_mut_slice()).unwrap();
        k
    };
    let (arr, sek, canary) = (key(), key(), key());
    let authority_id = Id16(random16());
    let (epoch, recovery_generation) = (1u32, 1u64);
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: epoch,
        secret,
        recovery_generation,
    };
    let sek_generation = NonZeroU32::MIN;
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: sek_generation,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    let wrap = |c: &EscrowContext, k: &[u8]| -> [u8; 40] {
        kwp_ctx_v1_wrap(&arr, c, k).unwrap().try_into().unwrap()
    };
    let params = ShamirParams::development();
    let shares = shamir::split(&arr, params, &rng).unwrap();
    let officers = shares
        .iter()
        .map(|s| OfficerEntry {
            officer_id: Id16(random16()),
            principal_id: Id16(random16()),
            share_x: s.x(),
        })
        .collect();
    let mut manifest = UnsealManifest {
        authority_id,
        epoch,
        recovery_generation,
        threshold: params.k(),
        share_count: params.n(),
        officers,
        arr_commitment: commitment(
            arr.as_slice(),
            &ArrCommitContext {
                authority_id,
                authority_epoch: epoch,
                recovery_generation,
            },
        ),
        sek_escrows: vec![EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Sek,
            recovery_generation,
            secret_generation: Some(sek_generation),
            wrapped: wrap(&sek_ctx, sek.as_slice()),
            commitment: commitment(sek.as_slice(), &sek_ctx),
        }],
        canary_escrow: EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Canary,
            recovery_generation,
            secret_generation: None,
            wrapped: wrap(&canary_ctx, canary.as_slice()),
            commitment: commitment(canary.as_slice(), &canary_ctx),
        },
        min_software: ReleaseFloor {
            artifact_name: "kms-feasibility".to_owned(),
            security_version: 1,
        },
        store_format: 1,
        signatures: Vec::new(),
    };
    let ausk = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    manifest
        .sign_ecdsa_p384(&ausk, Id16(random16()), &rng)
        .unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state_dir.join("unseal"))
        .unwrap();
    write_file(
        &manifest_path(state_dir),
        &manifest.to_cbe_bytes().unwrap(),
        0o600,
    );
    let mut ids = [[0u8; 16]; KEY_STATE_IDS.len()];
    for (i, id) in ids.iter_mut().enumerate() {
        *id = if i == 0 { authority_id.0 } else { random16() };
    }
    let mut text = format!("{KEY_STATE_HEADER}\n");
    for (name, id) in KEY_STATE_IDS.iter().zip(&ids) {
        text.push_str(&format!("{name} {}\n", hex(id)));
    }
    text.push_str(&format!("revocation_seq {revocation_seq}\n"));
    for (i, st) in versions.iter().enumerate() {
        text.push_str(&format!("version {} {st}\n", i + 1));
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(state_dir.join("feasibility"))
        .unwrap();
    write_file(&key_state_path(state_dir), text.as_bytes(), 0o600);
    Fixture {
        ids,
        ausk_public: ausk.public_key().as_ref().to_vec(),
    }
}

// ---- the run-scoped PKI

/// An in-memory `ServiceKeyStore`: P-256 PKCS#8 documents, never written by the store itself.
#[derive(Default)]
struct MemKeyStore {
    keys: RefCell<BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

impl MemKeyStore {
    fn pair(&self, name: &str) -> Result<EcdsaKeyPair, KeyStoreError> {
        let keys = self.keys.borrow();
        let pkcs8 = keys.get(name).ok_or(KeyStoreError::NotFound)?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
            .map_err(|_| KeyStoreError::Malformed)
    }
    fn pkcs8(&self, name: &str) -> Vec<u8> {
        self.keys.borrow().get(name).unwrap().to_vec()
    }
}

impl ServiceKeyStore for MemKeyStore {
    fn generate(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .map_err(|_| KeyStoreError::Crypto)?;
        self.keys
            .borrow_mut()
            .insert(name.to_owned(), Zeroizing::new(doc.as_ref().to_vec()));
        self.public_key_spki(name)
    }
    fn public_key_spki(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        let der = self
            .pair(name)?
            .public_key()
            .as_der()
            .map_err(|_| KeyStoreError::Crypto)?;
        Ok(der.as_ref().to_vec())
    }
    fn sign(&self, name: &str, msg: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let sig = self
            .pair(name)?
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| KeyStoreError::Crypto)?;
        Ok(sig.as_ref().to_vec())
    }
    fn derive_secret(
        &self,
        _name: &str,
        _info: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
        Err(KeyStoreError::Crypto)
    }
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= c.len() {
                char::from(T[((n >> shift) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

fn pem(label: &str, der: &[u8]) -> String {
    let b = base64(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// The server's PEM inputs on disk, and the client's config.
struct Pki {
    cert_chain: PathBuf,
    key_file: PathBuf,
    client_ca: PathBuf,
    client: Arc<ClientConfig>,
}

fn pki(dir: &Path, node: &NodeId) -> Pki {
    let now = IssueTime(u64::try_from(wall_clock_ms().unwrap() / 1000).unwrap());
    let store = MemKeyStore::default();
    store.generate("mk").unwrap();
    let server = issue_mgmt_chain(
        &store,
        "mk",
        "mtk",
        node,
        &[MgmtSan::Dns("kms.local".to_owned())],
        now,
    )
    .unwrap();
    let console = ConsoleId::from_bytes(random16()).unwrap();
    store.generate("ca").unwrap();
    let ca = issue_device_mgmt_ca(&store, "ca", &console, now).unwrap();
    let client_spki = store.generate("client").unwrap();
    let client = issue_mgmt_credential(
        &store,
        "ca",
        &ca,
        &console,
        &CredentialRequest {
            mk_spki: &client_spki,
            console_identity: "kms.local",
            node_id: node,
            binding_generation: 1,
        },
        now,
    )
    .unwrap();
    let cert_chain = dir.join("chain.pem");
    let chain_pem: String = server.chain.iter().map(|c| pem("CERTIFICATE", c)).collect();
    write_file(&cert_chain, chain_pem.as_bytes(), 0o644);
    let key_file = dir.join("key.pem");
    write_file(
        &key_file,
        pem("PRIVATE KEY", &store.pkcs8(&server.mtk_name)).as_bytes(),
        0o600,
    );
    let client_ca = dir.join("client-ca.pem");
    write_file(&client_ca, pem("CERTIFICATE", &ca).as_bytes(), 0o644);
    let mut server_roots = RootCertStore::empty();
    server_roots.add(server.chain[1].clone()).unwrap();
    let client_key = rustls::pki_types::PrivateKeyDer::Pkcs8(store.pkcs8("client").into());
    let client = kms_client_config(Arc::new(server_roots), client.chain, client_key).unwrap();
    Pki {
        cert_chain,
        key_file,
        client_ca,
        client: Arc::new(client),
    }
}

// ---- the bound service

/// This process's primary gid, read from a file it creates (test oracle; the build user may not be in
/// `nvstx-kmsclient`, so the group is injected through `bind_listener`'s gid).
fn own_gid(dir: &Path) -> u32 {
    let p = dir.join("gid-probe");
    write_file(&p, b"", 0o600);
    fs::metadata(&p).unwrap().gid()
}

struct Bed {
    _scratch: Scratch,
    fixture: Fixture,
    pki: Pki,
    socket: PathBuf,
    listener: nv_stx_net::bind::UnixListenerHandle,
    svc: Arc<Service>,
}

fn bed(tag: &str, versions: &[&str], client_uids: Vec<u32>) -> Bed {
    let scratch = Scratch::new(tag);
    let state_dir = scratch.0.join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let fixture = genesis(&state_dir, versions, 1);
    let pki = pki(&scratch.0, &NodeId::from_bytes(fixture.node()).unwrap());
    let runtime = scratch.0.join("run");
    fs::DirBuilder::new().mode(0o700).create(&runtime).unwrap();
    fs::set_permissions(
        &runtime,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let socket = runtime.join("kms").join("local.sock");
    let ids = proc_ids::current().unwrap();
    let gid = own_gid(&scratch.0);
    let listener = serve::bind_listener(&socket, gid, ids).unwrap();
    // directory 0750 and socket 0660, both of the client group (SEAM-19 §3.9, SEAM-12 0x0032)
    let d = fs::symlink_metadata(socket.parent().unwrap()).unwrap();
    assert_eq!((d.mode() & 0o7777, d.gid()), (0o750, gid));
    let s = fs::symlink_metadata(&socket).unwrap();
    assert_eq!((s.mode() & 0o7777, s.gid()), (0o660, gid));
    let tls = serve::load_tls(&pki.cert_chain, &pki.key_file, &pki.client_ca).unwrap();
    let svc = Arc::new(Service {
        tls: Arc::new(tls),
        authority: Authority {
            state_dir,
            ausk_public: fixture.ausk_public.clone(),
            separation: Separation::Dpu,
            leases: Mutex::new(Vec::new()),
        },
        client_uids,
        ids,
        active: AtomicUsize::new(0),
    });
    Bed {
        _scratch: scratch,
        fixture,
        pki,
        socket,
        listener,
        svc,
    }
}

/// Serves exactly one connection on a thread and runs `client` against the socket.
fn one_session<T: Send>(b: &Bed, client: impl FnOnce() -> T + Send) -> (Served, T) {
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            let (sock, cred) = b.listener.accept().unwrap();
            serve::serve_connection(&b.svc, sock, &cred)
        });
        let got = client();
        (server.join().unwrap(), got)
    })
}

// ---- the client

type Tls = StreamOwned<ClientConnection, UnixStream>;

fn connect(b: &Bed) -> Tls {
    let sock = UnixStream::connect(&b.socket).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let conn = ClientConnection::new(
        Arc::clone(&b.pki.client),
        ServerName::try_from("kms.local").unwrap().to_owned(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).unwrap();
    }
    // SEAM-15 INV-KEY-15: the client checks the negotiated values before its first frame
    verify_negotiated(&tls.conn, TlsProfile::KmsMtlsV1).unwrap();
    tls
}

fn send(tls: &mut Tls, stream: u64, msg: &Message) {
    let f = encode_frame(stream, msg, DEFAULT_MAX_BODY).unwrap();
    tls.write_all(f.wire()).unwrap();
    tls.flush().unwrap();
}

fn recv(tls: &mut Tls) -> (FrameHeader, Message) {
    let mut head = [0u8; HEADER_LEN];
    tls.read_exact(&mut head).unwrap();
    let h = FrameHeader::decode(&head, DEFAULT_MAX_BODY).unwrap();
    let mut body = vec![0u8; h.body_len as usize];
    tls.read_exact(&mut body).unwrap();
    let m = decode_body(&h, &body).unwrap();
    (h, m)
}

fn hello(f: &Fixture, node_mode: u32) -> Message {
    Message::Hello(wire::Hello {
        version: Some(ProtocolVersion::CURRENT),
        required_features: 0,
        optional_features: 0,
        scope: Some(wire::SessionScope::namespace(&f.scope())),
        role: 1,
        node_id: f.node().to_vec(),
        instance_id: f.instance().to_vec(),
        instance_generation: 1,
        admission_result: b"development-admission".to_vec(),
        transport_profile: Some(wire::ProfileRef {
            id: "hybrid-kms".to_owned(),
            version: 1,
        }),
        node_mode,
        development_epoch: if node_mode == NODE_MODE_DEVELOPMENT {
            1
        } else {
            0
        },
        max_body: DEFAULT_MAX_BODY,
        software_digest: vec![7u8; 32],
        purposes: vec![u32::from(KeyPurpose::ObjectRecord.code())],
        last_revocation_seq: 1,
    })
}

fn acquire(f: &Fixture, selector: KeySelector, mode: ReleaseMode) -> Message {
    Message::Request(wire::Request {
        method: 0x0010,
        request_id: random16().to_vec(),
        deadline_ms: 5_000,
        trace_context: vec![1u8; 32],
        scope: Some(wire::SessionScope::namespace(&f.scope())),
        body: Some(wire::request::Body::AcquireLease(wire::AcquireLease::new(
            &f.domain(),
            &selector,
            KeyOps::WRAP.union(KeyOps::UNWRAP),
            mode,
            600_000,
            "",
        ))),
    })
}

fn exact(f: &Fixture, v: u64) -> KeySelector {
    KeySelector::Exact {
        key_id: f.key_id(),
        version: KeyVersion::new(v).unwrap(),
    }
}

fn response(m: Message) -> wire::Response {
    match m {
        Message::Response(r) => r,
        other => panic!("expected a RESPONSE, got {other:?}"),
    }
}

// ---- the tests

/// DENY: a peer whose uid is not on `--client-uid` is refused before the server reads any of its bytes, end to end
/// over the socket: the server never runs TLS (a server that parsed the garbage would answer a TLS alert), and the
/// client receives nothing.
#[test]
fn peer_uid_off_the_list_is_refused_before_any_byte() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("deny-uid", &["active"], vec![own.wrapping_add(1).max(1)]);
    let (served, got) = one_session(&b, || {
        let mut sock = UnixStream::connect(&b.socket).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        // not a TLS record: any reader would refuse it out loud
        let _ = sock.write_all(b"\x16\x03\x01\x00\x05hello");
        let mut buf = [0u8; 64];
        sock.read(&mut buf).unwrap_or(0)
    });
    assert_eq!(served, Served::PeerRefused(PeerRefusal::NotAllowed));
    assert_eq!(got, 0, "the refused client received no byte");
}

/// ALLOW: an admitted peer (its uid listed) sends HELLO and AcquireLease with a `kms_client_config` client and gets a
/// LeaseGrant decided from the persisted state: the manifest's authority and epoch, the key state's version, pool
/// mode with no material and no SECRET_BODY. In the same session a `leased-working-key` request is refused at row 8,
/// since this slice releases no key.
#[test]
fn admitted_peer_gets_a_lease_grant_from_the_persisted_state() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("allow", &["active"], vec![own]);
    let f = &b.fixture;
    let (served, (ack, grant_frame, lwk)) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, NODE_MODE_DEVELOPMENT));
        let ack = match recv(&mut tls).1 {
            Message::HelloAck(a) => a,
            other => panic!("expected HELLO_ACK, got {other:?}"),
        };
        send(
            &mut tls,
            1,
            &acquire(f, KeySelector::CurrentForWrite, ReleaseMode::PrewrappedPool),
        );
        let grant_frame = recv(&mut tls);
        send(
            &mut tls,
            3,
            &acquire(
                f,
                KeySelector::CurrentForWrite,
                ReleaseMode::LeasedWorkingKey,
            ),
        );
        let lwk = response(recv(&mut tls).1);
        tls.conn.send_close_notify();
        let _ = tls.flush();
        (ack, grant_frame, lwk)
    });
    assert_eq!(served, Served::Session(Ended::Closed { requests: 2 }));
    // HELLO_ACK: this authority, the observed hybrid transport, colocated custody, the operator's separation
    assert_eq!(ack.authority_id, f.ids[0].to_vec());
    let report = ack.transport_report().unwrap();
    assert_eq!(report.kx_class(), KxClass::HybridPq);
    assert!(report.development_boundary());
    assert_eq!(report.separation(), Some(Separation::Dpu));
    assert_eq!(report.custody().id.as_str(), "kms-custody-colocated-dev");
    assert!(!ack.resync, "the client's sequence equals the state's");
    // the grant
    let (h, m) = grant_frame;
    assert_eq!(h.stream_id, 1);
    assert!(
        !h.flags.contains(Flags::SECRET_BODY),
        "decision only: no key material"
    );
    let r = response(m);
    assert_eq!(r.status, u32::from(KeyStatus::Ok.code()));
    let g = r.lease_grant().expect("a LeaseGrant");
    assert!(g.material.is_none());
    let key = g.key_ref().unwrap();
    assert_eq!(key.authority().as_bytes(), &f.ids[0]);
    assert_eq!(key.key_id().as_bytes(), &f.ids[8]);
    assert_eq!(key.version().get(), 1);
    assert_eq!(g.stamp().unwrap().term(), 1, "the manifest's epoch");
    assert_eq!(g.ttl_ms, 600_000);
    assert_eq!(g.revocation_seq, 1);
    assert_eq!(g.mode, u32::from(ReleaseMode::PrewrappedPool.code()));
    assert_eq!(b.svc.authority.leases.lock().unwrap().len(), 1);
    // row 8: a working key would leave custody, which this slice never does
    assert_eq!(lwk.status, u32::from(KeyStatus::ModeNotPermitted.code()));
    assert!(lwk.error.as_ref().is_some_and(|e| e.code != 0));
}

/// DENY from state, paired: a revoked version (from the persisted key state) is `KEY_REVOKED`, with an `ErrorStatus`
/// the codec accepts; the active version in the same session is granted.
#[test]
fn revoked_version_is_key_revoked_and_the_active_one_is_granted() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("revoked", &["revoked", "active"], vec![own]);
    let f = &b.fixture;
    let (served, (revoked, active)) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, NODE_MODE_DEVELOPMENT));
        assert!(matches!(recv(&mut tls).1, Message::HelloAck(_)));
        send(
            &mut tls,
            1,
            &acquire(f, exact(f, 1), ReleaseMode::PrewrappedPool),
        );
        let revoked = response(recv(&mut tls).1);
        send(
            &mut tls,
            3,
            &acquire(f, exact(f, 2), ReleaseMode::PrewrappedPool),
        );
        let active = response(recv(&mut tls).1);
        tls.conn.send_close_notify();
        let _ = tls.flush();
        (revoked, active)
    });
    assert_eq!(served, Served::Session(Ended::Closed { requests: 2 }));
    assert_eq!(revoked.status, u32::from(KeyStatus::KeyRevoked.code()));
    assert!(revoked.body.is_none());
    // the KEY domain is not registered yet: the refusal carries ERR_UNKNOWN_CODE (fail closed, no retry)
    assert_eq!(
        revoked.error.as_ref().map(|e| e.code),
        Some(err::ERR_UNKNOWN_CODE.get())
    );
    assert_eq!(active.status, u32::from(KeyStatus::Ok.code()));
    assert_eq!(
        active
            .lease_grant()
            .unwrap()
            .key_ref()
            .unwrap()
            .version()
            .get(),
        2
    );
}

/// DENY: the colocated development KMS refuses a production node at HELLO (SESSION_ERROR
/// `DEVELOPMENT_MODE_CONFLICT`); the development node of the same bed is admitted (the allow test above).
#[test]
fn production_hello_is_a_session_error() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("prod", &["active"], vec![own]);
    let f = &b.fixture;
    let (served, got) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, NODE_MODE_PRODUCTION));
        recv(&mut tls).1
    });
    assert_eq!(
        served,
        Served::Session(Ended::SessionError(Some(
            KeyStatus::DevelopmentModeConflict
        )))
    );
    match got {
        Message::SessionError(e) => {
            assert_eq!(
                e.status,
                u32::from(KeyStatus::DevelopmentModeConflict.code())
            );
        }
        other => panic!("expected SESSION_ERROR, got {other:?}"),
    }
}

/// A poisoned lease log never stamps HELLO_ACK with a guessed applied index: the development HELLO that
/// `admitted_peer_gets_a_lease_grant_from_the_persisted_state` admits is refused with KEY_UNAVAILABLE.
#[test]
fn poisoned_lease_lock_refuses_hello() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("poison", &["active"], vec![own]);
    let f = &b.fixture;
    let leases = &b.svc.authority.leases;
    let poisoned = std::thread::scope(|s| {
        s.spawn(|| {
            let _held = leases.lock().unwrap();
            panic!("poison the lease log lock");
        })
        .join()
    });
    assert!(poisoned.is_err() && leases.is_poisoned());
    let (served, got) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, NODE_MODE_DEVELOPMENT));
        recv(&mut tls).1
    });
    assert_eq!(
        served,
        Served::Session(Ended::SessionError(Some(KeyStatus::KeyUnavailable)))
    );
    match got {
        Message::SessionError(e) => {
            assert_eq!(e.status, u32::from(KeyStatus::KeyUnavailable.code()));
        }
        other => panic!("expected SESSION_ERROR, got {other:?}"),
    }
}

/// The key file must be private to this process: a group-readable key is refused, the 0600 one loads.
#[test]
fn key_file_must_be_private() {
    let s = Scratch::new("keyfile");
    let p = pki(&s.0, &NodeId::from_bytes(random16()).unwrap());
    serve::load_tls(&p.cert_chain, &p.key_file, &p.client_ca).unwrap();
    fs::set_permissions(
        &p.key_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .unwrap();
    let e = serve::load_tls(&p.cert_chain, &p.key_file, &p.client_ca).unwrap_err();
    assert!(e.contains("group or other"), "{e}");
}

/// `serve`'s arguments: every required input, `--client-uid` repeatable, root and junk refused.
#[test]
fn serve_arguments() {
    let base = [
        "--state-dir",
        "/s",
        "--ausk-public",
        "/a",
        "--separation",
        "host",
        "--cert-chain",
        "/c",
        "--key-file",
        "/k",
        "--client-ca",
        "/ca",
    ];
    let args = |extra: &[&str]| -> Vec<String> {
        base.iter().chain(extra).map(|s| (*s).to_owned()).collect()
    };
    let a = serve::parse_args(&args(&["--client-uid", "1001", "--client-uid", "1002"])).unwrap();
    assert_eq!(a.client_uids, vec![1001, 1002]);
    assert_eq!(a.socket, PathBuf::from("/run/nv-stx/kms/local.sock"));
    assert_eq!(a.client_group, "nvstx-kmsclient");
    assert_eq!(a.separation, Separation::Host);
    for bad in [
        &[][..],
        &["--client-uid", "0"][..],
        &["--client-uid", "01001"][..],
        &["--client-uid", "x"][..],
        &["--client-uid", "1001", "--socket", "/a", "--socket", "/b"][..],
        &["--client-uid", "1001", "--bogus", "1"][..],
    ] {
        assert!(serve::parse_args(&args(bad)).is_err(), "{bad:?}");
    }
}
