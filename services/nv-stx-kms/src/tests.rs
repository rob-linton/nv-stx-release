//! `serve` end to end over a real `kms.local` socket, over the SEAM-22 state store (WP-D3-14): startup refuses an
//! absent, emptied or deleted store (`KMS_STATE_CORRUPT`, nothing created), fewer than k shares and a foreign AuSK key
//! (deny), and opens a genesis-created store with k shares (allow); the uid allow-list refuses before any byte is read
//! (deny); an admitted `kms_client_config` client gets a `LeaseGrant` decided over the store and recorded in it
//! (allow); HELLO admits only a SEAM-13 service decision signed by the signers file's member, for the `kms` audience,
//! this KMS's domain and cluster, the HELLO's node and role, and bound to the session's client leaf, and a KMS without
//! signers refuses every HELLO (deny, paired with the valid decision granted); a revoked version is `KEY_REVOKED` while the active one in the same session is granted, and a revocation
//! committed while serving refuses the next request (deny from state, paired); entry indices continue across a
//! restart. A `--config` start is sealed: `READY=1` with a `STATUS=` that says sealed, `HELLO`/`AcquireLease` refused
//! with `KEY_UNAVAILABLE`; k-1, duplicate, malformed, foreign-x and corrupted shares leave it sealed (the corrupted set
//! zeroizes what was held), a supervisor peer off the agent uid is refused before any byte (deny); k valid shares over
//! the supervisor socket unseal it and an admitted client gets a grant, with no share byte in any file (allow); the
//! `--config` file refuses unknown keys, secrets and a mixed command line. The state is built with kms-core's public APIs the way `kms-feasibility genesis` does (the manifest codec,
//! Shamir, the escrow constructions, `Store::genesis` and its write API); the PKI is run-scoped and in memory
//! (nv-stx-identity's public mgmt issuers, server SAN `kms.local`), written to PEM files for `serve`'s inputs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_errors::err;
use nv_stx_identity::cert::{
    CredentialRequest, IssueTime, MgmtSan, issue_device_mgmt_ca, issue_mgmt_chain,
    issue_mgmt_credential,
};
use nv_stx_identity::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_identity::tls::{TlsProfile, kms_client_config, verify_negotiated};
use nv_stx_kms_core::hierarchy::KEY_LEN;
use nv_stx_kms_core::policy::KeyVersionState;
use nv_stx_kms_core::seal::manifest::UnsealManifest;
use nv_stx_kms_core::seal::shamir::{SHARE_LEN, Share};
use nv_stx_kms_core::seal::unseal::unseal_sek;
use nv_stx_kms_core::state::records::RevocationReason;
use nv_stx_kms_core::state::store::STORE_FILE;
use nv_stx_kms_core::state::with_current_sek;
use nv_stx_kms_proto::admin::{
    AdminRequest, SealState, SubmitUnsealShare, UnsealProgress, UnsealRefusal,
};
use nv_stx_kms_proto::frame::{
    DEFAULT_MAX_BODY, Flags, FrameHeader, HEADER_LEN, decode_body, encode_frame,
};
use nv_stx_kms_proto::keyref::KeyVersion;
use nv_stx_kms_proto::lease_types::{KeySelector, KxClass, Separation};
use nv_stx_kms_proto::messages::{
    self as wire, Body, Message, NODE_MODE_DEVELOPMENT, NODE_MODE_PRODUCTION, ProtocolVersion,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, ReleaseMode};
use nv_stx_net::proc_ids::{self, PeerRefusal, ProcessIds};
use nv_stx_types::id::{ConsoleId, NodeId};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use zeroize::Zeroizing;

use nv_stx_identity::decision::codec::spki_sha256;
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_types::topology::ServiceRole;

use crate::admin::AdminArgs;
use crate::client_admission::{self, Admission, AdmissionArgs};
use crate::serve::{self, Served, Service, manifest_path, store_dir};
use crate::session::{Authority, Ended, wall_clock_ms};
// the scratch directories, the store genesis and PEM writing, shared with tests/client_e2e.rs
use crate::test_fixtures::{
    AdmissionFixture, DEV, Fixture, Genesis, Scratch, base64, genesis, pem, random16, test_now,
    write_file,
};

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

/// The server's PEM inputs on disk, and the client's config.
struct Pki {
    cert_chain: PathBuf,
    key_file: PathBuf,
    client_ca: PathBuf,
    client: Arc<ClientConfig>,
    /// SHA-256 of the client leaf's SPKI, read from the issued certificate: the key a valid decision binds.
    client_spki_sha256: [u8; 32],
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
    let client_spki_sha256 = leaf_spki_sha256(client.chain[0].as_ref()).unwrap();
    // HARNESS: the certificate carries the key the store generated
    assert_eq!(client_spki_sha256, spki_sha256(&client_spki));
    let client = kms_client_config(Arc::new(server_roots), client.chain, client_key).unwrap();
    Pki {
        cert_chain,
        key_file,
        client_ca,
        client: Arc::new(client),
        client_spki_sha256,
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
    state_dir: PathBuf,
    fixture: Fixture,
    pki: Pki,
    socket: PathBuf,
    listener: nv_stx_net::bind::UnixListenerHandle,
    client_uids: Vec<u32>,
    /// The fixture admission-signer member, and the admission the service is started with (its member key, or none).
    adm: AdmissionFixture,
    ready: Admission,
    /// A valid storage decision for the genesis node, bound to the client leaf: the HELLO every admitted session sends.
    admission: Vec<u8>,
    /// `None` only while a test restarts the service.
    svc: Option<Arc<Service>>,
}

impl Bed {
    fn svc(&self) -> &Arc<Service> {
        self.svc.as_ref().unwrap()
    }
    fn authority(&self) -> &Authority {
        self.svc().authority.get().expect("the bed starts unsealed")
    }
    /// A new service over the same state (a restart): the old one releases the store first.
    fn restart(&mut self) {
        self.svc = None;
        self.svc = Some(service(
            &self.state_dir,
            &self.fixture,
            &self.pki,
            self.client_uids.clone(),
            &self.ready,
        ));
    }
}

/// The trust domain of every bed's KMS and fixture admission signer.
const TRUST_DOMAIN: &str = "dev-kmstest";

/// The admission inputs naming `adm`'s signers file, written under `dir` (the KMS's own domain and cluster are
/// `adm`'s). The file exists only in a `dev-admission-signers` build (SEAM-13 §3.15a, INV-ID-56).
#[cfg(feature = "dev-admission-signers")]
fn admission_args(dir: &Path, adm: &AdmissionFixture) -> AdmissionArgs {
    let signers = dir.join("signers.cbor");
    write_file(&signers, &adm.signers_file(), 0o644);
    AdmissionArgs {
        signers: Some(signers),
        trust_domain: Some(adm.trust_domain.clone()),
        cluster_id: Some(hex(&adm.cluster_id)),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn service(
    state_dir: &Path,
    f: &Fixture,
    pki: &Pki,
    client_uids: Vec<u32>,
    admission: &Admission,
) -> Arc<Service> {
    // the pre-unseal checks first, as `serve`'s start runs them (the opened store then holds the file lock)
    let k = serve::check_sealed(state_dir, &f.ausk_public).unwrap().k;
    let authority =
        serve::open_authority(state_dir, &f.ausk_public, &f.all_shares(), Separation::Dpu).unwrap();
    let tls = serve::load_tls(&pki.cert_chain, &pki.key_file, &pki.client_ca).unwrap();
    // the admission the fixture's member key gives (`Admission::ready_from_keys`), or none: the session's check is the
    // same in every build; the signers-file loader has its own tests (`dev-admission-signers` builds)
    Arc::new(Service {
        admission: admission.clone(),
        ..Service::unsealed(
            Arc::new(tls),
            authority,
            k,
            client_uids,
            proc_ids::current().unwrap(),
        )
    })
}

fn bed(tag: &str, g: Genesis, client_uids: Vec<u32>) -> Bed {
    bed_admitting(tag, g, client_uids, true)
}

/// A bed whose service has admission inputs (`signers`), or none (every HELLO refused).
fn bed_admitting(tag: &str, g: Genesis, client_uids: Vec<u32>, signers: bool) -> Bed {
    let scratch = Scratch::new(tag);
    let state_dir = scratch.0.join("state-dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let fixture = genesis(&state_dir, g);
    let pki = pki(&scratch.0, &NodeId::from_bytes(fixture.node).unwrap());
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
    let adm = AdmissionFixture::new(TRUST_DOMAIN, random16());
    let ready = if signers {
        Admission::ready_from_keys(TRUST_DOMAIN, adm.cluster_id, vec![adm.member_key()])
    } else {
        Admission::NotConfigured
    };
    let admission = adm.service(fixture.node, ServiceRole::Storage, pki.client_spki_sha256);
    let svc = service(&state_dir, &fixture, &pki, client_uids.clone(), &ready);
    Bed {
        _scratch: scratch,
        state_dir,
        fixture,
        pki,
        socket,
        listener,
        client_uids,
        adm,
        ready,
        admission,
        svc: Some(svc),
    }
}

/// Serves exactly one connection on a thread and runs `client` against the socket.
fn one_session<T: Send>(b: &Bed, client: impl FnOnce() -> T + Send) -> (Served, T) {
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            let (sock, cred) = b.listener.accept().unwrap();
            serve::serve_connection(b.svc(), sock, &cred)
        });
        let got = client();
        (server.join().unwrap(), got)
    })
}

// ---- the client

type Tls = StreamOwned<ClientConnection, UnixStream>;

fn connect(b: &Bed) -> Tls {
    connect_to(&b.socket, &b.pki)
}

fn connect_to(socket: &Path, pki: &Pki) -> Tls {
    let sock = UnixStream::connect(socket).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let conn = ClientConnection::new(
        Arc::clone(&pki.client),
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

fn hello_from(
    f: &Fixture,
    node: [u8; 16],
    node_mode: u32,
    last_revocation_seq: u64,
    admission_result: &[u8],
) -> Message {
    Message::Hello(wire::Hello {
        version: Some(ProtocolVersion::CURRENT),
        required_features: 0,
        optional_features: 0,
        scope: Some(wire::SessionScope::namespace(&f.scope)),
        role: 1,
        node_id: node.to_vec(),
        instance_id: f.instance.to_vec(),
        instance_generation: 1,
        admission_result: admission_result.to_vec(),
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
        last_revocation_seq,
    })
}

/// The genesis node's HELLO presenting `admission_result` (a bed's valid decision: [`Bed::admission`]).
fn hello(f: &Fixture, admission_result: &[u8], node_mode: u32) -> Message {
    hello_from(f, f.node, node_mode, 0, admission_result)
}

fn acquire(f: &Fixture, selector: KeySelector, mode: ReleaseMode) -> Message {
    Message::Request(wire::Request {
        method: 0x0010,
        request_id: random16().to_vec(),
        deadline_ms: 5_000,
        trace_context: vec![1u8; 32],
        scope: Some(wire::SessionScope::namespace(&f.scope)),
        body: Some(wire::request::Body::AcquireLease(wire::AcquireLease::new(
            &f.domain,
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
        key_id: f.key_id,
        version: KeyVersion::new(v).unwrap(),
    }
}

fn response(m: Message) -> wire::Response {
    match m {
        Message::Response(r) => r,
        other => panic!("expected a RESPONSE, got {other:?}"),
    }
}

fn hello_ack(tls: &mut Tls) -> wire::HelloAck {
    match recv(tls).1 {
        Message::HelloAck(a) => a,
        other => panic!("expected HELLO_ACK, got {other:?}"),
    }
}

fn close(tls: &mut Tls) {
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

/// A state directory of its own (no service, no socket).
fn state_only(tag: &str, g: Genesis) -> (Scratch, PathBuf, Fixture) {
    let scratch = Scratch::new(tag);
    let state_dir = scratch.0.join("state-dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let f = genesis(&state_dir, g);
    (scratch, state_dir, f)
}

#[track_caller]
fn refused(state_dir: &Path, f: &Fixture, shares: &[Share]) -> String {
    match serve::open_authority(state_dir, &f.ausk_public, shares, Separation::Dpu) {
        Ok(_) => panic!("serve's startup accepted the state"),
        Err(e) => e,
    }
}

// ---- startup over the store

/// DENY: a state directory with a valid manifest and no store, and one whose store directory is empty, are refused
/// with `KMS_STATE_CORRUPT`, and no store file is created; PRESERVE: a genesis-created store opens with the same
/// manifest and share.
#[test]
fn startup_refuses_a_missing_store_and_creates_none() {
    let (_s, state_dir, f) = state_only(
        "nostore",
        Genesis {
            store: false,
            ..Genesis::test_default()
        },
    );
    let e = refused(&state_dir, &f, &f.all_shares());
    assert!(e.contains("KMS_STATE_CORRUPT"), "{e}");
    assert!(!store_dir(&state_dir).exists(), "nothing was created");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(store_dir(&state_dir))
        .unwrap();
    let e = refused(&state_dir, &f, &f.all_shares());
    assert!(e.contains("KMS_STATE_CORRUPT"), "{e}");
    assert!(
        !store_dir(&state_dir).join(STORE_FILE).exists(),
        "no store file appeared"
    );
    let (_s2, ok_dir, ok) = state_only("store", DEV);
    let a =
        serve::open_authority(&ok_dir, &ok.ausk_public, &ok.all_shares(), Separation::Dpu).unwrap();
    assert_eq!(a.authority_id().as_bytes(), &ok.authority);
    assert_eq!(*a.applied.lock().unwrap(), 8, "genesis wrote eight entries");
    assert_eq!(a.store().unwrap().lease_count().unwrap(), 0);
}

/// SEAM-18 INV-TEL-07 (XO): `Authority` holds the unsealed store (its SEK source and AuSK signer), so it is `NeverEmit`
/// (this fails to compile without the impl) and its `Debug` names no byte of the SEK it holds, nor of the shares that
/// unsealed it.
#[test]
fn authority_is_never_emit_and_its_debug_names_no_secret() {
    fn never_emit<T: nv_stx_telemetry::scope::NeverEmit + ?Sized>() {}
    never_emit::<Authority>();
    let (_s, state_dir, f) = state_only("never-emit", DEV);
    let a = serve::open_authority(&state_dir, &f.ausk_public, &f.all_shares(), Separation::Dpu)
        .unwrap();
    // the store's SEK, unsealed a second time from the same manifest and shares
    let m = UnsealManifest::from_cbe_bytes(&fs::read(manifest_path(&state_dir)).unwrap()).unwrap();
    let again = unseal_sek(&m, &f.all_shares()).unwrap();
    let sek = Zeroizing::new(with_current_sek(&again.sek, |_, k| *k).unwrap());
    assert!(sek.iter().any(|b| *b != sek[0]), "the SEK is non-trivial");
    let shown = format!("{a:?}");
    assert!(shown.starts_with("Authority"), "{shown}");
    assert!(
        nv_stx_telemetry::scope::debug_names_none_of(&a, sek.as_slice()),
        "Authority's Debug names the SEK"
    );
    for s in &f.shares {
        let y = &s[1..];
        assert!(y.iter().any(|b| *b != y[0]), "the share is non-trivial");
        assert!(
            nv_stx_telemetry::scope::debug_names_none_of(&a, y),
            "Authority's Debug names a share"
        );
    }
}

/// DENY: a store emptied in place (every table dropped, Meta included) and a deleted store file are refused with
/// `KMS_STATE_CORRUPT`; the emptied store stays empty and the deleted one is not re-created.
#[test]
fn startup_refuses_an_emptied_or_deleted_store() {
    let (_s, state_dir, f) = state_only("emptied", DEV);
    let file = store_dir(&state_dir).join(STORE_FILE);
    {
        use redb::TableHandle;
        let db = redb::Database::open(&file).unwrap();
        let txn = db.begin_write().unwrap();
        let names: Vec<String> = txn
            .list_tables()
            .unwrap()
            .map(|h| h.name().to_string())
            .collect();
        assert!(!names.is_empty());
        for n in &names {
            let def: redb::TableDefinition<'_, &[u8], &[u8]> = redb::TableDefinition::new(n);
            assert!(txn.delete_table(def).unwrap());
        }
        txn.commit().unwrap();
    }
    let e = refused(&state_dir, &f, &f.all_shares());
    assert!(e.contains("KMS_STATE_CORRUPT"), "{e}");
    {
        use redb::ReadableDatabase;
        let db = redb::Database::open(&file).unwrap();
        let txn = db.begin_read().unwrap();
        assert_eq!(txn.list_tables().unwrap().count(), 0, "still empty");
    }
    fs::remove_file(&file).unwrap();
    let e = refused(&state_dir, &f, &f.all_shares());
    assert!(e.contains("KMS_STATE_CORRUPT"), "{e}");
    assert!(!file.exists(), "the deleted store is not re-created");
}

/// DENY: fewer than k shares (here 1 of a 2-of-3 authority), a share of another authority, and another authority's
/// AuSK public key refuse startup; PRESERVE: any k shares start it.
#[test]
fn startup_needs_k_shares_and_the_pinned_ausk() {
    let g = Genesis {
        k: 2,
        n: 3,
        ..Genesis::test_default()
    };
    let (_s, state_dir, f) = state_only("kofn", g);
    let e = refused(&state_dir, &f, &f.shares(&[0]));
    assert!(e.contains("shares refused"), "{e}");
    let e = refused(&state_dir, &f, &[]);
    assert!(e.contains("shares refused"), "{e}");
    let (_s2, _other_dir, other) = state_only("kofn-b", g);
    let mut mixed = f.shares(&[0]);
    mixed.extend(other.shares(&[1]));
    assert!(refused(&state_dir, &f, &mixed).contains("shares refused"));
    let foreign = Fixture {
        ausk_public: other.ausk_public.clone(),
        ..f.clone()
    };
    let e = refused(&state_dir, &foreign, &f.shares(&[0, 1]));
    assert!(e.contains("KMS_STATE_CORRUPT"), "{e}");
    for pair in [[0, 1], [1, 2], [0, 2]] {
        serve::open_authority(
            &state_dir,
            &f.ausk_public,
            &f.shares(&pair),
            Separation::Host,
        )
        .unwrap();
    }
}

const ARENA_CHILD_ENV: &str = "NVSTX_KMS_SERVE_ARENA_CHILD";

/// Sets this process's soft `RLIMIT_MEMLOCK` (the hard limit stays; lowering needs no privilege).
fn set_memlock(bytes: u64) {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let hard = getrlimit(Resource::Memlock).maximum;
    setrlimit(
        Resource::Memlock,
        Rlimit {
            current: Some(bytes),
            maximum: hard,
        },
    )
    .expect("HARNESS: a soft memlock limit at or below the hard one needs no privilege");
}

/// DENY (SEAM-22 INV-KMS-31, in a child process whose soft `RLIMIT_MEMLOCK` it lowers after genesis): with no
/// lockable memory startup is refused naming the mlock refusal, and `serve` itself exits 78 (`exit::CONFIG`, "the
/// state store ... refused") before any socket exists; with one page (ARR's arena locks, the SEK's does not) startup
/// is still refused. ALLOW: with two pages (ARR and SEK, then SEK and AuSK) the same state starts.
#[test]
fn startup_refuses_when_the_sek_cannot_be_locked() {
    if std::env::var_os(ARENA_CHILD_ENV).is_none() {
        let test = "tests::startup_refuses_when_the_sek_cannot_be_locked";
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads", "1"])
            .env(ARENA_CHILD_ENV, "1")
            .env_remove("NOTIFY_SOCKET")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "child {test}: {}\n--- stdout\n{stdout}\n--- stderr\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    use std::os::fd::AsRawFd;
    use std::process::ExitCode;
    let (s, state_dir, f) = state_only("arena", DEV);
    let p = pki(&s.0, &NodeId::from_bytes(f.node).unwrap());
    let public = s.0.join("ausk.pub");
    write_file(&public, &f.ausk_public, 0o644);
    let share = s.0.join("share");
    write_file(&share, &f.shares[0], 0o600);
    let socket = s.0.join("run").join("kms").join("local.sock");
    let page = rustix::param::page_size();

    set_memlock(0);
    let e = refused(&state_dir, &f, &f.all_shares());
    assert!(e.contains("mlock failed"), "{e}");
    let share_fd = fs::File::open(&share).unwrap();
    let args: Vec<String> = [
        "--state-dir",
        &state_dir.display().to_string(),
        "--ausk-public",
        &public.display().to_string(),
        "--share-fd",
        &share_fd.as_raw_fd().to_string(),
        "--separation",
        "dpu",
        "--cert-chain",
        &p.cert_chain.display().to_string(),
        "--key-file",
        &p.key_file.display().to_string(),
        "--client-ca",
        &p.client_ca.display().to_string(),
        "--client-uid",
        "1001",
        "--socket",
        &socket.display().to_string(),
    ]
    .iter()
    .map(|a| (*a).to_owned())
    .collect();
    let debug = |c: ExitCode| format!("{c:?}");
    assert_ne!(
        debug(ExitCode::from(nv_stx_runtime::exit::CONFIG)),
        debug(ExitCode::from(nv_stx_runtime::exit::OK)),
        "HARNESS: ExitCode's Debug shows the status"
    );
    assert_eq!(
        debug(serve::serve_main(&args)),
        debug(ExitCode::from(nv_stx_runtime::exit::CONFIG)),
        "serve refuses to start with exit 78"
    );
    assert!(!socket.exists(), "nothing listens");

    set_memlock(page as u64);
    drop(
        nv_stx_kms_core::secret_memory::SecretArena::new(page, KEY_LEN)
            .expect("HARNESS: one page locks under a one-page limit (ARR's arena fits)"),
    );
    let e = refused(&state_dir, &f, &f.all_shares());
    assert!(e.contains("mlock failed"), "the SEK arena is refused: {e}");

    set_memlock(2 * page as u64);
    serve::open_authority(&state_dir, &f.ausk_public, &f.all_shares(), Separation::Dpu).unwrap();
}

// ---- sessions

/// DENY: a peer whose uid is not on `--client-uid` is refused before the server reads any of its bytes, end to end
/// over the socket: the server never runs TLS (a server that parsed the garbage would answer a TLS alert), and the
/// client receives nothing.
#[test]
fn peer_uid_off_the_list_is_refused_before_any_byte() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("deny-uid", DEV, vec![own.wrapping_add(1).max(1)]);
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
/// LeaseGrant decided over the genesis-created store: its authority and term, version 1, pool mode with no material
/// and no SECRET_BODY, at the entry after genesis's eight; the lease is recorded in the store before the answer. In
/// the same session a `leased-working-key` request is refused at row 8 and records nothing.
#[test]
fn admitted_peer_gets_a_lease_grant_recorded_in_the_store() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("allow", DEV, vec![own]);
    let f = &b.fixture;
    assert_eq!(b.authority().store().unwrap().lease_count().unwrap(), 0);
    let (served, (ack, grant_frame, lwk)) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, &b.admission, NODE_MODE_DEVELOPMENT));
        let ack = hello_ack(&mut tls);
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
        close(&mut tls);
        (ack, grant_frame, lwk)
    });
    assert_eq!(served, Served::Session(Ended::Closed { requests: 2 }));
    // HELLO_ACK: this authority, the observed hybrid transport, colocated custody, the operator's separation
    assert_eq!(ack.authority_id, f.authority.to_vec());
    let report = ack.transport_report().unwrap();
    assert_eq!(report.kx_class(), KxClass::HybridPq);
    assert!(report.development_boundary());
    assert_eq!(report.separation(), Some(Separation::Dpu));
    assert_eq!(report.custody().id.as_str(), "kms-custody-colocated-dev");
    assert_eq!(ack.revocation_seq, 0);
    assert!(!ack.resync, "the client's sequence equals the store's");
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
    assert_eq!(key.authority().as_bytes(), &f.authority);
    assert_eq!(*key.key_id(), f.key_id);
    assert_eq!(key.version().get(), 1);
    let stamp = g.stamp().unwrap();
    assert_eq!(
        (stamp.term(), stamp.commit_index()),
        (1, 9),
        "the entry after genesis"
    );
    assert_eq!(g.ttl_ms, 600_000);
    assert_eq!(g.revocation_seq, 0);
    assert_eq!(g.mode, u32::from(ReleaseMode::PrewrappedPool.code()));
    // SEAM-22 INV-KMS-05: the grant is a committed lease record, and the refusal wrote none
    assert_eq!(b.authority().store().unwrap().lease_count().unwrap(), 1);
    assert_eq!(*b.authority().applied.lock().unwrap(), 9);
    // row 8: a working key would leave custody, which this slice never does
    assert_eq!(lwk.status, u32::from(KeyStatus::ModeNotPermitted.code()));
    assert!(lwk.error.as_ref().is_some_and(|e| e.code != 0));
}

/// DENY from state, paired: a version revoked in the store is `KEY_REVOKED`, with an `ErrorStatus` the codec accepts,
/// and records nothing; the active version in the same session is granted and recorded.
#[test]
fn revoked_version_is_key_revoked_and_the_active_one_is_granted() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed(
        "revoked",
        Genesis {
            revoke_v1: true,
            ..Genesis::test_default()
        },
        vec![own],
    );
    let f = &b.fixture;
    let (served, (ack, revoked, active)) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, &b.admission, NODE_MODE_DEVELOPMENT));
        let ack = hello_ack(&mut tls);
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
        close(&mut tls);
        (ack, revoked, active)
    });
    assert_eq!(served, Served::Session(Ended::Closed { requests: 2 }));
    assert_eq!(ack.revocation_seq, 1, "the store's revocation sequence");
    assert!(ack.resync, "the client is behind the store's sequence");
    assert_eq!(revoked.status, u32::from(KeyStatus::KeyRevoked.code()));
    assert!(revoked.body.is_none());
    // the KEY domain is not registered yet: the refusal carries ERR_UNKNOWN_CODE (fail closed, no retry)
    assert_eq!(
        revoked.error.as_ref().map(|e| e.code),
        Some(err::ERR_UNKNOWN_CODE.get())
    );
    assert_eq!(active.status, u32::from(KeyStatus::Ok.code()));
    let g = active.lease_grant().unwrap();
    assert_eq!(g.key_ref().unwrap().version().get(), 2);
    assert_eq!(g.revocation_seq, 1);
    assert_eq!(b.authority().store().unwrap().lease_count().unwrap(), 1);
}

/// DENY from state, paired (SEAM-22 INV-KMS-06): version 1 is granted, then revoked in the store while the session
/// is open; the next request for it in the same session is `KEY_REVOKED`, and the next `current` request finds no
/// active version.
#[test]
fn revocation_committed_while_serving_refuses_the_next_request() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("live-revoke", DEV, vec![own]);
    let f = &b.fixture;
    let (served, (before, after, current)) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, &b.admission, NODE_MODE_DEVELOPMENT));
        let _ = hello_ack(&mut tls);
        send(
            &mut tls,
            1,
            &acquire(f, exact(f, 1), ReleaseMode::PrewrappedPool),
        );
        let before = response(recv(&mut tls).1);
        {
            let auth = b.authority();
            let mut applied = auth.applied.lock().unwrap();
            let e = auth.entry(*applied + 1, test_now());
            auth.store()
                .unwrap()
                .transition_version(
                    &e,
                    &f.scope,
                    &f.key_id,
                    KeyVersion::new(1).unwrap(),
                    KeyVersionState::Revoked,
                    Some(RevocationReason::KeyCompromised),
                )
                .unwrap();
            *applied += 1;
        }
        send(
            &mut tls,
            3,
            &acquire(f, exact(f, 1), ReleaseMode::PrewrappedPool),
        );
        let after = response(recv(&mut tls).1);
        send(
            &mut tls,
            5,
            &acquire(f, KeySelector::CurrentForWrite, ReleaseMode::PrewrappedPool),
        );
        let current = response(recv(&mut tls).1);
        close(&mut tls);
        (before, after, current)
    });
    assert_eq!(served, Served::Session(Ended::Closed { requests: 3 }));
    assert_eq!(before.status, u32::from(KeyStatus::Ok.code()));
    assert_eq!(after.status, u32::from(KeyStatus::KeyRevoked.code()));
    assert_ne!(current.status, u32::from(KeyStatus::Ok.code()));
    assert_eq!(b.authority().store().unwrap().lease_count().unwrap(), 1);
}

/// DENY: a node the store does not assign to the namespace is refused at HELLO (`DENIED_ADMISSION`), though it
/// presents a valid decision for that node (so the refusal is the assignment's); the assigned node of the same bed is
/// admitted (the allow test above).
#[test]
fn unassigned_node_is_refused_at_hello() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("unassigned", DEV, vec![own]);
    let f = &b.fixture;
    let node = random16();
    let decision = b
        .adm
        .service(node, ServiceRole::Storage, b.pki.client_spki_sha256);
    let (served, got) = one_session(&b, || {
        let mut tls = connect(&b);
        send(
            &mut tls,
            0,
            &hello_from(f, node, NODE_MODE_DEVELOPMENT, 0, &decision),
        );
        recv(&mut tls).1
    });
    assert_eq!(
        served,
        Served::Session(Ended::SessionError(Some(KeyStatus::DeniedAdmission)))
    );
    assert!(matches!(got, Message::SessionError(_)));
}

/// One session: `HELLO` with `admission_result`, then (if acknowledged) one `AcquireLease`; the frames received.
fn admission_session(
    b: &Bed,
    admission_result: &[u8],
) -> (Served, Message, Option<wire::Response>) {
    let f = &b.fixture;
    let (served, (first, grant)) = one_session(b, || {
        let mut tls = connect(b);
        send(
            &mut tls,
            0,
            &hello(f, admission_result, NODE_MODE_DEVELOPMENT),
        );
        let first = recv(&mut tls).1;
        let grant = matches!(first, Message::HelloAck(_)).then(|| {
            send(
                &mut tls,
                1,
                &acquire(f, KeySelector::CurrentForWrite, ReleaseMode::PrewrappedPool),
            );
            let r = response(recv(&mut tls).1);
            close(&mut tls);
            r
        });
        (first, grant)
    });
    (served, first, grant)
}

/// The refusal every unverifiable admission gets: `SESSION_ERROR` `DENIED_ADMISSION` at HELLO, with no detail.
#[track_caller]
fn assert_denied_admission(case: &str, served: &Served, first: &Message) {
    assert_eq!(
        *served,
        Served::Session(Ended::SessionError(Some(KeyStatus::DeniedAdmission))),
        "{case}"
    );
    match first {
        Message::SessionError(e) => {
            assert_eq!(
                e.status,
                u32::from(KeyStatus::DeniedAdmission.code()),
                "{case}"
            );
            assert!(e.detail.is_empty(), "{case}: no reason leaks to the client");
        }
        other => panic!("{case}: expected SESSION_ERROR, got {other:?}"),
    }
}

/// SEAM-22 INV-KMS-39, SEAM-13 §3.10 rule 2 and INV-ID-08 (keys/authn). DENY: each of these `admission_result`s is
/// refused at HELLO with `DENIED_ADMISSION` (no detail) before any request, and nothing reaches the store: garbage
/// bytes (an empty result never leaves the codec, which bounds the field); a decision signed by a member the signers file does not name; one bound to another key
/// than this session's client leaf; one of a foreign cluster; one of a foreign trust domain; one listing only the
/// `peers` audience; an expired one; a device (kind 1) decision; an lb decision on a storage HELLO; another node's
/// decision. ALLOW: a valid storage decision (audience `kms`, this KMS's domain and cluster, bound to the client
/// leaf) is acknowledged and a lease is granted, recorded in the store, whose recipient carries the decision's own
/// admission ID (no stand-in).
#[test]
fn hello_admits_only_a_verified_service_decision_bound_to_the_session_leaf() {
    use nv_stx_identity::decision::AdmissionDecision;
    let own = proc_ids::current().unwrap().euid;
    let b = bed("admission", DEV, vec![own]);
    let node = b.fixture.node;
    let spki = b.pki.client_spki_sha256;
    let adm = &b.adm;
    let with = |edit: &dyn Fn(&mut AdmissionDecision)| {
        let mut d = adm.decision(node, ServiceRole::Storage, spki);
        edit(&mut d);
        adm.sign(&d)
    };
    let now = u64::try_from(wall_clock_ms().unwrap()).unwrap();
    // a member of the same domain and cluster that the KMS's signers file does not name
    let stranger = AdmissionFixture::new(TRUST_DOMAIN, adm.cluster_id);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("garbage bytes", b"development-admission".to_vec()),
        (
            "signed by a key not in the signers file",
            stranger.service(node, ServiceRole::Storage, spki),
        ),
        (
            "bound to another key",
            adm.service(node, ServiceRole::Storage, [0x5a; 32]),
        ),
        (
            "foreign cluster",
            with(&|d| d.common.cluster_id = random16()),
        ),
        (
            "foreign trust domain",
            with(&|d| d.common.trust_domain = "dev-other".to_owned()),
        ),
        (
            "audience peers only",
            with(&|d| d.common.audience = vec!["peers".to_owned()]),
        ),
        (
            "expired",
            with(&|d| {
                d.common.issued_at_ms = now - 7_200_000;
                d.common.not_after_ms = now - 3_600_000;
            }),
        ),
        ("device decision (kind 1)", with(&|d| d.service = None)),
        (
            "lb decision on a storage HELLO",
            adm.service(node, ServiceRole::Lb, spki),
        ),
        (
            "another node's decision",
            adm.service(random16(), ServiceRole::Storage, spki),
        ),
    ];
    for (case, decision) in &cases {
        let (served, first, grant) = admission_session(&b, decision);
        assert_denied_admission(case, &served, &first);
        assert!(grant.is_none(), "{case}");
    }
    // nothing of the refused sessions reached the store
    assert_eq!(b.authority().store().unwrap().lease_count().unwrap(), 0);
    assert_eq!(*b.authority().applied.lock().unwrap(), 8);

    // ALLOW
    let d = adm.decision(node, ServiceRole::Storage, spki);
    let (served, first, grant) = admission_session(&b, &adm.sign(&d));
    assert_eq!(served, Served::Session(Ended::Closed { requests: 1 }));
    assert!(matches!(first, Message::HelloAck(_)), "{first:?}");
    let r = grant.unwrap();
    assert_eq!(r.status, u32::from(KeyStatus::Ok.code()));
    let g = r.lease_grant().expect("a LeaseGrant");
    let recipient = g.recipient.as_ref().unwrap();
    assert_eq!(
        recipient.admission_id,
        d.common.admission_id.to_vec(),
        "the session's admission ID is the verified decision's"
    );
    assert_eq!(recipient.client_spki_sha256, spki.to_vec());
    assert_eq!(b.authority().store().unwrap().lease_count().unwrap(), 1);
}

/// Fail closed (SEAM-22 INV-KMS-39). DENY: a KMS started with no admission inputs refuses every HELLO, a valid
/// decision's included, with `DENIED_ADMISSION`, and records nothing. ALLOW: the same decision on a KMS with the
/// signers file is admitted and granted (the paired test above, and here on a bed that has it).
#[test]
fn a_kms_without_admission_signers_refuses_every_hello() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed_admitting("no-signers", DEV, vec![own], false);
    assert!(matches!(
        b.svc().admission,
        client_admission::Admission::NotConfigured
    ));
    let (served, first, grant) = admission_session(&b, &b.admission);
    assert_denied_admission("no signers configured", &served, &first);
    assert!(grant.is_none());
    assert_eq!(b.authority().store().unwrap().lease_count().unwrap(), 0);
    // PRESERVE: a KMS with the signers file admits the same kind of decision
    let ok = bed("with-signers", DEV, vec![own]);
    let (served, first, grant) = admission_session(&ok, &ok.admission);
    assert_eq!(served, Served::Session(Ended::Closed { requests: 1 }));
    assert!(matches!(first, Message::HelloAck(_)));
    assert_eq!(grant.unwrap().status, u32::from(KeyStatus::Ok.code()));
}

/// The admission inputs at start (DENY and ALLOW of the signers-file loader, a `dev-admission-signers` build): all
/// three load, and the loaded member key admits the fixture member's decision; none is `NotConfigured` (the start goes
/// on, every HELLO refused); a partial set, a signers file of another domain or cluster, a garbled signers file, a
/// non-hex cluster, and a `KmsAdmin` trust domain or cluster that names another KMS are refused (exit 78 at start).
#[cfg(feature = "dev-admission-signers")]
#[test]
fn admission_inputs_load_complete_and_consistent_or_refuse_the_start() {
    let s = Scratch::new("adm-load");
    let adm = AdmissionFixture::new(TRUST_DOMAIN, random16());
    let good = admission_args(&s.0, &adm);
    let none = AdminArgs::default();
    let loaded = client_admission::load(&good, &none).unwrap();
    assert!(matches!(loaded, Admission::Ready(_)));
    // ALLOW through the loaded keys: the fixture member's decision verifies, a stranger's (not in the file) does not
    let node = NodeId::from_bytes(random16()).unwrap();
    let spki = [7u8; 32];
    let now_ms = u64::try_from(crate::session::wall_clock_ms().unwrap()).unwrap();
    fn presented(
        decision: &[u8],
        spki: [u8; 32],
        node: NodeId,
        now_ms: u64,
    ) -> client_admission::Presented<'_> {
        client_admission::Presented {
            decision,
            client_spki_sha256: spki,
            role: nv_stx_kms_proto::registry::KmsClientRole::Storage,
            node,
            now_ms,
        }
    }
    let d = adm.service(*node.as_bytes(), ServiceRole::Storage, spki);
    assert!(client_admission::verify(&loaded, &presented(&d, spki, node, now_ms)).is_ok());
    let stranger = AdmissionFixture::new(TRUST_DOMAIN, adm.cluster_id);
    let d = stranger.service(*node.as_bytes(), ServiceRole::Storage, spki);
    assert!(client_admission::verify(&loaded, &presented(&d, spki, node, now_ms)).is_err());
    assert!(matches!(
        client_admission::load(&AdmissionArgs::default(), &none).unwrap(),
        client_admission::Admission::NotConfigured
    ));
    let with = |edit: &dyn Fn(&mut AdmissionArgs)| {
        let mut a = good.clone();
        edit(&mut a);
        client_admission::load(&a, &none)
    };
    assert!(with(&|a| a.signers = None).is_err());
    assert!(with(&|a| a.trust_domain = None).is_err());
    assert!(with(&|a| a.cluster_id = None).is_err());
    assert!(with(&|a| a.trust_domain = Some("dev-other".to_owned())).is_err());
    assert!(with(&|a| a.cluster_id = Some(hex(&random16()))).is_err());
    assert!(with(&|a| a.cluster_id = Some("not-hex".to_owned())).is_err());
    let garbled = s.0.join("garbled.cbor");
    write_file(&garbled, b"not a signers file", 0o644);
    assert!(with(&|a| a.signers = Some(garbled.clone())).is_err());
    let admin_other = AdminArgs {
        trust_domain: Some("dev-other".to_owned()),
        ..AdminArgs::default()
    };
    assert!(client_admission::load(&good, &admin_other).is_err());
    let admin_cluster = AdminArgs {
        cluster_id: Some(hex(&random16())),
        ..AdminArgs::default()
    };
    assert!(client_admission::load(&good, &admin_cluster).is_err());
    // PRESERVE: the KmsAdmin inputs naming the same KMS
    let admin_same = AdminArgs {
        trust_domain: good.trust_domain.clone(),
        cluster_id: good.cluster_id.clone(),
        ..AdminArgs::default()
    };
    assert!(client_admission::load(&good, &admin_same).is_ok());
}

/// SEAM-13 §3.15a, INV-ID-56: a build without `dev-admission-signers` (`default`, `generic`: every product build)
/// contains no signers-file decoder. DENY: all three admission inputs refuse the start (exit 78), naming the missing
/// feature, even with a valid signers path; a partial set is refused as in every build. ALLOW (fail closed, PRESERVE):
/// none configured is `NotConfigured`, the start goes on, and `verify` refuses every decision, a validly signed one
/// included (`NotConfigured`), while the same decision verifies against the member's key (`ready_from_keys`).
#[cfg(not(feature = "dev-admission-signers"))]
#[test]
fn a_build_without_the_signers_feature_refuses_the_signers_file_and_admits_nothing() {
    let adm = AdmissionFixture::new(TRUST_DOMAIN, random16());
    let none = AdminArgs::default();
    let all = AdmissionArgs {
        signers: Some(PathBuf::from("/etc/nv-stx/kms/signers.cbor")),
        trust_domain: Some(TRUST_DOMAIN.to_owned()),
        cluster_id: Some(hex(&adm.cluster_id)),
    };
    let e = client_admission::load(&all, &none).unwrap_err();
    assert!(
        e.contains(client_admission::SIGNERS_FEATURE),
        "the refusal names the missing feature: {e}"
    );
    for partial in [
        AdmissionArgs {
            signers: None,
            ..all.clone()
        },
        AdmissionArgs {
            cluster_id: None,
            ..all.clone()
        },
    ] {
        assert!(client_admission::load(&partial, &none).is_err());
    }
    let loaded = client_admission::load(&AdmissionArgs::default(), &none).unwrap();
    assert!(matches!(loaded, Admission::NotConfigured));
    let node = NodeId::from_bytes(random16()).unwrap();
    let spki = [7u8; 32];
    let d = adm.service(*node.as_bytes(), ServiceRole::Storage, spki);
    let presented = client_admission::Presented {
        decision: &d,
        client_spki_sha256: spki,
        role: nv_stx_kms_proto::registry::KmsClientRole::Storage,
        node,
        now_ms: u64::try_from(crate::session::wall_clock_ms().unwrap()).unwrap(),
    };
    assert_eq!(
        client_admission::verify(&loaded, &presented),
        Err(client_admission::Refused::NotConfigured)
    );
    // PRESERVE: the same decision against its member's key is admitted, so the refusal above is the missing inputs'
    let ready = Admission::ready_from_keys(TRUST_DOMAIN, adm.cluster_id, vec![adm.member_key()]);
    assert!(client_admission::verify(&ready, &presented).is_ok());
}

/// The flag form of the admission inputs (every build): all three or none, a partial set refused before anything
/// starts.
#[test]
fn admission_flags_are_all_three_or_none() {
    let adm = AdmissionFixture::new(TRUST_DOMAIN, random16());
    // the flag form: all three or none
    let base = [
        "--state-dir",
        "/s",
        "--ausk-public",
        "/a",
        "--separation",
        "dpu",
        "--cert-chain",
        "/c",
        "--key-file",
        "/k",
        "--client-ca",
        "/ca",
        "--client-uid",
        "1001",
        "--share-fd",
        "3",
    ];
    let args = |extra: &[&str]| -> Vec<String> {
        base.iter().chain(extra).map(|s| (*s).to_owned()).collect()
    };
    let cluster = hex(&adm.cluster_id);
    let a = serve::parse_args(&args(&[
        "--admission-signers",
        "/etc/nv-stx/kms/signers.cbor",
        "--admission-trust-domain",
        TRUST_DOMAIN,
        "--admission-cluster-id",
        &cluster,
    ]))
    .unwrap();
    assert_eq!(
        a.admission.signers,
        Some(PathBuf::from("/etc/nv-stx/kms/signers.cbor"))
    );
    assert_eq!(a.admission.trust_domain.as_deref(), Some(TRUST_DOMAIN));
    assert_eq!(a.admission.cluster_id.as_deref(), Some(cluster.as_str()));
    assert_eq!(
        serve::parse_args(&args(&[])).unwrap().admission,
        AdmissionArgs::default()
    );
    for bad in [
        &["--admission-signers", "/s.cbor"][..],
        &["--admission-trust-domain", TRUST_DOMAIN][..],
        &[
            "--admission-signers",
            "/s.cbor",
            "--admission-cluster-id",
            &cluster,
        ][..],
    ] {
        assert!(serve::parse_args(&args(bad)).is_err(), "{bad:?}");
    }
}

/// Entry indices continue across a restart (the store refuses a stale entry): a grant at entry 9, a restart that
/// reopens the store with the same share, and the next grant at entry 10, both recorded.
#[test]
fn entries_continue_across_a_restart() {
    let own = proc_ids::current().unwrap().euid;
    let mut b = bed("restart", DEV, vec![own]);
    let grant_index = |b: &Bed| {
        let f = &b.fixture;
        let (_, r) = one_session(b, || {
            let mut tls = connect(b);
            send(&mut tls, 0, &hello(f, &b.admission, NODE_MODE_DEVELOPMENT));
            let _ = hello_ack(&mut tls);
            send(
                &mut tls,
                1,
                &acquire(f, KeySelector::CurrentForWrite, ReleaseMode::PrewrappedPool),
            );
            let r = response(recv(&mut tls).1);
            close(&mut tls);
            r
        });
        r.lease_grant().unwrap().stamp().unwrap().commit_index()
    };
    assert_eq!(grant_index(&b), 9);
    b.restart();
    assert_eq!(*b.authority().applied.lock().unwrap(), 9);
    assert_eq!(grant_index(&b), 10);
    assert_eq!(b.authority().store().unwrap().lease_count().unwrap(), 2);
}

/// DENY: the colocated development KMS refuses a production node at HELLO (SESSION_ERROR
/// `DEVELOPMENT_MODE_CONFLICT`); the development node of the same bed is admitted (the allow test above).
#[test]
fn production_hello_is_a_session_error() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("prod", DEV, vec![own]);
    let f = &b.fixture;
    let (served, got) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, &b.admission, NODE_MODE_PRODUCTION));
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

/// A poisoned entry lock never stamps HELLO_ACK with a guessed applied index: the development HELLO that
/// `admitted_peer_gets_a_lease_grant_from_the_persisted_state` admits is refused with KEY_UNAVAILABLE.
#[test]
fn poisoned_lease_lock_refuses_hello() {
    let own = proc_ids::current().unwrap().euid;
    let b = bed("poison", DEV, vec![own]);
    let f = &b.fixture;
    let applied = &b.authority().applied;
    let poisoned = std::thread::scope(|s| {
        s.spawn(|| {
            let _held = applied.lock().unwrap();
            panic!("poison the entry lock");
        })
        .join()
    });
    assert!(poisoned.is_err() && applied.is_poisoned());
    let (served, got) = one_session(&b, || {
        let mut tls = connect(&b);
        send(&mut tls, 0, &hello(f, &b.admission, NODE_MODE_DEVELOPMENT));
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

/// A descriptor number for `serve::read_shares`: the descriptor is never closed (kms-core claims a number once per
/// process, so a closed and reused number would be refused to a later test as already read).
fn leaked_fd(fd: impl std::os::fd::IntoRawFd) -> u32 {
    u32::try_from(fd.into_raw_fd()).unwrap()
}

/// The read end of a pipe holding `bytes`, its write end closed.
fn piped_share(bytes: &[u8]) -> u32 {
    let (r, mut w) = std::io::pipe().unwrap();
    w.write_all(bytes).unwrap();
    drop(w);
    leaked_fd(r)
}

/// The shares `serve` holds, decoded as its start decodes them (the slot's first 33 bytes).
fn decoded(slots: &[nv_stx_kms_core::secret_memory::SecretSlot]) -> Vec<Share> {
    slots
        .iter()
        .map(|s| {
            s.expose(|b| Share::decode(&b[..SHARE_LEN]).unwrap())
                .unwrap()
        })
        .collect()
}

/// A share is read from a descriptor: exactly 33 bytes decode; a short one is refused.
#[test]
fn share_is_read_from_a_descriptor() {
    let (_s, state_dir, f) = state_only("sharefd", DEV);
    let p = state_dir.join("share");
    write_file(&p, &f.shares[0], 0o600);
    let fd = leaked_fd(fs::File::open(&p).unwrap());
    let shares = serve::read_shares(&[fd]).unwrap();
    serve::open_authority(
        &state_dir,
        &f.ausk_public,
        &decoded(&shares),
        Separation::Dpu,
    )
    .unwrap();
    let short = state_dir.join("short");
    write_file(&short, &f.shares[0][..32], 0o600);
    let e = serve::read_shares(&[leaked_fd(fs::File::open(&short).unwrap())]).unwrap_err();
    assert!(e.contains("33 bytes"), "{e}");
}

/// SEAM-22 INV-KMS-13: `serve` reads an inherited share descriptor as it is, never by reopening `/dev/fd/N`. ALLOW: a
/// pipe whose write end is closed and a socket, which a reopen of `/dev/fd/N` cannot open (checked here as the oracle),
/// each read into a locked slot with the share's exact bytes, and k of them unseal the store. DENY: a short share on
/// a pipe and a long one are refused; descriptors 0-2 and a repeated number are refused before any read.
#[test]
fn share_descriptors_are_read_inherited_never_reopened() {
    let (_s, state_dir, f) = state_only("sharepipe", K2N3);
    let pipe = piped_share(&f.shares[0]);
    let (sock, mut w) = std::os::unix::net::UnixStream::pair().unwrap();
    w.write_all(&f.shares[1]).unwrap();
    drop(w);
    let sock = leaked_fd(sock);
    assert!(
        fs::File::open(format!("/dev/fd/{sock}")).is_err(),
        "the oracle: a reopen of the socket fails"
    );
    let shares = serve::read_shares(&[pipe, sock]).unwrap();
    assert_eq!(shares.len(), 2);
    for (slot, want) in shares.iter().zip([&f.shares[0], &f.shares[1]]) {
        slot.expose(|b| assert_eq!(&b[..SHARE_LEN], &want[..]))
            .unwrap();
    }
    serve::open_authority(
        &state_dir,
        &f.ausk_public,
        &decoded(&shares),
        Separation::Dpu,
    )
    .unwrap();

    let short = serve::read_shares(&[piped_share(&f.shares[2][..SHARE_LEN - 1])]).unwrap_err();
    assert!(short.contains("33 bytes"), "{short}");
    let mut long = f.shares[2].to_vec();
    long.push(0);
    let long = serve::read_shares(&[piped_share(&long)]).unwrap_err();
    assert!(long.contains("33 bytes"), "{long}");
    for fd in [0u32, 1, 2] {
        let e = serve::read_shares(&[fd]).unwrap_err();
        assert!(e.contains("stdin, stdout, stderr"), "{fd}: {e}");
    }
    let twice = piped_share(&f.shares[2]);
    let e = serve::read_shares(&[twice, twice]).unwrap_err();
    assert!(e.contains("named twice"), "{e}");
}

/// `serve`'s arguments: every required input, `--client-uid` and `--share-fd` repeatable, root, standard streams,
/// duplicates and junk refused.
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
    let a = serve::parse_args(&args(&[
        "--client-uid",
        "1001",
        "--client-uid",
        "1002",
        "--share-fd",
        "3",
        "--share-fd",
        "4",
    ]))
    .unwrap();
    assert_eq!(a.client_uids, vec![1001, 1002]);
    assert_eq!(a.share_fds, vec![3, 4]);
    assert_eq!(a.socket, PathBuf::from("/run/nv-stx/kms/local.sock"));
    assert_eq!(a.client_group, "nvstx-kmsclient");
    assert_eq!(a.separation, Separation::Host);
    for bad in [
        &[][..],
        &["--share-fd", "3"][..],
        &["--client-uid", "1001"][..],
        &["--client-uid", "0", "--share-fd", "3"][..],
        &["--client-uid", "01001", "--share-fd", "3"][..],
        &["--client-uid", "x", "--share-fd", "3"][..],
        &["--client-uid", "1001", "--share-fd", "0"][..],
        &["--client-uid", "1001", "--share-fd", "2"][..],
        &["--client-uid", "1001", "--share-fd", "3", "--share-fd", "3"][..],
        &["--client-uid", "1001", "--share-fd", "03"][..],
        &[
            "--client-uid",
            "1001",
            "--share-fd",
            "3",
            "--socket",
            "/a",
            "--socket",
            "/b",
        ][..],
        &["--client-uid", "1001", "--share-fd", "3", "--bogus", "1"][..],
    ] {
        assert!(serve::parse_args(&args(bad)).is_err(), "{bad:?}");
    }
}

// ---- sealed start (`--config`), the supervisor socket and the officer ceremony (SEAM-22 §3.14 U2, role end)

const K2N3: Genesis = Genesis {
    k: 2,
    n: 3,
    ..Genesis::test_default()
};

/// The canonical `nv-stx.effective-config.v1` envelope (role `kms`) around `values`, its digest computed by
/// nv-stx-config's own SEAM-19 §3.10 functions.
fn effective_config(values: serde_json::Value) -> Vec<u8> {
    effective_config_for("kms", values)
}

fn effective_config_for(role: &str, values: serde_json::Value) -> Vec<u8> {
    use nv_stx_config::effective::{SCHEMA, canonical, digest_of};
    let mut env = serde_json::Map::new();
    env.insert("generation".into(), "1".into());
    env.insert("preset".into(), "kms-dev".into());
    env.insert(
        "provenance".into(),
        serde_json::Value::Object(serde_json::Map::new()),
    );
    env.insert("release".into(), "ab".repeat(32).into());
    env.insert("role".into(), role.into());
    env.insert("schema".into(), SCHEMA.into());
    env.insert("values".into(), values);
    let d = digest_of(&env).unwrap();
    env.insert("digest".into(), d.into());
    canonical(&serde_json::Value::Object(env)).unwrap()
}

/// The `values` of a kms role configuration (the unit's `current.json`) over a bed's files.
fn kms_values(
    state_dir: &Path,
    ausk_public: &Path,
    pki: &Pki,
    run: &Path,
    client_uid: u32,
    agent_uid: u32,
) -> serde_json::Value {
    let s = |p: &Path| p.display().to_string();
    serde_json::json!({
        "state_dir": s(state_dir),
        "ausk_public": s(ausk_public),
        "separation": "dpu",
        "client_uids": [client_uid],
        "kms_local_socket": s(&run.join("kms/local.sock")),
        "tls": {
            "cert_chain": s(&pki.cert_chain),
            "key_file": s(&pki.key_file),
            "client_ca": s(&pki.client_ca),
        },
        "supervisor": {
            "agent_uid": agent_uid,
            "socket": s(&run.join("supervisor/kms/supervisor.sock")),
        },
    })
}

/// A service started from a `--config` file, sealed, with both sockets bound.
struct SealedBed {
    started: serve::Started,
    fixture: Fixture,
    pki: Pki,
    /// A valid storage decision for the genesis node, bound to the client leaf.
    admission: Vec<u8>,
    state_dir: PathBuf,
    run: PathBuf,
    gid: u32,
    /// The test's `NOTIFY_SOCKET` (the service's `Notifier::Path`).
    notify: std::os::unix::net::UnixDatagram,
    _scratch: Scratch,
}

impl SealedBed {
    fn svc(&self) -> &Arc<Service> {
        &self.started.svc
    }
    fn kms_socket(&self) -> PathBuf {
        self.run.join("kms/local.sock")
    }
    fn supervisor_socket(&self) -> PathBuf {
        self.run.join("supervisor/kms/supervisor.sock")
    }
}

fn sealed_bed(tag: &str, g: Genesis, agent_uid: u32) -> SealedBed {
    let scratch = Scratch::new(tag);
    let state_dir = scratch.0.join("state-dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let fixture = genesis(&state_dir, g);
    let pki = pki(&scratch.0, &NodeId::from_bytes(fixture.node).unwrap());
    let run = scratch.0.join("run");
    fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    fs::set_permissions(&run, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let ausk = scratch.0.join("ausk.pub");
    write_file(&ausk, &fixture.ausk_public, 0o644);
    let ids = proc_ids::current().unwrap();
    let cfg = scratch.0.join("current.json");
    let adm = AdmissionFixture::new(TRUST_DOMAIN, random16());
    #[cfg_attr(not(feature = "dev-admission-signers"), allow(unused_mut))]
    let mut values = kms_values(&state_dir, &ausk, &pki, &run, ids.euid, agent_uid);
    // `values.admission` (a `dev-admission-signers` build): the fixture signer's file, this KMS's domain and cluster
    // (the config path of the inputs). A build without the feature starts with none (every HELLO refused), since one
    // naming the file is refused at start (`a_build_without_the_signers_feature_refuses_the_signers_file_...`).
    #[cfg(feature = "dev-admission-signers")]
    let a = {
        let a = admission_args(&scratch.0, &adm);
        values["admission"] = serde_json::json!({
            "signers": a.signers.as_ref().unwrap().display().to_string(),
            "trust_domain": a.trust_domain,
            "cluster_id": a.cluster_id,
        });
        a
    };
    #[cfg(not(feature = "dev-admission-signers"))]
    let a = AdmissionArgs::default();
    write_file(&cfg, &effective_config(values), 0o600);
    let args = crate::config::load(&cfg).unwrap();
    assert_eq!(args.admission, a, "the config carries the admission inputs");
    let admission = adm.service(fixture.node, ServiceRole::Storage, pki.client_spki_sha256);
    assert!(
        args.share_fds.is_empty(),
        "a --config start never has shares"
    );
    let notify_path = scratch.0.join("notify.sock");
    let notify = std::os::unix::net::UnixDatagram::bind(&notify_path).unwrap();
    notify
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let gid = own_gid(&scratch.0);
    let started = serve::start(
        &args,
        serve::load_inputs(&args).unwrap(),
        ids,
        &|_group: &str| Ok(gid),
        nv_stx_runtime::notify::Notifier::Path(notify_path),
        Some(nv_stx_config::instance_token::InstanceToken::generate().unwrap()),
    )
    .unwrap();
    SealedBed {
        started,
        fixture,
        pki,
        admission,
        state_dir,
        run,
        gid,
        notify,
        _scratch: scratch,
    }
}

/// Serves exactly one `kms.local` connection of `b` on a thread and runs `client` against the socket.
fn sealed_kms_session<T: Send>(b: &SealedBed, client: impl FnOnce() -> T + Send) -> (Served, T) {
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            let (sock, cred) = b.started.listener.accept().unwrap();
            serve::serve_connection(b.svc(), sock, &cred)
        });
        let got = client();
        (server.join().unwrap(), got)
    })
}

/// Serves exactly one supervisor connection of `b` on a thread and runs `client` against the socket.
fn agent_session<T: Send>(
    b: &SealedBed,
    client: impl FnOnce() -> T + Send,
) -> (crate::supervisor::AgentServed, T) {
    let sup = b.started.supervisor.as_ref().expect("a supervisor socket");
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            let (conn, cred) = sup.accept().unwrap();
            let mut slot = sup.recv_slot().unwrap();
            crate::supervisor::serve_agent(b.svc(), conn, cred.uid(), &mut slot)
        });
        let got = client();
        (server.join().unwrap(), got)
    })
}

/// The agent end of the supervisor socket (test client: one packet per request).
struct Agent(std::os::fd::OwnedFd);

impl Agent {
    fn connect(path: &Path) -> Agent {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt};
        let fd = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::connect(&fd, &SocketAddrUnix::new(path).unwrap()).unwrap();
        sockopt::set_socket_timeout(&fd, sockopt::Timeout::Recv, Some(Duration::from_secs(30)))
            .unwrap();
        Agent(fd)
    }
    fn send_raw(&self, packet: &[u8]) {
        rustix::net::send(&self.0, packet, rustix::net::SendFlags::NOSIGNAL).unwrap();
    }
    /// One packet, or `None` when the KMS closed the connection.
    fn recv_raw(&self) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 64 * 1024];
        match rustix::net::recv(&self.0, &mut buf[..], rustix::net::RecvFlags::empty()) {
            Ok((0, _)) | Err(_) => None,
            Ok((n, _)) => Some(buf[..n].to_vec()),
        }
    }
    fn call(&self, req: &AdminRequest) -> UnsealProgress {
        self.send_raw(&req.encode_packet().unwrap());
        UnsealProgress::decode_body(&self.recv_raw().expect("an answer")).unwrap()
    }
}

fn submit(share: &[u8]) -> AdminRequest {
    AdminRequest::SubmitUnsealShare(SubmitUnsealShare {
        share: Zeroizing::new(share.to_vec()),
    })
}

#[track_caller]
fn progress_is(p: &UnsealProgress, received: u32, state: SealState, refusal: UnsealRefusal) {
    assert_eq!(
        (p.received, p.seal_state(), p.unseal_refusal()),
        (received, Some(state), Some(refusal)),
        "{p:?}"
    );
}

/// While sealed, `HELLO` and an `AcquireLease` are each refused with `KEY_UNAVAILABLE` (detail `sealed`).
#[track_caller]
fn assert_key_operations_refused(b: &SealedBed) {
    let f = &b.fixture;
    let first_frames = [
        (0u64, hello(f, &b.admission, NODE_MODE_DEVELOPMENT)),
        (
            1u64,
            acquire(f, KeySelector::CurrentForWrite, ReleaseMode::PrewrappedPool),
        ),
    ];
    for (stream, frame) in first_frames {
        let (served, got) = sealed_kms_session(b, || {
            let mut tls = connect_to(&b.kms_socket(), &b.pki);
            send(&mut tls, stream, &frame);
            recv(&mut tls).1
        });
        assert_eq!(
            served,
            Served::Session(Ended::SessionError(Some(KeyStatus::KeyUnavailable)))
        );
        match got {
            Message::SessionError(e) => {
                assert_eq!(e.status, u32::from(KeyStatus::KeyUnavailable.code()));
                assert_eq!(e.detail, crate::session::SEALED_DETAIL);
            }
            other => panic!("expected SESSION_ERROR, got {other:?}"),
        }
    }
}

/// Every regular file under `dir`, recursively.
fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let t = e.file_type().unwrap();
        if t.is_dir() {
            files_under(&e.path(), out);
        } else if t.is_file() {
            out.push(e.path());
        }
    }
}

/// DENY (SEAM-22 INV-KMS-14, SEAM-19 §3.5): a `--config` start is sealed: both sockets are bound with their modes,
/// `READY=1` reaches the notify socket followed by a `STATUS=` that says sealed and that READY is not unsealed, and
/// `HELLO` and `AcquireLease` on `kms.local` are refused with `KEY_UNAVAILABLE`; `Status` on the supervisor socket
/// says Sealed with no share held and k = 2.
#[test]
fn config_start_is_sealed_sends_ready_and_refuses_key_operations() {
    let own = proc_ids::current().unwrap().euid;
    let b = sealed_bed("sealed-ready", K2N3, own);
    assert!(
        b.svc().authority.get().is_none(),
        "no authority while sealed"
    );
    // supervisor socket: <role>:<agent group> 2750 directory, 0660 socket (SEAM-19 §3.7)
    let sup = b.supervisor_socket();
    let d = fs::symlink_metadata(sup.parent().unwrap()).unwrap();
    assert_eq!((d.mode() & 0o7777, d.gid()), (0o2750, b.gid));
    let s = fs::symlink_metadata(&sup).unwrap();
    assert!(std::os::unix::fs::FileTypeExt::is_socket(&s.file_type()));
    assert_eq!((s.mode() & 0o7777, s.gid()), (0o660, b.gid));
    serve::notify_ready(b.svc()).unwrap();
    let mut buf = [0u8; 2048];
    let n = b.notify.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"READY=1");
    let n = b.notify.recv(&mut buf).unwrap();
    let status = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(
        status.starts_with("STATUS=sealed") && status.contains("not unsealed"),
        "{status}"
    );
    assert_key_operations_refused(&b);
    let (served, p) = agent_session(&b, || {
        Agent::connect(&b.supervisor_socket()).call(&AdminRequest::Status)
    });
    assert_eq!(
        served,
        crate::supervisor::AgentServed::Closed { requests: 1 }
    );
    progress_is(&p, 0, SealState::Sealed, UnsealRefusal::None);
    assert_eq!((p.op, p.k), (0x0120, 2));
}

/// DENY: k-1 shares leave the member sealed and refusing key operations; a duplicate, a malformed share (short, and
/// x = 0) and a share whose x is no officer's are each refused without advancing the count; an abort zeroizes the
/// held share; held shares expire with the ceremony window.
#[test]
fn fewer_than_k_or_wrong_shares_leave_it_sealed() {
    let own = proc_ids::current().unwrap().euid;
    let b = sealed_bed("sealed-partial", K2N3, own);
    let s0 = b.fixture.shares[0].clone();
    let (_, ()) = agent_session(&b, || {
        let a = Agent::connect(&b.supervisor_socket());
        progress_is(
            &a.call(&submit(&s0)),
            1,
            SealState::Sealed,
            UnsealRefusal::None,
        );
        progress_is(
            &a.call(&submit(&s0)),
            1,
            SealState::Sealed,
            UnsealRefusal::AlreadySubmitted,
        );
        progress_is(
            &a.call(&submit(&s0[..32])),
            1,
            SealState::Sealed,
            UnsealRefusal::MalformedShare,
        );
        let mut x0 = s0.clone();
        x0[0] = 0;
        progress_is(
            &a.call(&submit(&x0)),
            1,
            SealState::Sealed,
            UnsealRefusal::MalformedShare,
        );
        let mut stranger = s0.clone();
        stranger[0] = 9;
        progress_is(
            &a.call(&submit(&stranger)),
            1,
            SealState::Sealed,
            UnsealRefusal::NotAnOfficer,
        );
        progress_is(
            &a.call(&AdminRequest::Status),
            1,
            SealState::Sealed,
            UnsealRefusal::None,
        );
    });
    // one share of two held: still sealed, still refusing
    assert!(b.svc().authority.get().is_none());
    assert_key_operations_refused(&b);
    let (_, ()) = agent_session(&b, || {
        let a = Agent::connect(&b.supervisor_socket());
        let p = a.call(&AdminRequest::AbortCeremony);
        progress_is(&p, 0, SealState::Sealed, UnsealRefusal::None);
        assert_eq!(p.op, 0x0122);
        // the window: a held share expires once it has passed
        b.svc().ceremony.lock().unwrap().window = Duration::ZERO;
        progress_is(
            &a.call(&submit(&s0)),
            1,
            SealState::Sealed,
            UnsealRefusal::None,
        );
        progress_is(
            &a.call(&AdminRequest::Status),
            0,
            SealState::Sealed,
            UnsealRefusal::None,
        );
    });
    assert!(b.svc().authority.get().is_none());
}

/// SEAM-18 INV-TEL-07 (XO): the types holding officer shares (the ceremony's held slots, the supervisor listener's
/// receive arena, the service and its start result) are `NeverEmit` (this fails to compile without each impl), and
/// with one share of two held, the `Debug` of each names no byte of it.
#[test]
fn share_holding_types_are_never_emit_and_debug_names_no_share() {
    use nv_stx_telemetry::scope::{NeverEmit, debug_names_none_of};
    fn never_emit<T: NeverEmit + ?Sized>() {}
    never_emit::<crate::ceremony::Ceremony>();
    never_emit::<crate::supervisor::SupervisorListener>();
    never_emit::<Service>();
    never_emit::<serve::Started>();
    let own = proc_ids::current().unwrap().euid;
    let b = sealed_bed("never-emit-shares", K2N3, own);
    let s0 = b.fixture.shares[0].clone();
    let (_, ()) = agent_session(&b, || {
        let a = Agent::connect(&b.supervisor_socket());
        progress_is(
            &a.call(&submit(&s0)),
            1,
            SealState::Sealed,
            UnsealRefusal::None,
        );
    });
    let y = &s0[1..];
    assert!(y.iter().any(|v| *v != y[0]), "the share is non-trivial");
    let shown = {
        let c = b.svc().ceremony.lock().unwrap();
        let shown = format!("{:?}", *c);
        assert!(
            shown.contains(&format!("held_x: [{}]", s0[0])),
            "the ceremony holds the share: {shown}"
        );
        assert!(debug_names_none_of(&*c, y), "{shown}");
        assert!(debug_names_none_of(&*c, &s0), "{shown}");
        shown
    };
    let svc_shown = format!("{:?}", b.svc());
    assert!(svc_shown.contains(&shown), "{svc_shown}");
    assert!(debug_names_none_of(b.svc().as_ref(), y), "{svc_shown}");
    assert!(debug_names_none_of(&b.started, y), "{:?}", b.started);
    let sup = b.started.supervisor.as_ref().expect("a supervisor socket");
    assert!(debug_names_none_of(sup.as_ref(), y), "{sup:?}");
}

/// DENY: a supervisor-socket peer whose uid is not the configured agent's is refused before any of its bytes is read:
/// it receives nothing, and the share it sent is never held.
#[test]
fn supervisor_peer_off_the_agent_uid_is_refused_before_any_byte() {
    let own = proc_ids::current().unwrap().euid;
    let b = sealed_bed("sealed-deny-agent", K2N3, own.wrapping_add(1).max(1));
    let s0 = b.fixture.shares[0].clone();
    let (served, got) = agent_session(&b, || {
        let a = Agent::connect(&b.supervisor_socket());
        a.send_raw(&submit(&s0).encode_packet().unwrap());
        a.recv_raw()
    });
    assert_eq!(
        served,
        crate::supervisor::AgentServed::PeerRefused(PeerRefusal::NotAllowed)
    );
    assert_eq!(got, None, "the refused peer received no byte");
    let p = crate::ceremony::handle(b.svc(), AdminRequest::Status);
    progress_is(&p, 0, SealState::Sealed, UnsealRefusal::None);
}

/// DENY: a supervisor directory someone else could swap (writable by group or others, a symlink, or owned by another
/// account) refuses the bind before anything is created under it, so no other account can stand in for `supervisor/`
/// or `kms/` and receive officer shares. ALLOW: the same tree, this process's and closed to others, binds the socket.
#[test]
fn supervisor_bind_refuses_a_swappable_directory_and_binds_a_closed_one() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    let scratch = Scratch::new("sup-bind-dirs");
    let run = scratch.0.join("run");
    fs::DirBuilder::new().mode(0o755).create(&run).unwrap();
    mode(&run, 0o755);
    let sup = run.join("supervisor");
    let sock = sup.join("kms/supervisor.sock");
    let ids = proc_ids::current().unwrap();
    assert_ne!(
        ids.euid, 0,
        "harness: run as a non-root account (root may own every directory)"
    );
    let gid = fs::metadata(&run).unwrap().gid();
    let bind = |ids| crate::supervisor::bind_supervisor(&sock, gid, ids).map(|_| ());

    // DENY: <runtime> writable by its group
    mode(&run, 0o775);
    let e = bind(ids).unwrap_err();
    assert!(
        e.contains(&run.display().to_string()) && e.contains("not writable"),
        "{e}"
    );
    assert!(!sup.exists(), "nothing is created under a refused runtime");
    mode(&run, 0o755);

    // DENY: supervisor/ writable by others
    fs::DirBuilder::new().mode(0o755).create(&sup).unwrap();
    mode(&sup, 0o757);
    let e = bind(ids).unwrap_err();
    assert!(
        e.contains(&sup.display().to_string()) && e.contains("not writable"),
        "{e}"
    );
    assert!(
        !sup.join("kms").exists(),
        "no kms/ under a refused supervisor/"
    );
    mode(&sup, 0o755);

    // DENY: supervisor/ a symlink to a directory this process owns
    let elsewhere = scratch.0.join("elsewhere");
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&elsewhere)
        .unwrap();
    fs::remove_dir(&sup).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &sup).unwrap();
    let e = bind(ids).unwrap_err();
    assert!(e.contains("not a symlink"), "{e}");
    assert!(
        !elsewhere.join("kms").exists(),
        "nothing is created through the link"
    );
    fs::remove_file(&sup).unwrap();
    fs::DirBuilder::new().mode(0o755).create(&sup).unwrap();
    mode(&sup, 0o755);

    // DENY: the same closed tree judged as another, non-root account: <runtime> is neither its nor root's
    let other = ProcessIds {
        euid: ids.euid.wrapping_add(1).max(1),
        overflow: ids.overflow,
    };
    assert_ne!(
        other.euid, ids.overflow,
        "harness: the other euid is a mapped one"
    );
    let e = bind(other).unwrap_err();
    assert!(
        e.contains(&run.display().to_string()) && e.contains("owned by this process or root"),
        "{e}"
    );
    assert!(!sup.join("kms").exists(), "no kms/ for a refused owner");

    // DENY: a kms/ of this process and the agent group without the setgid bit (the pre-fix 0750): the socket would be
    // born with this process's group, and a role account outside the agent group gets EPERM on the Binder's chown
    fs::DirBuilder::new()
        .mode(0o700)
        .create(sup.join("kms"))
        .unwrap();
    std::os::unix::fs::lchown(sup.join("kms"), None, Some(gid)).unwrap();
    mode(&sup.join("kms"), 0o750);
    let e = bind(ids).unwrap_err();
    assert!(e.contains("mode 2750"), "{e}");
    assert!(!sock.exists(), "no socket in a kms/ without setgid");
    fs::remove_dir(sup.join("kms")).unwrap();

    // ALLOW: this process's tree, closed to group and other writes, binds a 0660 socket in a 2750 kms/
    let l = crate::supervisor::bind_supervisor(&sock, gid, ids).expect("a closed tree binds");
    let s = fs::symlink_metadata(&sock).unwrap();
    assert!(std::os::unix::fs::FileTypeExt::is_socket(&s.file_type()));
    assert_eq!(s.permissions().mode() & 0o7777, 0o660);
    assert_eq!(
        fs::symlink_metadata(sup.join("kms"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o2750
    );
    drop(l);
}

/// DENY: a set with one corrupted share fails the ARR commitment: the member stays sealed and refusing, the held shares
/// are zeroized (received back to 0) and the refusal is reported. PRESERVE: the two valid shares then unseal it.
#[test]
fn corrupted_share_set_stays_sealed_and_zeroizes_held_shares() {
    let own = proc_ids::current().unwrap().euid;
    let b = sealed_bed("sealed-corrupt", K2N3, own);
    let (s0, s1) = (b.fixture.shares[0].clone(), b.fixture.shares[1].clone());
    let mut bad = s1.clone();
    bad[32] ^= 0x01;
    let (_, ()) = agent_session(&b, || {
        let a = Agent::connect(&b.supervisor_socket());
        progress_is(
            &a.call(&submit(&s0)),
            1,
            SealState::Sealed,
            UnsealRefusal::None,
        );
        progress_is(
            &a.call(&submit(&bad)),
            0,
            SealState::Sealed,
            UnsealRefusal::CommitmentMismatch,
        );
        progress_is(
            &a.call(&AdminRequest::Status),
            0,
            SealState::Sealed,
            UnsealRefusal::None,
        );
    });
    assert!(b.svc().authority.get().is_none());
    assert_key_operations_refused(&b);
    let (_, ()) = agent_session(&b, || {
        let a = Agent::connect(&b.supervisor_socket());
        progress_is(
            &a.call(&submit(&s1)),
            1,
            SealState::Sealed,
            UnsealRefusal::None,
        );
        progress_is(
            &a.call(&submit(&s0)),
            0,
            SealState::Unsealed,
            UnsealRefusal::None,
        );
    });
    assert!(b.svc().authority.get().is_some());
    // SEAM-22 OD-KMS-05: the bed runs under peer_unseal = false (no `values.peer`), so the ceremony kept no ARR
    assert!(b.svc().held_arr.get().is_none());
}

/// ALLOW (SEAM-22 §3.14 U2): k = 2 valid shares over the supervisor socket unseal the member: the completing answer and
/// `Status` say Unsealed, a third share is refused as already unsealed, the `STATUS=` line says unsealed, and an
/// admitted client then gets a lease grant decided over the persisted state and recorded in it (a
/// `dev-admission-signers` build, whose `--config` names the signers file; without the feature the start has no
/// admission inputs and the HELLO is refused). No share byte (the 33-byte encoding or its 32-byte y) is in any file
/// under the state or runtime directory, or anywhere in the bed.
#[test]
fn k_shares_over_the_supervisor_socket_unseal_and_grant() {
    let own = proc_ids::current().unwrap().euid;
    let b = sealed_bed("sealed-allow", K2N3, own);
    let f = &b.fixture;
    let (served, ()) = agent_session(&b, || {
        let a = Agent::connect(&b.supervisor_socket());
        progress_is(
            &a.call(&submit(&f.shares[1])),
            1,
            SealState::Sealed,
            UnsealRefusal::None,
        );
        let p = a.call(&submit(&f.shares[2]));
        progress_is(&p, 0, SealState::Unsealed, UnsealRefusal::None);
        assert_eq!((p.op, p.k), (0x0121, 2));
        progress_is(
            &a.call(&AdminRequest::Status),
            0,
            SealState::Unsealed,
            UnsealRefusal::None,
        );
        progress_is(
            &a.call(&submit(&f.shares[0])),
            0,
            SealState::Unsealed,
            UnsealRefusal::AlreadyUnsealed,
        );
    });
    assert_eq!(
        served,
        crate::supervisor::AgentServed::Closed { requests: 4 }
    );
    let mut buf = [0u8; 2048];
    let n = b.notify.recv(&mut buf).unwrap();
    assert_eq!(
        std::str::from_utf8(&buf[..n]).unwrap(),
        format!("STATUS={}", crate::ceremony::UNSEALED_STATUS)
    );
    let authority = b.svc().authority.get().expect("unsealed");
    assert_eq!(authority.store().unwrap().lease_count().unwrap(), 0);
    // a build without `dev-admission-signers` started with no admission inputs (`sealed_bed`): the unsealed member
    // refuses the HELLO (fail closed, SEAM-22 INV-KMS-39) and records nothing; the grant half runs in the feature build
    #[cfg(not(feature = "dev-admission-signers"))]
    {
        let (served, first) = sealed_kms_session(&b, || {
            let mut tls = connect_to(&b.kms_socket(), &b.pki);
            send(&mut tls, 0, &hello(f, &b.admission, NODE_MODE_DEVELOPMENT));
            recv(&mut tls).1
        });
        assert_denied_admission("unsealed, no admission inputs", &served, &first);
        assert_eq!(authority.store().unwrap().lease_count().unwrap(), 0);
    }
    #[cfg(feature = "dev-admission-signers")]
    {
        let (served, (ack, r)) = sealed_kms_session(&b, || {
            let mut tls = connect_to(&b.kms_socket(), &b.pki);
            send(&mut tls, 0, &hello(f, &b.admission, NODE_MODE_DEVELOPMENT));
            let ack = hello_ack(&mut tls);
            send(
                &mut tls,
                1,
                &acquire(f, KeySelector::CurrentForWrite, ReleaseMode::PrewrappedPool),
            );
            let r = response(recv(&mut tls).1);
            close(&mut tls);
            (ack, r)
        });
        assert_eq!(served, Served::Session(Ended::Closed { requests: 1 }));
        assert_eq!(ack.authority_id, f.authority.to_vec());
        assert_eq!(r.status, u32::from(KeyStatus::Ok.code()));
        let g = r.lease_grant().expect("a LeaseGrant");
        assert_eq!(*g.key_ref().unwrap().key_id(), f.key_id);
        // SEAM-22 INV-KMS-05: the grant is a committed lease record in the persisted store
        assert_eq!(authority.store().unwrap().lease_count().unwrap(), 1);
    }
    // SEAM-22 INV-KMS-13: no share is ever written: scan every file of the state, the runtime directory and the bed
    let mut files = Vec::new();
    files_under(&b.state_dir, &mut files);
    files_under(&b.run, &mut files);
    files_under(&b._scratch.0, &mut files);
    assert!(
        files.iter().any(|p| p.starts_with(&b.state_dir)),
        "HARNESS: the scan reads the state store"
    );
    assert_eq!(share_bytes_in(&files, &f.shares), None);
    // HARNESS control: the same scan finds a share's y written into a file of its own
    let control = Scratch::new("share-scan-control");
    let leak = control.0.join("leak");
    write_file(&leak, &f.shares[2][1..], 0o600);
    assert_eq!(
        share_bytes_in(std::slice::from_ref(&leak), &f.shares),
        Some(leak)
    );
}

/// The first of `files` holding any share's 33-byte encoding or its 32-byte y.
fn share_bytes_in(files: &[PathBuf], shares: &[Vec<u8>]) -> Option<PathBuf> {
    files
        .iter()
        .find(|p| {
            let bytes = fs::read(p).unwrap();
            shares.iter().any(|s| {
                [&s[..], &s[1..]]
                    .iter()
                    .any(|needle| bytes.windows(needle.len()).any(|w| w == *needle))
            })
        })
        .cloned()
}

/// `--config` parsing: the valid file gives the sealed settings with the SEAM-19 defaults; an unknown key (top level
/// or nested), a share- or secret-named key, a secret-looking value (a 66-hex share, a base64 share, a PEM block), a
/// relative path, another role's file and a root uid are each refused, and `serve` exits 78 for a refused file;
/// `--config` beside another option, or without its file, is a usage error and `serve` exits 64.
#[test]
fn config_parsing_refuses_unknown_keys_secrets_and_mixed_forms() {
    let p = |path: &str| PathBuf::from(path);
    let pki = Pki {
        cert_chain: p("/etc/nv-stx/kms/chain.pem"),
        key_file: p("/var/lib/nv-stx/keys/kms/kms-leaf.key.pem"),
        client_ca: p("/etc/nv-stx/kms/client-ca.pem"),
        client: pki(
            &Scratch::new("cfg-pki").0,
            &NodeId::from_bytes(random16()).unwrap(),
        )
        .client,
        client_spki_sha256: [0; 32],
    };
    let base = kms_values(
        &p("/var/lib/nv-stx/kms"),
        &p("/var/lib/nv-stx/kms/ausk.pub"),
        &pki,
        &p("/run/nv-stx"),
        1001,
        990,
    );
    let a = crate::config::parse(&effective_config(base.clone())).unwrap();
    assert!(a.share_fds.is_empty());
    assert_eq!(a.agent_uid, Some(990));
    assert_eq!(a.agent_group, "nvstx-agent");
    assert_eq!(a.client_group, "nvstx-kmsclient");
    assert_eq!(
        a.supervisor_socket,
        p("/run/nv-stx/supervisor/kms/supervisor.sock")
    );
    assert_eq!(a.socket, p("/run/nv-stx/kms/local.sock"));
    assert_eq!(a.client_uids, vec![1001]);
    // the defaults when the optional keys are absent
    let mut minimal = base.clone();
    minimal.as_object_mut().unwrap().remove("kms_local_socket");
    minimal["supervisor"]
        .as_object_mut()
        .unwrap()
        .remove("socket");
    let m = crate::config::parse(&effective_config(minimal)).unwrap();
    assert_eq!(
        m.supervisor_socket,
        p("/run/nv-stx/supervisor/kms/supervisor.sock")
    );
    assert_eq!(m.socket, p("/run/nv-stx/kms/local.sock"));

    let with = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut v = base.clone();
        edit(&mut v);
        crate::config::parse(&effective_config(v))
    };
    let e = with(&|v| v["bogus"] = 1.into()).unwrap_err();
    assert!(e.contains("DEP_CONFIG_UNKNOWN_KEY"), "{e}");
    let e = with(&|v| v["tls"]["extra"] = "x".into()).unwrap_err();
    assert!(e.contains("DEP_CONFIG_UNKNOWN_KEY"), "{e}");
    let share_hex: String = (0u8..33).map(|b| format!("{b:02x}")).collect();
    let e = with(&|v| v["share"] = share_hex.clone().into()).unwrap_err();
    assert!(e.contains("never carries a share"), "{e}");
    let e = with(&|v| v["supervisor"]["unseal_share_fd"] = 3.into()).unwrap_err();
    assert!(e.contains("never carries a share"), "{e}");
    for secret in [
        format!("/var/lib/{share_hex}"),
        format!("/var/lib/{}", base64(&(0u8..33).collect::<Vec<_>>())),
        "-----BEGIN NVSTX OFFICER SHARE-----".to_owned(),
    ] {
        let e = with(&|v| v["state_dir"] = secret.clone().into()).unwrap_err();
        assert!(
            e.contains("looks like a secret") && !e.contains(&secret),
            "{e}"
        );
    }
    assert!(with(&|v| v["state_dir"] = "var/lib/kms".into()).is_err());
    assert!(with(&|v| v["tls"]["key_file"] = "/a/../b".into()).is_err());
    assert!(with(&|v| v["supervisor"]["agent_uid"] = 0.into()).is_err());
    assert!(with(&|v| v["client_uids"] = serde_json::json!([0])).is_err());
    assert!(with(&|v| v["client_uids"] = serde_json::json!([])).is_err());
    assert!(with(&|v| v["separation"] = "both".into()).is_err());
    // slice 3b `values.admin`: absent is every key absent; present keys are carried; unknown keys and relative paths
    // are refused
    assert_eq!(
        with(&|_| {}).unwrap().admin,
        crate::admin::AdminArgs::default()
    );
    let admin = with(&|v| {
        v["admin"] = serde_json::json!({
            "svc_ca": "/etc/nv-stx/svc-ca.pem",
            "trust_domain": "dev-xyz",
            "cluster_id": "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "feed_file": "/run/nv-stx/kms/feed.v1",
        });
    })
    .unwrap()
    .admin;
    assert_eq!(admin.svc_ca, Some(p("/etc/nv-stx/svc-ca.pem")));
    assert_eq!(admin.trust_domain.as_deref(), Some("dev-xyz"));
    assert_eq!(admin.feed_file, Some(p("/run/nv-stx/kms/feed.v1")));
    assert_eq!((admin.node_id, admin.verifier_members), (None, None));
    let e = with(&|v| v["admin"] = serde_json::json!({"bogus": 1})).unwrap_err();
    assert!(e.contains("DEP_CONFIG_UNKNOWN_KEY"), "{e}");
    assert!(with(&|v| v["admin"] = serde_json::json!({"feed_file": "feed.v1"})).is_err());
    // slice 3c: the verifier.api source and the kms svc leaf's chain and key store
    let admin = with(&|v| {
        v["admin"] = serde_json::json!({
            "verifier_api": "10.0.0.7:7443",
            "verifier_node": "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
            "svc_cert_chain": "/var/lib/nv-stx/keys/kms/svc-chain.pem",
            "svc_key_dir": "/var/lib/nv-stx/keys/kms/svc",
        });
    })
    .unwrap()
    .admin;
    assert_eq!(admin.verifier_api.as_deref(), Some("10.0.0.7:7443"));
    assert_eq!(
        admin.verifier_node.as_deref(),
        Some("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c")
    );
    assert_eq!(
        admin.svc_cert_chain,
        Some(p("/var/lib/nv-stx/keys/kms/svc-chain.pem"))
    );
    assert_eq!(admin.svc_key_dir, Some(p("/var/lib/nv-stx/keys/kms/svc")));
    assert!(with(&|v| v["admin"] = serde_json::json!({"svc_key_dir": "keys"})).is_err());
    // `values.admission`: absent is none; all three keys are carried; a partial section, an unknown key and a relative
    // signers path are refused
    assert_eq!(with(&|_| {}).unwrap().admission, AdmissionArgs::default());
    let full = serde_json::json!({
        "signers": "/etc/nv-stx/kms/signers.cbor",
        "trust_domain": "dev-xyz",
        "cluster_id": "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    });
    assert_eq!(
        with(&|v| v["admission"] = full.clone()).unwrap().admission,
        AdmissionArgs {
            signers: Some(p("/etc/nv-stx/kms/signers.cbor")),
            trust_domain: Some("dev-xyz".to_owned()),
            cluster_id: Some("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b".to_owned()),
        }
    );
    for key in ["signers", "trust_domain", "cluster_id"] {
        let mut partial = full.clone();
        partial.as_object_mut().unwrap().remove(key);
        assert!(
            with(&|v| v["admission"] = partial.clone()).is_err(),
            "{key}"
        );
    }
    let e = with(&|v| {
        v["admission"] = full.clone();
        v["admission"]["extra"] = "x".into();
    })
    .unwrap_err();
    assert!(e.contains("DEP_CONFIG_UNKNOWN_KEY"), "{e}");
    assert!(
        with(&|v| {
            v["admission"] = full.clone();
            v["admission"]["signers"] = "signers.cbor".into();
        })
        .is_err()
    );
    assert!(crate::config::parse(&effective_config_for("lb", base.clone())).is_err());
    assert!(crate::config::secret_looking(
        "0123456789abcdef0123456789abcdef01234567"
    ));
    assert!(!crate::config::secret_looking(
        "/var/lib/nv-stx/keys/kms/kms-leaf.key.pem"
    ));
    assert!(!crate::config::secret_looking(
        "/run/nv-stx/supervisor/kms/supervisor.sock"
    ));

    // the command line: --config alone, never beside another option
    let cmd =
        |a: &[&str]| serve::parse_command(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    assert_eq!(
        cmd(&["--config", "/var/lib/nv-stx/services/kms/current.json"]).unwrap(),
        serve::Command::Config(p("/var/lib/nv-stx/services/kms/current.json"))
    );
    for bad in [
        &["--config"][..],
        &["--config", "/c", "--state-dir", "/s"][..],
        &["--state-dir", "/s", "--config", "/c"][..],
        &["--config", "/c", "--config", "/d"][..],
        &["--config", "--share-fd"][..],
    ] {
        assert!(cmd(bad).is_err(), "{bad:?}");
    }
    let debug = |c: std::process::ExitCode| format!("{c:?}");
    let code = |c: u8| debug(std::process::ExitCode::from(c));
    let mixed: Vec<String> = ["--config", "/c", "--share-fd", "3"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(
        debug(serve::serve_main(&mixed)),
        code(nv_stx_runtime::exit::USAGE)
    );
    let s = Scratch::new("cfg-exit");
    let bad_file = s.0.join("current.json");
    let mut v = base.clone();
    v["bogus"] = 1.into();
    write_file(&bad_file, &effective_config(v), 0o600);
    let args = vec!["--config".to_owned(), bad_file.display().to_string()];
    assert_eq!(
        debug(serve::serve_main(&args)),
        code(nv_stx_runtime::exit::CONFIG)
    );
}

/// The flag form's sealed start: no `--share-fd` with `--agent-uid` (and the SEAM-19 §3.7 defaults); the supervisor
/// options without `--agent-uid`, and a root agent uid, are refused.
#[test]
fn serve_arguments_sealed_form() {
    let base = [
        "--state-dir",
        "/s",
        "--ausk-public",
        "/a",
        "--separation",
        "dpu",
        "--cert-chain",
        "/c",
        "--key-file",
        "/k",
        "--client-ca",
        "/ca",
        "--client-uid",
        "1001",
    ];
    let args = |extra: &[&str]| -> Vec<String> {
        base.iter().chain(extra).map(|s| (*s).to_owned()).collect()
    };
    let a = serve::parse_args(&args(&["--agent-uid", "990"])).unwrap();
    assert!(a.share_fds.is_empty());
    assert_eq!(a.agent_uid, Some(990));
    assert_eq!(
        a.supervisor_socket,
        PathBuf::from("/run/nv-stx/supervisor/kms/supervisor.sock")
    );
    assert_eq!(a.agent_group, "nvstx-agent");
    let a = serve::parse_args(&args(&[
        "--agent-uid",
        "990",
        "--agent-group",
        "g",
        "--supervisor-socket",
        "/r/supervisor/kms/supervisor.sock",
    ]))
    .unwrap();
    assert_eq!(a.agent_group, "g");
    assert_eq!(a.admin, crate::admin::AdminArgs::default());
    // slice 3b: the KmsAdmin signer-check flags, each optional, only with --agent-uid
    let a = serve::parse_args(&args(&[
        "--agent-uid",
        "990",
        "--feed-file",
        "/run/feed.v1",
        "--node-id",
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    ]))
    .unwrap();
    assert_eq!(a.admin.feed_file, Some(PathBuf::from("/run/feed.v1")));
    assert_eq!(
        a.admin.node_id.as_deref(),
        Some("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    );
    assert_eq!(a.admin.svc_ca, None);
    // slice 3c: the verifier.api source flags
    let a = serve::parse_args(&args(&[
        "--agent-uid",
        "990",
        "--verifier-api",
        "10.0.0.7:7443",
        "--verifier-node",
        "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
        "--svc-cert-chain",
        "/k/chain.pem",
        "--svc-key-dir",
        "/k/svc",
    ]))
    .unwrap();
    assert_eq!(a.admin.verifier_api.as_deref(), Some("10.0.0.7:7443"));
    assert_eq!(
        a.admin.verifier_node.as_deref(),
        Some("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c")
    );
    assert_eq!(a.admin.svc_cert_chain, Some(PathBuf::from("/k/chain.pem")));
    assert_eq!(a.admin.svc_key_dir, Some(PathBuf::from("/k/svc")));
    for bad in [
        &["--verifier-api", "10.0.0.7:7443", "--share-fd", "3"][..],
        &["--svc-key-dir", "/k/svc", "--share-fd", "3"][..],
        &["--feed-file", "/run/feed.v1", "--share-fd", "3"][..],
        &["--agent-uid", "990", "--svc-ca", "/a", "--svc-ca", "/b"][..],
        &["--agent-group", "g", "--share-fd", "3"][..],
        &["--supervisor-socket", "/x", "--share-fd", "3"][..],
        &["--agent-uid", "0"][..],
        &["--agent-uid", "x"][..],
        &["--agent-uid", "990", "--agent-uid", "991"][..],
    ] {
        assert!(serve::parse_args(&args(bad)).is_err(), "{bad:?}");
    }
}

/// S1.6 (SEAM-19 §3.5/§3.10, XO 14 Nov): kms starts from the `current.json` the agent's writer installs, the layout's
/// one link to a sibling `effective-<gen>.json` (ALLOW), and still refuses every other link (DENY).
#[test]
fn config_load_follows_the_installed_current_json_link_and_no_other() {
    let p = |path: &str| PathBuf::from(path);
    let pki = Pki {
        cert_chain: p("/etc/nv-stx/kms/chain.pem"),
        key_file: p("/var/lib/nv-stx/keys/kms/kms-leaf.key.pem"),
        client_ca: p("/etc/nv-stx/kms/client-ca.pem"),
        client: pki(
            &Scratch::new("cfg-link-pki").0,
            &NodeId::from_bytes(random16()).unwrap(),
        )
        .client,
        client_spki_sha256: [0; 32],
    };
    let values = kms_values(
        &p("/var/lib/nv-stx/kms"),
        &p("/var/lib/nv-stx/kms/ausk.pub"),
        &pki,
        &p("/run/nv-stx"),
        1001,
        990,
    );
    let bytes = nv_stx_config::effective::render(
        "kms",
        3,
        &"ab".repeat(32),
        "kms-dev",
        values,
        &std::collections::BTreeMap::new(),
    )
    .unwrap();
    let dir = Scratch::new("cfg-link");
    nv_stx_runtime::effective_file::install(&dir.0, 3, &bytes, 0o440, None).unwrap();
    let current = dir.0.join(nv_stx_runtime::effective_file::CURRENT);
    // ALLOW: the installed link, as the unit's ExecStart names it
    let a = crate::config::load(&current).expect("kms starts from the installed current.json");
    assert_eq!(a, crate::config::parse(&bytes).unwrap());
    // DENY: a link to anything but a sibling generation file, and a generation file that is itself a link
    std::os::unix::fs::symlink(dir.0.join("effective-3.json"), dir.0.join("abs.json")).unwrap();
    std::os::unix::fs::symlink("../effective-3.json", dir.0.join("up.json")).unwrap();
    let other = Scratch::new("cfg-link-other");
    fs::write(other.0.join("x.json"), &bytes).unwrap();
    std::os::unix::fs::symlink(other.0.join("x.json"), dir.0.join("effective-9.json")).unwrap();
    std::os::unix::fs::symlink("effective-9.json", dir.0.join("hop.json")).unwrap();
    for n in ["abs.json", "up.json", "hop.json"] {
        let e = crate::config::load(&dir.0.join(n)).unwrap_err();
        assert!(e.contains("link") || e.contains("symlink"), "{n}: {e}");
    }
}

/// S1.6 part 3 (SEAM-17 §3.22 interim, SEAM-19 §3.10), the DONE-TEST chain's kms half: the agent applies
/// `tests/fixtures/s16-kms-desired.json` and installs `tests/fixtures/s16-kms-current.json` as `services/kms/current.json`
/// before it launches kms (the agent's `kms_launch` test `s16_applied_kms_document_is_installed_before_the_launch`
/// asserts those bytes); here kms parses that same file and starts from it through an installed `current.json` link.
/// The fixture was written by an independent canonicaliser (Python `json.dumps(sort_keys)` and `hashlib.sha256`), not by
/// `effective::render`.
#[test]
fn s16_kms_parses_the_agent_installed_current_json_fixture() {
    let bytes = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/s16-kms-current.json"
    ));
    let a = crate::config::parse(bytes).expect("kms parses the agent's file");
    assert_eq!(a.state_dir, PathBuf::from("/var/lib/nv-stx/kms"));
    assert_eq!(a.client_uids, vec![1001]);
    assert_eq!(a.agent_uid, Some(990));
    let dir = Scratch::new("s16-current");
    nv_stx_runtime::effective_file::install(&dir.0, 1, bytes, 0o440, None).unwrap();
    let loaded = crate::config::load(&dir.0.join(nv_stx_runtime::effective_file::CURRENT))
        .expect("kms starts from the installed current.json");
    assert_eq!(loaded, a);
}

// ---- S5.7 slice 4b: kms.peer and U1 peer unseal ----------------------------------------------------------------

/// The peer identity set as flags.
const PEER_IDENTITY: [&str; 12] = [
    "--member-id",
    "0123456789abcdef0123456789abcdef",
    "--peer-cert-chain",
    "/p/chain.pem",
    "--peer-key-file",
    "/p/key.pem",
    "--peer-ca",
    "/p/ca.pem",
    "--peer-admission-result",
    "/p/decision.cbor",
    "--peer-members",
    "/p/members.json",
];

/// A valid flag base: unsealed with a share descriptor, or sealed with an agent uid.
fn peer_base(sealed: bool, extra: &[&str]) -> Vec<String> {
    let mut v: Vec<&str> = vec![
        "--state-dir",
        "/s",
        "--ausk-public",
        "/a",
        "--separation",
        "dpu",
        "--cert-chain",
        "/c",
        "--key-file",
        "/k",
        "--client-ca",
        "/ca",
        "--client-uid",
        "1001",
    ];
    v.extend(if sealed {
        ["--agent-uid", "990"]
    } else {
        ["--share-fd", "3"]
    });
    v.extend(extra);
    v.into_iter().map(str::to_owned).collect()
}

/// The `kms.peer` flag sets (S5.7 slice 4b, SEAM-22 INV-KMS-09). ALLOW: a giver (identity set, listener pair,
/// `--peer-unseal true`) on an unsealed start, and a receiver (identity set, giver pair) on a sealed start; no peer
/// flag at all leaves the member out of peer unseal with `peer_unseal` false (the OD-KMS-05 switch's default). DENY
/// (usage, exit 64): every partial or contradictory set.
#[test]
fn peer_flag_sets_are_whole_or_refused() {
    let with = |sealed: bool, extra: &[&str]| -> Vec<String> {
        let mut e: Vec<&str> = PEER_IDENTITY.to_vec();
        e.extend(extra);
        peer_base(sealed, &e)
    };
    let giver = serve::parse_args(&with(
        false,
        &[
            "--peer-listen",
            "10.0.0.1:7461",
            "--peer-interface",
            "p0",
            "--peer-unseal",
            "true",
        ],
    ))
    .unwrap();
    assert!(giver.peer.peer_unseal);
    assert_eq!(giver.peer.listen.as_deref(), Some("10.0.0.1:7461"));
    assert_eq!(giver.peer.members, Some(PathBuf::from("/p/members.json")));
    let receiver = serve::parse_args(&with(
        true,
        &[
            "--peer-unseal-from",
            "10.0.0.2:7461",
            "--peer-unseal-from-uri",
            "nvstx://dev-x/cl/node/nd/role/kms",
        ],
    ))
    .unwrap();
    assert!(!receiver.peer.peer_unseal, "peer_unseal defaults to false");
    assert_eq!(receiver.peer.unseal_from.as_deref(), Some("10.0.0.2:7461"));
    let none = serve::parse_args(&peer_base(false, &[])).unwrap();
    assert_eq!(none.peer, crate::peer::PeerArgs::default());
    assert!(!none.peer.peer_unseal);
    let listen = ["--peer-listen", "10.0.0.1:7461", "--peer-interface", "p0"];
    let from = [
        "--peer-unseal-from",
        "10.0.0.2:7461",
        "--peer-unseal-from-uri",
        "nvstx://dev-x/cl/node/nd/role/kms",
    ];
    let mut partial_identity: Vec<&str> = PEER_IDENTITY[2..].to_vec();
    partial_identity.extend(listen);
    let cases: Vec<(bool, Vec<&str>)> = vec![
        // the identity set without one of its six
        (false, partial_identity),
        // the listener without its interface, the giver without its URI
        (false, [&PEER_IDENTITY[..], &listen[..2]].concat()),
        (true, [&PEER_IDENTITY[..], &from[..2]].concat()),
        // the identity set alone (no listener, no giver)
        (false, PEER_IDENTITY.to_vec()),
        // a listener without the identity set
        (false, listen.to_vec()),
        // peer_unseal true without a listener (ARR kept for nobody)
        (
            true,
            [
                &PEER_IDENTITY[..],
                &from[..],
                &["--peer-unseal", "true"][..],
            ]
            .concat(),
        ),
        // a giver on an unsealed start
        (false, [&PEER_IDENTITY[..], &from[..]].concat()),
        // not a boolean
        (
            false,
            [
                &PEER_IDENTITY[..],
                &listen[..],
                &["--peer-unseal", "yes"][..],
            ]
            .concat(),
        ),
    ];
    for (sealed, extra) in cases {
        let e = serve::parse_args(&peer_base(sealed, &extra));
        assert!(e.is_err(), "{extra:?} sealed={sealed}");
    }
}

/// `values.peer` follows the flag form's rules (78 on refusal): the whole set with a giver parses into the same
/// `PeerArgs`, and a set without listener or giver is refused.
#[test]
fn values_peer_follows_the_flag_rules() {
    let s = Scratch::new("values-peer");
    let pki = pki(&s.0, &NodeId::from_bytes(random16()).unwrap());
    let run = s.0.join("run");
    let mut values = kms_values(&s.0.join("st"), &s.0.join("a.pub"), &pki, &run, 1001, 990);
    let identity = serde_json::json!({
        "member_id": "0123456789abcdef0123456789abcdef",
        "cert_chain": "/p/chain.pem",
        "key_file": "/p/key.pem",
        "ca": "/p/ca.pem",
        "admission_result": "/p/decision.cbor",
        "members": "/p/members.json",
    });
    let mut peer = identity.clone();
    peer["unseal_from"] = serde_json::json!({
        "address": "10.0.0.2:7461",
        "uri": "nvstx://dev-x/cl/node/nd/role/kms",
    });
    values["peer"] = peer;
    let a = crate::config::parse(&effective_config(values.clone())).unwrap();
    assert_eq!(a.peer.unseal_from.as_deref(), Some("10.0.0.2:7461"));
    assert_eq!(a.peer.ca, Some(PathBuf::from("/p/ca.pem")));
    assert!(!a.peer.peer_unseal);
    values["peer"] = identity;
    let e = crate::config::parse(&effective_config(values)).unwrap_err();
    assert!(e.contains("values.peer"), "{e}");
}

/// SEAM-22 OD-KMS-05 (a), INV-KMS-31/41: the start's and the ceremony's open keep ARR only under `peer_unseal = true`.
/// DENY: under false nothing is held. ALLOW: under true the held ARR is the manifest's recovery generation's, and the
/// store opens the same either way.
#[test]
fn arr_is_held_only_under_peer_unseal_true() {
    let s = Scratch::new("keep-arr");
    let state_dir = s.0.join("state-dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let f = genesis(&state_dir, DEV);
    let (a, held) = serve::open_authority_keep(
        &state_dir,
        &f.ausk_public,
        &f.all_shares(),
        Separation::Dpu,
        false,
    )
    .unwrap();
    assert!(held.is_none(), "peer_unseal = false holds nothing");
    assert_eq!(a.authority_id().as_bytes(), &f.authority);
    // the opened store holds the file lock: release it before the second open
    drop(a);
    let (a, held) = serve::open_authority_keep(
        &state_dir,
        &f.ausk_public,
        &f.all_shares(),
        Separation::Dpu,
        true,
    )
    .unwrap();
    let m = UnsealManifest::from_cbe_bytes(&fs::read(manifest_path(&state_dir)).unwrap()).unwrap();
    assert_eq!(
        held.expect("peer_unseal = true holds ARR")
            .recovery_generation(),
        m.recovery_generation
    );
    assert_eq!(a.authority_id().as_bytes(), &f.authority);
}

/// The ceremony under `peer_unseal = true`: k shares unseal the member and ARR is held beside the authority (the
/// switch publishes both); the same ceremony under false holds none (`k_shares_..._sealed_...` above).
#[test]
fn the_ceremony_keeps_arr_under_peer_unseal_true() {
    let s = Scratch::new("ceremony-keep-arr");
    let state_dir = s.0.join("state-dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let f = genesis(&state_dir, DEV);
    let pki = pki(&s.0, &NodeId::from_bytes(f.node).unwrap());
    let tls = serve::load_tls(&pki.cert_chain, &pki.key_file, &pki.client_ca).unwrap();
    let facts = serve::check_sealed(&state_dir, &f.ausk_public).unwrap();
    let ceremony = crate::ceremony::Ceremony::sealed(
        facts.k,
        crate::ceremony::Unsealer {
            state_dir: state_dir.clone(),
            ausk_public: f.ausk_public.clone(),
            separation: Separation::Dpu,
            officers: facts.officers.clone(),
            peer_unseal: true,
        },
    )
    .unwrap();
    let svc = Service::sealed(
        Arc::new(tls),
        ceremony,
        vec![1001],
        990,
        proc_ids::current().unwrap(),
    );
    assert!(svc.held_arr.get().is_none());
    let p = crate::ceremony::handle(&svc, submit(&f.shares[0]));
    progress_is(&p, 0, SealState::Unsealed, UnsealRefusal::None);
    assert!(svc.authority.get().is_some());
    assert!(
        svc.held_arr.get().is_some(),
        "ARR held under peer_unseal = true"
    );
}

/// A product build (no `dev-admission-signers`) has no peer membership source: loading a peer set naming the members
/// file is refused (78 at start), the refusal names the missing feature, and no file is read for it.
#[cfg(not(feature = "dev-admission-signers"))]
#[test]
fn a_product_build_refuses_the_peer_members_file() {
    let s = Scratch::new("peer-product");
    let state_dir = s.0.join("state-dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();
    let f = genesis(&state_dir, DEV);
    let facts = serve::check_sealed(&state_dir, &f.ausk_public).unwrap();
    let a = serve::parse_args(&peer_base(
        false,
        &[
            &PEER_IDENTITY[..],
            &["--peer-listen", "127.0.0.1:7461", "--peer-interface", "lo"][..],
        ]
        .concat(),
    ))
    .unwrap();
    let e = crate::peer::load(
        &a.peer,
        &Admission::NotConfigured,
        &facts,
        crate::peer::OpenInputs {
            state_dir,
            ausk_public: f.ausk_public.clone(),
            separation: Separation::Dpu,
        },
    )
    .unwrap_err();
    assert!(e.contains(crate::peer::MEMBERS_FEATURE), "{e}");
}
