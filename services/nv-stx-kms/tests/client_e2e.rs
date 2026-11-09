//! End to end: the real `nv-stx-kms serve` binary on a real `kms.local` socket, and the real lease client
//! (`nv_stx_kms_client::session::KmsSession`) acquiring leases from it. Integrate-first proof that the client and the
//! colocated development KMS agree on `nvkms/1`, `kms-mtls-v1` and the lease, with nothing stubbed on either side.
//!
//! The bed, per test: a fresh state directory written by the development genesis (`src/test_fixtures.rs`, the same
//! fixture `serve`'s in-crate tests use, included here with `src/dev_state.rs` by `#[path]`), a real development root
//! (`nv_stx_identity::cert::dev_root::DevRoot`) issuing the KMS leaf (`role/kms` on the genesis node) and the storage
//! client leaf, and the binary (`CARGO_BIN_EXE_nv-stx-kms`) started with `serve`'s own command line, ready once it sends
//! `READY=1` on a test-owned `NOTIFY_SOCKET`.
//!
//! Oracles: the genesis's IDs (what the state files serve loads say), the IANA code points of the negotiated TLS
//! values, SEAM-15 §3.11.1's deadline formula on a manual `CLOCK_BOOTTIME`, and serve's lease log as serve itself
//! reports it: each grant's `AuthorityStamp` commit index is one past the leases serve has recorded
//! (`DevView::applying`), so a first grant at index 1 proves serve recorded no lease before it. The binary installs no
//! tracing subscriber, so its log lines are not an observable here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

#[allow(dead_code)]
#[path = "../src/dev_state.rs"]
mod dev_state;
#[allow(dead_code)]
#[path = "../src/test_fixtures.rs"]
mod test_fixtures;

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_errors::err;
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevLeaf, DevRoot, dev_svc_uri, pop_message};
use nv_stx_kms_client::filter::{ClientRoleFilter, FilterError};
use nv_stx_kms_client::lease::{Lease, LeaseRequest, MonoInstant};
use nv_stx_kms_client::session::{ClientError, HelloParams, KmsSession, LocalKmsConfig};
use nv_stx_kms_proto::keyref::KeyVersion;
use nv_stx_kms_proto::lease_types::KeySelector;
use nv_stx_kms_proto::messages::{NODE_MODE_DEVELOPMENT, VERSION_STATE_ACTIVE};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_locks::MonotonicClock;
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{InstanceId, KeyId, NodeId};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CertificateError, Error as TlsError};

use test_fixtures::{Fixture, Scratch, genesis, pem, random16, write_file};

/// IANA code points (RFC 8446 B.4; draft-ietf-tls-ecdhe-mlkem): the only values `hybrid-kms@1` admits.
const TLS13: u16 = 0x0304;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const X25519MLKEM768: u16 = 0x11EC;
/// The development policy's longest lease (`src/dev_state.rs` module docs: "at most 900 s").
const POLICY_MAX_TTL_MS: u32 = 900_000;
/// SEAM-15 §3.11.1: `drift_margin_ms = max(1 000, ttl_ms / 1 000)`.
fn drift_margin_ms(ttl_ms: u32) -> u64 {
    (u64::from(ttl_ms) / 1_000).max(1_000)
}
const NS_PER_MS: u64 = 1_000_000;
/// The manual clock's start: an arbitrary `CLOCK_BOOTTIME` reading.
const T0: u64 = 9_000 * NS_PER_MS;
/// Bound on serve's start (state load, TLS inputs, bind).
const READY_WITHIN: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------------------------------------------
// clock

/// A manual `CLOCK_BOOTTIME`: nothing moves it but the test, so the anchor and the deadline are exact.
struct ManualClock(AtomicU64);

impl MonotonicClock for ManualClock {
    fn boottime_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn clock() -> ManualClock {
    ManualClock(AtomicU64::new(T0))
}

// ---------------------------------------------------------------------------------------------------------------
// PKI: a real development root

/// The leaves must be valid on the clock rustls verifies them with (test code; no trusted-time decision here).
#[allow(
    clippy::disallowed_methods,
    reason = "the leaves must be valid on the clock rustls verifies them with"
)]
fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn dev_leaf(root: &DevRoot, node: &NodeId, role: ServiceRole) -> (DevLeaf, Vec<u8>) {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
    let nonce = root.nonce().unwrap();
    let pop = key
        .sign(&rng, &pop_message(root.trust_domain(), node, role, &nonce))
        .unwrap();
    let leaf = root
        .issue(
            key.public_key().as_ref(),
            pop.as_ref(),
            node,
            role,
            &nonce,
            IssueTime(now_s()),
        )
        .unwrap();
    (leaf, doc.as_ref().to_vec())
}

// ---------------------------------------------------------------------------------------------------------------
// the serve process

/// The running binary; killed and reaped on drop.
struct Serve(Child);

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The name of group `gid` in `/etc/group` (serve's `--client-group` takes a name and resolves it there).
fn group_name(gid: u32) -> String {
    let text = fs::read_to_string("/etc/group").unwrap();
    text.lines()
        .find_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let _pw = f.next()?;
            (f.next()?.parse::<u32>().ok()? == gid).then(|| name.to_owned())
        })
        .unwrap_or_else(|| panic!("harness: gid {gid} has no /etc/group entry"))
}

struct Bed {
    scratch: Scratch,
    fixture: Fixture,
    root: DevRoot,
    socket: PathBuf,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
    _serve: Serve,
}

/// A genesis'd state with `versions`, the development root's leaves, and `nv-stx-kms serve` bound and ready.
fn bed(tag: &str, versions: &[&str]) -> Bed {
    let scratch = Scratch::new(tag);
    let dir = scratch.0.clone();
    let mkdir = |name: &str| {
        let p = dir.join(name);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    };
    let state_dir = mkdir("state");
    let fixture = genesis(&state_dir, versions, 1);
    let ausk_public = dir.join("ausk.pub");
    write_file(&ausk_public, &fixture.ausk_public, 0o644);
    // the KMS leaf names the genesis node's role/kms identity; the client leaf is storage on the same node
    let root = DevRoot::create(&dir.join("dev-identity"), IssueTime(now_s())).unwrap();
    let node = NodeId::from_bytes(fixture.node()).unwrap();
    let (kms_leaf, kms_key) = dev_leaf(&root, &node, ServiceRole::Kms);
    let (client_leaf, client_key) = dev_leaf(&root, &node, ServiceRole::Storage);
    let cert_chain = dir.join("chain.pem");
    write_file(
        &cert_chain,
        pem("CERTIFICATE", kms_leaf.cert_der.as_ref()).as_bytes(),
        0o644,
    );
    let key_file = dir.join("key.pem");
    write_file(&key_file, pem("PRIVATE KEY", &kms_key).as_bytes(), 0o600);
    let client_ca = dir.join("client-ca.pem");
    write_file(
        &client_ca,
        pem("CERTIFICATE", root.certificate().as_ref()).as_bytes(),
        0o644,
    );
    // serve's runtime directory must be closed to others; it creates kms/ (0750, the client group) itself
    let runtime = mkdir("run");
    fs::set_permissions(
        &runtime,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let socket = runtime.join("kms").join("local.sock");
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    notify
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    // this process's uid and gid, as the kernel records them on a directory it created
    let own = fs::metadata(&dir).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_nv-stx-kms"))
        .arg("serve")
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--ausk-public")
        .arg(&ausk_public)
        .args(["--separation", "dpu"])
        .arg("--cert-chain")
        .arg(&cert_chain)
        .arg("--key-file")
        .arg(&key_file)
        .arg("--client-ca")
        .arg(&client_ca)
        .args(["--client-uid", &own.uid().to_string()])
        .args(["--client-group", &group_name(own.gid())])
        .arg("--socket")
        .arg(&socket)
        .env("NOTIFY_SOCKET", &notify_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut serve = Serve(child);
    let started = Instant::now();
    let mut buf = [0u8; 256];
    loop {
        match notify.recv(&mut buf) {
            Ok(n) if buf[..n].split(|b| *b == b'\n').any(|l| l == b"READY=1") => break,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => panic!("harness: NOTIFY_SOCKET: {e}"),
        }
        if let Some(status) = serve.0.try_wait().unwrap() {
            panic!("nv-stx-kms serve exited before READY=1: {status}");
        }
        assert!(
            started.elapsed() < READY_WITHIN,
            "harness: no READY=1 from serve within {READY_WITHIN:?}"
        );
    }
    assert!(
        fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_socket(),
        "kms.local is bound before READY=1"
    );
    Bed {
        scratch,
        fixture,
        root,
        socket,
        client_chain: vec![client_leaf.cert_der],
        client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key)),
        _serve: serve,
    }
}

impl Bed {
    fn node(&self) -> NodeId {
        NodeId::from_bytes(self.fixture.node()).unwrap()
    }

    /// The client pinned to this bed's root and the genesis node's `role/kms` identity, dialling serve.
    fn client(&self) -> LocalKmsConfig {
        LocalKmsConfig {
            socket: self.socket.clone(),
            pinned_root: self.root.certificate(),
            expected_kms_uri: dev_svc_uri(self.root.trust_domain(), &self.node(), ServiceRole::Kms)
                .unwrap(),
            chain: self.client_chain.clone(),
            key: self.client_key.clone_key(),
            io_timeout: Duration::from_secs(10),
            call_deadline_ms: 5_000,
        }
    }

    /// The storage session the genesis admits: its node, instance, scope and revocation sequence.
    fn hello(&self, role: KmsClientRole) -> HelloParams {
        let f = &self.fixture;
        HelloParams {
            scope: f.scope(),
            role,
            node_id: self.node(),
            instance_id: InstanceId::from_bytes(f.instance()).unwrap(),
            instance_generation: 1,
            admission_result: b"development-admission".to_vec(),
            node_mode: NODE_MODE_DEVELOPMENT,
            development_epoch: 1,
            software_digest: [7u8; 32],
            purposes: vec![KeyPurpose::ObjectRecord],
            last_revocation_seq: 1,
            lb_ingress: vec![],
        }
    }

    fn request(&self, selector: KeySelector, ttl_ms: u32) -> LeaseRequest {
        LeaseRequest::new(
            self.fixture.domain(),
            selector,
            wrap_unwrap(),
            ReleaseMode::PrewrappedPool,
            ttl_ms,
        )
        .unwrap()
    }

    fn exact(&self, v: u64) -> KeySelector {
        KeySelector::Exact {
            key_id: self.fixture.key_id(),
            version: KeyVersion::new(v).unwrap(),
        }
    }

    /// One fresh storage session and one lease: serve's own report of its lease log (module docs).
    fn acquire_once(&self, selector: KeySelector) -> Result<Lease, ClientError> {
        let mut s = KmsSession::connect(&self.client(), self.hello(KmsClientRole::Storage))?;
        s.acquire(&mut self.request(selector, 600_000), [1u8; 32], &clock())
    }
}

fn wrap_unwrap() -> KeyOps {
    KeyOps::WRAP.union(KeyOps::UNWRAP)
}

fn refused(r: Result<Lease, ClientError>) -> (KeyStatus, u32) {
    match r {
        Err(ClientError::Refused {
            status, error_code, ..
        }) => (status, error_code),
        other => panic!("expected serve's refusal, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// tests

/// ALLOW: a storage client acquires an `object-record` lease from serve. The lease names the genesis's authority,
/// domain, key and its one active version, the requested ops and pool mode, the manifest's epoch as the stamp term,
/// the genesis member and commit index 1 (serve's first recorded lease), policy generation 1 and revocation sequence 1;
/// a TTL above the policy is clamped by serve to 900 s, and the deadline is the first send plus that TTL less the drift
/// margin. The negotiated TLS is 1.3 / X25519MLKEM768 / TLS_AES_256_GCM_SHA384. A second lease on the same session is
/// commit index 2: serve recorded the first. Positive control for the DENY tests' oracle: after that session closes, a
/// fresh session (a new connect to the same serve) gets commit index 3, so serve's lease log spans sessions and "index 1
/// on a fresh session" means serve recorded no lease before it.
#[test]
fn e2e_storage_client_acquires_a_lease_from_serve() {
    let b = bed("e2e-allow", &["active"]);
    let f = &b.fixture;
    let c = clock();
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let n = s.negotiated();
    assert_eq!(
        (n.tls_version, n.kx_group, n.cipher_suite),
        (TLS13, X25519MLKEM768, TLS_AES_256_GCM_SHA384)
    );
    assert!(n.pq_key_establishment && !n.resumed);
    assert_eq!(s.authority_id(), f.ids[0].as_slice());

    let requested = 1_200_000;
    let mut req = b.request(KeySelector::CurrentForWrite, requested);
    let lease = s.acquire(&mut req, [1u8; 32], &c).unwrap();
    let key = lease.key();
    assert_eq!(key.authority().as_bytes(), &f.ids[0]);
    assert_eq!(*key.domain(), f.domain());
    assert_eq!(key.key_id().as_bytes(), &f.ids[8]);
    assert_eq!(key.version().get(), 1);
    assert_eq!(lease.ops(), wrap_unwrap());
    assert_eq!(lease.mode(), ReleaseMode::PrewrappedPool);
    let stamp = lease.stamp();
    assert_eq!(stamp.term(), 1, "the genesis manifest's epoch");
    assert_eq!(stamp.member_id().as_bytes(), &f.ids[1]);
    assert_eq!(stamp.commit_index(), 1, "serve's first recorded lease");
    assert_eq!(lease.policy_generation(), 1);
    assert_eq!(lease.revocation_seq(), 1);
    assert_eq!(lease.version_state(), VERSION_STATE_ACTIVE);
    // the deadline: anchored at the first send, the smaller of the granted and requested TTL, less the drift margin
    assert_eq!(
        lease.ttl_ms(),
        POLICY_MAX_TTL_MS,
        "serve clamps to the policy"
    );
    assert!(lease.ttl_ms() <= requested);
    let t_send = MonoInstant::from_nanos(T0);
    assert_eq!(req.first_sent(), Some(t_send));
    assert_eq!(lease.anchor(), t_send);
    let deadline_ns =
        T0 + (u64::from(POLICY_MAX_TTL_MS) - drift_margin_ms(POLICY_MAX_TTL_MS)) * NS_PER_MS;
    assert_eq!(lease.deadline(), MonoInstant::from_nanos(deadline_ns));
    assert!(lease.is_live(t_send));
    assert!(lease.check_live_on(&c).is_ok());
    assert!(lease.is_live(MonoInstant::from_nanos(deadline_ns - 1)));
    assert!(!lease.is_live(MonoInstant::from_nanos(deadline_ns)));

    let second = s
        .acquire(&mut b.request(b.exact(1), 600_000), [1u8; 32], &c)
        .unwrap();
    assert_eq!(second.stamp().commit_index(), 2, "serve recorded the first");
    assert_ne!(second.lease_id(), lease.lease_id());
    assert_eq!(second.ttl_ms(), 600_000);

    // positive control: the first session closes, and a fresh one (a new connect) sees both leases in serve's log
    drop(s);
    let third = b.acquire_once(KeySelector::CurrentForWrite).unwrap();
    assert_eq!(
        third.stamp().commit_index(),
        3,
        "serve's lease log spans sessions"
    );
    assert_ne!(third.lease_id(), second.lease_id());
}

/// DENY, decided by serve: requests the client's role filter passes (storage, `object-record`, WRAP|UNWRAP) but serve's
/// state refuses: a revoked version is `KEY_REVOKED` and a key ID the store does not hold is `KEY_UNAVAILABLE`, each
/// with serve's `ErrorStatus` (`ERR_UNKNOWN_CODE` until the KEY domain is registered; a client-filter refusal carries
/// code 0). PRESERVE: the active version is granted, at commit index 1: the refusals recorded no lease.
#[test]
fn e2e_serve_refuses_what_the_policy_denies() {
    let b = bed("e2e-deny-policy", &["revoked", "active"]);
    // the client filter allows the request: the refusals below can only be serve's
    ClientRoleFilter::new(KmsClientRole::Storage, &[])
        .unwrap()
        .check(KeyPurpose::ObjectRecord, wrap_unwrap())
        .unwrap();
    assert_eq!(
        refused(b.acquire_once(b.exact(1))),
        (KeyStatus::KeyRevoked, err::ERR_UNKNOWN_CODE.get())
    );
    let unknown = KeySelector::Exact {
        key_id: KeyId::from_bytes(random16()).unwrap(),
        version: KeyVersion::new(1).unwrap(),
    };
    assert_eq!(
        refused(b.acquire_once(unknown)),
        (KeyStatus::KeyUnavailable, err::ERR_UNKNOWN_CODE.get())
    );
    // PRESERVE
    let granted = b.acquire_once(b.exact(2)).unwrap();
    assert_eq!(granted.key().version().get(), 2);
    assert_eq!(granted.stamp().commit_index(), 1, "no lease was recorded");
}

/// DENY: a client pinned to another node's `role/kms` URI, or to another development root, refuses serve's leaf in
/// the handshake (`NotValidForName`, `BadSignature`), so no frame is sent. Serve recorded no lease: the PRESERVE
/// session with the right pin acquires at commit index 1.
#[test]
fn e2e_client_refuses_a_serve_with_the_wrong_identity() {
    let b = bed("e2e-deny-identity", &["active"]);
    let hello = || b.hello(KmsClientRole::Storage);
    // another node's kms identity under the right root
    let other_node = NodeId::from_bytes(random16()).unwrap();
    let mut cfg = b.client();
    cfg.expected_kms_uri =
        dev_svc_uri(b.root.trust_domain(), &other_node, ServiceRole::Kms).unwrap();
    match KmsSession::connect(&cfg, hello()) {
        Err(ClientError::Handshake(TlsError::InvalidCertificate(e))) => {
            assert_eq!(e, CertificateError::NotValidForName);
        }
        Err(other) => panic!("expected the client to refuse serve's leaf, got {other:?}"),
        Ok(_) => panic!("a client pinned to another node's kms identity connected"),
    }
    // the right identity URI under another root. Every development root has the same subject (dev_root.rs
    // `ROOT_COMMON_NAME`), so path building finds the pinned root by name and the leaf's signature does not verify
    // under its key: BadSignature, not UnknownIssuer
    let other_root = DevRoot::create(&b.scratch.0.join("other-root"), IssueTime(now_s())).unwrap();
    let mut cfg = b.client();
    cfg.pinned_root = other_root.certificate();
    match KmsSession::connect(&cfg, hello()) {
        Err(ClientError::Handshake(TlsError::InvalidCertificate(e))) => {
            assert_eq!(e, CertificateError::BadSignature);
        }
        Err(other) => panic!("expected the client to refuse serve's chain, got {other:?}"),
        Ok(_) => panic!("a client pinned to another root connected"),
    }
    // PRESERVE
    let granted = b.acquire_once(KeySelector::CurrentForWrite).unwrap();
    assert_eq!(granted.stamp().commit_index(), 1, "no lease was recorded");
}

/// DENY: an lb with no ingress purpose (SEAM-15 OD-KEY-04 (a)) never opens a session: `connect` is
/// `RoleConfig(LbWithoutIngress)` both at serve's socket and at a test-owned listener, which sees no connection. Serve
/// recorded no lease: the PRESERVE storage session on the same bed acquires at commit index 1.
#[test]
fn e2e_lb_without_ingress_never_reaches_serve() {
    let b = bed("e2e-deny-lb", &["active"]);
    let lb = || b.hello(KmsClientRole::Lb);
    let observer_path = b.scratch.0.join("observer.sock");
    let observer = UnixListener::bind(&observer_path).unwrap();
    observer.set_nonblocking(true).unwrap();
    for socket in [observer_path.clone(), b.socket.clone()] {
        let mut cfg = b.client();
        cfg.socket = socket.clone();
        match KmsSession::connect(&cfg, lb()) {
            Err(ClientError::RoleConfig(FilterError::LbWithoutIngress)) => {}
            Err(other) => panic!(
                "{}: expected LbWithoutIngress, got {other:?}",
                socket.display()
            ),
            Ok(_) => panic!(
                "{}: an lb with no ingress opened a session",
                socket.display()
            ),
        }
    }
    match observer.accept() {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        other => panic!("an lb with no ingress dialled the socket: {other:?}"),
    }
    // PRESERVE
    let granted = b.acquire_once(KeySelector::CurrentForWrite).unwrap();
    assert_eq!(granted.stamp().commit_index(), 1, "no lease was recorded");
}
