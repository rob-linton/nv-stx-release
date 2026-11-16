//! End to end: the real `nv-stx-kms serve` binary on a real `kms.local` socket, and the real lease client
//! (`nv_stx_kms_client::session::KmsSession`) acquiring leases from it. Integrate-first proof that the client and the
//! colocated development KMS agree on `nvkms/1`, `kms-mtls-v1` and the lease, with nothing stubbed on either side.
//!
//! The bed, per test: a fresh state directory written by the development genesis (`src/test_fixtures.rs`, the same
//! fixture `serve`'s in-crate tests use, included here by `#[path]`: the unseal manifest and the SEAM-22 state store), a
//! real development root (`nv_stx_identity::cert::dev_root::DevRoot`) issuing the KMS leaf (`role/kms` on the genesis
//! node) and the storage client leaf, a fixture SEAM-13 admission-signer member (`AdmissionFixture`: its §3.15a signers
//! file names it, and it signs the storage client's kind-2 decision for the `kms` audience, bound to the client
//! leaf's SPKI, in the development root's trust domain and the genesis node's cluster), and the binary
//! (`CARGO_BIN_EXE_nv-stx-kms`) started with `serve`'s own command line (`--admission-*` naming that signers file),
//! its officer share on an inherited descriptor (`--share-fd 3`, opened by the shell that execs it; SEAM-22
//! INV-KMS-13), ready once it sends `READY=1` on a test-owned `NOTIFY_SOCKET`.
//!
//! Oracles: the genesis's IDs (what the store serve unseals holds), the IANA code points of the negotiated TLS values,
//! SEAM-15 §3.11.1's deadline formula on a manual `CLOCK_BOOTTIME`, and serve's entry log as serve itself reports it:
//! each grant's `AuthorityStamp` commit index is one past the last entry applied, genesis's entries included, and a
//! refusal applies none, so a first grant at the entry after genesis's proves serve recorded no lease before it. The
//! binary installs no tracing subscriber, so its log lines are not an observable here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

#[allow(dead_code)]
#[path = "../src/test_fixtures.rs"]
mod test_fixtures;

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_errors::err;
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevLeaf, DevRoot, dev_cluster, dev_svc_uri, pop_message};
use nv_stx_identity::decision::{
    DecisionKind, DecisionMode, MemberKey, VerifyContext, verify_decision,
};
use nv_stx_identity::keystore::{Pkcs8KeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_kms_client::filter::{ClientRoleFilter, FilterError};
use nv_stx_kms_client::lease::{Lease, LeaseRequest, MonoInstant};
use nv_stx_kms_client::pool::{DekBatch, RewrapRequest, Rewrapped, UnwrapRequest, WriteKey};
use nv_stx_kms_client::provider::{KmsProvider, ProviderHello};
use nv_stx_kms_client::secret::{KeyImportSink, WorkingKey};
use nv_stx_kms_client::session::{ClientError, ClientKey, HelloParams, KmsSession, LocalKmsConfig};
use nv_stx_kms_client::working::{WorkingKeyLease, WorkingKeySource as _};
use nv_stx_kms_client::{DataKmsStatus, KeyError, KeyProviderHandle, Unavailable};
use nv_stx_kms_core::hierarchy::key_wrap_v1_wrap;
use nv_stx_kms_proto::envelope::{KeyContext, WrappedDek, derive_wrap_context};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyVersion};
use nv_stx_kms_proto::lease_types::KeySelector;
use nv_stx_kms_proto::messages::{
    NODE_MODE_DEVELOPMENT, NODE_MODE_PRODUCTION, VERSION_STATE_ACTIVE,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_kms_proto::wrap_context::WrapAlg;
use nv_stx_locks::MonotonicClock;
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{
    BucketEncryptionProfileId, InstanceId, KeyAuthorityId, KeyId, NodeId, RecordId,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CertificateError, Error as TlsError};

use test_fixtures::{
    AdmissionFixture, DEV, Fixture, Genesis, METADATA_VALUE_ENTRIES, ManifestAuthFixture,
    MetadataValueFixture, POOL_ENTRIES, POOL_SUITE, PoolFixture, ROTATED_ENTRIES, Scratch, genesis,
    manifest_auth_entries, pem, random16, write_file,
};

/// IANA code points (RFC 8446 B.4; draft-ietf-tls-ecdhe-mlkem): the only values `hybrid-kms@1` admits.
const TLS13: u16 = 0x0304;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const X25519MLKEM768: u16 = 0x11EC;
/// The development policy's longest lease (the genesis policy's `max_ttl_ms`, `src/test_fixtures.rs`).
const POLICY_MAX_TTL_MS: u32 = 900_000;
/// The entries the development genesis applies (`src/test_fixtures.rs` `populate_store`: entries 1..=8, then 9 and 10
/// to add version 2 and revoke version 1).
fn genesis_entries(g: Genesis) -> u64 {
    let base = if g.revoke_v1 { 10 } else { 8 };
    let pool = if g.pool { base + POOL_ENTRIES } else { base };
    let rotated = if g.rotated {
        pool + ROTATED_ENTRIES
    } else {
        pool
    };
    let mv = if g.metadata_value {
        METADATA_VALUE_ENTRIES
    } else {
        0
    };
    rotated + manifest_auth_entries(g.manifest_auth, g.revoke_v1) + mv
}
/// (S4.15 MV-a) The development genesis in `local-software` custody with the genesis namespace's `metadata-value`
/// domain (`src/test_fixtures.rs` `MetadataValueFixture`).
const MV: Genesis = Genesis {
    software: true,
    metadata_value: true,
    ..DEV
};
/// The development genesis in `local-software` custody with pool DEKs: the domain's BEP and a second namespace B
/// (`src/test_fixtures.rs` `PoolFixture`).
const POOL: Genesis = Genesis {
    software: true,
    pool: true,
    ..Genesis::test_default()
};
/// (S4.3) A pool genesis whose key was rotated: version 1 `DecryptOnly` (its KEK bytes known to the test), version 2
/// `Active`.
const ROTATED: Genesis = Genesis {
    rotated: true,
    ..POOL
};
/// The store's revocation sequence after genesis: one revocation with `revoke_v1`, none without.
fn genesis_revocation_seq(g: Genesis) -> u64 {
    u64::from(g.revoke_v1) + u64::from(g.revoke_v1 && g.manifest_auth)
}
/// The development genesis in `local-software` custody with a manifest-auth working key (S4.12b C2b-1,
/// `src/test_fixtures.rs` `ManifestAuthFixture`).
const MANIFEST_AUTH: Genesis = Genesis {
    software: true,
    manifest_auth: true,
    ..DEV
};
/// [`MANIFEST_AUTH`] with the working key's only version revoked (and the object-record domain's v1).
const MANIFEST_AUTH_REVOKED: Genesis = Genesis {
    revoke_v1: true,
    ..MANIFEST_AUTH
};
/// The development genesis with version 1 revoked and version 2 active.
const REVOKED_V1: Genesis = Genesis {
    revoke_v1: true,
    ..Genesis::test_default()
};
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
    /// The last entry genesis applied: serve's next grant is the entry after it.
    applied: u64,
    /// The store's revocation sequence, which the client's HELLO reports as its own.
    revocation_seq: u64,
    root: DevRoot,
    socket: PathBuf,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
    /// The fixture admission signer serve's signers file names (whether or not serve was given it).
    adm: AdmissionFixture,
    /// SHA-256 of the client leaf's SPKI, read from the issued certificate.
    client_spki_sha256: [u8; 32],
    /// The storage client's valid decision: what every admitted HELLO presents.
    admission: Vec<u8>,
    _serve: Serve,
}

/// A genesis'd state store (`g`), the development root's leaves, and `nv-stx-kms serve` unsealed, bound and ready.
fn bed(tag: &str, g: Genesis) -> Bed {
    bed_with(tag, g, true)
}

/// [`bed`], with serve given the admission inputs (`signers`) or none (every HELLO refused).
fn bed_with(tag: &str, g: Genesis, signers: bool) -> Bed {
    let scratch = Scratch::new(tag);
    let dir = scratch.0.clone();
    let mkdir = |name: &str| {
        let p = dir.join(name);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    };
    let state_dir = mkdir("state");
    let fixture = genesis(&state_dir, g);
    let ausk_public = dir.join("ausk.pub");
    write_file(&ausk_public, &fixture.ausk_public, 0o644);
    // the officer share (the development genesis is 1-of-1), outside the state directory, 0600
    assert_eq!(fixture.shares.len(), 1, "harness: a 1-of-1 genesis");
    let share = dir.join("share-0");
    write_file(&share, &fixture.shares[0], 0o600);
    // the KMS leaf names the genesis node's role/kms identity; the client leaf is storage on the same node
    let root = DevRoot::create(&dir.join("dev-identity"), IssueTime(now_s())).unwrap();
    let node = NodeId::from_bytes(fixture.node).unwrap();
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
    // the admission signer of the development root's domain and the genesis node's cluster, its signers file, and
    // the storage client's decision bound to the client leaf (SEAM-13 §3.10, §3.15a)
    let cluster = *dev_cluster(&node).unwrap().as_bytes();
    let adm = AdmissionFixture::new(root.trust_domain(), cluster);
    let signers_file = dir.join("signers.cbor");
    write_file(&signers_file, &adm.signers_file(), 0o644);
    let client_spki_sha256 = leaf_spki_sha256(client_leaf.cert_der.as_ref()).unwrap();
    let admission = adm.service(fixture.node, ServiceRole::Storage, client_spki_sha256);
    let cluster_hex: String = cluster.iter().map(|b| format!("{b:02x}")).collect();
    let mut admission_args: Vec<std::ffi::OsString> = Vec::new();
    if signers {
        admission_args.extend([
            "--admission-signers".into(),
            signers_file.clone().into(),
            "--admission-trust-domain".into(),
            root.trust_domain().into(),
            "--admission-cluster-id".into(),
            cluster_hex.into(),
        ]);
    }
    // SEAM-22 INV-KMS-13: the share reaches serve only on an inherited descriptor, never as an argument: the shell
    // opens the share file onto descriptor 3 and execs the binary in its place (as tests/backup_export_cli.rs does)
    let child = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"share=$1; shift; exec "$0" "$@" 3<"$share""#)
        .arg(env!("CARGO_BIN_EXE_nv-stx-kms"))
        .arg(&share)
        .arg("serve")
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--ausk-public")
        .arg(&ausk_public)
        .args(["--share-fd", "3"])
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
        .args(&admission_args)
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
        applied: genesis_entries(g),
        revocation_seq: genesis_revocation_seq(g),
        root,
        socket,
        client_chain: vec![client_leaf.cert_der],
        client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key)),
        adm,
        client_spki_sha256,
        admission,
        _serve: serve,
    }
}

impl Bed {
    fn node(&self) -> NodeId {
        NodeId::from_bytes(self.fixture.node).unwrap()
    }

    /// The client pinned to this bed's root and the genesis node's `role/kms` identity, dialling serve.
    fn client(&self) -> LocalKmsConfig {
        LocalKmsConfig {
            socket: self.socket.clone(),
            pinned_root: self.root.certificate(),
            expected_kms_uri: dev_svc_uri(self.root.trust_domain(), &self.node(), ServiceRole::Kms)
                .unwrap(),
            chain: self.client_chain.clone(),
            key: self.client_key.clone_key().into(),
            io_timeout: Duration::from_secs(10),
            call_deadline_ms: 5_000,
        }
    }

    /// The storage session the genesis admits: its node, instance, scope and revocation sequence.
    fn hello(&self, role: KmsClientRole) -> HelloParams {
        let f = &self.fixture;
        HelloParams {
            scope: f.scope,
            role,
            node_id: self.node(),
            instance_id: InstanceId::from_bytes(f.instance).unwrap(),
            instance_generation: 1,
            admission_result: self.admission.clone(),
            node_mode: NODE_MODE_DEVELOPMENT,
            development_epoch: 1,
            software_digest: [7u8; 32],
            purposes: vec![KeyPurpose::ObjectRecord],
            last_revocation_seq: self.revocation_seq,
            lb_ingress: vec![],
        }
    }

    fn request(&self, selector: KeySelector, ttl_ms: u32) -> LeaseRequest {
        LeaseRequest::new(
            self.fixture.domain,
            selector,
            wrap_unwrap(),
            ReleaseMode::PrewrappedPool,
            ttl_ms,
        )
        .unwrap()
    }

    fn exact(&self, v: u64) -> KeySelector {
        KeySelector::Exact {
            key_id: self.fixture.key_id,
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

/// ALLOW: a storage client presenting its signed SEAM-13 service decision (audience `kms`, bound to its leaf) acquires
/// an `object-record` lease from serve. The lease names the genesis's authority,
/// domain, key and its one active version, the requested ops and pool mode, the genesis store's term as the stamp term,
/// the genesis member and the entry after genesis's (serve's first recorded lease), policy generation 1 and the
/// store's revocation sequence 0; a TTL above the policy is clamped by serve to 900 s, and the deadline is the first
/// send plus that TTL less the drift margin. The negotiated TLS is 1.3 / X25519MLKEM768 / TLS_AES_256_GCM_SHA384. A
/// second lease on the same session is the entry after that: serve recorded the first. Positive control for the DENY
/// tests' oracle: after that session closes, a fresh session (a new connect to the same serve) gets the entry after
/// both, so serve's entry log spans sessions and "the entry after genesis's on a fresh session" means serve recorded no
/// lease before it.
#[test]
fn e2e_storage_client_acquires_a_lease_from_serve() {
    let b = bed("e2e-allow", DEV);
    let f = &b.fixture;
    let base = b.applied;
    let c = clock();
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let n = s.negotiated();
    assert_eq!(
        (n.tls_version, n.kx_group, n.cipher_suite),
        (TLS13, X25519MLKEM768, TLS_AES_256_GCM_SHA384)
    );
    assert!(n.pq_key_establishment && !n.resumed);
    assert_eq!(s.authority_id(), f.authority.as_slice());

    let requested = 1_200_000;
    let mut req = b.request(KeySelector::CurrentForWrite, requested);
    let lease = s.acquire(&mut req, [1u8; 32], &c).unwrap();
    let key = lease.key();
    assert_eq!(key.authority().as_bytes(), &f.authority);
    assert_eq!(*key.domain(), f.domain);
    assert_eq!(*key.key_id(), f.key_id);
    assert_eq!(key.version().get(), 1);
    assert_eq!(lease.ops(), wrap_unwrap());
    assert_eq!(lease.mode(), ReleaseMode::PrewrappedPool);
    let stamp = lease.stamp();
    assert_eq!(stamp.term(), 1, "the genesis store's term");
    assert_eq!(stamp.member_id().as_bytes(), &f.member);
    assert_eq!(
        stamp.commit_index(),
        base + 1,
        "serve's first recorded lease"
    );
    assert_eq!(lease.policy_generation(), 1);
    assert_eq!(lease.revocation_seq(), 0, "the store's revocation sequence");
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
    assert_eq!(
        second.stamp().commit_index(),
        base + 2,
        "serve recorded the first"
    );
    assert_ne!(second.lease_id(), lease.lease_id());
    assert_eq!(second.ttl_ms(), 600_000);

    // positive control: the first session closes, and a fresh one (a new connect) sees both leases in serve's log
    drop(s);
    let third = b.acquire_once(KeySelector::CurrentForWrite).unwrap();
    assert_eq!(
        third.stamp().commit_index(),
        base + 3,
        "serve's entry log spans sessions"
    );
    assert_ne!(third.lease_id(), second.lease_id());
}

/// The session `connect` refused, as serve's raw `SESSION_ERROR` status.
fn session_closed(r: Result<KmsSession, ClientError>) -> u32 {
    match r {
        Err(ClientError::SessionClosed(status)) => status,
        Err(other) => panic!("expected serve's SESSION_ERROR, got {other:?}"),
        Ok(_) => panic!("serve admitted the session"),
    }
}

/// SEAM-22 INV-KMS-39 against the real binary. DENY: serve refuses at HELLO, with `SESSION_ERROR`
/// `DENIED_ADMISSION`, a storage client presenting arbitrary bytes, a decision signed by a member its signers file
/// does not name, a decision bound to another key than the client's leaf, and an lb decision on a storage HELLO; a
/// serve started without admission inputs refuses the valid decision too. ALLOW (PRESERVE): the valid decision on the
/// same serve acquires a lease at the entry after genesis's, so the refused sessions recorded nothing.
#[test]
fn e2e_serve_refuses_an_unverified_admission_at_hello() {
    let b = bed("e2e-deny-admission", DEV);
    let node = b.fixture.node;
    let spki = b.client_spki_sha256;
    let stranger = AdmissionFixture::new(&b.adm.trust_domain, b.adm.cluster_id);
    let denied = u32::from(KeyStatus::DeniedAdmission.code());
    for (case, decision) in [
        ("arbitrary bytes", b"development-admission".to_vec()),
        (
            "a signer not in the signers file",
            stranger.service(node, ServiceRole::Storage, spki),
        ),
        (
            "bound to another key",
            b.adm.service(node, ServiceRole::Storage, [0x5a; 32]),
        ),
        (
            "an lb decision on a storage HELLO",
            b.adm.service(node, ServiceRole::Lb, spki),
        ),
    ] {
        let mut hello = b.hello(KmsClientRole::Storage);
        hello.admission_result = decision;
        assert_eq!(
            session_closed(KmsSession::connect(&b.client(), hello)),
            denied,
            "{case}"
        );
    }
    // PRESERVE
    let granted = b.acquire_once(KeySelector::CurrentForWrite).unwrap();
    assert_eq!(
        granted.stamp().commit_index(),
        b.applied + 1,
        "no lease was recorded"
    );
    // a serve without admission inputs refuses the valid decision (fail closed)
    let closed = bed_with("e2e-deny-no-signers", DEV, false);
    assert_eq!(
        session_closed(KmsSession::connect(
            &closed.client(),
            closed.hello(KmsClientRole::Storage)
        )),
        denied
    );
}

/// DENY, decided by serve: requests the client's role filter passes (storage, `object-record`, WRAP|UNWRAP) but serve's
/// state refuses: a revoked version is `KEY_REVOKED` and a key ID the store does not hold is `KEY_UNAVAILABLE`, each
/// with serve's `ErrorStatus` (`ERR_UNKNOWN_CODE` until the KEY domain is registered; a client-filter refusal carries
/// code 0). PRESERVE: the active version is granted, at the entry after genesis's: the refusals recorded no lease.
#[test]
fn e2e_serve_refuses_what_the_policy_denies() {
    let b = bed("e2e-deny-policy", REVOKED_V1);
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
    assert_eq!(
        granted.stamp().commit_index(),
        b.applied + 1,
        "no lease was recorded"
    );
}

/// DENY: a client pinned to another node's `role/kms` URI, or to another development root, refuses serve's leaf in
/// the handshake (`NotValidForName`, `BadSignature`), so no frame is sent. Serve recorded no lease: the PRESERVE
/// session with the right pin acquires at the entry after genesis's.
#[test]
fn e2e_client_refuses_a_serve_with_the_wrong_identity() {
    let b = bed("e2e-deny-identity", DEV);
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
    assert_eq!(
        granted.stamp().commit_index(),
        b.applied + 1,
        "no lease was recorded"
    );
}

/// DENY: an lb with no ingress purpose (SEAM-15 OD-KEY-04 (a)) never opens a session: `connect` is
/// `RoleConfig(LbWithoutIngress)` both at serve's socket and at a test-owned listener, which sees no connection. Serve
/// recorded no lease: the PRESERVE storage session on the same bed acquires at the entry after genesis's.
#[test]
fn e2e_lb_without_ingress_never_reaches_serve() {
    let b = bed("e2e-deny-lb", DEV);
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
    assert_eq!(
        granted.stamp().commit_index(),
        b.applied + 1,
        "no lease was recorded"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// KeyProviderHandle::Present (WP-M0-20 task 4c): storage's real `[kms]` path. Every provider below is built the way
// storage builds it: its decision passes storage's own load check (audience `peers`, bound to its leaf), the HELLO
// comes from `ProviderHello::storage` with that verified decision's mode and development epoch, and the client key signs
// in a role key store. Nothing here sets a node mode by hand.

/// What storage reads from its decision at load: the bed load check (SEAM-13 §3.15a: audience `peers`, `adm`'s member
/// key, bound to the client leaf, development decisions allowed) on `cose`, and the verified decision's mode and
/// development epoch.
fn storage_reads(adm: &AdmissionFixture, cose: &[u8], spki: [u8; 32]) -> (DecisionMode, u64) {
    let (member_id, point) = adm.member_key();
    let keys = [MemberKey {
        member_id,
        public_key: &point,
    }];
    let never = |_: &[u8; 16], _: u64| false;
    let v = verify_decision(
        cose,
        &VerifyContext {
            trust_domain: &adm.trust_domain,
            cluster_id: adm.cluster_id,
            audience: "peers",
            expected_kind: DecisionKind::Service,
            now_ms: now_s() * 1_000,
            member_keys: &keys,
            require_production: false,
            is_revoked: &never,
            presented_spki_sha256: Some(spki),
        },
    )
    .expect("storage's own load check accepts its decision");
    let terms = v.decision.service.expect("a service decision");
    (v.decision.common.mode, terms.development_epoch)
}

/// Storage's decision as the bed mints it (`bed-admission-fixtures --audience-for storage=kms`) and the verifier does:
/// a development decision in the bed's dev-* domain for `peers` and `kms`, bound to the client leaf. `edit` changes it
/// for a DENY case before it is signed by `adm`.
fn storage_decision(
    b: &Bed,
    adm: &AdmissionFixture,
    edit: impl FnOnce(&mut nv_stx_identity::decision::AdmissionDecision),
) -> Vec<u8> {
    let mut d = adm.decision(b.fixture.node, ServiceRole::Storage, b.client_spki_sha256);
    d.common.audience = vec!["peers".to_owned(), "kms".to_owned()];
    edit(&mut d);
    adm.sign(&d)
}

impl Bed {
    /// Storage's HELLO inputs for `cose`, through storage's builder on what its load check verified.
    fn storage_hello(&self, adm: &AdmissionFixture, cose: Vec<u8>) -> ProviderHello {
        let (mode, epoch) = storage_reads(adm, &cose, self.client_spki_sha256);
        let h = self.hello(KmsClientRole::Storage);
        ProviderHello::storage(
            h.node_id,
            h.instance_id,
            h.instance_generation,
            cose,
            mode,
            epoch,
        )
        .unwrap()
    }

    /// Storage's provider on `socket` for `hello`: the client leaf with its key behind a role key store's signer (the
    /// key never leaves the store).
    fn provider(&self, socket: PathBuf, hello: ProviderHello) -> KeyProviderHandle {
        let PrivateKeyDer::Pkcs8(pkcs8) = &self.client_key else {
            panic!("harness: a PKCS#8 client key");
        };
        let store = Pkcs8KeyStore::from_pem(
            "storage-service",
            pem("PRIVATE KEY", pkcs8.secret_pkcs8_der()).as_bytes(),
        )
        .unwrap();
        let store: Arc<dyn ServiceKeyStore + Send + Sync> = Arc::new(store);
        let mut cfg = self.client();
        cfg.socket = socket;
        cfg.key = ClientKey::Signer(Arc::new(
            KeyStoreTlsKey::new(store, "storage-service").unwrap(),
        ));
        KeyProviderHandle::Present(Arc::new(KmsProvider::new(cfg, hello)))
    }

    /// Storage's provider for its bed decision (audience `peers` and `kms`, development).
    fn storage_provider(&self) -> KeyProviderHandle {
        let cose = storage_decision(self, &self.adm, |_| {});
        self.provider(self.socket.clone(), self.storage_hello(&self.adm, cose))
    }
}

fn present(h: &KeyProviderHandle) -> &KmsProvider {
    match h {
        KeyProviderHandle::Present(p) => p,
        other => panic!("expected a Present handle, got {other:?}"),
    }
}

/// ALLOW (keys: SEAM-15 §3.9 `Present`, SEAM-22 INV-KMS-39). Storage's real HELLO: its bed decision (development, dev-*
/// domain, audience `peers` and `kms`) passes storage's own load check, and `ProviderHello::storage` derives
/// `NODE_MODE_DEVELOPMENT` and the decision's epoch from it. The real `serve` admits it: `acquiring` before the probe,
/// `ready` after it, and a lease on the probed scope's session is serve's first recorded lease (the entry after
/// genesis's). A key-using (selected) request is still refused, `PurposeNotImplemented`, because no consumer exists
/// yet; an unselected one proceeds with no key call.
#[test]
fn e2e_storage_key_provider_is_admitted_by_serve() {
    let b = bed("e2e-provider-allow", DEV);
    let scope = b.fixture.scope;
    let hello = b.storage_hello(&b.adm, storage_decision(&b, &b.adm, |_| {}));
    assert_eq!(
        (hello.node_mode, hello.development_epoch),
        (NODE_MODE_DEVELOPMENT, 1),
        "the verified decision's mode and epoch"
    );
    let keys = b.provider(b.socket.clone(), hello);
    assert_eq!(keys.status(), DataKmsStatus::Acquiring);
    assert_eq!(present(&keys).probe(&scope), Ok(()));
    assert_eq!(keys.status(), DataKmsStatus::Ready);
    assert_eq!(keys.status().as_str(), "ready");
    let lease = present(&keys)
        .acquire(
            &scope,
            &mut b.request(KeySelector::CurrentForWrite, 600_000),
            [1u8; 32],
            &clock(),
        )
        .unwrap();
    assert_eq!(*lease.key().domain(), b.fixture.domain);
    assert_eq!(
        lease.stamp().commit_index(),
        b.applied + 1,
        "serve's first recorded lease, on the probed session"
    );
    assert_eq!(keys.admit(true), Err(KeyError::PurposeNotImplemented));
    assert_eq!(keys.admit(false), Ok(()));
}

/// The provider's fail-closed answers once its connect or HELLO failed with `why`.
fn assert_fails_closed(b: &Bed, keys: &KeyProviderHandle, why: Unavailable, case: &str) {
    let scope = b.fixture.scope;
    assert_eq!(
        present(keys).probe(&scope),
        Err(KeyError::AuthorityUnavailable),
        "{case}"
    );
    let status = keys.status();
    assert_eq!(status, DataKmsStatus::Unavailable(why), "{case}");
    assert_eq!(
        (status.as_str(), status.reason()),
        ("unavailable", Some(why.as_str())),
        "{case}"
    );
    // a lease request fails closed with the KeyError, never a raw session error and never another path
    match present(keys).acquire(
        &scope,
        &mut b.request(KeySelector::CurrentForWrite, 600_000),
        [1u8; 32],
        &clock(),
    ) {
        Err(ClientError::Key(KeyError::AuthorityUnavailable)) => {}
        other => panic!("{case}: expected AuthorityUnavailable, got {other:?}"),
    }
    assert_eq!(
        keys.admit(true),
        Err(KeyError::AuthorityUnavailable),
        "{case}"
    );
    assert_eq!(
        keys.admit(false),
        Ok(()),
        "{case}: the raw path needs no key"
    );
}

/// DENY (keys). Storage's real HELLO is not admitted, and every lease or key request fails closed with
/// `AuthorityUnavailable`:
/// - a decision listing only `peers` (storage's load check accepts it, serve refuses it for the `kms` audience:
///   `not_admitted`), which proves the audience matters;
/// - a decision bound to another key than storage's leaf (`not_admitted`);
/// - a serve started without admission signers (`not_admitted`);
/// - a socket nothing listens on (`unreachable`).
///
/// PRESERVE: storage's valid provider on the same serve then gets serve's first recorded lease, so the refused sessions
/// recorded none.
#[test]
fn e2e_storage_key_provider_fails_closed_when_not_admitted_or_unreachable() {
    let b = bed("e2e-provider-deny", DEV);
    let peers_only = storage_decision(&b, &b.adm, |d| {
        d.common.audience = vec!["peers".to_owned()];
    });
    assert_fails_closed(
        &b,
        &b.provider(b.socket.clone(), b.storage_hello(&b.adm, peers_only)),
        Unavailable::NotAdmitted,
        "a decision for the peers audience only",
    );
    // bound to another key: storage's load check would refuse it, so its HELLO inputs are built from a valid decision
    // and only the bytes it presents are swapped
    let mut other_spki = b.storage_hello(&b.adm, storage_decision(&b, &b.adm, |_| {}));
    other_spki.admission_result = storage_decision(&b, &b.adm, |d| {
        if let Some(s) = d.service.as_mut() {
            s.service_key_spki_sha256 = [0x5a; 32];
        }
    });
    assert_fails_closed(
        &b,
        &b.provider(b.socket.clone(), other_spki),
        Unavailable::NotAdmitted,
        "a decision for another SPKI",
    );
    let unsigned = bed_with("e2e-provider-deny-no-signers", DEV, false);
    assert_fails_closed(
        &unsigned,
        &unsigned.storage_provider(),
        Unavailable::NotAdmitted,
        "a serve with no admission signers",
    );
    let cose = storage_decision(&b, &b.adm, |_| {});
    assert_fails_closed(
        &b,
        &b.provider(
            b.scratch.0.join("no-kms.sock"),
            b.storage_hello(&b.adm, cose),
        ),
        Unavailable::Unreachable,
        "an unreachable socket",
    );
    // PRESERVE
    let keys = b.storage_provider();
    let lease = present(&keys)
        .acquire(
            &b.fixture.scope,
            &mut b.request(KeySelector::CurrentForWrite, 600_000),
            [1u8; 32],
            &clock(),
        )
        .unwrap();
    assert_eq!(
        lease.stamp().commit_index(),
        b.applied + 1,
        "no lease was recorded"
    );
    assert_eq!(keys.status(), DataKmsStatus::Ready);
}

/// DENY (SEAM-22 INV-KMS-27: the colocated development KMS never admits a production node). Storage with a
/// production-mode decision (a `prod` trust domain, the only place one exists; it passes storage's load check against
/// its signer) builds a HELLO with `NODE_MODE_PRODUCTION` and epoch 0 through `ProviderHello::storage`. Serve refuses
/// it: the provider reports `not_admitted` and fails closed, and the raw session status of the same HELLO is
/// `DEVELOPMENT_MODE_CONFLICT`, so the refusal is serve's node-mode check, before any admission check. PRESERVE:
/// storage's development decision on the same serve is admitted (`ready`) with serve's first recorded lease.
#[test]
fn e2e_storage_with_a_production_decision_is_refused_by_the_dev_kms() {
    let b = bed("e2e-provider-deny-prod", DEV);
    let prod = AdmissionFixture::new("prod", b.adm.cluster_id);
    let cose = storage_decision(&b, &prod, |d| {
        d.common.mode = DecisionMode::Production;
        if let Some(s) = d.service.as_mut() {
            s.development_epoch = 0;
        }
    });
    let hello = b.storage_hello(&prod, cose);
    assert_eq!(
        (hello.node_mode, hello.development_epoch),
        (NODE_MODE_PRODUCTION, 0),
        "a production decision sends a production HELLO"
    );
    let raw = KmsSession::connect(&b.client(), hello.params(b.fixture.scope));
    assert_eq!(
        session_closed(raw),
        u32::from(KeyStatus::DevelopmentModeConflict.code()),
        "serve refuses the production node by its mode"
    );
    assert_fails_closed(
        &b,
        &b.provider(b.socket.clone(), hello),
        Unavailable::NotAdmitted,
        "a production-mode decision",
    );
    // PRESERVE
    let keys = b.storage_provider();
    assert_eq!(present(&keys).probe(&b.fixture.scope), Ok(()));
    assert_eq!(keys.status(), DataKmsStatus::Ready);
    let lease = present(&keys)
        .acquire(
            &b.fixture.scope,
            &mut b.request(KeySelector::CurrentForWrite, 600_000),
            [1u8; 32],
            &clock(),
        )
        .unwrap();
    assert_eq!(
        lease.stamp().commit_index(),
        b.applied + 1,
        "no lease was recorded"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Pool-mode DEKs (WP-M0-20 task 4c slice 2a; SEAM-15 §3.13 `IssueDekBatch` / `UnwrapDeks`, SEAM-22 §3.10 "Pool
// batches" and "Remote unwrap"): storage's real provider against the real `serve` in `local-software` custody.

/// Test hook (SEAM-15 §3.9 `KeyImportSink`): keeps only the SHA-256 of the key bytes it is lent, so the tests compare
/// DEKs without a copy of one and never print one.
#[derive(Default)]
struct DigestSink(Option<[u8; 32]>);

impl KeyImportSink for DigestSink {
    fn import(&mut self, key: &[u8]) {
        assert_eq!(key.len(), 32, "a DEK is 32 bytes");
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key);
        self.0 = Some(d.as_ref().try_into().unwrap());
    }
}

impl Bed {
    fn pool(&self) -> PoolFixture {
        self.fixture.pool.expect("harness: a pool genesis")
    }

    fn authority(&self) -> KeyAuthorityId {
        KeyAuthorityId::from_bytes(self.fixture.authority).unwrap()
    }

    /// `count` DEKs of the domain's BEP from storage's provider.
    fn issue(&self, keys: &KeyProviderHandle, count: u16, c: &ManualClock) -> DekBatch {
        keys.issue_dek_batch(
            self.fixture.domain,
            self.pool().bep,
            POOL_SUITE.0,
            count,
            [1u8; 32],
            c,
        )
        .unwrap()
    }
}

/// The digest of a write DEK (consumed: it seals once) and its envelope as a record would carry it.
fn seal(w: WriteKey) -> ([u8; 32], UnwrapRequest) {
    let mut sink = DigestSink::default();
    let WriteKey { dek, envelope } = w;
    dek.expose_once(&mut sink).unwrap();
    let req = UnwrapRequest {
        bep: KeyContext::from_bytes(&envelope.key_context).unwrap().bep,
        key_context: envelope.key_context,
        wrapped_dek_value: envelope.wrapped_dek,
        record_id: RecordId::from_bytes(random16()).unwrap(),
    };
    (sink.0.unwrap(), req)
}

/// The digest of each unwrapped DEK, or its refusal.
fn unwrapped_digests(
    keys: &KeyProviderHandle,
    domain: KeyDomain,
    items: &[UnwrapRequest],
) -> Vec<Result<[u8; 32], KeyStatus>> {
    keys.unwrap_deks(domain, items, [1u8; 32])
        .unwrap()
        .into_iter()
        .map(|r| {
            r.map(|dek| {
                let mut sink = DigestSink::default();
                dek.expose_to(&mut sink).unwrap();
                sink.0.unwrap()
            })
        })
        .collect()
}

/// ALLOW (SEAM-15 §3.13 mode 2, INV-KEY-12, -13, -14; SEAM-22 INV-KMS-05). Storage's provider asks the real `serve` for
/// three pool DEKs of the domain's BEP: the grant is a pool lease (`WRAP`, `prewrapped-pool`) on the domain's key
/// version 1, recorded at the entry after genesis's, its deadline the first send plus the policy's 900 s less the drift
/// margin. Each DEK comes with KEY_CONTEXT (purpose, this authority, the BEP) and a WRAPPED_DEK (`aes256-kwp-ctx-v1`
/// under that key version, release mode pool); the three DEKs differ, and none is the all-zero key. The batch is used
/// up after three. `UnwrapDeks` on the three envelopes returns, in order, DEKs with the same bytes as the ones issued
/// (compared by digest through the test hook only). A second batch is serve's next recorded entry and its DEKs are
/// fresh (none repeats the first batch's).
#[test]
fn e2e_pool_deks_issue_then_unwrap_to_the_same_bytes() {
    let b = bed("e2e-pool-allow", POOL);
    let f = &b.fixture;
    let keys = b.storage_provider();
    let c = clock();
    let mut batch = b.issue(&keys, 3, &c);
    assert_eq!(batch.remaining(), 3);
    let lease = batch.lease();
    assert_eq!(*lease.key().domain(), f.domain);
    assert_eq!(*lease.key().key_id(), f.key_id);
    assert_eq!(lease.key().version().get(), 1);
    assert_eq!(lease.ops(), KeyOps::WRAP);
    assert_eq!(lease.mode(), ReleaseMode::PrewrappedPool);
    assert_eq!(
        lease.stamp().commit_index(),
        b.applied + 1,
        "serve recorded the pool lease"
    );
    assert_eq!(
        lease.ttl_ms(),
        POLICY_MAX_TTL_MS,
        "the policy's longest lease"
    );
    let deadline_ns =
        T0 + (u64::from(POLICY_MAX_TTL_MS) - drift_margin_ms(POLICY_MAX_TTL_MS)) * NS_PER_MS;
    assert_eq!(lease.deadline(), MonoInstant::from_nanos(deadline_ns));

    let expected_kc = KeyContext {
        purpose: KeyPurpose::ObjectRecord,
        key_provider: b.authority(),
        bep: b.pool().bep,
    }
    .to_bytes();
    let mut issued = Vec::new();
    let mut items = Vec::new();
    while let Some(w) = batch.next_write_key(&c).unwrap() {
        assert_eq!(w.envelope.key_context, expected_kc);
        let wd = WrappedDek::from_bytes(&w.envelope.wrapped_dek).unwrap();
        assert_eq!(wd.wrap_alg, WrapAlg::Aes256KwpCtxV1);
        assert_eq!((wd.key_id, wd.key_version.get()), (f.key_id, 1));
        assert_eq!(wd.release_mode, ReleaseMode::PrewrappedPool);
        assert_eq!(wd.wrapped.len(), 40);
        let (digest, req) = seal(w);
        issued.push(digest);
        items.push(req);
    }
    assert_eq!(issued.len(), 3, "the batch is used up after its count");
    assert_eq!(batch.remaining(), 0);
    let zero: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &[0u8; 32])
        .as_ref()
        .try_into()
        .unwrap();
    for (i, d) in issued.iter().enumerate() {
        assert_ne!(*d, zero, "DEK {i} is the zero key");
        assert!(
            issued[..i].iter().all(|e| e != d),
            "DEK {i} repeats an earlier one"
        );
    }
    assert_eq!(
        unwrapped_digests(&keys, f.domain, &items),
        issued.iter().map(|d| Ok(*d)).collect::<Vec<_>>(),
        "each envelope unwraps to the DEK issued with it"
    );

    let mut again = b.issue(&keys, 2, &c);
    assert_eq!(
        again.lease().stamp().commit_index(),
        b.applied + 2,
        "a batch is a new entry"
    );
    while let Some(w) = again.next_write_key(&c).unwrap() {
        let (d, _) = seal(w);
        assert!(!issued.contains(&d), "a second batch repeats a DEK");
    }
}

/// DENY (a) (SEAM-15 INV-KEY-10, INV-KEY-38; SEAM-22 §3.10 "Remote unwrap" (e), (g)). Namespace B's session presents
/// namespace A's envelope: refused per item with `NAMESPACE_MISMATCH` (A's BEP is not a BEP of B), and the same wrapped
/// DEK under a KEY_CONTEXT forged to name B's own BEP is `KEY_UNAVAILABLE` (A's key does not exist in B). PRESERVE: in
/// the same provider, A's session unwraps the same envelope to the DEK issued with it, and B's own batch round-trips.
#[test]
fn e2e_pool_unwrap_refuses_another_namespaces_envelope() {
    let b = bed("e2e-pool-deny-ns", POOL);
    let f = &b.fixture;
    let pool = b.pool();
    let keys = b.storage_provider();
    let c = clock();
    let mut batch = b.issue(&keys, 1, &c);
    let (digest, a_item) = seal(batch.next_write_key(&c).unwrap().unwrap());

    let forged = UnwrapRequest {
        bep: pool.other_bep,
        key_context: KeyContext {
            purpose: KeyPurpose::ObjectRecord,
            key_provider: b.authority(),
            bep: pool.other_bep,
        }
        .to_bytes(),
        ..a_item.clone()
    };
    assert_eq!(
        unwrapped_digests(&keys, pool.other_domain, &[a_item.clone(), forged]),
        vec![
            Err(KeyStatus::NamespaceMismatch),
            Err(KeyStatus::KeyUnavailable)
        ],
        "namespace B unwraps nothing of namespace A"
    );
    // PRESERVE
    assert_eq!(
        unwrapped_digests(&keys, f.domain, &[a_item]),
        vec![Ok(digest)]
    );
    let mut other = keys
        .issue_dek_batch(
            pool.other_domain,
            pool.other_bep,
            POOL_SUITE.0,
            1,
            [1u8; 32],
            &c,
        )
        .unwrap();
    assert_eq!(*other.lease().key().key_id(), pool.other_key_id);
    let (d, b_item) = seal(other.next_write_key(&c).unwrap().unwrap());
    assert_eq!(
        unwrapped_digests(&keys, pool.other_domain, &[b_item]),
        vec![Ok(d)]
    );
}

/// DENY (b) (SEAM-15 INV-KEY-06, INV-KEY-07, §3.8 pool rule). No granted lease, no DEK: a batch for namespace B's BEP
/// on namespace A's domain is refused `NAMESPACE_MISMATCH`, and one for another suite than the BEP's `ENVELOPE_INVALID`;
/// each is a refusal, so no DEK reaches the client, and serve recorded no lease (the PRESERVE batch is the entry after
/// genesis's). After the lease deadline: a batch whose pool lease is past its `local_deadline` on the client's
/// monotonic clock hands out no DEK (`LeaseExpired`), and every DEK left is wiped (`remaining` 0, and it stays
/// refused). PRESERVE: one nanosecond before the deadline the same batch still hands out a DEK.
#[test]
fn e2e_pool_deks_need_a_granted_live_lease() {
    let b = bed("e2e-pool-deny-lease", POOL);
    let f = &b.fixture;
    let pool = b.pool();
    let keys = b.storage_provider();
    let c = clock();
    let refused_batch =
        |bep, suite| match keys.issue_dek_batch(f.domain, bep, suite, 4, [1u8; 32], &c) {
            Err(ClientError::Refused { status, .. }) => status,
            Err(other) => panic!("expected serve's refusal, got {other:?}"),
            Ok(batch) => panic!("a batch was granted: {batch:?}"),
        };
    assert_eq!(
        refused_batch(pool.other_bep, POOL_SUITE.0),
        KeyStatus::NamespaceMismatch
    );
    assert_eq!(
        refused_batch(pool.bep, POOL_SUITE.0 + 1),
        KeyStatus::EnvelopeInvalid
    );

    let mut batch = b.issue(&keys, 3, &c);
    assert_eq!(
        batch.lease().stamp().commit_index(),
        b.applied + 1,
        "the refusals recorded no lease"
    );
    let deadline = batch.lease().deadline().as_nanos();
    c.0.store(deadline - 1, Ordering::SeqCst);
    assert!(
        batch.next_write_key(&c).unwrap().is_some(),
        "live one nanosecond before the deadline"
    );
    assert_eq!(batch.remaining(), 2);
    c.0.store(deadline, Ordering::SeqCst);
    assert_eq!(
        batch.next_write_key(&c).unwrap_err(),
        KeyError::LeaseExpired
    );
    assert_eq!(
        batch.remaining(),
        0,
        "the unused DEKs are wiped at lease end"
    );
    c.0.store(deadline - 1, Ordering::SeqCst);
    assert!(
        matches!(batch.next_write_key(&c), Ok(None)),
        "nothing comes back after the wipe"
    );
}

/// DENY (c) (SEAM-15 INV-KEY-14; SEAM-22 §3.10 (f)-(h); OD-KEY-02 C4). A WRAPPED_DEK whose wrapped key is altered
/// (its first, a middle and its last byte, each alone) does not authenticate: `ENVELOPE_INVALID` for that item, and no
/// key bytes. A KEY_CONTEXT altered to name another BEP than the item's is `ENVELOPE_INVALID` too. PRESERVE: the
/// untampered envelope, in the same request, unwraps to the DEK issued with it.
#[test]
fn e2e_pool_unwrap_refuses_a_tampered_wrapped_dek() {
    let b = bed("e2e-pool-deny-tamper", POOL);
    let f = &b.fixture;
    let keys = b.storage_provider();
    let c = clock();
    let mut batch = b.issue(&keys, 1, &c);
    let (digest, good) = seal(batch.next_write_key(&c).unwrap().unwrap());
    let tampered = |pos: usize| {
        let mut wd = WrappedDek::from_bytes(&good.wrapped_dek_value).unwrap();
        wd.wrapped[pos] ^= 0x01;
        UnwrapRequest {
            wrapped_dek_value: wd.to_bytes().unwrap(),
            record_id: RecordId::from_bytes(random16()).unwrap(),
            ..good.clone()
        }
    };
    let mut other_bep = good.clone();
    other_bep.key_context = KeyContext {
        purpose: KeyPurpose::ObjectRecord,
        key_provider: b.authority(),
        bep: BucketEncryptionProfileId::from_bytes(random16()).unwrap(),
    }
    .to_bytes();
    let items = [tampered(0), tampered(20), tampered(39), other_bep, good];
    assert_eq!(
        unwrapped_digests(&keys, f.domain, &items),
        vec![
            Err(KeyStatus::EnvelopeInvalid),
            Err(KeyStatus::EnvelopeInvalid),
            Err(KeyStatus::EnvelopeInvalid),
            Err(KeyStatus::EnvelopeInvalid),
            Ok(digest),
        ]
    );
}

// ---------------------------------------------------------------------------------------------------------------
// S4.12b C2b-1: the manifest-auth working key (SEAM-15 mode 1, `leased-working-key`)

/// The digest of a working key lent to the sink (the test compares digests, never prints a key).
struct WorkingKeySink(Option<(usize, [u8; 32])>);

impl KeyImportSink for WorkingKeySink {
    fn import(&mut self, key: &[u8]) {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key);
        self.0 = Some((key.len(), d.as_ref().try_into().unwrap()));
    }
}

/// HMAC-SHA-384 under a working key lent to the sink: the stripe descriptor's tag construction (S4.12b C2).
struct TagSink<'a>(&'a [u8], Option<Vec<u8>>);

impl KeyImportSink for TagSink<'_> {
    fn import(&mut self, key: &[u8]) {
        // SEAM-15 OD-KEY-23: the HMAC key state lives in aws-lc's heap for the call
        let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, key);
        self.1 = Some(aws_lc_rs::hmac::sign(&k, self.0).as_ref().to_vec());
    }
}

impl Bed {
    fn manifest_auth(&self) -> &ManifestAuthFixture {
        self.fixture
            .manifest_auth
            .as_ref()
            .expect("harness: a manifest-auth genesis")
    }

    /// A mode-1 request on the manifest-auth domain for MAC and MAC_VERIFY.
    fn mac_request(&self, selector: KeySelector) -> LeaseRequest {
        LeaseRequest::new(
            self.manifest_auth().domain,
            selector,
            KeyOps::MAC.union(KeyOps::MAC_VERIFY),
            ReleaseMode::LeasedWorkingKey,
            600_000,
        )
        .unwrap()
    }

    fn working_v1(&self) -> KeySelector {
        KeySelector::Exact {
            key_id: self.manifest_auth().working_id,
            version: KeyVersion::new(1).unwrap(),
        }
    }
}

fn refused_working_key(r: Result<(Lease, WorkingKey), ClientError>) -> KeyStatus {
    match r {
        Err(ClientError::Refused { status, .. }) => status,
        Err(other) => panic!("expected serve's refusal, got {other:?}"),
        Ok((lease, _)) => panic!("expected serve's refusal, got a lease on {:?}", lease.key()),
    }
}

/// ALLOW: storage leases the manifest-auth working key from serve (mode 1). The grant names the domain's working-key
/// lineage, version 1, mode 1 and the requested MAC ops; the key is the genesis key (48 bytes, compared by digest),
/// so a descriptor tag computed under the leased key verifies against one made with the genesis key, and a second
/// lease, by exact version, returns the same key. Only the lease is recorded in serve's entry log.
#[test]
fn e2e_storage_leases_the_manifest_auth_working_key() {
    let b = bed("e2e-wk-allow", MANIFEST_AUTH);
    let m = b.manifest_auth().clone();
    let c = clock();
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let mut req = b.mac_request(KeySelector::CurrentForWrite);
    let (lease, key) = s.acquire_working_key(&mut req, [1u8; 32], &c).unwrap();
    assert_eq!(*lease.key().domain(), m.domain);
    assert_eq!(*lease.key().key_id(), m.working_id);
    assert_eq!(lease.key().version().get(), 1);
    assert_eq!(lease.mode(), ReleaseMode::LeasedWorkingKey);
    assert_eq!(lease.ops(), KeyOps::MAC.union(KeyOps::MAC_VERIFY));
    assert_eq!(lease.stamp().commit_index(), b.applied + 1);
    assert!(lease.check_live_on(&c).is_ok());
    assert_eq!(format!("{key:?}"), "WorkingKey(<redacted>)");
    let mut sink = WorkingKeySink(None);
    key.expose_to(&mut sink).unwrap();
    let genesis_digest: [u8; 32] =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, m.working_key.as_slice())
            .as_ref()
            .try_into()
            .unwrap();
    assert_eq!(
        sink.0,
        Some((48, genesis_digest)),
        "the genesis working key"
    );
    // a descriptor tag made under the leased key verifies under the genesis key
    let input = b"NVSTXSTR-AUTH-v1 descriptor bytes";
    let mut tag = TagSink(input, None);
    key.expose_to(&mut tag).unwrap();
    let genesis = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, m.working_key.as_slice());
    aws_lc_rs::hmac::verify(&genesis, input, &tag.1.unwrap()).unwrap();
    // the same version again: the same key, a new lease
    let (second, again) = s
        .acquire_working_key(&mut b.mac_request(b.working_v1()), [1u8; 32], &c)
        .unwrap();
    assert_ne!(second.lease_id(), lease.lease_id());
    assert_eq!(second.stamp().commit_index(), b.applied + 2);
    let mut sink2 = WorkingKeySink(None);
    again.expose_to(&mut sink2).unwrap();
    assert_eq!(sink2.0, sink.0);
}

/// DENY: no working key leaves serve where policy or state forbids it. The ordinary `acquire` refuses mode 1 before
/// any frame (the session stays usable); mode 1 on the object-record domain (its policy admits only pool mode) is
/// `MODE_NOT_PERMITTED`; a revoked working key is `KEY_REVOKED` by exact version and `KEY_UNAVAILABLE` as the current
/// one. A refused request records no lease: the next grant on the same serve takes the entry after genesis's.
#[test]
fn e2e_no_working_key_leaves_serve_when_policy_or_state_refuses() {
    let b = bed("e2e-wk-deny", MANIFEST_AUTH);
    let c = clock();
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let mut mode1 = b.mac_request(KeySelector::CurrentForWrite);
    assert!(matches!(
        s.acquire(&mut mode1, [1u8; 32], &c),
        Err(ClientError::Key(KeyError::ModeNotSupported))
    ));
    assert_eq!(mode1.first_sent(), None, "no frame was written");
    let mut object_record = LeaseRequest::new(
        b.fixture.domain,
        KeySelector::CurrentForWrite,
        wrap_unwrap(),
        ReleaseMode::LeasedWorkingKey,
        600_000,
    )
    .unwrap();
    assert_eq!(
        refused_working_key(s.acquire_working_key(&mut object_record, [1u8; 32], &c)),
        KeyStatus::ModeNotPermitted
    );
    // positive control on a fresh session: serve recorded nothing for the refusal
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let (lease, _key) = s
        .acquire_working_key(
            &mut b.mac_request(KeySelector::CurrentForWrite),
            [1u8; 32],
            &c,
        )
        .unwrap();
    assert_eq!(lease.stamp().commit_index(), b.applied + 1);

    let r = bed("e2e-wk-revoked", MANIFEST_AUTH_REVOKED);
    let session = || KmsSession::connect(&r.client(), r.hello(KmsClientRole::Storage)).unwrap();
    assert_eq!(
        refused_working_key(session().acquire_working_key(
            &mut r.mac_request(r.working_v1()),
            [1u8; 32],
            &c
        )),
        KeyStatus::KeyRevoked
    );
    assert_eq!(
        refused_working_key(session().acquire_working_key(
            &mut r.mac_request(KeySelector::CurrentForWrite),
            [1u8; 32],
            &c
        )),
        KeyStatus::KeyUnavailable
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Same-profile rewrap (S4.3; SEAM-15 §3.13 `RewrapEnvelopes`, SEAM-22 §3.10 "Same-profile rewrap"): storage's real
// provider against the real `serve` in `local-software` custody, after the domain's key was rotated (version 1
// `DecryptOnly`, version 2 `Active`).

fn sha256(b: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .try_into()
        .unwrap()
}

impl Bed {
    /// A record envelope under version 1, made by the test itself from version 1's KEK bytes (the independent half of
    /// the oracle): the digest of the DEK it wraps, and the envelope.
    fn v1_envelope(&self, dek: &[u8; 32]) -> ([u8; 32], RewrapRequest) {
        let f = &self.fixture;
        let pool = self.pool();
        let kc = KeyContext {
            purpose: KeyPurpose::ObjectRecord,
            key_provider: self.authority(),
            bep: pool.bep,
        };
        let mut wd = WrappedDek {
            wrap_alg: WrapAlg::Aes256KwpCtxV1,
            key_id: f.key_id,
            key_version: KeyVersion::new(1).unwrap(),
            wrapped: vec![0; 40],
            release_mode: ReleaseMode::PrewrappedPool,
            sig_alg: None,
            release_transport: None,
        };
        let ctx = derive_wrap_context(
            f.scope,
            f.domain.security_domain(),
            POOL_SUITE.0,
            POOL_SUITE.1,
            &kc,
            &wd,
        )
        .unwrap();
        let kek = pool.v1_kek.expect("harness: a rotated genesis");
        wd.wrapped = key_wrap_v1_wrap(&kek, &ctx, dek).unwrap().to_vec();
        (
            sha256(dek),
            RewrapRequest {
                key_context: kc.to_bytes(),
                wrapped_dek_value: wd.to_bytes().unwrap(),
            },
        )
    }

    /// The `UnwrapDeks` item of an envelope of the domain's BEP.
    fn unwrap_item(&self, r: &RewrapRequest, wrapped_dek_value: Vec<u8>) -> UnwrapRequest {
        UnwrapRequest {
            bep: self.pool().bep,
            key_context: r.key_context,
            wrapped_dek_value,
            record_id: RecordId::from_bytes(random16()).unwrap(),
        }
    }
}

fn rewrapped(
    keys: &KeyProviderHandle,
    domain: KeyDomain,
    to: u64,
    items: &[RewrapRequest],
) -> Vec<Rewrapped> {
    keys.rewrap_envelopes(domain, KeyVersion::new(to).unwrap(), items, [1u8; 32])
        .unwrap()
}

/// ALLOW (S4.3; SEAM-22 §3.10 "Same-profile rewrap", INV-KMS-03; SEAM-15 INV-KEY-14, INV-KEY-32). After rotation, an
/// envelope under the `DecryptOnly` version 1 (wrapped by the test from version 1's own KEK bytes) still unwraps.
/// `RewrapEnvelopes` to version 2 returns a new WRAPPED_DEK: same key ID, version 2, `aes256-kwp-ctx-v1`, release mode
/// pool, no `KEY_RECORD_SIG_ALG` or `RELEASE_TRANSPORT`, another wrap; the client receives no DEK. `UnwrapDeks` of
/// the new envelope (the record's KEY_CONTEXT unchanged) returns a DEK with the bytes the test chose (compared by
/// digest), so the DEK moved inside the KMS unchanged; and a pool batch now is under version 2.
#[test]
fn e2e_rewrap_moves_a_decrypt_only_envelope_to_the_active_version() {
    let b = bed("e2e-rewrap-allow", ROTATED);
    let f = &b.fixture;
    let keys = b.storage_provider();
    let (digest, item) = b.v1_envelope(&[0x5a; 32]);
    let old = WrappedDek::from_bytes(&item.wrapped_dek_value).unwrap();
    assert_eq!(
        unwrapped_digests(
            &keys,
            f.domain,
            &[b.unwrap_item(&item, item.wrapped_dek_value.clone())]
        ),
        vec![Ok(digest)],
        "a DecryptOnly version still opens"
    );

    let out = rewrapped(&keys, f.domain, 2, std::slice::from_ref(&item));
    assert_eq!(out.len(), 1);
    let value = out[0].clone().expect("the rewrap is granted");
    let new = WrappedDek::from_bytes(&value).unwrap();
    assert_eq!((new.key_id, new.key_version.get()), (f.key_id, 2));
    assert_eq!(new.wrap_alg, WrapAlg::Aes256KwpCtxV1);
    assert_eq!(new.release_mode, ReleaseMode::PrewrappedPool);
    assert_eq!((new.sig_alg, new.release_transport), (None, None));
    assert_eq!(new.wrapped.len(), 40);
    assert_ne!(new.wrapped, old.wrapped);

    assert_eq!(
        unwrapped_digests(&keys, f.domain, &[b.unwrap_item(&item, value)]),
        vec![Ok(digest)],
        "the version 2 envelope opens to the same DEK"
    );
    let batch = b.issue(&keys, 1, &clock());
    assert_eq!(
        batch.lease().key().version().get(),
        2,
        "version 2 is Active"
    );
}

/// DENY (S4.3; SEAM-22 §3.10 "Same-profile rewrap" (e), (g)-(i), row 13; SEAM-15 INV-KEY-10, INV-KEY-38). Each refused
/// item is a status and no envelope, and the others in the request proceed:
/// - `to` not later than the source (a version 2 envelope to version 2): `PROTOCOL_VIOLATION`;
/// - a target that is not `Active` (version 3 does not exist): `KEY_UNAVAILABLE`; a source that is not `DecryptOnly`
///   (the `Active` version 2 envelope to version 3): `KEY_UNAVAILABLE`;
/// - a tampered source wrap (it does not authenticate under version 1): `ENVELOPE_INVALID`;
/// - namespace B's session presenting namespace A's envelope: `NAMESPACE_MISMATCH` (A's BEP is not B's).
///
/// PRESERVE: the untampered version 1 envelope in the same request as the first two refusals is rewrapped, and its new
/// envelope opens to the DEK the test chose.
#[test]
fn e2e_rewrap_refuses_anything_but_a_forward_move_to_an_active_version() {
    let b = bed("e2e-rewrap-deny", ROTATED);
    let f = &b.fixture;
    let keys = b.storage_provider();
    let (digest, v1) = b.v1_envelope(&[0x5b; 32]);
    let c = clock();
    let mut batch = b.issue(&keys, 1, &c);
    let (_, v2_item) = seal(batch.next_write_key(&c).unwrap().unwrap());
    let v2 = RewrapRequest {
        key_context: v2_item.key_context,
        wrapped_dek_value: v2_item.wrapped_dek_value,
    };
    let mut tampered = v1.clone();
    let mut wd = WrappedDek::from_bytes(&tampered.wrapped_dek_value).unwrap();
    wd.wrapped[39] ^= 0x01;
    tampered.wrapped_dek_value = wd.to_bytes().unwrap();

    let out = rewrapped(&keys, f.domain, 2, &[v2.clone(), tampered, v1.clone()]);
    assert_eq!(out[0], Err(KeyStatus::ProtocolViolation), "not forward");
    assert_eq!(out[1], Err(KeyStatus::EnvelopeInvalid), "tampered");
    // PRESERVE
    let value = out[2].clone().expect("the honest item is rewrapped");
    assert_eq!(
        unwrapped_digests(&keys, f.domain, &[b.unwrap_item(&v1, value)]),
        vec![Ok(digest)]
    );

    assert_eq!(
        rewrapped(&keys, f.domain, 3, &[v1.clone(), v2]),
        vec![
            Err(KeyStatus::KeyUnavailable),
            Err(KeyStatus::KeyUnavailable)
        ],
        "no Active target, and an Active source"
    );
    let pool = b.pool();
    assert_eq!(
        rewrapped(&keys, pool.other_domain, 2, &[v1]),
        vec![Err(KeyStatus::NamespaceMismatch)],
        "namespace B rewraps nothing of namespace A"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// S4.15 MV-a: leased working keys (`metadata-value`, mode `leased-working-key`, over the S4.12b C2b-1 mechanism)

impl Bed {
    fn mv(&self) -> MetadataValueFixture {
        self.fixture
            .metadata_value
            .clone()
            .expect("harness: a metadata-value genesis")
    }
}

/// The digest of a leased working key, read through its release guard.
fn working_digest(lease: &WorkingKeyLease, c: &ManualClock) -> [u8; 32] {
    let mut sink = DigestSink::default();
    lease.expose_to(c, &mut sink).unwrap();
    sink.0.expect("the sink saw the key")
}

/// ALLOW (S4.15 MV-a; SEAM-15 §3.6 mode 1, SEAM-22 §3.10 row 8). Storage's real provider leases the genesis
/// namespace's `metadata-value` working key from serve: the current version to `SEAL` (the working-key lineage's
/// version 1, never its KEK), mode `leased-working-key`, serve's first recorded lease, the policy's 900 s TTL; its 32
/// bytes, read only through the lease's release guard, are exactly the key genesis wrapped under the domain's KEK (the
/// fixture's oracle). The same version by exact selection
/// for `OPEN` gives the same key on the next entry. `Debug` of the lease names no key byte.
#[test]
fn e2e_storage_leases_the_metadata_value_working_key() {
    let b = bed("e2e-mv-allow", MV);
    let f = &b.fixture;
    let mv = b.mv();
    let keys = b.storage_provider();
    let c = clock();
    let seal = keys
        .lease_working_key(
            &f.scope,
            KeyPurpose::MetadataValue,
            KeyOps::SEAL,
            KeySelector::CurrentForWrite,
            [1u8; 32],
            &c,
        )
        .unwrap();
    let key = seal.key();
    assert_eq!(*key.domain(), mv.domain);
    assert_eq!(key.domain().security_domain(), None);
    assert_eq!(*key.key_id(), mv.working_id, "the working key, not the KEK");
    assert_eq!(key.version().get(), 1);
    let lease = seal.lease();
    assert_eq!(lease.mode(), ReleaseMode::LeasedWorkingKey);
    assert_eq!(lease.ops(), KeyOps::SEAL);
    assert_eq!(lease.ttl_ms(), POLICY_MAX_TTL_MS);
    assert_eq!(lease.version_state(), VERSION_STATE_ACTIVE);
    assert_eq!(
        lease.stamp().commit_index(),
        b.applied + 1,
        "serve recorded the lease"
    );
    let expected = sha256(mv.working_key.as_slice());
    assert_eq!(working_digest(&seal, &c), expected);
    let shown = format!("{seal:?}");
    let hex: String = mv.working_key.iter().map(|x| format!("{x:02x}")).collect();
    assert!(
        shown.contains("<redacted>") && !shown.contains(&hex[..8]),
        "{shown}"
    );

    let open = keys
        .lease_working_key(
            &f.scope,
            KeyPurpose::MetadataValue,
            KeyOps::OPEN,
            KeySelector::Exact {
                key_id: mv.working_id,
                version: KeyVersion::new(1).unwrap(),
            },
            [1u8; 32],
            &c,
        )
        .unwrap();
    assert_eq!(open.key(), seal.key());
    assert_eq!(open.lease().stamp().commit_index(), b.applied + 2);
    assert_eq!(working_digest(&open, &c), expected);
}

/// DENY (S4.15 MV-a). (1) The domain's KEK named by exact selection under `leased-working-key` is refused and records
/// nothing (a KEK never leaves custody, SEAM-22 INV-KMS-03): its version is not exportable (the S4.12b C2b-1 genesis
/// form), so row 8 refuses it, `MODE_NOT_PERMITTED`, before custody is asked. (2) A `prewrapped-pool`
/// request on the `metadata-value` domain is `MODE_NOT_PERMITTED` (its policy admits only `leased-working-key`), and
/// the `object-record` pool lease is granted with no material (the client's `acquire` refuses any `SECRET_BODY`).
/// (3) Another namespace's `metadata-value` domain: on this namespace's session the client's codec refuses the request
/// before any frame; on the provider's own session for that namespace serve refuses it. (4) The lb, even configured with an ingress purpose, is refused `metadata-value` by its own
/// filter before any frame (SEAM-15 INV-KEY-09). PRESERVE: the working key is then still leased, at the entry after
/// the one pool lease.
#[test]
fn e2e_metadata_value_working_key_refusals() {
    let b = bed("e2e-mv-deny", MV);
    let f = &b.fixture;
    let mv = b.mv();
    let c = clock();
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let lwk = |domain, selector, ops| {
        LeaseRequest::new(
            domain,
            selector,
            ops,
            ReleaseMode::LeasedWorkingKey,
            600_000,
        )
        .unwrap()
    };
    // (1)
    let kek = KeySelector::Exact {
        key_id: mv.kek_id,
        version: KeyVersion::new(1).unwrap(),
    };
    assert_eq!(
        refused_working_key(s.acquire_working_key(
            &mut lwk(mv.domain, kek, KeyOps::OPEN),
            [1u8; 32],
            &c,
        )),
        KeyStatus::ModeNotPermitted
    );
    // (2)
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let mut pool_mv = LeaseRequest::new(
        mv.domain,
        KeySelector::CurrentForWrite,
        KeyOps::SEAL,
        ReleaseMode::PrewrappedPool,
        600_000,
    )
    .unwrap();
    assert_eq!(
        refused(s.acquire(&mut pool_mv, [1u8; 32], &c)).0,
        KeyStatus::ModeNotPermitted
    );
    // a refusal leaves the client session unusable: the next request takes a fresh one
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let pool = s
        .acquire(
            &mut b.request(KeySelector::CurrentForWrite, 600_000),
            [1u8; 32],
            &c,
        )
        .unwrap();
    assert_eq!(pool.mode(), ReleaseMode::PrewrappedPool);
    assert_eq!(
        pool.stamp().commit_index(),
        b.applied + 1,
        "the refusals recorded nothing"
    );
    // (3)
    let other = nv_stx_types::scope::NamespaceScope {
        tenant: f.scope.tenant,
        namespace: nv_stx_types::id::NamespaceId::from_bytes(random16()).unwrap(),
    };
    let other_domain = KeyDomain::new(other, None, KeyPurpose::MetadataValue).unwrap();
    // (3a) on this namespace's session the client's codec refuses it before any frame (the request names the
    // session's scope, SEAM-15 §3.12.1)
    let r = s.acquire_working_key(
        &mut lwk(other_domain, KeySelector::CurrentForWrite, KeyOps::SEAL),
        [1u8; 32],
        &c,
    );
    assert!(
        matches!(
            r,
            Err(ClientError::Frame(
                nv_stx_kms_proto::frame::FrameError::Field("scope")
            ))
        ),
        "{r:?}"
    );
    // (3b) storage's provider asking for it on its own session for that namespace is refused by serve (the instance
    // is not assigned to it)
    let keys = b.storage_provider();
    let r = keys.lease_working_key(
        &other,
        KeyPurpose::MetadataValue,
        KeyOps::SEAL,
        KeySelector::CurrentForWrite,
        [1u8; 32],
        &c,
    );
    assert!(
        matches!(r, Err(ClientError::Key(KeyError::AuthorityUnavailable))),
        "{r:?}"
    );
    assert_eq!(
        keys.status(),
        DataKmsStatus::Unavailable(Unavailable::NotAdmitted),
        "serve answered and refused the session (not unreachable)"
    );
    // (4)
    let mut lb_hello = b.hello(KmsClientRole::Lb);
    lb_hello.lb_ingress = vec![KeyPurpose::AuditSeal];
    lb_hello.purposes = vec![KeyPurpose::AuditSeal];
    let filter = ClientRoleFilter::new(KmsClientRole::Lb, &lb_hello.lb_ingress).unwrap();
    assert!(
        filter
            .check(KeyPurpose::MetadataValue, KeyOps::OPEN)
            .is_err(),
        "the lb filter admits metadata-value"
    );
    // PRESERVE
    let mut s = KmsSession::connect(&b.client(), b.hello(KmsClientRole::Storage)).unwrap();
    let (granted, key) = s
        .acquire_working_key(
            &mut lwk(mv.domain, KeySelector::CurrentForWrite, KeyOps::SEAL),
            [1u8; 32],
            &c,
        )
        .unwrap();
    assert_eq!(granted.stamp().commit_index(), b.applied + 2);
    let mut sink = WorkingKeySink(None);
    key.expose_to(&mut sink).unwrap();
    assert_eq!(sink.0, Some((32, sha256(mv.working_key.as_slice()))));
}
