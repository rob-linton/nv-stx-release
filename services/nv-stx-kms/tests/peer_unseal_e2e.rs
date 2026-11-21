//! U1 peer unseal between real `nv-stx-kms serve` processes over `kms.peer` (S5.7 slice 4b; SEAM-22 §3.13-§3.14,
//! INV-KMS-09/10/13/14/31/39; CT-KMS-10 development-peer smoke; SEAM-12 CT-NET-28 loopback).
//!
//! **Level: unit / engine harness, never HA evidence (SEAM-22 INV-KMS-25).** Every member here runs on one host as a
//! process; member B's state directory is a copy of member A's (one authority, as the kms-core engine harness does).
//!
//! The bed: one development genesis (`src/test_fixtures.rs`), a real development root issuing every leaf (the
//! `kms.local` leaf, each member's `kms`-plane leaf on `kms.peer`, the storage client's leaf), a fixture SEAM-13
//! admission signer whose §3.15a signers file every process reads, its signed `kms` service decisions for each
//! member's `kms.peer` leaf (audience `peers`), and a development members file (`nv-stx.kms-peer-members.v1`) naming
//! A and B (and one removed member ID R). A is started unsealed (its officer share on descriptor 3) with
//! `--peer-unseal true` and `kms.peer` on 127.0.0.1; B is started sealed (`--agent-uid`) with
//! `--peer-unseal-from` A.
//!
//! Oracles: B's own `STATUS=` lines on a test-owned `NOTIFY_SOCKET` and B's `kms.local` (the real lease client acquires
//! a lease only from an unsealed member; a sealed one refuses `HELLO` with `KEY_UNAVAILABLE`); and the wire, read by
//! a development peer in this process (the "dev peer process" of CT-KMS-10) that speaks `nvkms-peer/1` with kms-core's
//! own codecs: whether A answers its hello and whether any `UNSEAL_TRANSFER` (decoded by kms-core's
//! `receive_transfer`, so it is ARR and SEKs echoing this request's nonce) ever arrives. Each DENY case is paired in
//! the same test with the valid development peer on the same A, which does receive a transfer, so the one fact the
//! case changes is the cause. The binary installs no tracing subscriber (`src/main.rs`), so A's `warn` line that
//! names each refusal is not an observable here: the refusal is proved from the wire and B's state, its cause from
//! the paired control.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

#[allow(dead_code)]
#[path = "../src/test_fixtures.rs"]
mod test_fixtures;

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_config::instance_token::{INSTANCE_TOKEN_ENV, InstanceToken};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevLeaf, DevRoot, dev_cluster, dev_svc_uri, pop_message};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::{kms_client_config_pinned_uri, kms_crypto_provider, kms_server_config};
use nv_stx_kms_client::lease::LeaseRequest;
use nv_stx_kms_client::session::{ClientError, HelloParams, KmsSession, LocalKmsConfig};
use nv_stx_kms_core::consensus::peer::{
    PEER_ALPN, PEER_HEADER_LEN, PeerFrameHeader, PeerFrameType, PeerHelloView,
};
use nv_stx_kms_core::consensus::peer_net::{decode_hello, encode_hello};
use nv_stx_kms_core::seal::manifest::UnsealManifest;
use nv_stx_kms_core::seal::peer_unseal::{TransferBody, UnsealRequest, receive_transfer};
use nv_stx_kms_core::state::records::TrustDomain;
use nv_stx_kms_proto::lease_types::KeySelector;
use nv_stx_kms_proto::messages::NODE_MODE_DEVELOPMENT;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_locks::MonotonicClock;
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{InstanceId, KeyAuthorityId, KmsMemberId, NodeId};
use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, NamedGroup, RootCertStore, ServerConnection,
    StreamOwned,
};

use test_fixtures::{AdmissionFixture, DEV, Fixture, Scratch, genesis, pem, random16, write_file};

const READY_WITHIN: Duration = Duration::from_secs(30);
/// How long B is watched for a switch to unsealed that must not come (its dial and refusal take well under a second).
const STAYS_SEALED_FOR: Duration = Duration::from_secs(4);
const UNSEALED_STATUS: &[u8] = b"STATUS=unsealed: kms.local serves key operations";

// ---------------------------------------------------------------------------------------------------------------
// PKI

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

/// A development leaf for `role` on `node` (`role/<role>` identity URI), with its PKCS#8 key.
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

/// One member's `kms`-plane identity: its leaf, key, the leaf's SPKI hash, and its files.
struct PeerId {
    member: [u8; 16],
    cert: CertificateDer<'static>,
    key: Vec<u8>,
    spki: [u8; 32],
    chain_file: PathBuf,
    key_file: PathBuf,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn member_hex(m: &[u8; 16]) -> String {
    hex(m)
}

// ---------------------------------------------------------------------------------------------------------------
// the bed

/// The running binary; killed and reaped on drop.
struct Serve(Child);

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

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

/// A free loopback port (bound and released; the serve under test binds it next).
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Copies the directory tree `from` to `to` with each entry's mode (member B's state = a copy of A's).
fn copy_tree(from: &Path, to: &Path) {
    let mode = fs::metadata(from).unwrap().permissions().mode();
    fs::DirBuilder::new()
        .mode(mode & 0o7777)
        .create(to)
        .unwrap();
    fs::set_permissions(to, fs::Permissions::from_mode(mode & 0o7777)).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let ft = e.file_type().unwrap();
        let dst = to.join(e.file_name());
        if ft.is_dir() {
            copy_tree(&e.path(), &dst);
        } else if ft.is_file() {
            fs::copy(e.path(), &dst).unwrap();
        }
    }
}

/// Everything shared by the processes of one test.
struct Bed {
    scratch: Scratch,
    fixture: Fixture,
    root: DevRoot,
    node: NodeId,
    /// A's state.
    state_a: PathBuf,
    /// A copy of A's state taken right after genesis, before any process starts: each B's state is a copy of it.
    state_template: PathBuf,
    ausk_public: PathBuf,
    share: PathBuf,
    signers: PathBuf,
    cluster_hex: String,
    /// The kms.local leaf and key (every member presents the same `role/kms` identity on kms.local).
    local_chain: PathBuf,
    local_key: PathBuf,
    root_pem: PathBuf,
    /// The storage client of kms.local.
    client_chain: Vec<CertificateDer<'static>>,
    client_key: Vec<u8>,
    client_decision: Vec<u8>,
    /// Members A and B, and a third identity G (a `kms` leaf of the same root that no members file names).
    a: PeerId,
    b: PeerId,
    g: PeerId,
    /// A removed member ID.
    removed: [u8; 16],
    /// Signed `kms` decisions (audience `peers`) for each member's kms.peer leaf, and their admission IDs.
    decision_a: (Vec<u8>, [u8; 16]),
    decision_b: (Vec<u8>, [u8; 16]),
    decision_g: (Vec<u8>, [u8; 16]),
    manifest: UnsealManifest,
}

impl Bed {
    fn new(tag: &str) -> Bed {
        let scratch = Scratch::new(tag);
        let dir = scratch.0.clone();
        let state_a = dir.join("state-a");
        fs::DirBuilder::new().mode(0o700).create(&state_a).unwrap();
        let fixture = genesis(&state_a, DEV);
        let state_template = dir.join("state-template");
        copy_tree(&state_a, &state_template);
        let ausk_public = dir.join("ausk.pub");
        write_file(&ausk_public, &fixture.ausk_public, 0o644);
        assert_eq!(fixture.shares.len(), 1, "harness: a 1-of-1 genesis");
        let share = dir.join("share-0");
        write_file(&share, &fixture.shares[0], 0o600);
        let manifest = UnsealManifest::from_cbe_bytes(
            &fs::read(state_a.join("unseal").join("manifest.v1")).unwrap(),
        )
        .unwrap();
        let root = DevRoot::create(&dir.join("dev-identity"), IssueTime(now_s())).unwrap();
        let node = NodeId::from_bytes(fixture.node).unwrap();
        let root_pem = dir.join("root.pem");
        write_file(
            &root_pem,
            pem("CERTIFICATE", root.certificate().as_ref()).as_bytes(),
            0o644,
        );
        let (local_leaf, local_key) = dev_leaf(&root, &node, ServiceRole::Kms);
        let local_chain = dir.join("local-chain.pem");
        write_file(
            &local_chain,
            pem("CERTIFICATE", local_leaf.cert_der.as_ref()).as_bytes(),
            0o644,
        );
        let local_key_file = dir.join("local-key.pem");
        write_file(
            &local_key_file,
            pem("PRIVATE KEY", &local_key).as_bytes(),
            0o600,
        );
        let peer = |name: &str| {
            let (leaf, key) = dev_leaf(&root, &node, ServiceRole::Kms);
            let chain_file = dir.join(format!("peer-{name}-chain.pem"));
            write_file(
                &chain_file,
                pem("CERTIFICATE", leaf.cert_der.as_ref()).as_bytes(),
                0o644,
            );
            let key_file = dir.join(format!("peer-{name}-key.pem"));
            write_file(&key_file, pem("PRIVATE KEY", &key).as_bytes(), 0o600);
            PeerId {
                member: random16(),
                spki: leaf_spki_sha256(leaf.cert_der.as_ref()).unwrap(),
                cert: leaf.cert_der,
                key,
                chain_file,
                key_file,
            }
        };
        let (a, b, g) = (peer("a"), peer("b"), peer("g"));
        let cluster = *dev_cluster(&node).unwrap().as_bytes();
        let adm = AdmissionFixture::new(root.trust_domain(), cluster);
        let signers = dir.join("signers.cbor");
        write_file(&signers, &adm.signers_file(), 0o644);
        let (client_leaf, client_key) = dev_leaf(&root, &node, ServiceRole::Storage);
        let client_spki = leaf_spki_sha256(client_leaf.cert_der.as_ref()).unwrap();
        let client_decision = adm.service(fixture.node, ServiceRole::Storage, client_spki);
        let peer_decision = |spki: [u8; 32]| {
            let mut d = adm.decision(fixture.node, ServiceRole::Kms, spki);
            d.common.audience = vec!["peers".to_owned()];
            (adm.sign(&d), d.common.admission_id)
        };
        let (decision_a, decision_b, decision_g) = (
            peer_decision(a.spki),
            peer_decision(b.spki),
            peer_decision(g.spki),
        );
        Bed {
            fixture,
            node,
            state_a,
            state_template,
            ausk_public,
            share,
            signers,
            cluster_hex: hex(&cluster),
            local_chain,
            local_key: local_key_file,
            root_pem,
            client_chain: vec![client_leaf.cert_der],
            client_key,
            client_decision,
            a,
            b,
            g,
            removed: random16(),
            decision_a,
            decision_b,
            decision_g,
            manifest,
            root,
            scratch,
        }
    }

    fn dir(&self) -> &Path {
        &self.scratch.0
    }

    fn trust_domain(&self) -> &str {
        self.root.trust_domain()
    }

    /// The `role/kms` identity URI every `kms` leaf of this bed carries (one node).
    fn kms_uri(&self) -> String {
        dev_svc_uri(self.trust_domain(), &self.node, ServiceRole::Kms).unwrap()
    }

    /// A members file naming `members` (each with its decision's admission ID) and the removed ID.
    fn members_file(&self, name: &str, members: &[(&PeerId, [u8; 16])]) -> PathBuf {
        let list: Vec<serde_json::Value> = members
            .iter()
            .map(|(p, admission)| {
                serde_json::json!({
                    "member_id": member_hex(&p.member),
                    "kms_cert_spki_sha256": hex(&p.spki),
                    "admission_id": hex(admission),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "format": "nv-stx.kms-peer-members.v1",
            "trust_domain": self.trust_domain(),
            "members": list,
            "removed": [member_hex(&self.removed)],
        });
        let p = self.dir().join(format!("members-{name}.json"));
        write_file(&p, serde_json::to_vec(&doc).unwrap().as_slice(), 0o644);
        p
    }

    /// The default membership: A and B.
    fn members_ab(&self, name: &str) -> PathBuf {
        self.members_file(
            name,
            &[(&self.a, self.decision_a.1), (&self.b, self.decision_b.1)],
        )
    }

    fn decision_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.dir().join(format!("decision-{name}.cbor"));
        write_file(&p, bytes, 0o644);
        p
    }

    /// The common `serve` arguments of a member named `name` (state, kms.local, admission, the peer identity set).
    fn base_args(
        &self,
        name: &str,
        state: &Path,
        id: &PeerId,
        decision: &[u8],
        members: &Path,
    ) -> (Vec<OsString>, PathBuf) {
        let run = self.dir().join(format!("run-{name}"));
        fs::DirBuilder::new().mode(0o755).create(&run).unwrap();
        fs::set_permissions(&run, fs::Permissions::from_mode(0o755)).unwrap();
        let own = fs::metadata(self.dir()).unwrap();
        let socket = run.join("kms").join("local.sock");
        let decision_file = self.decision_file(name, decision);
        let mut v: Vec<OsString> = Vec::new();
        let mut push = |a: &str, x: &dyn AsRef<std::ffi::OsStr>| {
            v.push(a.into());
            v.push(x.as_ref().to_owned());
        };
        push("--state-dir", &state);
        push("--ausk-public", &self.ausk_public);
        push("--separation", &"dpu");
        push("--cert-chain", &self.local_chain);
        push("--key-file", &self.local_key);
        push("--client-ca", &self.root_pem);
        push("--client-uid", &own.uid().to_string());
        push("--client-group", &group_name(own.gid()));
        push("--socket", &socket);
        push("--admission-signers", &self.signers);
        push("--admission-trust-domain", &self.trust_domain());
        push("--admission-cluster-id", &self.cluster_hex);
        push("--member-id", &member_hex(&id.member));
        push("--peer-cert-chain", &id.chain_file);
        push("--peer-key-file", &id.key_file);
        push("--peer-ca", &self.root_pem);
        push("--peer-admission-result", &decision_file);
        push("--peer-members", &members);
        (v, socket)
    }

    /// Starts A: unsealed (its share on descriptor 3), `kms.peer` on 127.0.0.1, `--peer-unseal` as given.
    fn start_a(&self, peer_unseal: bool) -> Member {
        let listen = SocketAddr::from(([127, 0, 0, 1], free_port()));
        let (args, socket) = self.a_args(listen, peer_unseal);
        let (m, listen) = spawn_on_free_port(
            self.dir(),
            "a",
            args,
            Some(&self.share),
            socket,
            listen,
            free_port,
        );
        Member {
            peer_addr: Some(listen),
            ..m
        }
    }

    /// A's arguments with `kms.peer` on `listen` (interface `lo`).
    fn a_args(&self, listen: SocketAddr, peer_unseal: bool) -> (Vec<OsString>, PathBuf) {
        let members = self.members_ab("a");
        let (mut args, socket) =
            self.base_args("a", &self.state_a, &self.a, &self.decision_a.0, &members);
        for (k, v) in [
            ("--peer-listen", listen.to_string()),
            ("--peer-interface", "lo".to_owned()),
            ("--peer-unseal", peer_unseal.to_string()),
        ] {
            args.push(k.into());
            args.push(v.into());
        }
        (args, socket)
    }

    /// Starts a sealed member B (state = a copy of A's genesis) dialling `giver` for U1 peer unseal, with membership
    /// file `members`.
    fn start_b(&self, name: &str, giver: SocketAddr, members: &Path) -> Member {
        let state = self.dir().join(format!("state-{name}"));
        copy_tree(&self.state_template, &state);
        let (mut args, socket) = self.base_args(name, &state, &self.b, &self.decision_b.0, members);
        let own = fs::metadata(self.dir()).unwrap();
        let run = socket.parent().unwrap().parent().unwrap().to_path_buf();
        for (k, v) in [
            ("--peer-unseal-from", giver.to_string()),
            ("--peer-unseal-from-uri", self.kms_uri()),
            ("--agent-uid", own.uid().to_string()),
            ("--agent-group", group_name(own.gid())),
            (
                "--supervisor-socket",
                run.join("supervisor/kms/supervisor.sock")
                    .display()
                    .to_string(),
            ),
        ] {
            args.push(k.into());
            args.push(v.into());
        }
        spawn(self.dir(), name, &args, None, socket)
    }

    /// The kms.local client of member `m`, pinned to the bed's root and the node's `role/kms` identity.
    fn local_client(&self, m: &Member) -> LocalKmsConfig {
        LocalKmsConfig {
            socket: m.socket.clone(),
            pinned_root: self.root.certificate(),
            expected_kms_uri: self.kms_uri(),
            chain: self.client_chain.clone(),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.client_key.clone())).into(),
            io_timeout: Duration::from_secs(10),
            call_deadline_ms: 5_000,
        }
    }

    fn local_hello(&self) -> HelloParams {
        let f = &self.fixture;
        HelloParams {
            scope: f.scope,
            role: KmsClientRole::Storage,
            node_id: self.node,
            instance_id: InstanceId::from_bytes(f.instance).unwrap(),
            instance_generation: 1,
            admission_result: self.client_decision.clone(),
            node_mode: NODE_MODE_DEVELOPMENT,
            development_epoch: 1,
            software_digest: [7u8; 32],
            purposes: vec![KeyPurpose::ObjectRecord],
            last_revocation_seq: 0,
            lb_ingress: vec![],
        }
    }

    /// One storage session on `m`'s kms.local and one `object-record` lease (the observable of an unsealed member).
    fn acquire(&self, m: &Member) -> Result<(), ClientError> {
        let mut s = KmsSession::connect(&self.local_client(m), self.local_hello())?;
        let mut req = LeaseRequest::new(
            self.fixture.domain,
            KeySelector::CurrentForWrite,
            KeyOps::WRAP.union(KeyOps::UNWRAP),
            ReleaseMode::PrewrappedPool,
            600_000,
        )
        .unwrap();
        s.acquire(
            &mut req,
            [1u8; 32],
            &ManualClock(AtomicU64::new(9_000_000_000)),
        )
        .map(|_| ())
    }

    /// The hello of the development peer claiming member `member`, as A's own authority, epoch and trust domain.
    fn dev_hello(&self, member: [u8; 16], decision: &[u8]) -> PeerHelloView {
        PeerHelloView {
            authority_id: KeyAuthorityId::from_bytes(self.manifest.authority_id.0).unwrap(),
            epoch: self.manifest.epoch,
            member_id: KmsMemberId::from_bytes(member).unwrap(),
            trust_domain: TrustDomain::new(self.trust_domain()).unwrap(),
            admission_result: decision.to_vec(),
        }
    }

    /// A `kms-mtls-v1` client presenting `id`'s leaf, pinning the bed's `role/kms` identity, ALPN `nvkms-peer/1`.
    fn peer_client(&self, id: &PeerId) -> ClientConfig {
        let mut c = kms_client_config_pinned_uri(
            self.root.certificate(),
            &self.kms_uri(),
            vec![id.cert.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.key.clone())),
        )
        .unwrap();
        c.alpn_protocols = vec![PEER_ALPN.to_vec()];
        c
    }
}

struct ManualClock(AtomicU64);

impl MonotonicClock for ManualClock {
    fn boottime_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// One running member: its process, its notify socket and its kms.local path.
struct Member {
    _serve: Serve,
    notify: UnixDatagram,
    socket: PathBuf,
    peer_addr: Option<SocketAddr>,
}

impl Member {
    /// Whether a `STATUS=` line equal to [`UNSEALED_STATUS`] arrives within `within`.
    fn unsealed_within(&self, within: Duration) -> bool {
        let started = Instant::now();
        let mut buf = [0u8; 512];
        while started.elapsed() < within {
            match self.notify.recv(&mut buf) {
                Ok(n)
                    if buf[..n]
                        .split(|b| *b == b'\n')
                        .any(|l| l == UNSEALED_STATUS) =>
                {
                    return true;
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!("harness: NOTIFY_SOCKET: {e}"),
            }
        }
        false
    }
}

/// Spawns `serve` with `args` (and, with `share`, the officer share on descriptor 3), and waits for `READY=1`.
fn spawn(
    dir: &Path,
    name: &str,
    args: &[OsString],
    share: Option<&Path>,
    socket: PathBuf,
) -> Member {
    try_spawn(dir, name, args, share, socket).unwrap_or_else(|(status, stderr)| {
        panic!("nv-stx-kms serve ({name}) exited before READY=1: {status}; stderr: {stderr}")
    })
}

/// How many times a member is started on a fresh port when its `kms.peer` bind finds the port taken.
const PORT_ATTEMPTS: usize = 3;

/// Starts a member with `kms.peer` on a fresh loopback port from `pick`, `args` carrying the first attempt's
/// `--peer-listen` (`listen`). The port is chosen by binding port 0 and releasing it, so another process can take it
/// before `serve` binds it; a start whose stderr says the address is in use is retried on a fresh port, at most
/// [`PORT_ATTEMPTS`] times. Any other early exit fails the test.
fn spawn_on_free_port(
    dir: &Path,
    name: &str,
    mut args: Vec<OsString>,
    share: Option<&Path>,
    socket: PathBuf,
    mut listen: SocketAddr,
    pick: impl Fn() -> u16,
) -> (Member, SocketAddr) {
    for attempt in 1..=PORT_ATTEMPTS {
        match try_spawn(dir, name, &args, share, socket.clone()) {
            Ok(m) => return (m, listen),
            // the port was taken between its release and serve's bind: a fresh one
            Err((_, stderr))
                if attempt < PORT_ATTEMPTS && stderr.contains("Address already in use") =>
            {
                listen.set_port(pick());
                let at = args
                    .iter()
                    .position(|a| a == "--peer-listen")
                    .expect("harness: --peer-listen in the arguments");
                args[at + 1] = listen.to_string().into();
            }
            Err((status, stderr)) => {
                panic!(
                    "nv-stx-kms serve ({name}) exited before READY=1: {status}; stderr: {stderr}"
                )
            }
        }
    }
    unreachable!("the last attempt returns or panics")
}

/// [`spawn`], answering an exit before `READY=1` with the exit status and `serve`'s stderr (kept in
/// `<dir>/stderr-<name>.log`) instead of panicking.
fn try_spawn(
    dir: &Path,
    name: &str,
    args: &[OsString],
    share: Option<&Path>,
    socket: PathBuf,
) -> Result<Member, (std::process::ExitStatus, String)> {
    let notify_path = dir.join(format!("notify-{name}.sock"));
    // a retried start binds its notify socket again
    let _ = fs::remove_file(&notify_path);
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    let stderr_path = dir.join(format!("stderr-{name}.log"));
    notify
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut cmd = Command::new("/bin/sh");
    match share {
        Some(share) => {
            // SEAM-22 INV-KMS-13: the share reaches serve only on an inherited descriptor, never as an argument
            cmd.arg("-c")
                .arg(r#"share=$1; shift; exec "$0" "$@" 3<"$share""#)
                .arg(env!("CARGO_BIN_EXE_nv-stx-kms"))
                .arg(share)
                .args(["serve", "--share-fd", "3"]);
        }
        None => {
            cmd.arg("-c")
                .arg(r#"exec "$0" "$@""#)
                .arg(env!("CARGO_BIN_EXE_nv-stx-kms"))
                .arg("serve");
        }
    }
    let child = cmd
        .args(args)
        .env("NOTIFY_SOCKET", &notify_path)
        .env(
            INSTANCE_TOKEN_ENV,
            InstanceToken::generate().unwrap().env_value(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&stderr_path).unwrap())
        .spawn()
        .unwrap();
    let mut serve = Serve(child);
    let started = Instant::now();
    let mut buf = [0u8; 512];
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
            return Err((status, fs::read_to_string(&stderr_path).unwrap_or_default()));
        }
        assert!(
            started.elapsed() < READY_WITHIN,
            "harness: no READY=1 from serve ({name}) within {READY_WITHIN:?}"
        );
    }
    Ok(Member {
        _serve: serve,
        notify,
        socket,
        peer_addr: None,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// the development peer (nvkms-peer/1 with kms-core's codecs)

type Tls<C> = StreamOwned<C, TcpStream>;

fn dial(addr: SocketAddr, cfg: ClientConfig) -> io::Result<Tls<ClientConnection>> {
    let sock = TcpStream::connect(addr)?;
    sock.set_read_timeout(Some(Duration::from_secs(10)))?;
    sock.set_write_timeout(Some(Duration::from_secs(10)))?;
    let conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from("kms.peer").unwrap())
        .map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(tls)
}

fn send_frame(w: &mut impl Write, t: PeerFrameType, body: &[u8]) -> io::Result<()> {
    let h = PeerFrameHeader {
        frame_type: t,
        body_len: u32::try_from(body.len()).unwrap(),
    }
    .encode()
    .unwrap();
    w.write_all(&h)?;
    w.write_all(body)?;
    w.flush()
}

/// The next frame (its header checked by kms-core's decoder), or `None` once the far end closed or the stream failed.
fn recv_frame(r: &mut impl Read) -> Option<(PeerFrameType, Vec<u8>)> {
    let mut head = [0u8; PEER_HEADER_LEN];
    r.read_exact(&mut head).ok()?;
    let h = PeerFrameHeader::decode(&head).expect("the member sends only well-formed headers");
    let mut body = vec![0u8; usize::try_from(h.body_len).unwrap()];
    r.read_exact(&mut body).ok()?;
    Some((h.frame_type, body))
}

/// What one development-peer session against a giver saw.
#[derive(Debug, PartialEq, Eq)]
enum Saw {
    /// The giver answered the hello with `PEER_HELLO_ACK`, then closed without an `UNSEAL_TRANSFER`.
    AckThenNothing,
    /// The giver answered and sent an `UNSEAL_TRANSFER` that kms-core decodes (ARR, SEKs, this request's nonce).
    Transfer,
    /// No `PEER_HELLO_ACK`.
    NoAck,
}

/// The development peer: presents `id`'s leaf, sends `hello`, then an `UNSEAL_REQUEST` naming `hello`'s member for
/// the manifest's recovery generation, and reports what came back.
fn dev_peer(b: &Bed, giver: SocketAddr, id: &PeerId, hello: &PeerHelloView) -> Saw {
    let mut tls = dial(giver, b.peer_client(id)).expect("the hybrid handshake succeeds");
    send_frame(
        &mut tls,
        PeerFrameType::PeerHello,
        &encode_hello(hello).unwrap(),
    )
    .unwrap();
    match recv_frame(&mut tls) {
        Some((PeerFrameType::PeerHelloAck, body)) => {
            let ack = decode_hello(&body).unwrap();
            assert_eq!(
                ack.member_id.as_bytes(),
                &b.a.member,
                "the giver's hello names A"
            );
        }
        _ => return Saw::NoAck,
    }
    let mut nonce = [0u8; 32];
    SystemRandom::new().fill(&mut nonce).unwrap();
    let req = UnsealRequest {
        member_id: hello.member_id,
        recovery_generation_known: b.manifest.recovery_generation,
        sek_generation_known: 1,
        nonce,
    };
    // a refused session may already be closed: a failed write is the same outcome as a close
    let _ = send_frame(&mut tls, PeerFrameType::UnsealRequest, &req.encode());
    match recv_frame(&mut tls) {
        None => Saw::AckThenNothing,
        Some((PeerFrameType::UnsealTransfer, body)) => {
            // SEAM-22 INV-KMS-10: kms-core's own decode: ARR, the SEKs and this request's nonce echoed (this
            // harness peer's own copy of the body is test memory; the product receiver reads into a locked slot)
            let mut locked = TransferBody::locked(body.len()).expect("HARNESS: a locked body");
            locked
                .fill(|d| d.copy_from_slice(&body))
                .expect("HARNESS: the locked body takes the received bytes");
            receive_transfer(locked, &nonce).expect("a well-formed transfer for this request");
            Saw::Transfer
        }
        Some((t, _)) => panic!("unexpected {t:?} from the giver"),
    }
}

/// The valid development peer: B's leaf, B's member ID and B's decision.
fn valid_hello(b: &Bed) -> PeerHelloView {
    b.dev_hello(b.b.member, &b.decision_b.0)
}

/// One CT-KMS-10 DENY case against an A started with `--peer-unseal true`: the valid development peer on the same A
/// receives a transfer (the paired control), and the one changed fact (`hello` and the leaf `id`) gets the hello
/// answered and then no `UNSEAL_TRANSFER`.
fn deny_case(tag: &str, change: impl FnOnce(&Bed) -> (PeerHelloView, bool)) {
    let b = Bed::new(tag);
    let a = b.start_a(true);
    let giver = a.peer_addr.unwrap();
    assert_eq!(
        dev_peer(&b, giver, &b.b, &valid_hello(&b)),
        Saw::Transfer,
        "the paired control: the valid development peer is given ARR and its SEKs"
    );
    let (hello, use_g_leaf) = change(&b);
    let id = if use_g_leaf { &b.g } else { &b.b };
    assert_eq!(
        dev_peer(&b, giver, id, &hello),
        Saw::AckThenNothing,
        "{tag}: admission refuses the peer and no UNSEAL_TRANSFER is sent"
    );
    // and the giver still serves the valid peer afterwards (the refusal closed only that session)
    assert_eq!(dev_peer(&b, giver, &b.b, &valid_hello(&b)), Saw::Transfer);
}

// ---------------------------------------------------------------------------------------------------------------
// ALLOW

/// ALLOW (keys: SEAM-22 INV-KMS-09/10/14): A unsealed by its officer share with `--peer-unseal true`; B started sealed
/// with a copy of A's state and `--peer-unseal-from` A. Before: B's kms.local refuses `HELLO` with `KEY_UNAVAILABLE`
/// (sealed). B dials A, both admit each other, A sends `UNSEAL_TRANSFER`, B opens its own store with it and switches to
/// unsealed (`STATUS=unsealed`), and the real lease client acquires a lease from B's kms.local. Engine-harness evidence
/// on one host, never HA.
#[test]
fn allow_a_sealed_member_is_unsealed_by_an_admitted_giver() {
    let b = Bed::new("peer-allow");
    let a = b.start_a(true);
    b.acquire(&a)
        .expect("A, unsealed by its officer share, serves");
    let members = b.members_ab("b");
    let m = b.start_b("b", a.peer_addr.unwrap(), &members);
    assert!(
        m.unsealed_within(READY_WITHIN),
        "B reports unsealed after the peer unseal"
    );
    b.acquire(&m)
        .expect("B serves a lease once unsealed by its peer");
}

// ---------------------------------------------------------------------------------------------------------------
// DENY (CT-KMS-10 development-peer smoke)

/// DENY: a development peer whose hello carries no admission decision (check 2).
#[test]
fn deny_a_peer_with_no_decision() {
    deny_case("peer-deny-nodecision", |b| {
        (b.dev_hello(b.b.member, &[]), false)
    });
}

/// DENY: a peer presenting a valid decision bound to another leaf's SPKI (A's own kms.peer leaf): key 33 is not this
/// session's peer leaf (check 2, INV-KMS-39: never a bearer decision).
#[test]
fn deny_a_peer_whose_decision_is_for_another_spki() {
    deny_case("peer-deny-spki", |b| {
        (b.dev_hello(b.b.member, &b.decision_a.0), false)
    });
}

/// DENY: a peer claiming the removed member ID R (check 4; INV-KMS-24, removed IDs never return).
#[test]
fn deny_a_removed_member_id() {
    deny_case("peer-deny-removed", |b| {
        (b.dev_hello(b.removed, &b.decision_b.0), false)
    });
}

/// DENY: a peer at another `AuthorityEpoch` (check 5).
#[test]
fn deny_a_peer_at_another_epoch() {
    deny_case("peer-deny-epoch", |b| {
        let mut h = valid_hello(b);
        h.epoch = h.epoch.wrapping_add(1);
        (h, false)
    });
}

/// DENY: a peer naming another trust domain in its hello (check 6), with a decision valid in A's.
#[test]
fn deny_a_peer_of_another_trust_domain() {
    deny_case("peer-deny-domain", |b| {
        let mut h = valid_hello(b);
        h.trust_domain = TrustDomain::new("dev-otherdomain").unwrap();
        (h, false)
    });
}

/// DENY: a `kms` leaf of the same root with its own valid decision that no members file names (check 3).
#[test]
fn deny_a_card_that_is_not_a_member() {
    deny_case("peer-deny-notmember", |b| {
        (b.dev_hello(random16(), &b.decision_g.0), true)
    });
}

/// DENY (OD-KMS-05 policy): A started with `--peer-unseal false` keeps no ARR. The valid development peer is admitted
/// (its hello is answered) and gets no `UNSEAL_TRANSFER`; a real sealed B dialling A stays sealed (no `STATUS=unsealed`,
/// and its kms.local refuses `HELLO` with `KEY_UNAVAILABLE`). PRESERVE: the same A still serves its own kms.local.
#[test]
fn deny_a_giver_under_peer_unseal_false_gives_nothing() {
    let b = Bed::new("peer-deny-policy");
    let a = b.start_a(false);
    let giver = a.peer_addr.unwrap();
    assert_eq!(
        dev_peer(&b, giver, &b.b, &valid_hello(&b)),
        Saw::AckThenNothing
    );
    let members = b.members_ab("b");
    let m = b.start_b("b", giver, &members);
    assert!(!m.unsealed_within(STAYS_SEALED_FOR), "B stays sealed");
    assert_sealed(&b, &m);
    b.acquire(&a).expect("A itself still serves");
}

/// B's kms.local refuses a key operation as sealed.
fn assert_sealed(b: &Bed, m: &Member) {
    match KmsSession::connect(&b.local_client(m), b.local_hello()) {
        Err(ClientError::SessionClosed(status)) => {
            assert_eq!(
                status,
                u32::from(KeyStatus::KeyUnavailable.code()),
                "sealed"
            );
        }
        Err(other) => panic!("expected the sealed refusal, got {other:?}"),
        Ok(_) => panic!("a sealed member admitted a session"),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// DENY on the receiving side

/// A test giver on 127.0.0.1 presenting identity `id` and answering one hello with `hello`; reports whether the dialling
/// member then sent an `UNSEAL_REQUEST` (and for which member).
fn test_giver(
    b: &Bed,
    id: &PeerId,
    hello: PeerHelloView,
) -> (SocketAddr, std::thread::JoinHandle<Option<[u8; 16]>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(b.root.certificate()).unwrap();
    let mut cfg = kms_server_config(
        vec![id.cert.clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.key.clone())),
        Arc::new(roots),
    )
    .unwrap();
    cfg.alpn_protocols = vec![PEER_ALPN.to_vec()];
    let cfg = Arc::new(cfg);
    let h = std::thread::spawn(move || {
        let (sock, _) = l.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), sock);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        let (t, _) = recv_frame(&mut tls).expect("the member's PEER_HELLO");
        assert_eq!(t, PeerFrameType::PeerHello);
        send_frame(
            &mut tls,
            PeerFrameType::PeerHelloAck,
            &encode_hello(&hello).unwrap(),
        )
        .unwrap();
        match recv_frame(&mut tls) {
            None => None,
            Some((PeerFrameType::UnsealRequest, body)) => {
                Some(*UnsealRequest::decode(&body).unwrap().member_id.as_bytes())
            }
            Some((t, _)) => panic!("unexpected {t:?} from the member"),
        }
    });
    (addr, h)
}

/// DENY on B's side (INV-KMS-09, both ends): a giver presenting a `kms` leaf of the same root, with its own valid
/// decision, that B's members file does not name is refused before B sends `UNSEAL_REQUEST`; B stays sealed. ALLOW
/// (the paired control): the same giver, named in a second B's members file, does receive that B's `UNSEAL_REQUEST`
/// (it then closes, and that B stays sealed too: the test giver holds no ARR).
#[test]
fn deny_the_receiver_refuses_a_giver_that_is_not_a_member() {
    let b = Bed::new("peer-deny-giver");
    let giver_hello = b.dev_hello(b.g.member, &b.decision_g.0);
    let (addr, seen) = test_giver(&b, &b.g, giver_hello.clone());
    let members = b.members_ab("b1");
    let m = b.start_b("b1", addr, &members);
    assert_eq!(
        seen.join().unwrap(),
        None,
        "no UNSEAL_REQUEST to a giver that is not a member"
    );
    assert!(!m.unsealed_within(Duration::from_millis(500)));
    assert_sealed(&b, &m);
    // the control: G named as a member
    let (addr, seen) = test_giver(&b, &b.g, giver_hello);
    let members = b.members_file("b2", &[(&b.g, b.decision_g.1), (&b.b, b.decision_b.1)]);
    let m2 = b.start_b("b2", addr, &members);
    assert_eq!(
        seen.join().unwrap(),
        Some(b.b.member),
        "an admitted giver receives B's UNSEAL_REQUEST, naming B"
    );
    assert!(!m2.unsealed_within(Duration::from_millis(500)));
}

// ---------------------------------------------------------------------------------------------------------------
// CT-NET-28 loopback

/// SEAM-12 CT-NET-28 on `kms.peer` (loopback, unit level): a classical-only client (TLS 1.3, `X25519` only) is
/// refused in the handshake; the hybrid client negotiates exactly `X25519MLKEM768` with `TLS_AES_256_GCM_SHA384`; a
/// hybrid client that would resume gets a full handshake again (no tickets, no session cache: never a resumption
/// without a fresh (EC)DHE exchange); a hybrid client without ALPN `nvkms-peer/1` gets no answer to its hello.
#[test]
fn ct_net_28_kms_peer_accepts_only_the_hybrid_profile() {
    let b = Bed::new("peer-ct-net-28");
    let a = b.start_a(true);
    let giver = a.peer_addr.unwrap();
    // classical only: same suite, the one classical group
    let classical = {
        let mut p = kms_crypto_provider();
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let p = Arc::new(p);
        let mut roots = RootCertStore::empty();
        roots.add(b.root.certificate()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&p),
        )
        .build()
        .unwrap();
        let mut c = ClientConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_webpki_verifier(verifier)
            .with_client_auth_cert(
                vec![b.b.cert.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(b.b.key.clone())),
            )
            .unwrap();
        c.alpn_protocols = vec![PEER_ALPN.to_vec()];
        c
    };
    assert!(
        dial(giver, classical).is_err(),
        "a classical-only client is refused in the handshake"
    );
    // hybrid, with a session cache on the client: two full handshakes
    let mut hybrid = b.peer_client(&b.b);
    hybrid.resumption = Resumption::in_memory_sessions(8);
    for _ in 0..2 {
        let mut tls = dial(giver, hybrid.clone()).expect("the hybrid client is accepted");
        assert_eq!(
            tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            tls.conn.negotiated_cipher_suite().map(|s| s.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        assert_eq!(tls.conn.alpn_protocol(), Some(PEER_ALPN));
        assert_eq!(
            tls.conn.handshake_kind(),
            Some(HandshakeKind::Full),
            "never resumed"
        );
        // the session is a real one: the hello is answered
        send_frame(
            &mut tls,
            PeerFrameType::PeerHello,
            &encode_hello(&valid_hello(&b)).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            recv_frame(&mut tls),
            Some((PeerFrameType::PeerHelloAck, _))
        ));
    }
    // no ALPN: the member closes before any frame
    let mut no_alpn = b.peer_client(&b.b);
    no_alpn.alpn_protocols.clear();
    let mut tls = dial(giver, no_alpn).expect("the handshake itself completes");
    let _ = send_frame(
        &mut tls,
        PeerFrameType::PeerHello,
        &encode_hello(&valid_hello(&b)).unwrap(),
    );
    assert!(
        recv_frame(&mut tls).is_none(),
        "no answer without ALPN nvkms-peer/1"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// the bind: SEAM-12 INV-NET-01 (CT-NET-01) on the loopback; CT-NET-29's Fabric/ClientRdma half stays multi-card

/// A port free on 127.0.0.2 at the time of the call (bound and released), whose 127.0.0.1 twin the caller keeps: the
/// returned socket is bound to 127.0.0.1 on that port and never listens, so no other test or process can listen
/// there while it lives (its bind would fail), a connect to it is still refused, and `/proc/net/tcp` lists no
/// LISTEN row for it.
fn free_port_on_both() -> (u16, rustix::fd::OwnedFd) {
    use rustix::net::{AddressFamily, SocketType, bind, socket};
    for _ in 0..64 {
        let port = TcpListener::bind("127.0.0.2:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let guard = socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
        if bind(
            &guard,
            &std::net::SocketAddrV4::new([127, 0, 0, 1].into(), port),
        )
        .is_ok()
        {
            return (port, guard);
        }
    }
    panic!("HARNESS: no port free on both loopback addresses");
}

/// The TCP sockets in state LISTEN on `port` in this network namespace, read from the kernel's own tables
/// (`/proc/net/tcp`, `/proc/net/tcp6`): each one's local address and socket inode.
fn listening_on(port: u16) -> Vec<(SocketAddr, u64)> {
    let mut out = Vec::new();
    for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(table) = fs::read_to_string(file) else {
            continue;
        };
        for line in table.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (Some(local), Some(state), Some(inode)) = (f.get(1), f.get(3), f.get(9)) else {
                continue;
            };
            let (addr, p) = local.split_once(':').unwrap();
            // 0A: TCP_LISTEN
            if *state != "0A" || u16::from_str_radix(p, 16).unwrap() != port {
                continue;
            }
            // the address words are printed as the host reads the network-order bytes
            let ip = if v6 {
                let mut b = [0u8; 16];
                for (i, chunk) in b.chunks_mut(4).enumerate() {
                    let w = u32::from_str_radix(addr.get(i * 8..i * 8 + 8).unwrap(), 16).unwrap();
                    chunk.copy_from_slice(&w.to_ne_bytes());
                }
                std::net::IpAddr::from(b)
            } else {
                std::net::IpAddr::from(u32::from_str_radix(addr, 16).unwrap().to_ne_bytes())
            };
            out.push((SocketAddr::new(ip, port), inode.parse().unwrap()));
        }
    }
    out
}

/// The socket inodes process `pid` holds open.
fn socket_inodes(pid: u32) -> Vec<u64> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|e| fs::read_link(e.ok()?.path()).ok())
        .filter_map(|l| {
            l.to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        })
        .collect()
}

/// SEAM-12 INV-NET-01, through the real `serve`: A configured with `kms.peer` on 127.0.0.2 holds exactly one
/// listening socket on that port, its own, whose local address in the kernel's table is exactly 127.0.0.2 (never
/// 0.0.0.0 or ::). ALLOW: 127.0.0.2 serves `kms.peer` (the hybrid handshake and a hello answered). DENY: a connect to
/// 127.0.0.1 on the same port is refused.
#[test]
fn kms_peer_listens_only_on_the_configured_plane_address() {
    let b = Bed::new("peer-bind");
    // each port's 127.0.0.1 guard lives to the end of the test (free_port_on_both)
    let guards = std::cell::RefCell::new(Vec::new());
    let pick = || {
        let (port, guard) = free_port_on_both();
        guards.borrow_mut().push(guard);
        port
    };
    let listen = SocketAddr::from(([127, 0, 0, 2], pick()));
    let (args, socket) = b.a_args(listen, true);
    let (a, listen) = spawn_on_free_port(b.dir(), "a", args, Some(&b.share), socket, listen, pick);
    let port = listen.port();
    let on_port = listening_on(port);
    assert_eq!(
        on_port.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
        vec![listen],
        "the one listener on {port} is at exactly the configured address: {on_port:?}"
    );
    assert!(
        socket_inodes(a._serve.0.id()).contains(&on_port[0].1),
        "the listener is A's own socket"
    );
    // ALLOW: the configured address serves kms.peer
    let mut tls = dial(listen, b.peer_client(&b.b)).expect("127.0.0.2 serves kms.peer");
    send_frame(
        &mut tls,
        PeerFrameType::PeerHello,
        &encode_hello(&valid_hello(&b)).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        recv_frame(&mut tls),
        Some((PeerFrameType::PeerHelloAck, _))
    ));
    // DENY: nothing listens on the same port at 127.0.0.1
    assert_eq!(
        TcpStream::connect(("127.0.0.1", port))
            .map(|_| ())
            .map_err(|e| e.kind()),
        Err(io::ErrorKind::ConnectionRefused),
        "127.0.0.1:{port} must be refused"
    );
}

/// DENY, SEAM-12 INV-NET-01: a wildcard `--peer-listen` (IPv4 0.0.0.0 or IPv6 ::) is refused at start, exit 78, with
/// one stderr line naming the bind plan's refusal; no listener is left on the port.
#[test]
fn a_wildcard_kms_peer_listen_address_is_refused_at_start() {
    for (tag, wild) in [("peer-bind-wild4", "0.0.0.0"), ("peer-bind-wild6", "[::]")] {
        // a bed each: A's members file is written once per bed
        let b = Bed::new(tag);
        let port = free_port();
        let listen: SocketAddr = format!("{wild}:{port}").parse().unwrap();
        let (args, _) = b.a_args(listen, true);
        // SEAM-22 INV-KMS-13: the share reaches serve only on an inherited descriptor
        let o = Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"share=$1; shift; exec "$0" "$@" 3<"$share""#)
            .arg(env!("CARGO_BIN_EXE_nv-stx-kms"))
            .arg(&b.share)
            .args(["serve", "--share-fd", "3"])
            .args(&args)
            .env_remove("NOTIFY_SOCKET")
            .env(
                INSTANCE_TOKEN_ENV,
                InstanceToken::generate().unwrap().env_value(),
            )
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(78), "{wild}: {err}");
        assert!(
            err.starts_with("nv-stx-kms serve: config: refused to start: ")
                && err.contains("WildcardForbidden"),
            "{wild}: {err}"
        );
        assert!(listening_on(port).is_empty(), "{wild}: nothing listens");
    }
}
