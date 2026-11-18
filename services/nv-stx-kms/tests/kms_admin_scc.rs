//! Real-binary layer of WP-D3-14 task 6 slice 3b: `KmsAdmin` over the supervisor channel (SCC) of the real
//! `nv-stx-kms serve`, every test named `binary_*`. (The in-process layer, kms-core over its test bed's stand-in facts,
//! is `nv-stx-kms-core`'s `admin::tests`: the `DestroyPending` walk and the persisted-nonce round trip, `inproc_*`.)
//!
//! The bed, per test: the development genesis (`src/test_fixtures.rs`, by `#[path]`) with version 1 revoked, so a
//! destruction request passes guard 1 and reaches guard 2; a real development root issuing the KMS's `kms.local` leaf
//! and the storage leaf that signs `KmsAdminAssertion`s (`role/storage` on the genesis node, whose development cluster
//! is the KMS's); a verifier member key that signs SEAM-13 §3.16 feed snapshots into the feed file; and the binary,
//! unsealed with its share on descriptor 3, its supervisor socket admitting this process's uid, and a fresh
//! `NVSTX_INSTANCE_TOKEN` per launch. The test is the agent: it speaks SCC packets itself.
//!
//! Oracles, each independent of serve's own answer: the agent's own `check_hello_ack` (SEAM-17) against the token the
//! test generated; the state store opened by the test after serve stopped (kms-core's `open_store` with the genesis
//! shares): the key version records, and the applied entry index, which moves by one for each request that reached
//! the handler (its persisted nonce) and by none for a refusal before it; and the raw answer packets compared byte for
//! byte.
//!
//! Guard 2 (the kernel's `KeyRetentionClearance`) has no source in serve yet (owed, SEAM-06/SEAM-22), so a request
//! that passes verification is refused `KMS_RETENTION_BLOCKED` by the handler: that answer is how these tests see a
//! request reach the handler.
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
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _,
};
use nv_stx_auth::assertion::{self as auz, AssertionScope, KmsAdminAssertion};
use nv_stx_config::instance_token::{INSTANCE_TOKEN_ENV, InstanceToken};
use nv_stx_dcbor::cose::{CoseAlg, Sign1Header, sign1};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::dev_svc_uri;
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster, pop_message};
use nv_stx_identity::decision::SelfApprovalGuard;
use nv_stx_identity::decision::signer::AdmissionSigner;
use nv_stx_identity::evidence::{DeploymentProfile, IdentityTypes};
use nv_stx_identity::revocation::{RevocationEntry, RevocationFeed, Subject};
use nv_stx_identity::signing;
use nv_stx_kms_client::lease::{Lease, LeaseRequest};
use nv_stx_kms_client::session::{ClientError, HelloParams, KmsSession, LocalKmsConfig};
use nv_stx_kms_core::destroy::COOLING_DAYS_DEFAULT;
use nv_stx_kms_core::hierarchy::kwp_ctx_v1_unwrap;
use nv_stx_kms_core::policy::KeyVersionState;
use nv_stx_kms_core::policy::{AuditIndex, AuditReserveTier};
use nv_stx_kms_core::seal::manifest::{PinnedKey, ReleaseFloor, UnsealManifest};
use nv_stx_kms_core::seal::unseal::{UnsealedStore, open_store};
use nv_stx_kms_core::state::records::{KeyMaterialRef, KeyVersionRecord, NamespaceKeyDomainRecord};
use nv_stx_kms_core::state::store::{EntryContext, OpenOptions, ViewContext};
use nv_stx_kms_proto::admin::{
    self as wire, Body as _, DestroySubOp, GetKeyAnswer, GetKeyBody, KeyDestructionBody,
    KeySummary, KeyVersionInfo, ListKeysAnswer, RevokeKeyBody, RotateKeyBody, STATUS_OK,
    STATUS_REFUSED,
};
use nv_stx_kms_proto::keyref::KeyVersion;
use nv_stx_kms_proto::lease_types::{AuthorityStamp, KeySelector};
use nv_stx_kms_proto::messages::NODE_MODE_DEVELOPMENT;
use nv_stx_kms_proto::registry::{
    KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode, SigAlg,
};
use nv_stx_locks::MonotonicClock;
use nv_stx_mgmt_api::scc::{self, Hello, KmsAdmin, Role, ScBody, SccRefusal};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{
    ClusterId, CredentialId, InstanceId, KeyAuthorityId, KeyId, KmsMemberId, NodeId, PrincipalId,
};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::scope::NamespaceScope;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use nv_stx_identity::peer_binding::leaf_spki_sha256;

use test_fixtures::{
    AdmissionFixture, Fixture, Genesis, Scratch, genesis, kek_ctx, pem, random16, test_now,
    write_file,
};

/// Genesis with version 1 revoked: a destruction request for it passes guard 1.
const REVOKED: Genesis = Genesis {
    revoke_v1: true,
    ..Genesis::test_default()
};
/// [`REVOKED`] in `local-software` custody: the domain's roots under the genesis ARR, v1 and v2 each a KEK wrapped
/// under the NRK (S4.14 CP-022).
const REVOKED_SOFTWARE: Genesis = Genesis {
    software: true,
    ..REVOKED
};
/// The entries that genesis applies (`src/test_fixtures.rs`: 1..=8, then 9 and 10 for `revoke_v1`).
const GENESIS_ENTRIES: u64 = 10;
/// Bound on serve's start.
const READY_WITHIN: Duration = Duration::from_secs(30);
/// serve's feed staleness bound (`src/admin.rs` `FEED_MAX_STALENESS_MS`, SEAM-13 §3.16 rule 3).
const FEED_STALE_MS: u64 = 120_000;
/// The verifier member that signs feed snapshots.
const VERIFIER: [u8; 16] = [0xa7; 16];
const VERIFIER_HOST: [u8; 16] = [0x51; 16];

// ---------------------------------------------------------------------------------------------------------------
// time and hex

#[allow(
    clippy::disallowed_methods,
    reason = "test code: the assertions and feed snapshots must be current on serve's wall-clock stand-in"
)]
fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// the verifier feed signer (the dev-only nv-stx-identity/verifier edge)

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ty;

impl IdentityTypes for Ty {
    type NodeId = [u8; 16];
    type ChallengeId = u64;
    type EvidenceId = u64;
    type VerifierMemberId = [u8; 16];
    type KeyEpoch = u32;
    type PolicyGeneration = u64;
    type HardwareClass = String;
    type Requester = ([u8; 16], &'static str);

    fn is_verifier_on(requester: &Self::Requester, node: &[u8; 16]) -> bool {
        requester.0 == *node && requester.1 == "verifier"
    }

    fn class_profile(_: &String) -> DeploymentProfile {
        DeploymentProfile::Bluefield
    }
}

fn feed_signer() -> (AdmissionSigner<Ty>, Vec<u8>) {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let public = key.public_key().as_ref().to_vec();
    let s = AdmissionSigner::new(
        SelfApprovalGuard::new(
            VERIFIER_HOST,
            (VERIFIER_HOST, "verifier"),
            (VERIFIER_HOST, "worker"),
        ),
        VERIFIER,
        key,
    );
    (s, public)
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

/// One P-256 key as the COSE signer (fixed) and the proof-of-possession signer (ASN.1).
fn key_pair() -> (EcdsaKeyPair, EcdsaKeyPair) {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap();
    (
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap(),
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap(),
    )
}

/// A leaf of `root` for `role` on `node`: its DER and the fixed-width COSE signer of its key (and the PKCS#8).
fn leaf(root: &DevRoot, node: &NodeId, role: ServiceRole) -> (Vec<u8>, EcdsaKeyPair, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let fixed = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let asn1 = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let nonce = root.nonce().unwrap();
    let pop = asn1
        .sign(&rng, &pop_message(root.trust_domain(), node, role, &nonce))
        .unwrap();
    let der = root
        .issue(
            fixed.public_key().as_ref(),
            pop.as_ref(),
            node,
            role,
            &nonce,
            IssueTime(now_ms() / 1000 - 60),
        )
        .unwrap()
        .cert_der
        .to_vec();
    (der, fixed, pkcs8.as_ref().to_vec())
}

/// What a bed's serve is started with.
#[derive(Clone, Copy)]
struct Launch {
    /// The supervisor socket admits this uid.
    agent_uid: u32,
    /// The six signer-check flags are passed.
    signer_inputs: bool,
}

struct Bed {
    scratch: Scratch,
    fixture: Fixture,
    state_dir: PathBuf,
    root: DevRoot,
    /// The storage leaf that signs assertions, and its COSE key.
    signer_leaf: Vec<u8>,
    signer_key: EcdsaKeyPair,
    /// The same leaf's PKCS#8: the storage node's `kms.local` client identity (the lease client of the revoke test).
    signer_pkcs8: Vec<u8>,
    feed: AdmissionSigner<Ty>,
    feed_file: PathBuf,
    /// The storage leaf's valid SEAM-13 service decision (audience `kms`): what its `kms.local` HELLO presents.
    admission: Vec<u8>,
    /// The fixed serve flags (state, TLS, sockets, client admission).
    base_args: Vec<OsString>,
    token: Option<InstanceToken>,
    serve: Option<Serve>,
}

fn bed(tag: &str) -> Bed {
    bed_with(tag, REVOKED)
}

fn bed_with(tag: &str, g: Genesis) -> Bed {
    let scratch = Scratch::new(tag);
    let dir = scratch.0.clone();
    let mkdir = |name: &str| {
        let p = dir.join(name);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    };
    let state_dir = mkdir("state");
    let fixture = genesis(&state_dir, g);
    assert_eq!(fixture.shares.len(), 1, "harness: a 1-of-1 genesis");
    // the oracle of "unchanged": the state as genesis left it, before serve ever opens it
    copy_dir(&state_dir, &dir.join("pristine"));
    let ausk_public = dir.join("ausk.pub");
    write_file(&ausk_public, &fixture.ausk_public, 0o644);
    let share = dir.join("share-0");
    write_file(&share, &fixture.shares[0], 0o600);
    let root = DevRoot::create(
        &dir.join("dev-identity"),
        IssueTime(now_ms() / 1000 - 3_600),
    )
    .unwrap();
    let node = NodeId::from_bytes(fixture.node).unwrap();
    let (kms_leaf, _, kms_pkcs8) = leaf(&root, &node, ServiceRole::Kms);
    let (signer_leaf, signer_key, signer_pkcs8) = leaf(&root, &node, ServiceRole::Storage);
    let cert_chain = dir.join("chain.pem");
    write_file(&cert_chain, pem("CERTIFICATE", &kms_leaf).as_bytes(), 0o644);
    let key_file = dir.join("key.pem");
    write_file(&key_file, pem("PRIVATE KEY", &kms_pkcs8).as_bytes(), 0o600);
    let ca = dir.join("ca.pem");
    write_file(
        &ca,
        pem("CERTIFICATE", root.certificate().as_ref()).as_bytes(),
        0o644,
    );
    let (feed, feed_public) = feed_signer();
    let members = dir.join("verifier-members");
    write_file(
        &members,
        format!("{} {}\n", hex(&VERIFIER), hex(&feed_public)).as_bytes(),
        0o644,
    );
    let run = mkdir("run");
    fs::set_permissions(&run, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let own = fs::metadata(&dir).unwrap();
    let cluster = dev_cluster(&node).unwrap();
    let mut base_args: Vec<OsString> = Vec::new();
    let mut push = |a: &str, v: &dyn AsRef<std::ffi::OsStr>| {
        base_args.push(a.into());
        base_args.push(v.as_ref().to_owned());
    };
    push("--state-dir", &state_dir);
    push("--ausk-public", &ausk_public);
    push("--share-fd", &"3");
    push("--separation", &"dpu");
    push("--cert-chain", &cert_chain);
    push("--key-file", &key_file);
    push("--client-ca", &ca);
    push("--client-uid", &own.uid().to_string());
    push("--client-group", &group_name(own.gid()));
    push("--socket", &run.join("kms/local.sock"));
    push("--agent-group", &group_name(own.gid()));
    push(
        "--supervisor-socket",
        &run.join("supervisor/kms/supervisor.sock"),
    );
    // the kms.local client admission (SEAM-13 §3.15a signers file, this KMS's domain and cluster); before the
    // signer-check flags, which `start` may truncate
    let adm = AdmissionFixture::new(root.trust_domain(), *cluster.as_bytes());
    let signers = dir.join("signers.cbor");
    write_file(&signers, &adm.signers_file(), 0o644);
    push("--admission-signers", &signers);
    push("--admission-trust-domain", &root.trust_domain());
    push("--admission-cluster-id", &hex(cluster.as_bytes()));
    let admission = adm.service(
        fixture.node,
        ServiceRole::Storage,
        leaf_spki_sha256(&signer_leaf).unwrap(),
    );
    push("--svc-ca", &ca);
    push("--trust-domain", &root.trust_domain());
    push("--cluster-id", &hex(cluster.as_bytes()));
    push("--node-id", &hex(&fixture.node));
    push("--feed-file", &dir.join("feed.v1"));
    push("--verifier-members", &members);
    Bed {
        feed_file: dir.join("feed.v1"),
        scratch,
        fixture,
        state_dir,
        root,
        signer_leaf,
        signer_key,
        signer_pkcs8,
        feed,
        admission,
        base_args,
        token: None,
        serve: None,
    }
}

/// The number of arguments in `base_args` that are signer-check flags (the last six pairs).
const SIGNER_ARGS: usize = 12;

impl Bed {
    fn node(&self) -> NodeId {
        NodeId::from_bytes(self.fixture.node).unwrap()
    }
    fn cluster(&self) -> ClusterId {
        dev_cluster(&self.node()).unwrap()
    }
    fn authority(&self) -> KeyAuthorityId {
        KeyAuthorityId::from_bytes(self.fixture.authority).unwrap()
    }
    fn member(&self) -> KmsMemberId {
        KmsMemberId::from_bytes(self.fixture.member).unwrap()
    }
    fn supervisor_socket(&self) -> PathBuf {
        self.scratch.0.join("run/supervisor/kms/supervisor.sock")
    }

    /// Writes a feed snapshot signed by the verifier member, issued at `issued_at_ms` (rename into place).
    fn write_feed(&self, generation: u64, issued_at_ms: u64) {
        self.write_feed_revoking(generation, issued_at_ms, &[]);
    }

    /// As [`Bed::write_feed`], with one `Certificate` entry for each of `serials` (in force from `issued_at_ms`).
    fn write_feed_revoking(&self, generation: u64, issued_at_ms: u64, serials: &[Vec<u8>]) {
        let entries: Vec<RevocationEntry> = serials
            .iter()
            .map(|serial| RevocationEntry {
                id: random16(),
                subject: Subject::Certificate {
                    serial: serial.clone(),
                },
                reason: 1,
                effective_generation: generation,
                effective_from_ms: issued_at_ms,
                issued_by: VERIFIER,
            })
            .collect();
        let bytes = self
            .feed
            .sign_feed(&RevocationFeed {
                cluster_id: *self.cluster().as_bytes(),
                trust_domain: self.root.trust_domain().to_owned(),
                generation,
                base_generation: 0,
                issued_at_ms,
                heartbeat: entries.is_empty(),
                entries,
                trust_bundle_generation: 1,
            })
            .unwrap();
        self.replace_feed(&bytes);
    }

    fn replace_feed(&self, bytes: &[u8]) {
        let tmp = self.scratch.0.join("feed.tmp");
        let _ = fs::remove_file(&tmp);
        write_file(&tmp, bytes, 0o644);
        fs::rename(&tmp, &self.feed_file).unwrap();
    }

    /// Starts serve (stopping a running one first) with a fresh instance token and waits for `READY=1`.
    fn start(&mut self, launch: Launch) {
        self.stop();
        let token = InstanceToken::generate().unwrap();
        let mut args = self.base_args.clone();
        if !launch.signer_inputs {
            args.truncate(args.len() - SIGNER_ARGS);
        }
        let notify_path = self.scratch.0.join("notify.sock");
        let _ = fs::remove_file(&notify_path);
        let notify = UnixDatagram::bind(&notify_path).unwrap();
        notify
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let share = self.scratch.0.join("share-0");
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"share=$1; shift; exec "$0" "$@" 3<"$share""#)
            .arg(env!("CARGO_BIN_EXE_nv-stx-kms"))
            .arg(&share)
            .arg("serve")
            .args(&args)
            .args(["--agent-uid", &launch.agent_uid.to_string()])
            .env("NOTIFY_SOCKET", &notify_path)
            .env(INSTANCE_TOKEN_ENV, token.env_value())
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
                "harness: no READY=1 within {READY_WITHIN:?}"
            );
        }
        self.token = Some(token);
        self.serve = Some(serve);
    }

    fn stop(&mut self) {
        self.serve = None;
    }

    /// Stops serve and opens the state store with the genesis share (the test's own oracle).
    fn open_state(&mut self) -> UnsealedStore {
        self.stop();
        open_state(&self.state_dir, &self.fixture)
    }

    /// An SCC session: connect, `Hello`, and the agent's own check of the `HelloAck` against this launch's token.
    fn scc(&self) -> Agent {
        let a = Agent::connect(&self.supervisor_socket());
        a.send(&scc::encode_packet(ScBody::Hello(Hello::current())).unwrap());
        let ack = match scc::decode_packet(&a.recv().expect("a HelloAck")).unwrap() {
            ScBody::HelloAck(ack) => ack,
            other => panic!("not a HelloAck: {other:?}"),
        };
        let checked = scc::check_hello_ack(self.token.as_ref().unwrap(), Role::Kms, &ack).unwrap();
        assert!(scc::may_relay_kms_admin(&checked));
        a
    }

    /// The assertion the storage node's admin route mints for `op_body` in `scope`, for this bed's member.
    fn assertion(&self, op_body: &[u8], scope: NamespaceScope) -> KmsAdminAssertion {
        KmsAdminAssertion {
            principal_id: PrincipalId::from_bytes([0x3c; 16]).unwrap(),
            roles: ["namespace.key-admin".to_owned()].into_iter().collect(),
            session_id: CredentialId::from_bytes([0x22; 16]).unwrap(),
            authority: AuthorityScope::Cluster(self.cluster()),
            audience: auz::audience_for(&self.authority()),
            op: 0x0225,
            op_digest: auz::op_digest(op_body),
            scope: AssertionScope::Namespace(scope),
            approval_id: None,
            issued_at_ms: now_ms(),
            ttl_ms: auz::MAX_TTL_MS,
            nonce: random16(),
            member: self.member(),
        }
    }

    fn sign_with(&self, key: &EcdsaKeyPair, a: &KmsAdminAssertion) -> Vec<u8> {
        self.sign_with_leaf(&self.signer_leaf, key, a)
    }

    /// As [`Bed::sign_with`], with `leaf` (the leaf of `key`) in the `x5chain`.
    fn sign_with_leaf(&self, leaf: &[u8], key: &EcdsaKeyPair, a: &KmsAdminAssertion) -> Vec<u8> {
        let mut h = Sign1Header::new(CoseAlg::Es256);
        h.content_type = Some(auz::CONTENT_TYPE.to_owned());
        h.x5chain = vec![leaf.to_vec(), self.root.certificate().to_vec()];
        sign1(
            &h,
            &auz::payload_value(a).unwrap(),
            signing::EXTERNAL_AAD,
            |tbs| {
                key.sign(&SystemRandom::new(), tbs)
                    .ok()
                    .map(|s| s.as_ref().to_vec())
            },
        )
        .unwrap()
    }

    /// A signed request to destroy `key_id` v`n` in `scope`, with `tweak` applied to the assertion first.
    fn request_with(
        &self,
        key_id: KeyId,
        n: u64,
        scope: NamespaceScope,
        tweak: impl FnOnce(&mut KmsAdminAssertion),
    ) -> Vec<u8> {
        let op_body = body(key_id, n);
        let mut a = self.assertion(&op_body, scope);
        tweak(&mut a);
        let signed = self.sign_with(&self.signer_key, &a);
        encode_request(signed, op_body, scope)
    }

    /// The valid request for v1 of the genesis key.
    fn request(&self) -> Vec<u8> {
        self.request_with(self.fixture.key_id, 1, self.fixture.scope, |_| {})
    }

    /// [`Bed::request`], signed by another storage leaf (`leaf`, key `key`) of this bed's root.
    fn request_by(&self, leaf: &[u8], key: &EcdsaKeyPair) -> Vec<u8> {
        let op_body = body(self.fixture.key_id, 1);
        let a = self.assertion(&op_body, self.fixture.scope);
        encode_request(
            self.sign_with_leaf(leaf, key, &a),
            op_body,
            self.fixture.scope,
        )
    }

    /// A signed op 0x0222 `RevokeKey` request for `key_id` v`n` in `scope` (reason 2 `KeyCompromised`), with `tweak`
    /// applied to the assertion first.
    fn revoke_request(
        &self,
        key_id: KeyId,
        n: u64,
        scope: NamespaceScope,
        tweak: impl FnOnce(&mut KmsAdminAssertion),
    ) -> Vec<u8> {
        let op_body = RevokeKeyBody {
            key_id: key_id.as_bytes().to_vec(),
            version: n,
            reason: 2,
        }
        .encode_body()
        .unwrap()
        .to_vec();
        let mut a = self.assertion(&op_body, scope);
        a.op = 0x0222;
        tweak(&mut a);
        let signed = self.sign_with(&self.signer_key, &a);
        let mut m = request_msg(signed, op_body, scope);
        m.op = wire::OP_REVOKE_KEY;
        m.encode_body().unwrap().to_vec()
    }

    /// The storage node's `kms.local` client: the storage leaf, pinned to this bed's root and the genesis node's
    /// `role/kms` identity.
    fn client(&self) -> LocalKmsConfig {
        LocalKmsConfig {
            socket: self.scratch.0.join("run/kms/local.sock"),
            pinned_root: self.root.certificate(),
            expected_kms_uri: dev_svc_uri(self.root.trust_domain(), &self.node(), ServiceRole::Kms)
                .unwrap(),
            chain: vec![self.signer_leaf.clone().into()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.signer_pkcs8.clone())).into(),
            io_timeout: Duration::from_secs(10),
            call_deadline_ms: 5_000,
        }
    }

    /// The storage session the genesis admits (its revocation sequence is genesis's one revocation, of v1).
    fn hello(&self) -> HelloParams {
        let f = &self.fixture;
        HelloParams {
            scope: f.scope,
            role: KmsClientRole::Storage,
            node_id: self.node(),
            instance_id: InstanceId::from_bytes(f.instance).unwrap(),
            instance_generation: 1,
            admission_result: self.admission.clone(),
            node_mode: NODE_MODE_DEVELOPMENT,
            development_epoch: 1,
            software_digest: [7u8; 32],
            purposes: vec![KeyPurpose::ObjectRecord],
            last_revocation_seq: 1,
            lb_ingress: vec![],
        }
    }

    /// An `object-record` wrap+unwrap lease request for exactly v`n` of the genesis key.
    fn lease(&self, n: u64) -> LeaseRequest {
        self.lease_for(self.exact(n), KeyOps::WRAP.union(KeyOps::UNWRAP))
    }

    /// An `object-record` lease request for `selector` with `ops`.
    fn lease_for(&self, selector: KeySelector, ops: KeyOps) -> LeaseRequest {
        LeaseRequest::new(
            self.fixture.domain,
            selector,
            ops,
            ReleaseMode::PrewrappedPool,
            600_000,
        )
        .unwrap()
    }

    fn exact(&self, n: u64) -> KeySelector {
        KeySelector::Exact {
            key_id: self.fixture.key_id,
            version: KeyVersion::new(n).unwrap(),
        }
    }

    /// A signed op 0x0220 `RotateKey` request for lineage `key_id` in `scope`, with `tweak` applied to the assertion
    /// first.
    fn rotate_request(
        &self,
        key_id: KeyId,
        scope: NamespaceScope,
        tweak: impl FnOnce(&mut KmsAdminAssertion),
    ) -> Vec<u8> {
        let op_body = RotateKeyBody {
            key_id: key_id.as_bytes().to_vec(),
            sub_op: wire::ROTATE_SUB_OP_ROTATE,
        }
        .encode_body()
        .unwrap()
        .to_vec();
        let mut a = self.assertion(&op_body, scope);
        a.op = 0x0220;
        tweak(&mut a);
        let signed = self.sign_with(&self.signer_key, &a);
        let mut m = request_msg(signed, op_body, scope);
        m.op = wire::OP_ROTATE_KEY;
        m.encode_body().unwrap().to_vec()
    }

    /// A signed op 0x0228 `GetKey` request for lineage `key_id` in `scope`, listing the versions above
    /// `after_version`, with `tweak` applied to the assertion first.
    fn get_key_request(
        &self,
        key_id: KeyId,
        after_version: u64,
        scope: NamespaceScope,
        tweak: impl FnOnce(&mut KmsAdminAssertion),
    ) -> Vec<u8> {
        let body = GetKeyBody {
            key_id: key_id.as_bytes().to_vec(),
            after_version,
            sub_op: wire::KEY_QUERY_GET,
        };
        self.key_query_request(&body, scope, tweak)
    }

    /// A signed op 0x0228 `ListKeys` request in `scope` after `cursor` (`None`: from the first lineage).
    fn list_keys_request(
        &self,
        cursor: Option<KeyId>,
        scope: NamespaceScope,
        tweak: impl FnOnce(&mut KmsAdminAssertion),
    ) -> Vec<u8> {
        let body = GetKeyBody {
            key_id: cursor.map_or_else(Vec::new, |k| k.as_bytes().to_vec()),
            after_version: 0,
            sub_op: wire::KEY_QUERY_LIST,
        };
        self.key_query_request(&body, scope, tweak)
    }

    /// A signed op 0x0228 request carrying `body`.
    fn key_query_request(
        &self,
        body: &GetKeyBody,
        scope: NamespaceScope,
        tweak: impl FnOnce(&mut KmsAdminAssertion),
    ) -> Vec<u8> {
        let op_body = body.encode_body().unwrap().to_vec();
        let mut a = self.assertion(&op_body, scope);
        a.op = 0x0228;
        tweak(&mut a);
        let signed = self.sign_with(&self.signer_key, &a);
        let mut m = request_msg(signed, op_body, scope);
        m.op = wire::OP_GET_KEY;
        m.encode_body().unwrap().to_vec()
    }
}

/// A manual `CLOCK_BOOTTIME` for the lease client: nothing moves it but the test.
struct ManualClock(u64);

impl MonotonicClock for ManualClock {
    fn boottime_ns(&self) -> u64 {
        self.0
    }
}

/// The lease client's refusal: serve's `KeyStatus`.
#[track_caller]
fn lease_refused(r: Result<Lease, ClientError>) -> KeyStatus {
    match r {
        Err(ClientError::Refused { status, .. }) => status,
        other => panic!("expected serve's refusal, got {other:?}"),
    }
}

fn open_state(state_dir: &Path, f: &Fixture) -> UnsealedStore {
    let m =
        UnsealManifest::from_cbe_bytes(&fs::read(state_dir.join("unseal/manifest.v1")).unwrap())
            .unwrap();
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .unwrap()
        .signer_key_id;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: &f.ausk_public,
    }];
    let opts = OpenOptions::new(
        KeyAuthorityId::from_bytes(m.authority_id.0).unwrap(),
        ReleaseFloor {
            artifact_name: "nv-stx-kms".to_owned(),
            security_version: 1,
        },
    );
    open_store(
        &state_dir.join("state"),
        &opts,
        &pinned,
        &m,
        &f.all_shares(),
    )
    .unwrap()
}

/// The version records of the genesis key (v1 revoked, v2 active) and the applied entry index.
fn state_of(opened: &UnsealedStore, f: &Fixture) -> (Vec<KeyVersionRecord>, u64) {
    let applied = opened.applied.commit_index();
    let view = opened
        .store
        .view(ViewContext {
            entry: EntryContext {
                stamp: opened.applied,
                audit: AuditIndex(applied),
                now: test_now(),
            },
            audit_tier: AuditReserveTier::Normal,
        })
        .unwrap();
    let recs = (1..=2)
        .map(|n| {
            view.version_record(&f.scope, &f.key_id, KeyVersion::new(n).unwrap())
                .unwrap()
                .unwrap()
        })
        .collect();
    (recs, applied)
}

/// The op body of a destruction request (reason 2 `KeyCompromised`, the default cooling).
fn body(key_id: KeyId, n: u64) -> Vec<u8> {
    KeyDestructionBody {
        key_id: key_id.as_bytes().to_vec(),
        version: n,
        sub_op: DestroySubOp::Request.code(),
        reason: 2,
        cooling_days: COOLING_DAYS_DEFAULT,
    }
    .encode_body()
    .unwrap()
    .to_vec()
}

/// The request the agent relays; its `principal` is the relay's statement, never an authorization.
fn request_msg(
    assertion: Vec<u8>,
    op_body: Vec<u8>,
    scope: NamespaceScope,
) -> wire::KmsAdminRequest {
    wire::KmsAdminRequest {
        admin_version: wire::ADMIN_VERSION,
        request_id: random16().to_vec(),
        principal: Some(wire::PrincipalContext {
            principal_id: vec![0xee; 16],
            roles: vec!["system.kms-admin".to_owned()],
            session_id: vec![0x22; 16],
            authority: Some(wire::AuthorityScope {
                kind: 2,
                id: random16().to_vec(),
            }),
        }),
        authorization_assertion: assertion,
        scope: Some(wire::KmsAdminRequest::namespace_scope(&scope)),
        op: wire::OP_KEY_DESTRUCTION,
        op_body,
        approval_id: Vec::new(),
        trace_context: Vec::new(),
    }
}

fn encode_request(assertion: Vec<u8>, op_body: Vec<u8>, scope: NamespaceScope) -> Vec<u8> {
    request_msg(assertion, op_body, scope)
        .encode_body()
        .unwrap()
        .to_vec()
}

/// Another tenant's namespace.
fn scope_b() -> NamespaceScope {
    NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes(random16()).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes(random16()).unwrap(),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// the agent end

struct Agent(OwnedFd);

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
    /// Sends one packet (an error after the KMS closed is ignored: the next `recv` reports the close).
    fn send(&self, packet: &[u8]) {
        let _ = rustix::net::send(&self.0, packet, rustix::net::SendFlags::NOSIGNAL);
    }
    /// One packet, or `None` when the KMS closed the connection.
    fn recv(&self) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 64 * 1024];
        match rustix::net::recv(&self.0, &mut buf[..], rustix::net::RecvFlags::empty()) {
            Ok((0, _)) | Err(_) => None,
            Ok((n, _)) => Some(buf[..n].to_vec()),
        }
    }
    /// `KmsAdmin` → the raw answer packet and its decoded `KmsAdminResult`.
    fn admin(&self, request: &[u8]) -> (Vec<u8>, wire::KmsAdminResult) {
        self.send(
            &scc::encode_packet(ScBody::KmsAdmin(KmsAdmin {
                request: request.to_vec(),
            }))
            .unwrap(),
        );
        let packet = self.recv().expect("a KmsAdminResult");
        let ScBody::KmsAdminResult(r) = scc::decode_packet(&packet).unwrap() else {
            panic!("not a KmsAdminResult");
        };
        (
            packet,
            wire::KmsAdminResult::decode_body(&r.result).unwrap(),
        )
    }
}

/// A refusal answer: status 1, exactly `code`, nothing else.
#[track_caller]
fn refused(r: &wire::KmsAdminResult, code: &str) {
    assert_eq!(r.status, STATUS_REFUSED, "{r:?}");
    assert_eq!(r.detail, code, "{r:?}");
    assert!(
        r.body.is_empty() && r.approval_id.is_empty() && r.audit_index == 0,
        "{r:?}"
    );
}

fn own_uid() -> u32 {
    nv_stx_net::proc_ids::current().unwrap().euid
}

fn launch() -> Launch {
    Launch {
        agent_uid: own_uid(),
        signer_inputs: true,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// allow: the launch proof, and a request reaching the handler

/// ALLOW (real binary): the `HelloAck` passes the agent's own check against the token the test launched serve with
/// and offers `kms-admin.v1`; a verified request reaches the handler (guard 2 refuses it: no clearance source) and
/// writes only its nonce (one entry). DENY: the same ack fails the check against another token.
#[test]
fn binary_hello_ack_carries_the_launch_token_and_a_verified_request_reaches_the_handler() {
    let mut b = bed("scc-allow");
    b.write_feed(1, now_ms());
    b.start(launch());
    let a = b.scc();
    let (_, r) = a.admin(&b.request());
    refused(&r, "KMS_RETENTION_BLOCKED");

    // DENY: another launch's token does not pass the agent's check
    let a2 = Agent::connect(&b.supervisor_socket());
    a2.send(&scc::encode_packet(ScBody::Hello(Hello::current())).unwrap());
    let ScBody::HelloAck(ack) = scc::decode_packet(&a2.recv().unwrap()).unwrap() else {
        panic!("not a HelloAck");
    };
    let other = InstanceToken::generate().unwrap();
    assert_eq!(
        scc::check_hello_ack(&other, Role::Kms, &ack),
        Err(SccRefusal::TokenMismatch)
    );
    drop((a, a2));

    b.assert_state(
        GENESIS_ENTRIES + 1,
        "the handler wrote the nonce, nothing else",
    );
}

// ---------------------------------------------------------------------------------------------------------------
// deny before the handler

/// DENY (real binary), each before the handler, the store unchanged (no entry applied, the version records as
/// genesis wrote them): a missing assertion, a forged one (a flipped signature byte; a flipped payload byte), one
/// signed by a key the leaf does not certify, and an assertion for another member. PRESERVE: the valid request on the
/// same session still reaches the handler afterwards (counted once).
#[test]
fn binary_deny_before_the_handler_missing_forged_wrong_key_and_member_mismatch() {
    let mut b = bed("scc-deny");
    b.write_feed(1, now_ms());
    b.start(launch());
    let a = b.scc();

    // missing: the strict encoder refuses an empty assertion, so a marker is encoded and its field cut out
    let marker = vec![0xa5, 0x5a, 0xa5];
    let mut raw = encode_request(marker, body(b.fixture.key_id, 1), b.fixture.scope);
    let field = [0x22, 0x03, 0xa5, 0x5a, 0xa5];
    let at = raw.windows(field.len()).position(|w| w == field).unwrap();
    raw.drain(at..at + field.len());
    refused(&a.admin(&raw).1, "ERR_MALFORMED_MESSAGE");

    // forged: a flipped signature byte, then a flipped nonce byte under the original signature
    let op_body = body(b.fixture.key_id, 1);
    let good = b.assertion(&op_body, b.fixture.scope);
    let signed = b.sign_with(&b.signer_key, &good);
    let mut sig = signed.clone();
    *sig.last_mut().unwrap() ^= 0x01;
    refused(
        &a.admin(&encode_request(sig, op_body.clone(), b.fixture.scope))
            .1,
        "ID_KEY_POSSESSION_FAILED",
    );
    let mut payload = signed.clone();
    let at = payload.windows(16).position(|w| w == good.nonce).unwrap();
    payload[at] ^= 0x01;
    refused(
        &a.admin(&encode_request(payload, op_body.clone(), b.fixture.scope))
            .1,
        "ID_KEY_POSSESSION_FAILED",
    );

    // wrong key: the real chain, signed by a key the leaf does not certify
    let (wrong, _) = key_pair();
    let other = b.assertion(&op_body, b.fixture.scope);
    refused(
        &a.admin(&encode_request(
            b.sign_with(&wrong, &other),
            op_body.clone(),
            b.fixture.scope,
        ))
        .1,
        "ID_KEY_POSSESSION_FAILED",
    );

    // member mismatch: a valid assertion naming another KMS member (key 13)
    let for_other_member = b.request_with(b.fixture.key_id, 1, b.fixture.scope, |a| {
        a.member = KmsMemberId::from_bytes(random16()).unwrap();
    });
    refused(&a.admin(&for_other_member).1, "AUZ_TOKEN_INVALID");

    // PRESERVE: the signed original was never spent, and reaches the handler
    refused(
        &a.admin(&encode_request(signed, op_body, b.fixture.scope)).1,
        "KMS_RETENTION_BLOCKED",
    );
    drop(a);
    b.assert_state(
        GENESIS_ENTRIES + 1,
        "only the PRESERVE request reached the handler",
    );
}

/// DENY (real binary): a supervisor peer whose uid is not the agent's is closed before any byte is read (no HelloAck,
/// no answer to a `KmsAdmin`), and the store is unchanged.
#[test]
fn binary_deny_a_peer_off_the_agent_uid_is_closed_unread() {
    let mut b = bed("scc-peer");
    b.write_feed(1, now_ms());
    let own = own_uid();
    b.start(Launch {
        agent_uid: own.wrapping_add(1).max(1),
        signer_inputs: true,
    });
    let a = Agent::connect(&b.supervisor_socket());
    a.send(&scc::encode_packet(ScBody::Hello(Hello::current())).unwrap());
    a.send(
        &scc::encode_packet(ScBody::KmsAdmin(KmsAdmin {
            request: b.request(),
        }))
        .unwrap(),
    );
    assert_eq!(a.recv(), None, "the refused peer receives nothing");
    drop(a);
    b.assert_state(GENESIS_ENTRIES, "nothing was written");
}

/// DENY (real binary), each closing the connection unanswered with the store unchanged: a packet over the 20 KiB
/// receive slot, a `Hello` of another protocol major, a `KmsAdmin` before `Hello`, and a second `Hello`. PRESERVE: a
/// new session afterwards still gets its `HelloAck` and answers.
#[test]
fn binary_deny_oversize_major_mismatch_kms_admin_before_hello_and_a_second_hello() {
    let mut b = bed("scc-frames");
    b.write_feed(1, now_ms());
    b.start(launch());

    let a = Agent::connect(&b.supervisor_socket());
    a.send(&vec![0x0a; 20 * 1024 + 1]);
    assert_eq!(a.recv(), None, "an oversize packet closes the connection");

    let a = Agent::connect(&b.supervisor_socket());
    a.send(
        &scc::encode_packet(ScBody::Hello(Hello {
            protocol_major: 2,
            protocol_minor: 0,
        }))
        .unwrap(),
    );
    assert_eq!(a.recv(), None, "a Hello of major 2 gets no HelloAck");

    let a = Agent::connect(&b.supervisor_socket());
    a.send(
        &scc::encode_packet(ScBody::KmsAdmin(KmsAdmin {
            request: b.request(),
        }))
        .unwrap(),
    );
    assert_eq!(a.recv(), None, "a KmsAdmin before Hello is not answered");

    let a = b.scc();
    a.send(&scc::encode_packet(ScBody::Hello(Hello::current())).unwrap());
    assert_eq!(a.recv(), None, "a second Hello closes the session");

    // PRESERVE
    let a = b.scc();
    refused(&a.admin(&b.request()).1, "KMS_RETENTION_BLOCKED");
    drop(a);
    b.assert_state(
        GENESIS_ENTRIES + 1,
        "only the PRESERVE request reached the handler",
    );
}

// ---------------------------------------------------------------------------------------------------------------
// concealment

/// DENY (real binary): another namespace's key (the genesis key, asked for by a key admin of namespace B) and an
/// unknown key (a random key ID in the caller's own namespace) answer the same bytes, `AUZ_NOT_FOUND`, and each writes
/// the same thing: one entry (its nonce), the version records unchanged.
#[test]
fn binary_foreign_key_and_unknown_key_answer_identical_bytes() {
    let mut b = bed("scc-conceal");
    b.write_feed(1, now_ms());
    b.start(launch());
    let a = b.scc();
    let foreign = b.request_with(b.fixture.key_id, 1, scope_b(), |_| {});
    let unknown = b.request_with(
        KeyId::from_bytes(random16()).unwrap(),
        1,
        b.fixture.scope,
        |_| {},
    );
    let (f_bytes, f) = a.admin(&foreign);
    refused(&f, "AUZ_NOT_FOUND");
    let (u_bytes, u) = a.admin(&unknown);
    assert_eq!(f_bytes, u_bytes, "the same packet bytes");
    assert_eq!(f, u);
    drop(a);
    b.assert_state(GENESIS_ENTRIES + 2, "each wrote its nonce and nothing else");
}

// ---------------------------------------------------------------------------------------------------------------
// the feed

/// DENY (real binary): `ID_REVOCATION_FEED_STALE` with no feed file and with a fresh snapshot signed by a key that is
/// no verifier member's (no verified view is held); neither reaches the handler. ALLOW (SEAM-13 INV-ID-10, operator
/// ruling q122): a member snapshot older than 120 s is a verified view, so the request is served on it (it reaches
/// the handler) with the `revocation_feed_stale` advisory (asserted in `src/admin.rs`'s unit test: this binary installs
/// no subscriber). PRESERVE: a fresh member snapshot written into the same file is picked up by the running serve and
/// the request reaches the handler.
#[test]
fn binary_feed_missing_or_unsigned_refuses_and_a_stale_verified_view_is_served() {
    let mut b = bed("scc-feed");
    b.start(launch());
    let a = b.scc();
    refused(&a.admin(&b.request()).1, "ID_REVOCATION_FEED_STALE");

    // the unsigned snapshot first, while no verified view is held (once one is, a refused message keeps it)
    let (stranger, _) = feed_signer();
    let bytes = stranger
        .sign_feed(&RevocationFeed {
            cluster_id: *b.cluster().as_bytes(),
            trust_domain: b.root.trust_domain().to_owned(),
            generation: 2,
            base_generation: 0,
            issued_at_ms: now_ms(),
            entries: Vec::new(),
            trust_bundle_generation: 1,
            heartbeat: true,
        })
        .unwrap();
    b.replace_feed(&bytes);
    refused(&a.admin(&b.request()).1, "ID_REVOCATION_FEED_STALE");

    // q122: stale alerts, never refuses
    b.write_feed(1, now_ms() - FEED_STALE_MS - 5_000);
    refused(&a.admin(&b.request()).1, "KMS_RETENTION_BLOCKED");

    // PRESERVE
    b.write_feed(3, now_ms());
    refused(&a.admin(&b.request()).1, "KMS_RETENTION_BLOCKED");
    drop(a);
    b.assert_state(
        GENESIS_ENTRIES + 2,
        "the stale-view and the PRESERVE requests reached the handler",
    );
}

/// SEAM-13 INV-ID-10 under operator ruling q122 (real binary), on one member snapshot older than 120 s that revokes
/// the bed's storage signer leaf by serial:
/// - DENY: a request that leaf signs is refused `ID_ADMISSION_REVOKED` (the answer a current view gives) and never
///   reaches the handler.
/// - ALLOW: a request another storage leaf of the same root signs is served on that stale view (it reaches the handler:
///   `KMS_RETENTION_BLOCKED`, guard 2).
/// - PRESERVE (deny): before any snapshot, the same valid leaf is refused `ID_REVOCATION_FEED_STALE`.
#[test]
fn binary_stale_feed_view_refuses_a_revoked_signer_and_serves_a_valid_one() {
    let mut b = bed("scc-feed-q122");
    let (valid_leaf, valid_key, _) = leaf(&b.root, &b.node(), ServiceRole::Storage);
    let revoked_serial = nv_stx_identity::cert::leaf_serial(&b.signer_leaf).unwrap();
    assert_ne!(
        nv_stx_identity::cert::leaf_serial(&valid_leaf).unwrap(),
        revoked_serial,
        "harness: two leaves, two serials"
    );
    b.start(launch());
    let a = b.scc();
    // PRESERVE (deny): no view yet
    refused(
        &a.admin(&b.request_by(&valid_leaf, &valid_key)).1,
        "ID_REVOCATION_FEED_STALE",
    );

    b.write_feed_revoking(1, now_ms() - FEED_STALE_MS - 5_000, &[revoked_serial]);
    // DENY
    refused(&a.admin(&b.request()).1, "ID_ADMISSION_REVOKED");
    // ALLOW
    refused(
        &a.admin(&b.request_by(&valid_leaf, &valid_key)).1,
        "KMS_RETENTION_BLOCKED",
    );
    drop(a);
    b.assert_state(
        GENESIS_ENTRIES + 1,
        "only the valid signer's request reached the handler",
    );
}

/// DENY (real binary): started without the signer-check inputs, serve still starts and answers `Hello`, and every
/// `KmsAdmin` is refused `ID_REVOCATION_FEED_STALE` with the store unchanged, a fresh feed file notwithstanding.
#[test]
fn binary_signer_inputs_absent_start_and_refuse_every_kms_admin() {
    let mut b = bed("scc-noinputs");
    b.write_feed(1, now_ms());
    b.start(Launch {
        agent_uid: own_uid(),
        signer_inputs: false,
    });
    let a = b.scc();
    refused(&a.admin(&b.request()).1, "ID_REVOCATION_FEED_STALE");
    drop(a);
    b.assert_state(GENESIS_ENTRIES, "nothing was written");
}

// ---------------------------------------------------------------------------------------------------------------
// the instance token

/// DENY (real binary): with a supervisor socket, a missing, malformed (short, upper-case) or all-zero
/// `NVSTX_INSTANCE_TOKEN` refuses the start: exit 78, one stderr line naming the kind, never the value, stdout empty.
#[test]
fn binary_bad_instance_token_exits_78_with_one_stderr_line() {
    let b = bed("scc-token");
    let valid = InstanceToken::generate().unwrap().env_value();
    let cases: [(Option<String>, &str); 4] = [
        (None, "is not set"),
        (Some(valid[..63].to_owned()), "has length 63"),
        (Some(format!("A{}", &valid[1..])), "is not lowercase hex"),
        (Some("0".repeat(64)), "is all zero"),
    ];
    for (value, why) in cases {
        let mut c = Command::new(env!("CARGO_BIN_EXE_nv-stx-kms"));
        c.arg("serve")
            .args(&b.base_args)
            .args(["--agent-uid", &own_uid().to_string()])
            .env_remove("NOTIFY_SOCKET")
            .env_remove("RUST_LOG")
            .env_remove(INSTANCE_TOKEN_ENV);
        if let Some(v) = &value {
            c.env(INSTANCE_TOKEN_ENV, v);
        }
        let o = c.output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(o.status.code(), Some(78), "{why}: {err}");
        assert!(o.stdout.is_empty());
        assert_eq!(err.lines().count(), 1, "{err}");
        assert!(
            err.starts_with("nv-stx-kms serve: config: the instance token is refused: "),
            "{err}"
        );
        assert!(err.contains(why), "{err}");
        if let Some(v) = &value {
            assert!(
                !err.contains(v.as_str()),
                "the value is never echoed: {err}"
            );
        }
        assert!(
            !b.supervisor_socket().exists(),
            "refused before anything was bound"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// the XO gate

/// XO GATE (real binary, SEAM-14 owner decision of 9 Nov 2026):
/// - the same request bytes after a real restart of serve are `AUZ_REPLAY` (the nonce persisted with the first);
/// - a fresh assertion after the restart passes verification and reaches the handler (`KMS_RETENTION_BLOCKED`), and
///   the store holds nothing new but the nonces (one entry each, the version records as genesis wrote them);
/// - a second member (the same state, its applied stamp written by another `KmsMemberId`) refuses an assertion bound
///   to the first member `AUZ_TOKEN_INVALID`.
#[test]
fn binary_xo_gate_replay_after_restart_fresh_after_restart_and_a_second_member() {
    let mut b = bed("scc-xo");
    b.write_feed(1, now_ms());
    b.start(launch());
    let first = b.request();
    let a = b.scc();
    refused(&a.admin(&first).1, "KMS_RETENTION_BLOCKED");
    drop(a);

    // a real restart: the process is killed and a new one opens the same state
    b.start(launch());
    let a = b.scc();
    refused(&a.admin(&first).1, "AUZ_REPLAY");
    refused(&a.admin(&b.request()).1, "KMS_RETENTION_BLOCKED");
    drop(a);
    b.assert_state(
        GENESIS_ENTRIES + 2,
        "two nonces, nothing else; the replay wrote nothing",
    );

    // a second member: a copy of the state whose last applied entry another member stamped
    let second = b.scratch.0.join("second-state");
    copy_dir(&b.state_dir, &second);
    let opened = open_state(&second, &b.fixture);
    let next = opened.applied.commit_index() + 1;
    let other = KmsMemberId::from_bytes(random16()).unwrap();
    opened
        .store
        .sweep_leases(&EntryContext {
            stamp: AuthorityStamp::new(opened.applied.term(), next, other),
            audit: AuditIndex(next),
            now: test_now(),
        })
        .unwrap();
    drop(opened);
    let pos = b.base_args.iter().position(|a| a == "--state-dir").unwrap();
    b.base_args[pos + 1] = second.clone().into_os_string();
    b.start(launch());
    let a = b.scc();
    // a fresh assertion for the first member, never seen by any member
    refused(&a.admin(&b.request()).1, "AUZ_TOKEN_INVALID");
    // and the first request's bytes
    refused(&a.admin(&first).1, "AUZ_TOKEN_INVALID");
    drop(a);
    b.stop();
    let after = open_state(&second, &b.fixture);
    assert_eq!(after.applied.member_id(), other);
    assert_eq!(
        after.applied.commit_index(),
        next,
        "the second member wrote nothing"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// helpers

impl Bed {
    /// Stops serve and asserts the store's applied entry index is `applied` and the genesis key's version records are
    /// exactly as genesis wrote them (the pristine copy's).
    #[track_caller]
    fn assert_state(&mut self, applied: u64, why: &str) {
        let pristine = self.scratch.0.join("pristine");
        let (want, genesis_applied) =
            state_of(&open_state(&pristine, &self.fixture), &self.fixture);
        assert_eq!(
            genesis_applied, GENESIS_ENTRIES,
            "harness: the genesis entry count"
        );
        let (recs, got) = state_of(&self.open_state(), &self.fixture);
        assert_eq!(recs, want, "{why}: the version records are unchanged");
        assert_eq!(got, applied, "{why}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// op 0x0222 RevokeKey: integrate-first, the agent's SCC revoke against the storage client's lease

/// Integrate-first (real binary, real lease client on the same serve): `RevokeKey` over the SCC ends every later
/// grant of that version (SEAM-22 §3.7 "Revoke", INV-KMS-06).
///
/// - PRESERVE: a storage session opened before the revoke is granted v2 (genesis: v1 revoked, v2 active).
/// - DENY: a revoke whose assertion lacks `namespace.key-admin` is `AUZ_DENIED`; one for v2 named from another tenant's
///   namespace is `AUZ_NOT_FOUND`. Neither changes anything, and v2 is still granted after them.
/// - ALLOW: the key admin's revoke of v2 answers status 0 at an audit index.
/// - Then v2 is refused `KEY_REVOKED` on the session opened before the revoke and on a fresh one.
///
/// The oracle beside the client's view is the state store, opened by the test after serve stopped: v2 is `Revoked`.
#[test]
fn binary_revoke_over_scc_makes_acquire_lease_refuse_the_version() {
    let mut b = bed("scc-revoke");
    b.write_feed(1, now_ms());
    b.start(launch());
    let clock = ManualClock(9_000_000_000);
    let mut early = KmsSession::connect(&b.client(), b.hello()).unwrap();
    let granted = early.acquire(&mut b.lease(2), [1u8; 32], &clock).unwrap();
    assert_eq!(granted.key().version().get(), 2);

    let a = b.scc();
    // DENY: no key-admin role in the assertion
    let (_, r) = a.admin(
        &b.revoke_request(b.fixture.key_id, 2, b.fixture.scope, |x| {
            x.roles = ["namespace.reader".to_owned()].into_iter().collect();
        }),
    );
    refused(&r, "AUZ_DENIED");
    // DENY: the genesis key's v2, named from another tenant's namespace
    let (_, r) = a.admin(&b.revoke_request(b.fixture.key_id, 2, scope_b(), |_| {}));
    refused(&r, "AUZ_NOT_FOUND");
    // PRESERVE: still granted after both refusals
    early.acquire(&mut b.lease(2), [2u8; 32], &clock).unwrap();

    // ALLOW
    let (_, r) = a.admin(&b.revoke_request(b.fixture.key_id, 2, b.fixture.scope, |_| {}));
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    assert!(r.audit_index > GENESIS_ENTRIES, "{r:?}");

    // every later lease of v2 is refused: on the session opened before the revoke, and on a fresh one
    assert_eq!(
        lease_refused(early.acquire(&mut b.lease(2), [3u8; 32], &clock)),
        KeyStatus::KeyRevoked
    );
    let mut fresh = KmsSession::connect(&b.client(), b.hello()).unwrap();
    assert_eq!(
        lease_refused(fresh.acquire(&mut b.lease(2), [4u8; 32], &clock)),
        KeyStatus::KeyRevoked
    );
    drop((early, fresh, a));

    let opened = b.open_state();
    let (recs, _) = state_of(&opened, &b.fixture);
    assert_eq!(recs[0].state, KeyVersionState::Revoked, "v1, by genesis");
    assert_eq!(
        recs[1].state,
        KeyVersionState::Revoked,
        "v2, by the SCC revoke"
    );
}

/// v`n` of the genesis key in an opened store, or `None` when it holds no such version.
fn version_of(opened: &UnsealedStore, f: &Fixture, n: u64) -> Option<KeyVersionRecord> {
    opened
        .store
        .view(ViewContext {
            entry: EntryContext {
                stamp: opened.applied,
                audit: AuditIndex(opened.applied.commit_index()),
                now: test_now(),
            },
            audit_tier: AuditReserveTier::Normal,
        })
        .unwrap()
        .version_record(&f.scope, &f.key_id, KeyVersion::new(n).unwrap())
        .unwrap()
}

/// Integrate-first (real binary, real lease client on the same serve): `RotateKey` over the SCC makes the lineage's
/// next version the one a client gets for writing, and the old version follows SEAM-22 §3.7's `DecryptOnly` row
/// (INV-KMS-20: still readable, never written).
///
/// - PRESERVE: before, `CurrentForWrite` is v2 (genesis: v1 revoked, v2 active).
/// - DENY: a rotate whose assertion lacks `namespace.key-admin` is `AUZ_DENIED`; one for the genesis lineage named from
///   another tenant's namespace is `AUZ_NOT_FOUND`. After both, `CurrentForWrite` is still v2 and no v3 exists.
/// - ALLOW: the key admin's rotate answers status 0.
/// - Then, on the session opened before the rotate and on a fresh one, `CurrentForWrite` is v3. On the fresh session,
///   v2 for wrap+unwrap is refused `KEY_UNAVAILABLE` (`DecryptOnly` is not written), and v2 for unwrap only is granted
///   (on a third session: the client ends a session at its first refusal).
///
/// The oracle beside the client's view is the state store, opened by the test after serve stopped: v3 `Active` with the
/// decision-only material reference (serve releases no key bytes), v2 `DecryptOnly`.
#[test]
fn binary_rotate_over_scc_gives_the_new_version_and_the_old_is_decrypt_only() {
    let mut b = bed("scc-rotate");
    b.write_feed(1, now_ms());
    b.start(launch());
    let clock = ManualClock(9_000_000_000);
    let rw = KeyOps::WRAP.union(KeyOps::UNWRAP);
    let mut early = KmsSession::connect(&b.client(), b.hello()).unwrap();
    let current = |s: &mut KmsSession, salt: u8| -> u64 {
        s.acquire(
            &mut b.lease_for(KeySelector::CurrentForWrite, rw),
            [salt; 32],
            &clock,
        )
        .unwrap()
        .key()
        .version()
        .get()
    };
    assert_eq!(current(&mut early, 1), 2);

    let a = b.scc();
    // DENY: no key-admin role in the assertion
    let (_, r) = a.admin(&b.rotate_request(b.fixture.key_id, b.fixture.scope, |x| {
        x.roles = ["namespace.reader".to_owned()].into_iter().collect();
    }));
    refused(&r, "AUZ_DENIED");
    // DENY: the genesis lineage, named from another tenant's namespace
    let (_, r) = a.admin(&b.rotate_request(b.fixture.key_id, scope_b(), |_| {}));
    refused(&r, "AUZ_NOT_FOUND");
    // PRESERVE: still v2 after both refusals
    assert_eq!(current(&mut early, 2), 2);

    // ALLOW
    let (_, r) = a.admin(&b.rotate_request(b.fixture.key_id, b.fixture.scope, |_| {}));
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    assert!(r.audit_index > GENESIS_ENTRIES, "{r:?}");

    // the new version for writing, on the earlier session and on a fresh one
    assert_eq!(current(&mut early, 3), 3);
    let mut fresh = KmsSession::connect(&b.client(), b.hello()).unwrap();
    assert_eq!(current(&mut fresh, 4), 3);
    // the old version: DecryptOnly, so never for writing and still for reading
    assert_eq!(
        lease_refused(fresh.acquire(&mut b.lease_for(b.exact(2), rw), [5u8; 32], &clock)),
        KeyStatus::KeyUnavailable
    );
    // the client ends a session at its first failure, a refusal included, so the read takes another fresh session
    let mut reader = KmsSession::connect(&b.client(), b.hello()).unwrap();
    let read = reader
        .acquire(
            &mut b.lease_for(b.exact(2), KeyOps::UNWRAP),
            [6u8; 32],
            &clock,
        )
        .unwrap();
    assert_eq!(read.key().version().get(), 2);
    drop((early, fresh, reader, a));

    let opened = b.open_state();
    let v3 = version_of(&opened, &b.fixture, 3).expect("v3, by the SCC rotate");
    assert_eq!(v3.state, KeyVersionState::Active);
    assert!(
        matches!(&v3.material, KeyMaterialRef::Provider { handle, .. } if handle.as_slice() == b"nv-stx-dev:decision-only"),
        "{:?}",
        v3.material
    );
    let v2 = version_of(&opened, &b.fixture, 2).unwrap();
    assert_eq!(v2.state, KeyVersionState::DecryptOnly);
    assert_eq!(version_of(&opened, &b.fixture, 4), None);
}

/// The genesis namespace's key-domain record in the opened store.
fn domain_of(opened: &UnsealedStore, f: &Fixture) -> NamespaceKeyDomainRecord {
    opened
        .store
        .view(ViewContext {
            entry: EntryContext {
                stamp: opened.applied,
                audit: AuditIndex(opened.applied.commit_index()),
                now: test_now(),
            },
            audit_tier: AuditReserveTier::Normal,
        })
        .unwrap()
        .domain_record(&f.scope)
        .unwrap()
        .unwrap()
}

/// S4.14 CP-022 slice 3, integrate-first (real binary): on a `local-software` genesis (v1 revoked, v2 `Active`, each
/// a KEK wrapped under the namespace's NRK), the key admin's `RotateKey` over the SCC makes v3 a fresh KEK that CP-022
/// generated in serve and wrapped under the NRK serve opened at unseal.
///
/// - ALLOW: the rotate answers status 0, and the lease client's `CurrentForWrite` is then v3.
/// - Oracle (the state store, opened by the test after serve stopped; the NRK comes from that unseal, the contexts
///   are built by the test field by field): v3 is `Active`, `Software` material wrapped under the domain's NRK with
///   `kms-kwp-ctx-v1`, and opens to 32 bytes under v3's own context; v2 (`DecryptOnly`) opens too and holds other
///   material; v3's blob does not open under v2's context; no v4.
#[test]
fn binary_rotate_over_scc_wraps_a_fresh_kek_under_the_nrk() {
    let mut b = bed_with("scc-rotate-sw", REVOKED_SOFTWARE);
    b.write_feed(1, now_ms());
    b.start(launch());
    let clock = ManualClock(9_000_000_000);
    let rw = KeyOps::WRAP.union(KeyOps::UNWRAP);
    let a = b.scc();
    let (_, r) = a.admin(&b.rotate_request(b.fixture.key_id, b.fixture.scope, |_| {}));
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    let mut s = KmsSession::connect(&b.client(), b.hello()).unwrap();
    let got = s
        .acquire(
            &mut b.lease_for(KeySelector::CurrentForWrite, rw),
            [1u8; 32],
            &clock,
        )
        .unwrap();
    assert_eq!(got.key().version().get(), 3);
    drop((s, a));

    let opened = b.open_state();
    let domain = domain_of(&opened, &b.fixture);
    let v2 = version_of(&opened, &b.fixture, 2).unwrap();
    let v3 = version_of(&opened, &b.fixture, 3).expect("v3, by the SCC rotate");
    assert_eq!(v3.state, KeyVersionState::Active);
    assert_eq!(v2.state, KeyVersionState::DecryptOnly);
    assert_eq!(v3.wrapped_under, Some(domain.nrk));
    assert_eq!(v3.wrap_alg, 0x0101);
    let blob = |v: &KeyVersionRecord| match &v.material {
        KeyMaterialRef::Software { blob } => blob.clone(),
        other => panic!("software material expected: {other:?}"),
    };
    let (b2, b3) = (blob(&v2), blob(&v3));
    let (k2, k3, cross) = opened
        .roots
        .with_nrk(&b.fixture.scope, |nrk_ref, nrk| {
            assert_eq!(*nrk_ref, domain.nrk);
            (
                kwp_ctx_v1_unwrap(nrk, &kek_ctx(&v2.key, &domain.nrk), &b2).unwrap(),
                kwp_ctx_v1_unwrap(nrk, &kek_ctx(&v3.key, &domain.nrk), &b3).unwrap(),
                kwp_ctx_v1_unwrap(nrk, &kek_ctx(&v2.key, &domain.nrk), &b3).is_err(),
            )
        })
        .expect("the genesis namespace has roots");
    assert_eq!(k3.len(), 32);
    assert_ne!(
        k3.as_slice(),
        k2.as_slice(),
        "SEAM-22 INV-KMS-04: a fresh KEK"
    );
    assert!(cross, "v3's blob is bound to v3's context");
    assert_eq!(version_of(&opened, &b.fixture, 4), None);
}

/// `GetKey` (op 0x0228) over the SCC on the real binary: a key admin reads the genesis lineage's version numbers and
/// states (v1 `Revoked`, v2 `Active`), in one page and from `after_version` 1; nothing of the material is in the answer.
///
/// - DENY: an assertion without `namespace.key-admin` is `AUZ_DENIED`; the genesis lineage named from another tenant's
///   namespace is `AUZ_NOT_FOUND`, the same packet bytes as an unknown lineage in the caller's own namespace.
/// - ALLOW: status 0 with the `GetKeyAnswer` body.
///
/// The oracle beside the answers is the state store opened after serve stopped: every version record unchanged, and
/// one entry (its nonce) per request admitted past verification. The role refusal is made in verification (the
/// assertion must name the op's role), before any nonce is admitted, so it writes nothing.
#[test]
fn binary_get_key_over_scc_reads_the_lineage_and_hides_another_namespace() {
    let mut b = bed("scc-get-key");
    b.write_feed(1, now_ms());
    b.start(launch());
    let a = b.scc();
    let key = b.fixture.key_id;
    // DENY: no key-admin role in the assertion
    let (_, r) = a.admin(&b.get_key_request(key, 0, b.fixture.scope, |x| {
        x.roles = ["namespace.reader".to_owned()].into_iter().collect();
    }));
    refused(&r, "AUZ_DENIED");
    // DENY: the genesis lineage from another tenant's namespace answers as an unknown lineage, byte for byte
    let (f_bytes, f) = a.admin(&b.get_key_request(key, 0, scope_b(), |_| {}));
    refused(&f, "AUZ_NOT_FOUND");
    let unknown = KeyId::from_bytes(random16()).unwrap();
    let (u_bytes, _) = a.admin(&b.get_key_request(unknown, 0, b.fixture.scope, |_| {}));
    assert_eq!(f_bytes, u_bytes, "the same packet bytes");

    // ALLOW: the whole lineage, then the page above v1
    let (_, r) = a.admin(&b.get_key_request(key, 0, b.fixture.scope, |_| {}));
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    assert!(r.audit_index > GENESIS_ENTRIES, "{r:?}");
    let all = GetKeyAnswer::decode_body(&r.body).unwrap();
    let info = |version, state| KeyVersionInfo {
        version,
        state,
        decrypt_only_since_ms: 0,
    };
    // S4.3 C1 (SEAM-22 owner ruling, 16 Nov 2026): v1's rotation to v2 recorded its stop time, and the revoke kept it;
    // the Active v2 has none
    // (the stamp is the entry's qualified time, its upper bound, so it may lead the wall clock by the uncertainty)
    let v1_since = all.versions.first().map_or(0, |v| v.decrypt_only_since_ms);
    let now = now_ms();
    assert!(
        v1_since > 0 && v1_since.abs_diff(now) <= 600_000,
        "v1 carries its recorded stop time, from this run: {v1_since} vs now {now}"
    );
    assert_eq!(
        all,
        GetKeyAnswer {
            key_id: key.as_bytes().to_vec(),
            current_active: 2,
            next_version: 3,
            versions: vec![
                KeyVersionInfo {
                    version: 1,
                    state: 4,
                    decrypt_only_since_ms: v1_since,
                },
                info(2, 1)
            ],
            more: false,
        }
    );
    let (_, r) = a.admin(&b.get_key_request(key, 1, b.fixture.scope, |_| {}));
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    let page = GetKeyAnswer::decode_body(&r.body).unwrap();
    assert_eq!(page.versions, vec![info(2, 1)]);
    assert!(!page.more);
    drop(a);
    b.assert_state(
        GENESIS_ENTRIES + 4,
        "the two refusals past verification and the two reads each wrote their nonce, no key state",
    );
}

/// `ListKeys` (op 0x0228 sub-op 1) over the SCC on the real binary: a key admin lists its namespace's lineages (the
/// genesis lineage: `Active` v2, next v3), with nothing of the material.
///
/// - DENY: an assertion without `namespace.key-admin` is `AUZ_DENIED`; a key admin of another tenant's namespace lists
///   nothing of this namespace (an empty list).
/// - ALLOW: status 0 with the `ListKeysAnswer` body.
///
/// The oracle beside the answers is the state store opened after serve stopped: every version record unchanged, and
/// one entry (its nonce) per request admitted past verification (the role refusal is made in verification).
#[test]
fn binary_list_keys_over_scc_lists_only_the_callers_namespace() {
    let mut b = bed("scc-list-keys");
    b.write_feed(1, now_ms());
    b.start(launch());
    let a = b.scc();
    // DENY: no key-admin role in the assertion
    let (_, r) = a.admin(&b.list_keys_request(None, b.fixture.scope, |x| {
        x.roles = ["namespace.reader".to_owned()].into_iter().collect();
    }));
    refused(&r, "AUZ_DENIED");
    // DENY: another tenant's namespace lists none of this namespace's lineages
    let (_, r) = a.admin(&b.list_keys_request(None, scope_b(), |_| {}));
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    let other = ListKeysAnswer::decode_body(&r.body).unwrap();
    assert_eq!(
        other,
        ListKeysAnswer {
            keys: Vec::new(),
            more: false
        }
    );

    // ALLOW
    let (_, r) = a.admin(&b.list_keys_request(None, b.fixture.scope, |_| {}));
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    assert!(r.audit_index > GENESIS_ENTRIES, "{r:?}");
    assert_eq!(
        ListKeysAnswer::decode_body(&r.body).unwrap(),
        ListKeysAnswer {
            keys: vec![KeySummary {
                key_id: b.fixture.key_id.as_bytes().to_vec(),
                current_active: 2,
                next_version: 3,
            }],
            more: false,
        }
    );
    drop(a);
    b.assert_state(
        GENESIS_ENTRIES + 2,
        "the other namespace's list and the allowed list each wrote their nonce, no key state",
    );
}

/// The agent's relay end over its real dial: `nv_stx_net::bind::connect_unix_seqpacket` (the agent's call) under
/// `nv_stx_mgmt_api::scc::relay_kms_admin` (the agent's whole session), as `nv-stx-agent`'s
/// `POST /v1/system/kms/admin-requests` composes them.
struct Dialled(nv_stx_net::bind::UnixSeqpacketConn);

impl scc::SccTransport for Dialled {
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.0.send(packet)
    }
    fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; scc::MAX_PACKET_BYTES];
        let n = self.0.recv(&mut buf)?;
        buf.truncate(n);
        Ok((n > 0).then_some(buf))
    }
}

impl Bed {
    /// One relayed request through the agent's dial and session code, with `token` as the launch the agent holds.
    fn relay(&self, token: &InstanceToken, request: &[u8]) -> Result<Vec<u8>, scc::RelayError> {
        let conn = nv_stx_net::bind::connect_unix_seqpacket(
            &self.supervisor_socket(),
            Duration::from_secs(30),
        )
        .unwrap();
        scc::relay_kms_admin(&mut Dialled(conn), token, request)
    }
}

/// CT-MGT-68 (single-card half, real binary; SEAM-17 §3.21.3, OD-MGT-08): the agent's relay code (its dial and its
/// SCC session, the two calls behind `POST /v1/system/kms/admin-requests`) carries a `KmsAdminRequest` to the real
/// nv-stx-kms unchanged and returns its `KmsAdminResult` unchanged; the relay adds no authority.
///
/// - ALLOW: op 0x0228 `GetKey` with a valid storage-signed assertion: status 0 and the genesis lineage.
/// - The KMS decides, not the relay: a forged assertion (a flipped signature byte) relays and comes back as the KMS's
///   own `ID_KEY_POSSESSION_FAILED` refusal; another namespace's read comes back as exactly the packet bytes a direct
///   SCC session gets for an unknown lineage (the relay's bytes equal the KMS's bytes).
/// - DENY: a relay holding another launch's token refuses the `HelloAck` and sends no `KmsAdmin` (the store oracle
///   counts no entry for it).
///
/// Oracle beside the answers: the state store opened after serve stopped, one entry (its nonce) per request admitted
/// past verification: the allowed read and the two not-found reads; the forged and the refused-launch requests write
/// nothing.
#[test]
fn binary_agent_relay_carries_the_request_and_the_result_unchanged() {
    let mut b = bed("scc-relay");
    b.write_feed(1, now_ms());
    b.start(launch());
    let token = InstanceToken::from_wire(b.token.as_ref().unwrap().wire_bytes()).unwrap();
    let key = b.fixture.key_id;

    // ALLOW
    let r = b
        .relay(&token, &b.get_key_request(key, 0, b.fixture.scope, |_| {}))
        .unwrap();
    let r = wire::KmsAdminResult::decode_body(&r).unwrap();
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    let all = GetKeyAnswer::decode_body(&r.body).unwrap();
    assert_eq!(all.key_id, key.as_bytes().to_vec());
    assert_eq!((all.current_active, all.next_version), (2, 3));

    // the KMS refuses a forged assertion itself
    let op_body = GetKeyBody {
        key_id: key.as_bytes().to_vec(),
        after_version: 0,
        sub_op: wire::KEY_QUERY_GET,
    }
    .encode_body()
    .unwrap()
    .to_vec();
    let mut a = b.assertion(&op_body, b.fixture.scope);
    a.op = 0x0228;
    let mut forged = b.sign_with(&b.signer_key, &a);
    *forged.last_mut().unwrap() ^= 0x01;
    let mut m = request_msg(forged, op_body, b.fixture.scope);
    m.op = wire::OP_GET_KEY;
    let r = b.relay(&token, m.encode_body().unwrap().as_ref()).unwrap();
    refused(
        &wire::KmsAdminResult::decode_body(&r).unwrap(),
        "ID_KEY_POSSESSION_FAILED",
    );

    // the relay's bytes are the KMS's bytes
    let relayed = b
        .relay(&token, &b.get_key_request(key, 0, scope_b(), |_| {}))
        .unwrap();
    let direct = b.scc();
    let unknown = KeyId::from_bytes(random16()).unwrap();
    let (packet, _) = direct.admin(&b.get_key_request(unknown, 0, b.fixture.scope, |_| {}));
    let ScBody::KmsAdminResult(d) = scc::decode_packet(&packet).unwrap() else {
        panic!("not a KmsAdminResult");
    };
    assert_eq!(
        relayed, d.result,
        "the relayed result is the KMS's own bytes"
    );
    refused(
        &wire::KmsAdminResult::decode_body(&relayed).unwrap(),
        "AUZ_NOT_FOUND",
    );
    drop(direct);

    // DENY: another launch's token
    let other = InstanceToken::generate().unwrap();
    assert_eq!(
        b.relay(&other, &b.get_key_request(key, 0, b.fixture.scope, |_| {})),
        Err(scc::RelayError::Refused(SccRefusal::TokenMismatch))
    );
    b.assert_state(
        GENESIS_ENTRIES + 3,
        "the allowed read and the two not-found reads wrote their nonce; nothing else reached the handler",
    );
}

/// A recursive copy of a state directory (directories 0700, files keep their mode).
fn copy_dir(from: &Path, to: &Path) {
    fs::DirBuilder::new().mode(0o700).create(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if e.file_type().unwrap().is_dir() {
            copy_dir(&src, &dst);
        } else {
            write_file(
                &dst,
                &fs::read(&src).unwrap(),
                e.metadata().unwrap().mode() & 0o777,
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// slice 3c: the feed from verifier.api (SEAM-13's FeedClient), against a stub verifier.api server

/// A `verifier.api` stand-in: the real server TLS (`verifier_api_server_config`, the real `MkPinnedClientVerifier`
/// with the KMS node associated, under the bed's development root), answering `GetRevocationSnapshot` with `feed` and
/// holding a `WatchRevocations` open without a message. It counts the snapshots it served.
struct StubVerifier {
    addr: std::net::SocketAddr,
    feed: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    served: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl StubVerifier {
    fn start(b: &Bed, feed: Vec<u8>) -> StubVerifier {
        use nv_stx_identity::node::NodeFingerprint;
        use nv_stx_identity::tls::mgmt::MgmtPin;
        use nv_stx_identity::tls::verifier_api::{
            MkPinnedClientVerifier, verifier_api_crypto_provider, verifier_api_server_config,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let host = NodeId::from_bytes(VERIFIER_HOST).unwrap();
        let (der, _, pkcs8) = leaf(&b.root, &host, ServiceRole::Verifier);
        let key = verifier_api_crypto_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
            .unwrap();
        let certified = Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(der)],
            key,
        ));
        let pin = MgmtPin {
            node_id: b.node(),
            fingerprint: NodeFingerprint::compute(b.node().as_bytes(), b"stub mk spki").unwrap(),
        };
        let clients = MkPinnedClientVerifier::new(vec![pin])
            .with_agent_root(&b.root.certificate(), b.root.trust_domain())
            .unwrap();
        let config = Arc::new(verifier_api_server_config(certified, Arc::new(clients)).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let feed = Arc::new(Mutex::new(feed));
        let served = Arc::new(AtomicUsize::new(0));
        let (f, s) = (Arc::clone(&feed), Arc::clone(&served));
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { return };
                let (config, f, s) = (Arc::clone(&config), Arc::clone(&f), Arc::clone(&s));
                std::thread::spawn(move || {
                    use nv_stx_identity::verifier_rpc::{
                        FrameHeader, HEADER_LEN, Message, RevocationFeedMessage, decode_body,
                        encode_frame,
                    };
                    use std::io::{Read, Write};
                    let Ok(conn) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    let mut tls = rustls::StreamOwned::new(conn, tcp);
                    loop {
                        let mut head = [0u8; HEADER_LEN];
                        if tls.read_exact(&mut head).is_err() {
                            return;
                        }
                        let Ok(h) = FrameHeader::decode(&head) else {
                            return;
                        };
                        let mut body = vec![0u8; usize::try_from(h.body_len).unwrap()];
                        if tls.read_exact(&mut body).is_err() {
                            return;
                        }
                        match decode_body(&h, &body) {
                            Ok(Message::GetRevocationSnapshot(_)) => {
                                let feed = f.lock().unwrap().clone();
                                let m = Message::RevocationFeed(RevocationFeedMessage { feed });
                                let frame = encode_frame(h.request_id, &m).unwrap();
                                if tls.write_all(&frame).and_then(|()| tls.flush()).is_err() {
                                    return;
                                }
                                s.fetch_add(1, Ordering::SeqCst);
                            }
                            // the watch: nothing new; the session stays open until the client drops it
                            Ok(Message::WatchRevocations(_)) => {}
                            _ => return,
                        }
                    }
                });
            }
        });
        StubVerifier { addr, feed, served }
    }

    fn set_feed(&self, bytes: Vec<u8>) {
        *self.feed.lock().unwrap() = bytes;
    }

    /// Waits until the stub has served at least `n` snapshots in all.
    fn wait_served(&self, n: usize) {
        let started = Instant::now();
        while self.served.load(std::sync::atomic::Ordering::SeqCst) < n {
            assert!(
                started.elapsed() < READY_WITHIN,
                "harness: the feed client fetched no snapshot"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Bed {
    /// A snapshot signed by `signer`, issued now.
    fn snapshot_by(&self, signer: &AdmissionSigner<Ty>, generation: u64) -> Vec<u8> {
        signer
            .sign_feed(&RevocationFeed {
                cluster_id: *self.cluster().as_bytes(),
                trust_domain: self.root.trust_domain().to_owned(),
                generation,
                base_generation: 0,
                issued_at_ms: now_ms(),
                entries: Vec::new(),
                trust_bundle_generation: 1,
                heartbeat: true,
            })
            .unwrap()
    }

    /// Swaps the feed file for the verifier.api source at `addr`: a `kms` `svc` leaf of this node, its key in a
    /// 0700 role key store as `kms-service.p8`.
    fn use_verifier(&mut self, addr: std::net::SocketAddr) {
        let dir = self.scratch.0.clone();
        let (der, _, pkcs8) = leaf(&self.root, &self.node(), ServiceRole::Kms);
        let chain = dir.join("svc-chain.pem");
        write_file(&chain, pem("CERTIFICATE", &der).as_bytes(), 0o644);
        let keys = dir.join("svc-keys");
        fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
        write_file(&keys.join("kms-service.p8"), &pkcs8, 0o600);
        let at = self
            .base_args
            .iter()
            .position(|a| a == "--feed-file")
            .expect("harness: the bed has a feed file");
        self.base_args.splice(
            at..at + 2,
            [
                OsString::from("--verifier-api"),
                OsString::from(addr.to_string()),
                // the node the stub's verifier leaf names (StubVerifier::start), checked at each handshake
                OsString::from("--verifier-node"),
                OsString::from(
                    VERIFIER_HOST
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>(),
                ),
                OsString::from("--svc-cert-chain"),
                chain.into_os_string(),
                OsString::from("--svc-key-dir"),
                keys.into_os_string(),
            ],
        );
    }

    /// Sends fresh requests until one is answered other than `ID_REVOCATION_FEED_STALE` (the client applies a snapshot
    /// a moment after the stub sends it); a refusal at the feed check writes nothing.
    fn admin_until_feed_fresh(&self, a: &Agent) -> wire::KmsAdminResult {
        let started = Instant::now();
        loop {
            let r = a.admin(&self.request()).1;
            if r.detail != "ID_REVOCATION_FEED_STALE" {
                return r;
            }
            assert!(
                started.elapsed() < READY_WITHIN,
                "the feed never became fresh: {r:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// DENY then ALLOW (real binary, SEAM-13 §3.16 over `verifier.api`): serve's feed client authenticates to the
/// verifier with the KMS's own `kms` `svc` leaf (accepted as a feed reader). While the verifier serves a snapshot that
/// no configured member signed, every `KmsAdmin` is refused `ID_REVOCATION_FEED_STALE`, after the client has fetched
/// that snapshot more than once (it refused it and reconnected). Once the verifier serves a member-signed snapshot,
/// the client applies it and the same kind of request reaches the handler (`KMS_RETENTION_BLOCKED`, guard 2). Only
/// that request changed the store.
#[test]
fn binary_feed_client_refuses_a_foreign_snapshot_then_a_member_signed_one_reaches_the_handler() {
    let mut b = bed("scc-feedclient");
    let (stranger, _) = feed_signer();
    let stub = StubVerifier::start(&b, b.snapshot_by(&stranger, 1));
    b.use_verifier(stub.addr);
    b.start(launch());
    let a = b.scc();
    // the client connected with the kms leaf and was served (a TLS refusal would serve nothing), and it refetched,
    // so it refused the first snapshot
    stub.wait_served(2);
    refused(&a.admin(&b.request()).1, "ID_REVOCATION_FEED_STALE");

    // PRESERVE
    stub.set_feed(b.snapshot_by(&b.feed, 2));
    let r = b.admin_until_feed_fresh(&a);
    refused(&r, "KMS_RETENTION_BLOCKED");
    drop(a);
    b.assert_state(
        GENESIS_ENTRIES + 1,
        "only the request after the member-signed snapshot reached the handler",
    );
}

/// DENY (real binary): with `--verifier-api` naming a port nothing listens on, serve starts and every `KmsAdmin` is
/// refused `ID_REVOCATION_FEED_STALE`; no feed file stands in. The store is unchanged.
#[test]
fn binary_feed_client_without_a_verifier_refuses_id_revocation_feed_stale() {
    let mut b = bed("scc-feedclient-none");
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    b.write_feed(1, now_ms());
    b.use_verifier(closed);
    b.start(launch());
    let a = b.scc();
    for _ in 0..3 {
        refused(&a.admin(&b.request()).1, "ID_REVOCATION_FEED_STALE");
        std::thread::sleep(Duration::from_millis(200));
    }
    drop(a);
    b.assert_state(GENESIS_ENTRIES, "nothing reached the handler");
}

// ---------------------------------------------------------------------------------------------------------------
// op 0x0201 RegisterSecurityDomain and the BEP created at the first lease (WP-M0-20 task 4c slice 2c; XO rulings of
// 13 Nov 2026, option (B)): the agent's SCC registration against the storage client's pool batches on the same serve

/// The `local-software` pool genesis (`src/test_fixtures.rs` `PoolFixture`): namespace A's domain and BEP, namespace B
/// with its own domain, key and BEP, the genesis instance assigned to both; no revocation.
const POOL: Genesis = Genesis {
    software: true,
    pool: true,
    ..Genesis::test_default()
};
/// The SEAM-14 role naming the CP-023 service principal (the wire string nv-stx8's minter puts in the assertion).
const REGISTRAR: &str = "namespace.key-domain-registrar";

/// The op 0x0201 body bytes, built by hand from the frozen field numbers (1, 2 bytes; 3, 4 varint): an oracle
/// independent of the proto crate's encoder, and the only way to send a body its strict encoder refuses.
fn register_body(
    sd: &[u8; 16],
    bep: Option<&[u8; 16]>,
    suite_code: u16,
    suite_version: u16,
) -> Vec<u8> {
    let varint = |out: &mut Vec<u8>, mut v: u32| {
        while v >= 0x80 {
            out.push(u8::try_from(v & 0x7f).unwrap() | 0x80);
            v >>= 7;
        }
        out.push(u8::try_from(v).unwrap());
    };
    let mut out = vec![0x0a, 16];
    out.extend_from_slice(sd);
    if let Some(bep) = bep {
        out.extend_from_slice(&[0x12, 16]);
        out.extend_from_slice(bep);
    }
    if suite_code != 0 {
        out.push(0x18);
        varint(&mut out, u32::from(suite_code));
    }
    if suite_version != 0 {
        out.push(0x20);
        varint(&mut out, u32::from(suite_version));
    }
    out
}

/// A status-0 answer's `RegisterSecurityDomainResult` as four flags (domain, security domain, BEP, default).
#[track_caller]
fn registered(r: &wire::KmsAdminResult) -> (bool, bool, bool, bool) {
    assert_eq!(r.status, STATUS_OK, "{r:?}");
    let x = wire::RegisterSecurityDomainResult::decode_body(&r.body).unwrap();
    (
        x.domain_created,
        x.security_domain_added,
        x.bep_created,
        x.default_recorded,
    )
}

/// The batch refusal's `KeyStatus`.
#[track_caller]
fn batch_refused(r: Result<nv_stx_kms_client::pool::DekBatch, ClientError>) -> KeyStatus {
    match r {
        Err(ClientError::Refused { status, .. }) => status,
        Err(other) => panic!("expected serve's refusal, got {other:?}"),
        Ok(batch) => panic!("a batch was granted: {batch:?}"),
    }
}

/// Keeps only the SHA-256 of the DEK bytes it is lent (the tests compare DEKs by digest, never print one).
#[derive(Default)]
struct DigestSink(Option<[u8; 32]>);

impl nv_stx_kms_client::secret::KeyImportSink for DigestSink {
    fn import(&mut self, key: &[u8]) {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key);
        self.0 = Some(d.as_ref().try_into().unwrap());
    }
}

/// Every DEK of `batch` as (digest, the record envelope that names `bep`).
fn drain(
    batch: &mut nv_stx_kms_client::pool::DekBatch,
    clock: &ManualClock,
) -> Vec<([u8; 32], nv_stx_kms_client::pool::UnwrapRequest)> {
    let mut out = Vec::new();
    while let Some(w) = batch.next_write_key(clock).unwrap() {
        let nv_stx_kms_client::pool::WriteKey { dek, envelope } = w;
        let mut sink = DigestSink::default();
        dek.expose_once(&mut sink).unwrap();
        let kc = nv_stx_kms_proto::envelope::KeyContext::from_bytes(&envelope.key_context).unwrap();
        out.push((
            sink.0.unwrap(),
            nv_stx_kms_client::pool::UnwrapRequest {
                bep: kc.bep,
                key_context: envelope.key_context,
                wrapped_dek_value: envelope.wrapped_dek,
                record_id: nv_stx_types::id::RecordId::from_bytes(random16()).unwrap(),
            },
        ));
    }
    out
}

impl Bed {
    fn pool(&self) -> test_fixtures::PoolFixture {
        self.fixture.pool.expect("harness: a pool genesis")
    }

    /// A signed op 0x0201 request carrying `op_body` in `scope`, minted for the CP-023 service principal, with `tweak`
    /// applied to the assertion first.
    fn register_request(
        &self,
        op_body: Vec<u8>,
        scope: NamespaceScope,
        tweak: impl FnOnce(&mut KmsAdminAssertion),
    ) -> Vec<u8> {
        let mut a = self.assertion(&op_body, scope);
        a.op = 0x0201;
        a.roles = [REGISTRAR.to_owned()].into_iter().collect();
        tweak(&mut a);
        let signed = self.sign_with(&self.signer_key, &a);
        let mut m = request_msg(signed, op_body, scope);
        m.op = wire::OP_REGISTER_SECURITY_DOMAIN;
        m.encode_body().unwrap().to_vec()
    }

    /// A storage session of the pool genesis in `scope` (no revocation yet).
    fn pool_session(&self, scope: NamespaceScope) -> KmsSession {
        let mut h = self.hello();
        h.scope = scope;
        h.last_revocation_seq = 0;
        KmsSession::connect(&self.client(), h).unwrap()
    }
}

/// The stored BEP projection of `(scope, bep)` and the registered default of `(scope, sd)`, from the store the test
/// opened after serve stopped.
fn bep_in(
    opened: &UnsealedStore,
    scope: &NamespaceScope,
    bep: nv_stx_types::id::BucketEncryptionProfileId,
) -> Option<nv_stx_kms_core::policy::BepView> {
    use nv_stx_kms_core::policy::StateView as _;
    opened
        .store
        .view(ViewContext {
            entry: EntryContext {
                stamp: opened.applied,
                audit: AuditIndex(opened.applied.commit_index()),
                now: test_now(),
            },
            audit_tier: AuditReserveTier::Normal,
        })
        .unwrap()
        .bep(scope, bep)
}
fn default_in(
    opened: &UnsealedStore,
    scope: &NamespaceScope,
    sd: &nv_stx_types::id::SecurityDomainId,
) -> Option<(u16, u16)> {
    opened
        .store
        .security_domain_record(scope, sd)
        .unwrap()
        .map(|r| (r.suite_code, r.suite_version))
}

/// Integrate-first (real binary; option (B)): op 0x0201 over the SCC records namespace A's security domain default
/// without a BEP, and then the storage client's first pool batch for a BEP the KMS has never seen creates that BEP,
/// pinned to the default.
///
/// - ALLOW: the registration answers `default_recorded` only; its equal replay (a fresh assertion) answers all-false.
/// - ALLOW: the first batch for the new BEP is granted, the second reuses it, and `UnwrapDeks` returns each DEK.
/// - DENY, each refused with no BEP created anywhere: (a) namespace B's security domain is not registered; (b) another
///   suite than the default; (c) `UnwrapDeks` of an envelope naming an unknown BEP; (d) a namespace-B session naming
///   namespace A's registered security domain; (e) namespace B's existing BEP ID named from namespace A (its
///   projection unchanged).
///
/// Oracle: the state store opened by the test after serve stopped.
#[test]
fn binary_register_then_the_first_lease_creates_the_bep_and_round_trips() {
    let mut b = bed_with("scc-register-first-use", POOL);
    let f = b.fixture.clone();
    let pool = b.pool();
    let sd_a = f.domain.security_domain().unwrap();
    let sd_b = pool.other_domain.security_domain().unwrap();
    let suite = test_fixtures::POOL_SUITE;
    b.write_feed(1, now_ms());
    b.start(launch());
    let a = b.scc();

    // ALLOW: the default alone, then its replay
    let body = register_body(sd_a.as_bytes(), None, suite.0, suite.1);
    let (_, r) = a.admin(&b.register_request(body.clone(), f.scope, |_| {}));
    assert_eq!(registered(&r), (false, false, false, true));
    assert!(r.audit_index > 0, "{r:?}");
    let (_, r) = a.admin(&b.register_request(body, f.scope, |_| {}));
    assert_eq!(registered(&r), (false, false, false, false), "a replay");

    // ALLOW: the first lease creates the BEP, the second reuses it, and each DEK unwraps
    let clock = ManualClock(9_000_000_000);
    let arena = nv_stx_kms_client::secret::DekArena::new(16).unwrap();
    let mut s = b.pool_session(f.scope);
    let fresh = nv_stx_types::id::BucketEncryptionProfileId::from_bytes(random16()).unwrap();
    let mut first = s
        .issue_dek_batch(f.domain, fresh, suite.0, 2, [1u8; 32], &clock, &arena)
        .unwrap();
    assert_eq!(*first.lease().key().key_id(), f.key_id);
    let mut issued = drain(&mut first, &clock);
    let mut second = s
        .issue_dek_batch(f.domain, fresh, suite.0, 1, [2u8; 32], &clock, &arena)
        .unwrap();
    issued.extend(drain(&mut second, &clock));
    assert_eq!(issued.len(), 3);
    assert!(issued.iter().all(|(_, req)| req.bep == fresh));
    let items: Vec<_> = issued.iter().map(|(_, req)| req.clone()).collect();
    let digests: Vec<_> = s
        .unwrap_deks(f.domain, &items, [3u8; 32], &arena)
        .unwrap()
        .into_iter()
        .map(|u| {
            let dek = u.expect("unwrapped");
            let mut sink = DigestSink::default();
            dek.expose_to(&mut sink).unwrap();
            sink.0.unwrap()
        })
        .collect();
    assert_eq!(
        digests,
        issued.iter().map(|(d, _)| *d).collect::<Vec<_>>(),
        "each envelope unwraps to the DEK issued with it"
    );

    // DENY (c): an unwrap naming a BEP the KMS has never seen (the envelope otherwise genuine); a per-item refusal
    // leaves the session usable
    let unseen_c = nv_stx_types::id::BucketEncryptionProfileId::from_bytes(random16()).unwrap();
    let mut forged = items[0].clone();
    forged.bep = unseen_c;
    forged.key_context = nv_stx_kms_proto::envelope::KeyContext {
        purpose: KeyPurpose::ObjectRecord,
        key_provider: b.authority(),
        bep: unseen_c,
    }
    .to_bytes();
    let out = s
        .unwrap_deks(f.domain, &[forged], [6u8; 32], &arena)
        .unwrap();
    assert!(
        matches!(out.as_slice(), [Err(_)]),
        "an unknown BEP unwraps nothing"
    );

    // a refused batch leaves its session unusable (kms-client `guarded`): each DENY below runs on a fresh session
    let refused_in = |scope: NamespaceScope,
                      domain: nv_stx_kms_proto::keyref::KeyDomain,
                      bep: nv_stx_types::id::BucketEncryptionProfileId,
                      suite_code: u16| {
        batch_refused(
            b.pool_session(scope)
                .issue_dek_batch(domain, bep, suite_code, 1, [4u8; 32], &clock, &arena),
        )
    };
    let unseen = || nv_stx_types::id::BucketEncryptionProfileId::from_bytes(random16()).unwrap();
    // DENY (b): another suite than the registered default, for another unseen BEP
    let unseen_b = unseen();
    assert_eq!(
        refused_in(f.scope, f.domain, unseen_b, suite.0 + 1),
        KeyStatus::NamespaceMismatch
    );
    // DENY (e): namespace B's BEP ID from namespace A
    assert_eq!(
        refused_in(f.scope, f.domain, pool.other_bep, suite.0),
        KeyStatus::NamespaceMismatch
    );
    // DENY (a): namespace B's own security domain was never registered
    let unseen_a = unseen();
    assert_eq!(
        refused_in(pool.other_scope, pool.other_domain, unseen_a, suite.0),
        KeyStatus::NamespaceMismatch
    );
    // DENY (d): a namespace-B session naming namespace A's registered security domain, as a key domain of B (serve's
    // answer: B holds no key policy for it, §3.10 row 4 `DENIED_ROLE`, before row 5's BEP), and as A's own key domain
    // (the client's codec refuses to send it; serve's codec and its session-scope check refuse it too, and
    // `first_use_bep` is unit-tested for it in kms-core)
    let unseen_d = unseen();
    let b_with_a_sd = nv_stx_kms_proto::keyref::KeyDomain::new(
        pool.other_scope,
        Some(sd_a),
        KeyPurpose::ObjectRecord,
    )
    .unwrap();
    assert_eq!(
        refused_in(pool.other_scope, b_with_a_sd, unseen_d, suite.0),
        KeyStatus::DeniedRole
    );
    assert!(
        matches!(
            b.pool_session(pool.other_scope)
                .issue_dek_batch(f.domain, unseen_d, suite.0, 1, [6u8; 32], &clock, &arena),
            Err(ClientError::Frame(
                nv_stx_kms_proto::frame::FrameError::Field("scope")
            ))
        ),
        "the client never sends another namespace's key domain"
    );
    // PRESERVE: namespace A's first-use BEP and namespace B's own seeded BEP still issue
    s.issue_dek_batch(f.domain, fresh, suite.0, 1, [5u8; 32], &clock, &arena)
        .unwrap();
    let mut sb = b.pool_session(pool.other_scope);
    sb.issue_dek_batch(
        pool.other_domain,
        pool.other_bep,
        suite.0,
        1,
        [9u8; 32],
        &clock,
        &arena,
    )
    .unwrap();
    drop((s, sb, a));

    let opened = b.open_state();
    let pinned = nv_stx_kms_core::policy::BepView {
        security_domain: sd_a,
        suite_code: suite.0,
        suite_version: suite.1,
    };
    assert_eq!(bep_in(&opened, &f.scope, fresh), Some(pinned));
    assert_eq!(default_in(&opened, &f.scope, &sd_a), Some(suite));
    assert_eq!(default_in(&opened, &pool.other_scope, &sd_b), None);
    for (unseen, what) in [
        (unseen_a, "(a)"),
        (unseen_b, "(b)"),
        (unseen_c, "(c)"),
        (unseen_d, "(d)"),
    ] {
        for scope in [f.scope, pool.other_scope] {
            assert_eq!(
                bep_in(&opened, &scope, unseen),
                None,
                "{what} created no BEP"
            );
        }
    }
    assert_eq!(bep_in(&opened, &f.scope, pool.other_bep), None, "(e)");
    assert_eq!(
        bep_in(&opened, &pool.other_scope, pool.other_bep),
        Some(nv_stx_kms_core::policy::BepView {
            security_domain: sd_b,
            suite_code: suite.0,
            suite_version: suite.1,
        }),
        "(e): namespace B's BEP is unchanged"
    );
}

/// DENY (real binary, op 0x0201), each refused with nothing of the op written: a principal with neither role
/// (`AUZ_DENIED`); an assertion bound to op 0x0225 (`AUZ_DENIED`); namespace A's assertion on a namespace-B request
/// (`AUZ_NAMESPACE_MISMATCH`); a zero security domain and suite `none` (`ERR_MALFORMED_MESSAGE`); a namespace with
/// no key domain (`ERR_UNSUPPORTED`: no run-time `local-software` domain); after a registration, the same security
/// domain at another suite (`KMS_STATE_CONFLICT`); a new security domain naming namespace A's existing BEP (altering
/// it) and namespace A naming namespace B's BEP (a collision), each `KMS_STATE_CONFLICT`. PRESERVE: the CP-023 principal
/// registers a new security domain with a BEP of its own (domain, security domain, BEP and default flags), and a key
/// admin may register too.
#[test]
fn binary_register_deny_role_op_scope_malformed_unknown_and_conflicts_then_preserve() {
    let mut b = bed_with("scc-register-deny", POOL);
    let f = b.fixture.clone();
    let pool = b.pool();
    let sd_a = f.domain.security_domain().unwrap();
    let suite = test_fixtures::POOL_SUITE;
    let sd_new = nv_stx_types::id::SecurityDomainId::from_bytes(random16()).unwrap();
    let bep_new = nv_stx_types::id::BucketEncryptionProfileId::from_bytes(random16()).unwrap();
    b.write_feed(1, now_ms());
    b.start(launch());
    let a = b.scc();
    let body = |sd: &nv_stx_types::id::SecurityDomainId,
                bep: Option<&nv_stx_types::id::BucketEncryptionProfileId>,
                code: u16| {
        register_body(sd.as_bytes(), bep.map(|x| x.as_bytes()), code, suite.1)
    };

    // before any registration
    let (_, r) = a.admin(
        &b.register_request(body(&sd_a, None, suite.0), f.scope, |x| {
            x.roles = ["namespace.reader".to_owned()].into_iter().collect();
        }),
    );
    refused(&r, "AUZ_DENIED");
    let (_, r) = a.admin(
        &b.register_request(body(&sd_a, None, suite.0), f.scope, |x| {
            x.op = 0x0225;
        }),
    );
    refused(&r, "AUZ_DENIED");
    let mismatched = {
        let op_body = body(&sd_a, None, suite.0);
        let x = {
            let mut x = b.assertion(&op_body, f.scope);
            x.op = 0x0201;
            x.roles = [REGISTRAR.to_owned()].into_iter().collect();
            x
        };
        let mut m = request_msg(b.sign_with(&b.signer_key, &x), op_body, pool.other_scope);
        m.op = wire::OP_REGISTER_SECURITY_DOMAIN;
        m.encode_body().unwrap().to_vec()
    };
    refused(&a.admin(&mismatched).1, "AUZ_NAMESPACE_MISMATCH");
    for bad in [
        register_body(&[0; 16], None, suite.0, suite.1),
        register_body(sd_a.as_bytes(), None, 0x0201, suite.1),
    ] {
        refused(
            &a.admin(&b.register_request(bad, f.scope, |_| {})).1,
            "ERR_MALFORMED_MESSAGE",
        );
    }
    let (_, r) = a.admin(&b.register_request(body(&sd_a, None, suite.0), scope_b(), |_| {}));
    refused(&r, "ERR_UNSUPPORTED");

    // the registration, then the conflicts
    let (_, r) = a.admin(&b.register_request(body(&sd_a, None, suite.0), f.scope, |_| {}));
    assert_eq!(registered(&r), (false, false, false, true));
    let (_, r) = a.admin(&b.register_request(body(&sd_a, None, suite.0 + 1), f.scope, |_| {}));
    refused(&r, "KMS_STATE_CONFLICT");
    let (_, r) =
        a.admin(&b.register_request(body(&sd_new, Some(&pool.bep), suite.0), f.scope, |_| {}));
    refused(&r, "KMS_STATE_CONFLICT");
    let (_, r) =
        a.admin(&b.register_request(body(&sd_a, Some(&pool.other_bep), suite.0), f.scope, |_| {}));
    refused(&r, "KMS_STATE_CONFLICT");

    // PRESERVE: the CP-023 principal, and a key admin's equal request
    let (_, r) =
        a.admin(&b.register_request(body(&sd_new, Some(&bep_new), suite.0), f.scope, |_| {}));
    assert_eq!(registered(&r), (false, true, true, true));
    let (_, r) = a.admin(&b.register_request(
        body(&sd_new, Some(&bep_new), suite.0),
        f.scope,
        |x| x.roles = ["namespace.key-admin".to_owned()].into_iter().collect(),
    ));
    assert_eq!(registered(&r), (false, false, false, false));
    drop(a);

    let opened = b.open_state();
    assert_eq!(default_in(&opened, &f.scope, &sd_a), Some(suite));
    assert_eq!(default_in(&opened, &f.scope, &sd_new), Some(suite));
    let pinned = |sd| nv_stx_kms_core::policy::BepView {
        security_domain: sd,
        suite_code: suite.0,
        suite_version: suite.1,
    };
    assert_eq!(
        bep_in(&opened, &f.scope, pool.bep),
        Some(pinned(sd_a)),
        "unchanged"
    );
    assert_eq!(bep_in(&opened, &f.scope, pool.other_bep), None);
    assert_eq!(
        bep_in(&opened, &pool.other_scope, pool.other_bep),
        Some(pinned(pool.other_domain.security_domain().unwrap())),
        "unchanged"
    );
    assert_eq!(bep_in(&opened, &f.scope, bep_new), Some(pinned(sd_new)));
}

/// The record families op 0x0201 can write: policy, lineage, version, security domain, BEP (in this order).
const PROVISIONED_FAMILIES: [nv_stx_kms_core::state::families::Family; 5] = [
    nv_stx_kms_core::state::families::Family::Policy,
    nv_stx_kms_core::state::families::Family::Lineage,
    nv_stx_kms_core::state::families::Family::Version,
    nv_stx_kms_core::state::families::Family::SecurityDomain,
    nv_stx_kms_core::state::families::Family::BucketProfile,
];

/// Each of [`PROVISIONED_FAMILIES`]' row counts in an opened store, and the key policy generation and current key
/// (lineage, version) of `key_domain`.
fn provisioned_in(
    opened: &UnsealedStore,
    key_domain: &nv_stx_kms_proto::keyref::KeyDomain,
) -> (Vec<u64>, Option<u64>, Option<(KeyId, u64)>) {
    use nv_stx_kms_core::policy::StateView as _;
    let view = opened
        .store
        .view(ViewContext {
            entry: EntryContext {
                stamp: opened.applied,
                audit: AuditIndex(opened.applied.commit_index()),
                now: test_now(),
            },
            audit_tier: AuditReserveTier::Normal,
        })
        .unwrap();
    (
        PROVISIONED_FAMILIES
            .iter()
            .map(|f| view.row_count(*f).unwrap())
            .collect(),
        view.policy_record(key_domain)
            .unwrap()
            .map(|p| p.policy_generation.get()),
        view.current_version(key_domain)
            .map(|v| (*v.key.key_id(), v.key.version().get())),
    )
}

/// Integrate-first (real binary; XO rulings of 13 Nov 2026, 2c extension): op 0x0201 for a security domain new to
/// namespace A writes, in its one transaction, that security domain's key policy and its first key lineage (version 1,
/// a fresh KEK under the namespace's NRK), so the storage client's first pool batch for it works with no other op.
///
/// - DENY: before its registration, no batch for the security domain is granted.
/// - ALLOW: the registration answers `security_domain_added` and `default_recorded`.
/// - Idempotent per (namespace, security domain, suite): the same triple again answers all-false (the same empty body)
///   and writes no second policy or lineage and moves no version or generation (row counts and versions from the
///   store); the same (namespace, security domain) with another suite is `KMS_STATE_CONFLICT`, nothing written.
/// - ALLOW: the first batch for a new BEP of it is granted on the new lineage's version 1, and each DEK unwraps.
/// - DENY: a batch for another suite than its registered default is refused, and creates no BEP.
///
/// Oracle: the state store opened after serve stopped, against the pristine genesis copy.
#[test]
fn binary_register_new_security_domain_provisions_policy_and_key_then_leases_round_trip() {
    let mut b = bed_with("scc-register-provision", POOL);
    let f = b.fixture.clone();
    let suite = test_fixtures::POOL_SUITE;
    let sd_new = nv_stx_types::id::SecurityDomainId::from_bytes(random16()).unwrap();
    let kd =
        nv_stx_kms_proto::keyref::KeyDomain::new(f.scope, Some(sd_new), KeyPurpose::ObjectRecord)
            .unwrap();
    let unseen = || nv_stx_types::id::BucketEncryptionProfileId::from_bytes(random16()).unwrap();
    let (genesis_rows, genesis_policy, genesis_key) =
        provisioned_in(&open_state(&b.scratch.0.join("pristine"), &f), &kd);
    assert_eq!((genesis_policy, genesis_key), (None, None), "harness");
    b.write_feed(1, now_ms());
    b.start(launch());
    let a = b.scc();
    let clock = ManualClock(9_000_000_000);
    let arena = nv_stx_kms_client::secret::DekArena::new(16).unwrap();
    let batch = |bep, suite_code: u16| {
        b.pool_session(f.scope)
            .issue_dek_batch(kd, bep, suite_code, 2, [1u8; 32], &clock, &arena)
    };

    // DENY: before its registration (no policy, not in the namespace)
    let before = unseen();
    assert_eq!(batch_refused(batch(before, suite.0)), KeyStatus::DeniedRole);

    // ALLOW, then the same triple again, then another suite
    let body = || register_body(sd_new.as_bytes(), None, suite.0, suite.1);
    let (_, r) = a.admin(&b.register_request(body(), f.scope, |_| {}));
    assert_eq!(registered(&r), (false, true, false, true));
    let (_, again) = a.admin(&b.register_request(body(), f.scope, |_| {}));
    assert_eq!(registered(&again), (false, false, false, false));
    let (_, third) = a.admin(&b.register_request(body(), f.scope, |_| {}));
    assert_eq!(third.body, again.body, "the same answer body");
    let (_, r) = a.admin(&b.register_request(
        register_body(sd_new.as_bytes(), None, suite.0 + 1, suite.1),
        f.scope,
        |_| {},
    ));
    refused(&r, "KMS_STATE_CONFLICT");

    // ALLOW: the first batch on the new lineage, and the round trip
    let fresh = unseen();
    let mut s = b.pool_session(f.scope);
    let mut granted = s
        .issue_dek_batch(kd, fresh, suite.0, 2, [2u8; 32], &clock, &arena)
        .unwrap();
    let new_key = *granted.lease().key().key_id();
    assert_ne!(new_key, f.key_id, "the security domain's own lineage");
    assert_eq!(granted.lease().key().version().get(), 1);
    let issued = drain(&mut granted, &clock);
    let items: Vec<_> = issued.iter().map(|(_, req)| req.clone()).collect();
    let digests: Vec<_> = s
        .unwrap_deks(kd, &items, [3u8; 32], &arena)
        .unwrap()
        .into_iter()
        .map(|u| {
            let dek = u.expect("unwrapped");
            let mut sink = DigestSink::default();
            dek.expose_to(&mut sink).unwrap();
            sink.0.unwrap()
        })
        .collect();
    assert_eq!(
        digests,
        issued.iter().map(|(d, _)| *d).collect::<Vec<_>>(),
        "each envelope unwraps to the DEK issued with it"
    );

    // DENY: another suite than the registered default
    let other_suite = unseen();
    assert_eq!(
        batch_refused(batch(other_suite, suite.0 + 1)),
        KeyStatus::NamespaceMismatch
    );
    drop((s, a));

    let opened = b.open_state();
    let (rows, policy, key) = provisioned_in(&opened, &kd);
    // exactly one policy, one lineage, one version, one default and one BEP more than genesis wrote
    let want: Vec<u64> = genesis_rows.iter().map(|r| r + 1).collect();
    assert_eq!(rows, want);
    assert_eq!(
        policy,
        Some(1),
        "policy generation 1, never bumped by a replay"
    );
    assert_eq!(
        key,
        Some((new_key, 1)),
        "version 1, never bumped by a replay"
    );
    assert_eq!(default_in(&opened, &f.scope, &sd_new), Some(suite));
    assert_eq!(
        bep_in(&opened, &f.scope, fresh),
        Some(nv_stx_kms_core::policy::BepView {
            security_domain: sd_new,
            suite_code: suite.0,
            suite_version: suite.1,
        })
    );
    for (bep, what) in [
        (before, "before registration"),
        (other_suite, "another suite"),
    ] {
        assert_eq!(bep_in(&opened, &f.scope, bep), None, "{what}: no BEP");
    }
}
