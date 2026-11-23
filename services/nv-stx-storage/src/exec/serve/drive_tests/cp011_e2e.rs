//! WP-M0-20 task 4c slice 2b, end to end (`provider-cp-011` builds): storage's CP-011 sealer and opener against the
//! real `nv-stx-kms serve` (development genesis with a pool BEP, `local-software` custody), over a real CP-014 pool,
//! the real PUT session, publication and GET engine. The KMS bed is the KMS package's own test tooling
//! (`services/nv-stx-kms/examples/kms_pool_bed.rs`, the bed of its `tests/client_e2e.rs`), built here with the
//! `nv-stx-kms` binary by a nested `cargo build` and run as a process; this test reads the client materials it writes
//! and connects storage's real `KmsProvider` with storage's `HELLO` (`ProviderHello::storage`).
//!
//! Oracles: the body is the test's own bytes; "not stored as plaintext" is a byte search of every file under the pool
//! root for windows of the body; the tamper cases change one input of the open (an AAD field, KEY_CONTEXT, WRAPPED_DEK,
//! a ciphertext byte) of a record read back from the store, and each must fail with no byte.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use nv_stx_cp_014_xfs_store::store::{XfsStore, XfsStoreConfig};
use nv_stx_encoded_store::store::{EncodedStore, ReadRequest};
use nv_stx_errors::{err, io};
use nv_stx_format::desc::{FlushProfile, Qualification};
use nv_stx_format::record::{TLV_AEAD_PARAMS, TLV_KEY_CONTEXT, TLV_WRAPPED_DEK};
use nv_stx_identity::decision::DecisionMode;
use nv_stx_kms_client::KeyProviderHandle;
use nv_stx_kms_client::provider::{KmsProvider, ProviderHello};
use nv_stx_kms_client::session::{ClientKey, LocalKmsConfig};
use nv_stx_object_io::pipeline::engine::{EngineLimits, GetRequest, VersionSelector};
use nv_stx_object_io::pipeline::get::{GetEngine, GetError, Integrity, Unsupported};
use nv_stx_object_io::pipeline::publication::{PublishRequest, publish};
use nv_stx_object_io::pipeline::put::PutSession;
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_object_io::pipeline::seal::{OpenError, RecordOpener, RecordSealer};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary, RequestContext};
use nv_stx_types::generation::ExecutionGeneration;
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    AuditEventId, BucketEncryptionProfileId, CommitId, InstanceId, ManifestId, NodeId,
    OutboxEventId, SecurityDomainId, StagingLeaseId,
};
use nv_stx_types::scope::NamespaceScope;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;

use super::{
    CAP, Ids, PoolData, Root, SegIds, Snaps, publish_request_default, put_req, read_scopes, walk,
    write_scopes,
};
use crate::cp011::{Cp011Opener, Cp011Repr, Cp011Sealer};
use crate::drives::{DriveConfig, DriveSet};
use crate::exec::audit_sealer::run_tests::{Mem, ctx_for};
use crate::exec::serve::{Allocation, placement};

/// The nested build's bound (a cold build of nv-stx-kms and its dev graph); past it the run is NO DATA, never a pass.
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// Bound on the bed's start (genesis, PKI, serve's `READY=1`).
const BED_WITHIN: Duration = Duration::from_secs(60);

/// The nested build's own target directory, beside this test binary's (`<target>/<profile>/deps/<bin>`).
fn nested_target_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("harness: no current_exe");
    exe.ancestors()
        .nth(3)
        .expect("harness: test binary is not under <target>/<profile>/deps")
        .join("nvstx-nested-kms-pool-bed")
}

/// Builds `nv-stx-kms` (bin) and its `kms_pool_bed` example with `dev-admission-signers`; their executables.
fn build_kms() -> (PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let started = Instant::now();
    let mut child = Command::new(&cargo)
        .current_dir(&root)
        .args([
            "build",
            "--offline",
            "--locked",
            "-p",
            "nv-stx-kms",
            "--bin",
            "nv-stx-kms",
            "--example",
            "kms_pool_bed",
            "--features",
            "dev-admission-signers",
            "--message-format=json-render-diagnostics",
        ])
        .arg("--target-dir")
        .arg(nested_target_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("harness: cannot run {cargo:?} build: {e}"));
    let mut out = child.stdout.take().unwrap();
    let mut errs = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = errs.read_to_string(&mut s);
        s
    });
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > BUILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("harness: the nested KMS build passed {BUILD_TIMEOUT:?} (NO DATA)");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(
        status.success(),
        "harness: the nested KMS build failed ({status}) (NO DATA):\n{stderr}"
    );
    let exe = |name: &str, kind: &str| {
        stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == name)
            .filter(|m| {
                m["target"]["kind"]
                    .as_array()
                    .is_some_and(|k| k.iter().any(|x| x == kind))
            })
            .find_map(|m| m["executable"].as_str().map(PathBuf::from))
            .unwrap_or_else(|| panic!("harness: cargo named no {name} executable"))
    };
    (exe("nv-stx-kms", "bin"), exe("kms_pool_bed", "example"))
}

/// The running bed: serve stops when its stdin closes (dropped here), and the process is reaped.
pub(in crate::exec) struct Bed {
    child: Child,
    stdin: Option<ChildStdin>,
    /// The bed's stdout, line by line (`READY`, then one answer per command).
    lines: std::sync::mpsc::Receiver<String>,
    /// The bed's output directory, removed on drop.
    out: Root,
}

impl Bed {
    /// (S4.3 PR-B) One offline key-state change (`rotate`, `retire <n>`; the bed's module docs): serve is stopped, the
    /// change applied and serve restarted. Storage's sessions to the old serve are gone, so the caller takes a fresh
    /// provider ([`Bed::keys`]).
    fn command(&mut self, cmd: &str) {
        use std::io::Write as _;
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        stdin.flush().unwrap();
        let answer = self
            .lines
            .recv_timeout(BED_WITHIN)
            .unwrap_or_else(|_| panic!("harness: the bed did not answer {cmd:?} (NO DATA)"));
        assert_eq!(answer.trim(), "OK", "harness: the bed refused {cmd:?}");
    }

    /// Storage's provider for the bed's serve, connected afresh.
    fn keys(&self) -> KeyProviderHandle {
        keys_for(&self.out.0)
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn id16(v: &[u8]) -> [u8; 16] {
    v.try_into().unwrap()
}

/// What storage needs of the bed: its namespace, BEPs and security domain, and storage's provider for it.
pub(in crate::exec) struct Fixture {
    scope: NamespaceScope,
    pub(in crate::exec) bep: BucketEncryptionProfileId,
    /// Namespace B's BEP: a BEP the bed's namespace does not hold, so the KMS refuses `IssueDekBatch` for it.
    pub(in crate::exec) other_bep: BucketEncryptionProfileId,
    /// S4.10c: the bed's namespace B (admitted by the KMS) and its own object-record security domain (an
    /// `other-namespace` bed only).
    other_scope: Option<NamespaceScope>,
    other_security_domain: Option<SecurityDomainId>,
    /// (S4.10d) The namespace's second BEP (a `second-bep` bed only).
    pub(in crate::exec) second_bep: Option<BucketEncryptionProfileId>,
    pub(in crate::exec) security_domain: SecurityDomainId,
    pub(in crate::exec) keys: KeyProviderHandle,
    /// S4.12b C2b-2: the manifest-auth working key's lineage (a `manifest-auth` bed only).
    pub(in crate::exec) working_id: Option<[u8; 16]>,
}

/// Starts the bed under a scratch directory named by `tag` (one per test, as tests of one binary share its pid).
fn start_bed(tag: &str) -> (Bed, Fixture) {
    start_bed_tagged(tag, &[], None)
}

/// [`start_bed`] with the bed's genesis option (S4.12b C2b-2: `manifest-auth`, `manifest-auth-revoked`) and, with
/// `pin`, the domain's namespace pinned to it (S4.12b C2b-2: the route harness admits one fixed namespace).
pub(in crate::exec) fn start_bed_with(
    option: Option<&str>,
    pin: Option<NamespaceScope>,
) -> (Bed, Fixture) {
    start_bed_tagged("", option.as_slice(), pin)
}

/// The bed under a scratch directory named by `tag` with the genesis `options` (each at most once: `manifest-auth`
/// or `manifest-auth-revoked`, (S4.10d) `second-bep`, and (S4.10c) `other-namespace`) and, with `pin`, the domain's
/// namespace pinned to it.
pub(in crate::exec) fn start_bed_tagged(
    tag: &str,
    options: &[&str],
    pin: Option<NamespaceScope>,
) -> (Bed, Fixture) {
    let (serve, example) = build_kms();
    let named = if options.is_empty() {
        "pool".to_owned()
    } else {
        options.join("-")
    };
    let out = std::env::temp_dir().join(format!(
        "nvstx-cp011-bed-{tag}-{}-{named}{}",
        std::process::id(),
        if pin.is_some() { "-scoped" } else { "" }
    ));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    std::fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let scope_arg = pin.map(|s| {
        format!(
            "scope={}:{}",
            hex(s.tenant.as_bytes()),
            hex(s.namespace.as_bytes())
        )
    });
    let mut child = Command::new(&example)
        .arg(&serve)
        .arg(&out)
        .args(options)
        .args(scope_arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            if !matches!(r.read_line(&mut line), Ok(n) if n > 0) || tx.send(line).is_err() {
                return;
            }
        }
    });
    let bed = Bed {
        child,
        stdin,
        lines: rx,
        out: Root(out.clone()),
    };
    let line = bed
        .lines
        .recv_timeout(BED_WITHIN)
        .expect("harness: the KMS bed did not report READY (NO DATA)");
    assert_eq!(
        line.trim(),
        "READY",
        "harness: the KMS bed failed to start (NO DATA)"
    );
    let text = std::fs::read_to_string(out.join("bed.txt")).unwrap();
    let get = |k: &str| bed_value(&text, k);
    let scope = NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes(id16(&get("tenant"))).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes(id16(&get("namespace"))).unwrap(),
    };
    let keys = keys_for(&out);
    let fixture = Fixture {
        scope,
        bep: BucketEncryptionProfileId::from_bytes(id16(&get("bep"))).unwrap(),
        other_bep: BucketEncryptionProfileId::from_bytes(id16(&get("other_bep"))).unwrap(),
        other_scope: bed_opt(&text, "other_tenant")
            .zip(bed_opt(&text, "other_namespace"))
            .map(|(t, n)| NamespaceScope {
                tenant: nv_stx_types::id::TenantId::from_bytes(t).unwrap(),
                namespace: nv_stx_types::id::NamespaceId::from_bytes(n).unwrap(),
            }),
        other_security_domain: bed_opt(&text, "other_security_domain")
            .map(|d| SecurityDomainId::from_bytes(d).unwrap()),
        second_bep: text
            .lines()
            .find_map(|l| l.strip_prefix("second_bep="))
            .filter(|h| !h.is_empty())
            .map(|h| BucketEncryptionProfileId::from_bytes(id16(&unhex(h))).unwrap()),
        security_domain: SecurityDomainId::from_bytes(id16(&get("security_domain"))).unwrap(),
        keys,
        working_id: text
            .lines()
            .find_map(|l| l.strip_prefix("working_id="))
            .filter(|h| !h.is_empty())
            .map(|h| id16(&unhex(h))),
    };
    if let Some(s) = pin {
        assert_eq!(
            fixture.scope, s,
            "harness: the bed did not pin the namespace scope"
        );
    }
    (bed, fixture)
}

/// (S4.10c) One optional 16-byte `name=hex` value of the bed's `bed.txt` (empty: absent).
fn bed_opt(text: &str, k: &str) -> Option<[u8; 16]> {
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("{k}=")))
        .filter(|h| !h.is_empty())
        .map(|h| id16(&unhex(h)))
}

/// One `name=hex` value of the bed's `bed.txt`.
fn bed_value(text: &str, k: &str) -> Vec<u8> {
    unhex(
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .unwrap_or_else(|| panic!("harness: bed.txt has no {k}")),
    )
}

/// Storage's real `KmsProvider` for the bed whose client materials are in `out`, with storage's `HELLO`.
fn keys_for(out: &Path) -> KeyProviderHandle {
    let text = std::fs::read_to_string(out.join("bed.txt")).unwrap();
    let get = |k: &str| bed_value(&text, k);
    let read = |name: &str| std::fs::read(out.join(name)).unwrap();
    let local = LocalKmsConfig {
        socket: PathBuf::from(String::from_utf8(get("socket")).unwrap()),
        pinned_root: CertificateDer::from(read("root.der")),
        expected_kms_uri: String::from_utf8(get("kms_uri")).unwrap(),
        chain: vec![CertificateDer::from(read("client.der"))],
        key: ClientKey::Der(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(read(
            "client.key",
        )))),
        io_timeout: Duration::from_secs(10),
        call_deadline_ms: 5_000,
    };
    // storage's HELLO builder on the bed decision: development, epoch 1 (the fixture decision's key 38)
    let hello = ProviderHello::storage(
        NodeId::from_bytes(id16(&get("node"))).unwrap(),
        InstanceId::from_bytes(id16(&get("instance"))).unwrap(),
        1,
        read("admission.cose"),
        DecisionMode::Development,
        1,
    )
    .unwrap();
    KeyProviderHandle::Present(Arc::new(KmsProvider::new(local, hello)))
}

/// An encrypted bucket (AES-256-GCM v1) of the bed's namespace under `bep`.
fn encrypted_ctx(f: &Fixture, bep: BucketEncryptionProfileId) -> Arc<RequestContext> {
    ctx_for(
        f.scope,
        BucketEncryptionSummary {
            id: bep,
            mode: EncryptionSummary::encrypted(crate::cp011::SUITE).unwrap(),
            security_domain: f.security_domain,
        },
    )
}

/// A real CP-014 store over a fresh plain directory (named by `tag`, one per test) holding allocation `alloc` of
/// `scope`, writing and reading with the `provider-cp-011` registry (raw and AES-256-GCM v1), as `pools::store_repr`
/// builds it.
fn sealed_pool(
    scope: &NamespaceScope,
    pool_id: [u8; 16],
    alloc: [u8; 16],
    ids: &Arc<SegIds>,
    tag: &str,
) -> (Root, XfsStore, Allocation) {
    use nv_stx_cp_014_xfs_store::lane::allocation_dir;
    use nv_stx_format::desc::{
        AllocationDescriptorV1, AllocationState, encode_allocation_descriptor,
    };
    let path = std::env::temp_dir().join(format!("nvstx-cp011-pool-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(path.join(allocation_dir(&alloc))).unwrap();
    let a = Allocation {
        tenant: *scope.tenant.as_bytes(),
        namespace: *scope.namespace.as_bytes(),
        id: alloc,
        generation: 1,
        gate: Arc::new(placement::WriteGate::new(Ok(()), Instant::now())),
    };
    let image = encode_allocation_descriptor(&AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: alloc,
        pool_id,
        tenant_id: a.tenant,
        namespace_id: a.namespace,
        allocation_generation: 1,
        segment_generation_reserved_to: 1024,
        state: AllocationState::Active,
        granted_by_capability: CAP,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    })
    .unwrap();
    std::fs::write(
        path.join(format!("{}/ALLOC.desc", allocation_dir(&alloc))),
        image,
    )
    .unwrap();
    std::fs::create_dir(path.join("t")).unwrap();
    let root = std::os::fd::OwnedFd::from(std::fs::File::open(&path).unwrap());
    let store = XfsStore::new(
        root,
        XfsStoreConfig {
            node: NodeId::from_bytes([8; 16]).unwrap(),
            pool_id,
            flush_profile: FlushProfile::XfsBufferedFdatasync,
            qualification: Qualification::DevelopmentOnly,
            provider_digest: ArtifactDigest::from_cbe([0x42; 32]),
            record_alignment: 4096,
            check_block_size: 4096,
            target_size_bytes: 1 << 26,
            first_segment_generation: 1,
        },
        Arc::clone(ids) as Arc<dyn nv_stx_cp_014_xfs_store::store::SegmentIdSource>,
        Arc::new(Cp011Repr),
    );
    (Root(path), store, a)
}

/// Every file's bytes under `dir`.
fn all_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let m = e.metadata().unwrap();
        if m.is_dir() {
            out.extend(all_bytes(&e.path()));
        } else {
            out.extend(std::fs::read(e.path()).unwrap());
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn engine(md: Mem, set: &Arc<DriveSet<XfsStore>>) -> GetEngine<Snaps> {
    let slots = nv_stx_kernel::resources::buffers::HostPool::new(
        nv_stx_kernel::resources::buffers::PoolConfig {
            slots: 8,
            slot_bytes: crate::pools::GET_SLOT_BYTES,
            align: 64,
        },
    )
    .unwrap();
    GetEngine::start(
        Snaps(md, None),
        Arc::clone(set),
        slots,
        ReadConfig {
            read_workers: 2,
            verify_workers: 2,
            decode_workers: 1,
            depth: 4,
            max_streams: 2,
            readahead: 2,
            respawn: nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN,
        },
    )
}

/// How a [`TamperingSealer`] alters a record after the real sealer sealed it, before the store writes it (so the
/// store's own CRCs cover the altered bytes, as for an attacker who rewrites a record and its checksums).
#[derive(Clone, Copy, Debug)]
enum Tamper {
    Ciphertext,
    WrappedDek,
    Tag,
}

/// The real [`Cp011Sealer`], then one [`Tamper`]: the record reaches the GET's opener through the engine with valid
/// CRCs and a tag that does not verify (or an envelope the KMS refuses).
struct TamperingSealer {
    inner: Cp011Sealer,
    tamper: Tamper,
}

impl RecordSealer for TamperingSealer {
    fn seal(
        &mut self,
        header: &mut nv_stx_format::record::RecordHeaderV1,
        buf: &mut [u8],
    ) -> Result<(), nv_stx_errors::NvStxError> {
        self.inner.seal(header, buf)?;
        let mut flip = |typ: u16, at: usize| {
            header.tlvs.iter_mut().find(|t| t.typ == typ).unwrap().value[at] ^= 0x01;
        };
        match self.tamper {
            Tamper::Ciphertext => buf[100] ^= 0x01,
            Tamper::WrappedDek => flip(TLV_WRAPPED_DEK, 20),
            Tamper::Tag => flip(TLV_AEAD_PARAMS, 12),
        }
        Ok(())
    }

    fn last_lease_deadline_boottime_ns(&self) -> Option<u64> {
        self.inner.last_lease_deadline_boottime_ns()
    }
}

/// Flips one byte of the only place `window` occurs in the pool's segment files, in place (no CRC rewritten).
fn flip_on_disk(dir: &Path, window: &[u8]) {
    fn files(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            if e.metadata().unwrap().is_dir() {
                files(&e.path(), out);
            } else {
                out.push(e.path());
            }
        }
    }
    let mut all = Vec::new();
    files(dir, &mut all);
    let hits: Vec<(PathBuf, usize)> = all
        .into_iter()
        .filter_map(|p| {
            let bytes = std::fs::read(&p).unwrap();
            bytes
                .windows(window.len())
                .position(|w| w == window)
                .map(|at| (p, at))
        })
        .collect();
    assert_eq!(hits.len(), 1, "harness: the window is in exactly one file");
    let (path, at) = &hits[0];
    let mut bytes = std::fs::read(path).unwrap();
    bytes[*at + 10] ^= 0x01;
    std::fs::write(path, bytes).unwrap();
}

/// Writes `body` as object `key` through a sealed PUT session with `sealer`, and publishes it into `md` under
/// generation, commit and manifest IDs drawn from `n`; the receipts.
#[allow(clippy::too_many_arguments, reason = "one PUT's inputs")]
async fn put_publish(
    set: &Arc<DriveSet<XfsStore>>,
    home: nv_stx_encoded_store::store::StoreScope,
    ctx: &Arc<RequestContext>,
    md: &Mem,
    key: &[u8],
    body: &[u8],
    limits: &EngineLimits,
    sealer: Box<dyn RecordSealer>,
    n: u8,
) -> Vec<nv_stx_encoded_store::receipt::DurabilityReceipt> {
    let mut req = put_req(body.len() as u64, key);
    req.generation = nv_stx_types::id::InternalGenerationId::from_bytes([0x11 + n; 16]).unwrap();
    let mut s = PutSession::begin_sealed(
        ctx,
        &**set,
        home,
        &req,
        limits,
        StagingLeaseId::from_bytes([0x41 + n; 16]).unwrap(),
        sealer,
    )
    .unwrap();
    let mut rids = Ids(0xC5 + n, 0);
    for w in body.chunks(100_000) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    // S4.3 C2 (R-S43C1-c): every caller seals with CP-011's sealer (wrapped or not), which reports its pool lease's
    // local deadline: a CLOCK_BOOTTIME reading within one lease TTL ceiling of now
    let d = ready
        .oldest_lease_deadline_ns()
        .expect("CP-011's sealer reports its lease deadline");
    {
        use nv_stx_locks::time::MonotonicClock;
        let now = crate::exec::put::LeaseClock.boottime_ns();
        let ceiling = u64::from(nv_stx_kms_client::retire::LEASE_TTL_CEILING_MS) * 1_000_000;
        assert!(
            d <= now + ceiling && d + ceiling >= now,
            "deadline {d} against now {now}"
        );
    }
    let sha = *ready.sha256().expect("whole digest");
    let commit = CommitId::from_bytes([0x61 + n; 16]).unwrap();
    let verdict = ready
        .verdict(commit, [0x5A; 16], body.len() as u64, &sha)
        .unwrap();
    publish(
        md,
        &PublishRequest {
            // S4.3 C2: the product's guard (its G, D and boot clock), inside G here, so the PUT publishes
            lease_guard: crate::exec::put::lease_guard(ready.oldest_lease_deadline_ns()),
            retention: nv_stx_object_io::pipeline::publication::RetentionJudgement::InTransaction(
                None,
            ),
            commit_id: commit,
            manifest_id: ManifestId::from_bytes([0x71 + n; 16]).unwrap(),
            receipts: ready.receipts(),
            key_refs: ready.key_refs(),
            inline: ready.inline(),
            etag: b"\"e\"".to_vec(),
            committed_at_ns: 1,
            audit_event_id: AuditEventId::from_bytes([0xA3 + n; 16]).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes([0x22 + 4 * n; 16]).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([0x23 + 4 * n; 16]).unwrap(),
            staged_event_id: Some(OutboxEventId::from_bytes([0x24 + 4 * n; 16]).unwrap()),
            // an answered-at-ack publication and a kernel release decision are other slices' paths; this one is neither
            ..publish_request_default(ctx, &req, &verdict)
        },
    )
    .await
    .unwrap();
    ready.receipts().to_vec()
}

/// What a GET delivered before it ended: its bytes, and the failure that ended it (at open or mid-stream).
async fn drain(
    engine: &GetEngine<Snaps>,
    ctx: &Arc<RequestContext>,
    req: &GetRequest,
    scopes: nv_stx_object_io::pipeline::get::ReadScopes,
) -> (Vec<u8>, Option<GetError>) {
    let exec = ExecutionGeneration::new(1).unwrap();
    let mut g = match engine.get(Arc::clone(ctx), req, scopes, exec).await {
        Ok(g) => g,
        Err(e) => return (Vec::new(), Some(e)),
    };
    let (mut bytes, mut failure) = (Vec::new(), None);
    while let Some(item) = g.next().await {
        match item {
            Ok(v) => bytes.extend_from_slice(v.view()),
            Err(e) => {
                assert!(failure.is_none(), "nothing follows a failure");
                failure = Some(e);
            }
        }
    }
    (bytes, failure)
}

/// ALLOW (WP-M0-20 4c slice 2b; SEAM-15 §3.8, SEAM-04 §3.10-§3.11): a PUT of three records to an encrypted bucket,
/// sealed with DEKs from the real KMS, is stored with the suite's code and its key TLVs and never as plaintext (no
/// window of the body is in any pool file); published, its GET through the engine with storage's opener returns the
/// body whole and by a range across a record boundary. DENY, through the GET engine (the XO's ask: a tampered sealed
/// record is an error, never zero-filled bytes): objects whose record was altered after sealing and written with valid
/// CRCs (a ciphertext byte, the tag, WRAPPED_DEK) reach the real opener and end the GET with `IO_INTEGRITY_FAILURE` and
/// zero bytes delivered; a ciphertext byte flipped on disk (CRCs not rewritten) ends it at the CRC check, zero bytes. The
/// same object's GET with no opener is refused as an unsupported representation before any read. And a record read
/// back from the store does not open, leaving zeros, when one input of its open changes: a namespace AAD field,
/// KEY_CONTEXT, WRAPPED_DEK, the tag, a ciphertext byte, or a bucket naming another BEP. S4.10e DENY: under another
/// tenant's namespace, A's key domain is refused by the KMS on the GET's unwrap and the PUT's IssueDekBatch as
/// `ERR_CONCEALED_DENIED` (retry `no`, S3 AccessDenied 403), with no byte released and nothing sealed. PRESERVE: the
/// untouched record opens to its plaintext.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp011_e2e_sealed_put_and_get_against_a_real_kms() {
    const RECORD: u64 = 256 << 10;
    let (bed, f) = start_bed("seal");
    let ctx = encrypted_ctx(&f, f.bep);
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (pool_id, alloc) = ([0x93; 16], [0xA3; 16]);
    let (root, store, allocation) = sealed_pool(&f.scope, pool_id, alloc, &ids, "seal");
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: pool_id,
        allocations: vec![allocation],
        placement: None,
    }];
    set.bind_allocation(alloc, pool_id).unwrap();
    let scopes = write_scopes(&pools, &ctx, CAP).unwrap();
    let home = scopes[0].1.clone();
    let len = (2 * RECORD + 4099) as usize;
    let body: Vec<u8> = (0..len)
        .map(|i| (i % 251) as u8 ^ (i >> 12) as u8)
        .collect();
    let req = put_req(len as u64, b"sealed-object");
    let limits = EngineLimits {
        record_size: RECORD,
        ..EngineLimits::DEFAULT
    };
    let md = Mem::default();
    let sealer = Cp011Sealer::new(f.keys.clone(), &ctx, 3).unwrap();
    let receipts = put_publish(
        &set,
        home.clone(),
        &ctx,
        &md,
        b"sealed-object",
        &body,
        &limits,
        Box::new(sealer),
        0,
    )
    .await;
    assert_eq!(receipts.len(), 3);
    for r in &receipts {
        assert_eq!(r.representation.encryption, crate::cp011::SUITE);
    }
    // not stored as plaintext: no 64-byte window of any record is in any pool file
    let disk = all_bytes(&root.0);
    assert!(walk(&root.0) >= len as u64, "the records are on disk");
    for at in [0, 4096, RECORD as usize + 17, 2 * RECORD as usize + 4000] {
        assert!(
            !contains(&disk, &body[at..at + 64]),
            "plaintext at {at} is on disk"
        );
    }
    // the tampered objects (one record each, altered after sealing, CRCs valid) and one for the on-disk flip
    let small = &body[..RECORD as usize];
    let tampers = [
        (Tamper::Ciphertext, b"t-ciphertext".as_slice()),
        (Tamper::Tag, b"t-tag".as_slice()),
        (Tamper::WrappedDek, b"t-wrapped-dek".as_slice()),
    ];
    for (n, (tamper, key)) in (1u8..).zip(tampers) {
        let inner = Cp011Sealer::new(f.keys.clone(), &ctx, 1).unwrap();
        put_publish(
            &set,
            home.clone(),
            &ctx,
            &md,
            key,
            small,
            &limits,
            Box::new(TamperingSealer { inner, tamper }),
            n,
        )
        .await;
    }
    let flipped = put_publish(
        &set,
        home.clone(),
        &ctx,
        &md,
        b"t-disk-flip",
        small,
        &limits,
        Box::new(Cp011Sealer::new(f.keys.clone(), &ctx, 1).unwrap()),
        4,
    )
    .await;
    let rows = md.rows.lock().unwrap().clone();
    let opener = Arc::new(Cp011Opener::new(f.keys.clone()));
    let with_opener = engine(md, &set);
    assert!(with_opener.set_record_opener(Arc::clone(&opener) as Arc<dyn RecordOpener>));
    let get = |range: Option<ByteRange>| GetRequest {
        bucket: req.bucket,
        key: req.key.clone(),
        version: VersionSelector::Current,
        range: range.into(),
    };
    let exec = ExecutionGeneration::new(1).unwrap();
    let (lo, hi) = (RECORD as usize - 3000, RECORD as usize + 5000);
    for (r, want) in [
        (None, &body[..]),
        (
            Some(ByteRange::new(lo as u64, hi as u64).unwrap()),
            &body[lo..hi],
        ),
    ] {
        let scopes = read_scopes(&pools, &ctx, CAP).unwrap();
        let mut g = with_opener
            .get(Arc::clone(&ctx), &get(r), scopes, exec)
            .await
            .unwrap();
        let mut got = Vec::with_capacity(want.len());
        while let Some(item) = g.next().await {
            got.extend_from_slice(item.unwrap().view());
        }
        assert!(got == want, "{r:?}: {} bytes back", got.len());
    }
    // DENY, through the engine: each tampered record reaches the real opener and the GET fails, no byte delivered
    let get_key = |key: &[u8]| GetRequest {
        bucket: req.bucket,
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(key).unwrap(),
        version: VersionSelector::Current,
        range: None.into(),
    };
    for (tamper, key) in tampers {
        let scopes = read_scopes(&pools, &ctx, CAP).unwrap();
        let (bytes, failure) = drain(&with_opener, &ctx, &get_key(key), scopes).await;
        assert!(
            bytes.is_empty(),
            "{tamper:?}: {} bytes delivered",
            bytes.len()
        );
        let e = failure.unwrap_or_else(|| panic!("{tamper:?}: the GET did not fail"));
        assert!(
            matches!(e, GetError::Integrity(Integrity::Sealed)),
            "{tamper:?}: {e:?}"
        );
        assert_eq!(
            e.into_error().code(),
            io::IO_INTEGRITY_FAILURE,
            "{tamper:?}"
        );
    }
    // DENY, the CRC path: a ciphertext byte flipped in the segment file (no CRC rewritten) fails before the opener
    let rc = &flipped[0];
    let rscope = super::store_scope_only(&pools[0], &ctx);
    let mut raw = vec![0u8; rc.stored_length as usize];
    let ciphertext = set
        .read_record(
            &rscope,
            ReadRequest {
                record_id: rc.record_id,
                security_domain: rc.security_domain,
                locator: rc.locator,
                range: None,
            },
            &mut raw,
        )
        .await
        .unwrap()
        .payload
        .to_vec();
    flip_on_disk(&root.0, &ciphertext[5000..5064]);
    let scopes = read_scopes(&pools, &ctx, CAP).unwrap();
    let (bytes, failure) = drain(&with_opener, &ctx, &get_key(b"t-disk-flip"), scopes).await;
    assert!(
        bytes.is_empty(),
        "disk flip: {} bytes delivered",
        bytes.len()
    );
    let e = failure.expect("disk flip: the GET did not fail");
    assert!(
        !matches!(e, GetError::Integrity(Integrity::Sealed)),
        "disk flip: caught before the opener, got {e:?}"
    );
    // the store's block CRCs catch it on the whole read (SEAM-04 §3.17), before the directory CRC and the opener
    assert_eq!(
        e.into_error().code(),
        nv_stx_errors::pf::PF_CHECKSUM_MISMATCH,
        "disk flip"
    );
    // DENY: no opener, no read (the representation is refused before any byte)
    let without = Mem::default();
    *without.rows.lock().unwrap() = rows;
    let no_opener = engine(without, &set);
    let scopes = read_scopes(&pools, &ctx, CAP).unwrap();
    let e = no_opener
        .get(Arc::clone(&ctx), &get(None), scopes, exec)
        .await
        .unwrap_err();
    assert!(
        matches!(e, GetError::Unsupported(Unsupported::Representation)),
        "{e:?}"
    );
    assert_eq!(e.into_error().code(), err::ERR_UNSUPPORTED);
    // DENY: one record read back, then opened with one input changed at a time
    let rc = &receipts[1];
    let mut raw = vec![0u8; rc.stored_length as usize];
    let rec = set
        .read_record(
            &rscope,
            ReadRequest {
                record_id: rc.record_id,
                security_domain: rc.security_domain,
                locator: rc.locator,
                range: None,
            },
            &mut raw,
        )
        .await
        .unwrap();
    let header = rec.header.clone();
    let stored = rec.payload.to_vec();
    let plain = &body[RECORD as usize..2 * RECORD as usize];
    assert!(stored != plain, "the stored record is not its plaintext");
    let flip_tlv = |typ: u16, at: usize| {
        let mut h = header.clone();
        let t = h.tlvs.iter_mut().find(|t| t.typ == typ).unwrap();
        t.value[at] ^= 0x01;
        h
    };
    let mut other_ns = header.clone();
    other_ns.namespace[0] ^= 0x01;
    let other_bep_ctx = encrypted_ctx(&f, f.other_bep);
    // S4.12b part (b) R3 (nv-stx7): a KMS refusal of the unwrap is `KeyUnavailable`, not `Authentication`. Byte 20 of
    // WRAPPED_DEK lies in its key ID (bytes 8..24), so the real KMS answers KEY_UNAVAILABLE (no such key) and the opener
    // says `KeyUnavailable { busy: false }`; every other case fails the AEAD under the granted key. A GET renders both
    // as today's `Integrity::Sealed` (get_tests `s412b_r3_a_get_with_a_refused_unwrap_answers_todays_exact_error`).
    let cases: Vec<(
        &str,
        nv_stx_format::record::RecordHeaderV1,
        bool,
        &Arc<RequestContext>,
        bool,
    )> = vec![
        ("namespace AAD field", other_ns, false, &ctx, false),
        (
            "KEY_CONTEXT",
            flip_tlv(TLV_KEY_CONTEXT, 39),
            false,
            &ctx,
            false,
        ),
        (
            "WRAPPED_DEK",
            flip_tlv(TLV_WRAPPED_DEK, 20),
            false,
            &ctx,
            true,
        ),
        (
            "AEAD tag",
            flip_tlv(TLV_AEAD_PARAMS, 12),
            false,
            &ctx,
            false,
        ),
        ("ciphertext byte", header.clone(), true, &ctx, false),
        (
            "another BEP's bucket",
            header.clone(),
            false,
            &other_bep_ctx,
            false,
        ),
    ];
    for (name, h, flip_payload, c, kms_refuses) in cases {
        let mut buf = stored.clone();
        if flip_payload {
            buf[1000] ^= 0x01;
        }
        let r = opener.open(c, &h, None, &mut buf);
        if kms_refuses {
            assert!(
                matches!(r, Err(OpenError::KeyUnavailable { busy: false })),
                "{name}: {r:?}"
            );
        } else {
            assert!(matches!(r, Err(OpenError::Authentication)), "{name}: {r:?}");
        }
        assert!(
            buf.iter().all(|b| *b == 0),
            "{name}: bytes survived a failed open"
        );
    }
    // S4.10e DENY (nv-stx7's ruling of 22 November 2026): the namespace's admitted session asks the real KMS for a key
    // domain its key policy does not cover (the bucket's BEP under another security domain). The KMS refuses the whole
    // request by policy (DENIED_ROLE, SEAM-22 decide_lease's no-policy row), and both doors answer the concealed,
    // non-retryable deny (S3 AccessDenied 403), never a retryable 503: the GET's UnwrapDeks releases no byte (the buffer
    // is zeroed), and the PUT's IssueDekBatch seals nothing (buffer and header untouched)
    let other_sd = SecurityDomainId::from_bytes([0xD7; 16]).unwrap();
    assert_ne!(other_sd, f.security_domain, "harness: another key domain");
    let other_domain_ctx = ctx_for(
        f.scope,
        BucketEncryptionSummary {
            id: f.bep,
            mode: EncryptionSummary::encrypted(crate::cp011::SUITE).unwrap(),
            security_domain: other_sd,
        },
    );
    let concealed = |e: &nv_stx_errors::NvStxError, what: &str| {
        assert_eq!(e.code(), err::ERR_CONCEALED_DENIED, "{what}: {e:?}");
        assert_eq!(
            e.retry(),
            nv_stx_errors::RetryClass::No,
            "{what}: not retryable"
        );
        let s3 = nv_stx_errors::map::s3::to_s3(e, nv_stx_errors::map::s3::S3Resource::Object);
        assert_eq!((s3.code, s3.http), ("AccessDenied", 403), "{what}");
    };
    // the record claims the other domain, so the opener's own domain check passes and the KMS decides
    let mut other_domain_header = header.clone();
    other_domain_header.security_domain = *other_sd.as_bytes();
    let mut buf = stored.clone();
    match opener.open(&other_domain_ctx, &other_domain_header, None, &mut buf) {
        Err(OpenError::Key(e)) => concealed(&e, "UnwrapDeks under an uncovered key domain"),
        other => panic!("UnwrapDeks under an uncovered key domain: {other:?}"),
    }
    assert!(
        buf.iter().all(|b| *b == 0),
        "a denied unwrap leaves zeros, no byte"
    );
    // PRESERVE: the scrub's door keeps the same KMS deny unverifiable (ERR_DEPENDENCY_UNAVAILABLE), never the
    // ERR_CONCEALED_DENIED its scrub reads as the opener's context-guard trip (an integrity finding)
    let scrub_open = crate::exec::audit_sealer::run_tests::scrub_open_ctx_of(
        &other_domain_ctx,
        f.scope,
        other_domain_ctx.bucket().unwrap(),
    );
    let mut buf = stored.clone();
    match opener.open_for_scrub(&scrub_open, &other_domain_header, None, &mut buf) {
        Err(OpenError::Key(e)) => assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE, "{e:?}"),
        other => panic!("a scrub-open under an uncovered key domain: {other:?}"),
    }
    assert!(buf.iter().all(|b| *b == 0), "no byte");
    let mut denied_sealer = Cp011Sealer::new(f.keys.clone(), &other_domain_ctx, 1).unwrap();
    let mut h = header.clone();
    h.tlvs
        .retain(|t| ![TLV_KEY_CONTEXT, TLV_AEAD_PARAMS, TLV_WRAPPED_DEK].contains(&t.typ));
    h.encryption_code = nv_stx_types::repr::ENCRYPTION_NONE;
    let (before, mut buf) = (h.clone(), plain.to_vec());
    let e = denied_sealer.seal(&mut h, &mut buf).unwrap_err();
    concealed(&e, "IssueDekBatch under an uncovered key domain");
    assert!(buf == plain, "a denied IssueDekBatch sealed nothing");
    assert!(h == before, "and left the header raw");
    // S4.10e PRESERVE (the brief's rule): another namespace's session is not admitted at HELLO (DENIED_ADMISSION, the
    // bed admits its own namespace only), which stays the key authority unavailable with backoff, and no byte
    let foreign_ctx = ctx_for(
        NamespaceScope {
            tenant: f.scope.tenant,
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0xB2; 16]).unwrap(),
        },
        BucketEncryptionSummary {
            id: f.bep,
            mode: EncryptionSummary::encrypted(crate::cp011::SUITE).unwrap(),
            security_domain: f.security_domain,
        },
    );
    let mut buf = stored.clone();
    match opener.open(&foreign_ctx, &header, None, &mut buf) {
        Err(OpenError::Key(e)) => {
            assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE, "{e:?}");
            assert_eq!(e.retry(), nv_stx_errors::RetryClass::Backoff);
        }
        other => panic!("a session not admitted: {other:?}"),
    }
    assert!(buf.iter().all(|b| *b == 0), "no byte");
    // ALLOW (S4.10e) and PRESERVE: the own namespace's unwrap of the same untouched record opens to its plaintext
    let mut buf = stored.clone();
    opener.open(&ctx, &header, None, &mut buf).unwrap();
    assert!(buf == plain, "the record opens to its plaintext");
    drop(bed);
}

/// A copy of `md`'s committed rows, for a GET engine's own snapshot source (the engine owns its double).
fn rows_of(md: &Mem) -> Mem {
    let copy = Mem::default();
    *copy.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
    copy
}

/// A GET engine over a copy of `md`'s rows with storage's real opener on `keys`.
fn opening_engine(
    md: &Mem,
    set: &Arc<DriveSet<XfsStore>>,
    keys: &KeyProviderHandle,
) -> GetEngine<Snaps> {
    let e = engine(rows_of(md), set);
    assert!(e.set_record_opener(Arc::new(Cp011Opener::new(keys.clone())) as Arc<dyn RecordOpener>));
    e
}

/// SHA-256 of every byte under the pool root (CT-PF-45's oracle: a rewrap changes no stored byte).
fn pool_sha256(dir: &Path) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &all_bytes(dir))
        .as_ref()
        .to_vec()
}

/// ALLOW (S4.3 PR-B; SEAM-15 §3.7, §3.13 `RewrapEnvelopes`; SEAM-04 OD-PF-18 (b), CT-PF-45; INV-KEY-32): an object
/// of three records sealed under key version 1 of the real KMS, then the key rotated (version 1 `DecryptOnly`, version 2
/// `Active`), is rewrapped to version 2 by `rewrap_object`: one SupersedingEnvelope `0x26` row per record (its
/// `key_ref` names version 2 of the record's key, its KEY_CONTEXT the record's), and not one byte under the pool root
/// changes (SHA-256 before and after). A second rewrap finds every record already under version 2 and writes nothing. Version 1 is then retired, and the
/// object's GET through the engine with storage's opener still returns the body whole. DENY: (b) an object that was
/// not rewrapped fails closed once version 1 is retired (`IO_INTEGRITY_FAILURE`, no byte); (a) a `0x26` row whose
/// KEY_CONTEXT is not the record's fails the GET with `IO_INTEGRITY_FAILURE` and no byte, and the rewrap's own read of
/// it fails closed too, never falling back to the record's own envelope.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp011_e2e_rewrap_then_retire_keeps_the_object_readable_and_the_segment_unchanged() {
    use nv_stx_kms_client::pool::{KeyDomain, KeyVersion, envelope_key_ref};
    use nv_stx_kms_client::provider::KeyPurpose;
    use nv_stx_metadata::authority::{
        MetadataScope, Record as _, RecordKey as _, ScopePurpose, SupersedingEnvelopeKey,
    };
    use nv_stx_metadata::records::record_directory::SupersedingEnvelope;
    const RECORD: u64 = 256 << 10;
    let (mut bed, f) = start_bed("rewrap");
    let ctx = encrypted_ctx(&f, f.bep);
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (pool_id, alloc) = ([0x94; 16], [0xA4; 16]);
    let (root, store, allocation) = sealed_pool(&f.scope, pool_id, alloc, &ids, "rewrap");
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: pool_id,
        allocations: vec![allocation],
        placement: None,
    }];
    set.bind_allocation(alloc, pool_id).unwrap();
    let home = write_scopes(&pools, &ctx, CAP).unwrap()[0].1.clone();
    let limits = EngineLimits {
        record_size: RECORD,
        ..EngineLimits::DEFAULT
    };
    let len = (2 * RECORD + 777) as usize;
    let body: Vec<u8> = (0..len)
        .map(|i| (i % 241) as u8 ^ (i >> 11) as u8)
        .collect();
    let md = Mem::default();
    // both objects sealed under version 1, the key's only version
    let mut receipts = Vec::new();
    for (n, key) in [(0u8, b"rewrapped".as_slice()), (1, b"kept".as_slice())] {
        let sealer = Cp011Sealer::new(f.keys.clone(), &ctx, 3).unwrap();
        receipts.push(
            put_publish(
                &set,
                home.clone(),
                &ctx,
                &md,
                key,
                &body,
                &limits,
                Box::new(sealer),
                n,
            )
            .await,
        );
    }
    assert_eq!(receipts[0].len(), 3);
    let get_key = |key: &[u8]| GetRequest {
        bucket: super::bucket(),
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(key).unwrap(),
        version: VersionSelector::Current,
        range: None.into(),
    };
    let scopes = || read_scopes(&pools, &ctx, CAP).unwrap();
    // PRESERVE before: both read back under version 1
    let e = opening_engine(&md, &set, &f.keys);
    for key in [b"rewrapped".as_slice(), b"kept"] {
        let (bytes, failure) = drain(&e, &ctx, &get_key(key), scopes()).await;
        assert!(
            failure.is_none() && bytes == body,
            "{key:?} before the rotation: {failure:?}"
        );
    }
    drop(e);
    bed.command("rotate");
    let keys = bed.keys();
    let before = pool_sha256(&root.0);
    let mut n = 0u8;
    let mut mint = || {
        n += 1;
        Ok(CommitId::from_bytes([0xD0 + n; 16]).unwrap())
    };
    let v2 = KeyVersion::new(2).unwrap();
    let reader = opening_engine(&md, &set, &keys);
    let out = crate::cp011::rewrap_object(
        &keys,
        &reader,
        &md,
        &*set,
        &ctx,
        &get_key(b"rewrapped"),
        scopes(),
        v2,
        &mut mint,
    )
    .await
    .unwrap();
    assert_eq!(
        (
            out.records,
            out.written,
            out.present,
            out.stale,
            out.refused
        ),
        (3, 3, 0, 0, 0),
        "{out:?}"
    );
    // CT-PF-45: the rewrap wrote metadata only; every stored byte is as it was
    assert_eq!(pool_sha256(&root.0), before, "the pool's bytes changed");
    // each record has its row: the record's KEY_CONTEXT, a new envelope, under version 2 of the record's key
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let domain =
        KeyDomain::new(f.scope, Some(f.security_domain), KeyPurpose::ObjectRecord).unwrap();
    let sealed = opening_engine(&md, &set, &keys)
        .sealed_records(&ctx, &get_key(b"rewrapped"), scopes(), &*set)
        .await
        .unwrap();
    assert_eq!(sealed.len(), 3);
    let mut row_keys = Vec::new();
    for (r, rc) in sealed.iter().zip(&receipts[0]) {
        assert_eq!(r.record, rc.record_id);
        assert!(
            r.superseded,
            "the GET's read resolves the record's 0x26 row"
        );
        let (v, key_ref) = envelope_key_ref(domain, &r.key_context, &r.wrapped_dek_value).unwrap();
        assert_eq!(v, v2);
        let k = SupersedingEnvelopeKey {
            record: r.record,
            key_id: key_ref[72..88].try_into().unwrap(),
            key_version: 2,
        };
        let row = md
            .get::<SupersedingEnvelope>(&scope, &k)
            .expect("the record's row");
        assert_eq!(row.key_context, r.key_context);
        assert_eq!(row.key_ref, key_ref.to_vec());
        assert_eq!(row.key_of_ref(), Some((k.key_id, 2)));
        row_keys.push(k);
    }
    // a second rewrap finds every record already under version 2: no KMS call, no row written
    let again = crate::cp011::rewrap_object(
        &keys,
        &opening_engine(&md, &set, &keys),
        &md,
        &*set,
        &ctx,
        &get_key(b"rewrapped"),
        scopes(),
        v2,
        &mut mint,
    )
    .await
    .unwrap();
    assert_eq!(
        (again.written, again.present, again.refused),
        (0, 3, 0),
        "{again:?}"
    );
    assert_eq!(pool_sha256(&root.0), before);
    bed.command("retire 1");
    let keys = bed.keys();
    // ALLOW: version 1 retired, the rewrapped object still opens, whole
    let e = opening_engine(&md, &set, &keys);
    let (bytes, failure) = drain(&e, &ctx, &get_key(b"rewrapped"), scopes()).await;
    assert!(failure.is_none(), "after the retirement: {failure:?}");
    assert!(
        bytes == body,
        "after the retirement: {} bytes back",
        bytes.len()
    );
    // DENY (b): the object that was not rewrapped fails closed under its retired version, no byte
    let (bytes, failure) = drain(&e, &ctx, &get_key(b"kept"), scopes()).await;
    assert!(bytes.is_empty(), "kept: {} bytes delivered", bytes.len());
    let failure = failure.expect("kept: the GET did not fail");
    assert!(
        matches!(failure, GetError::Integrity(Integrity::Sealed)),
        "kept: {failure:?}"
    );
    assert_eq!(failure.into_error().code(), io::IO_INTEGRITY_FAILURE);
    // DENY (a): a 0x26 row whose KEY_CONTEXT is not the record's (one byte flipped, R9 intact)
    let tampered = rows_of(&md);
    {
        let k = &row_keys[0];
        let mut row = md.get::<SupersedingEnvelope>(&scope, k).unwrap();
        row.key_context[39] ^= 0x01;
        let key = k.encode(&scope).unwrap();
        let mut rows = tampered.rows.lock().unwrap();
        let (rev, _) = rows.get(&key).cloned().unwrap();
        let mut b = Vec::new();
        row.encode_body(&mut b).unwrap();
        rows.insert(key, (rev, b));
    }
    let e = opening_engine(&tampered, &set, &keys);
    let (bytes, failure) = drain(&e, &ctx, &get_key(b"rewrapped"), scopes()).await;
    assert!(
        bytes.is_empty(),
        "mismatched row: {} bytes delivered",
        bytes.len()
    );
    let failure = failure.expect("mismatched row: the GET did not fail");
    assert!(
        matches!(failure, GetError::Integrity(Integrity::Sealed)),
        "mismatched row: {failure:?}"
    );
    assert_eq!(failure.into_error().code(), io::IO_INTEGRITY_FAILURE);
    let read = e
        .sealed_records(&ctx, &get_key(b"rewrapped"), scopes(), &*set)
        .await
        .unwrap_err();
    assert!(
        matches!(read, GetError::Integrity(Integrity::Sealed)),
        "the rewrap's read of a mismatched row: {read:?}"
    );
    drop(bed);
}

/// The BEP each of `receipts`' records names in its KEY_CONTEXT, read back from the store (after asserting the record
/// is sealed with this build's suite).
async fn record_beps(
    set: &Arc<DriveSet<XfsStore>>,
    rscope: &nv_stx_encoded_store::store::StoreScope,
    receipts: &[nv_stx_encoded_store::receipt::DurabilityReceipt],
) -> Vec<BucketEncryptionProfileId> {
    let mut beps = Vec::new();
    for rc in receipts {
        assert_eq!(rc.representation.encryption, crate::cp011::SUITE);
        let mut raw = vec![0u8; rc.stored_length as usize];
        let rec = set
            .read_record(
                rscope,
                ReadRequest {
                    record_id: rc.record_id,
                    security_domain: rc.security_domain,
                    locator: rc.locator,
                    range: None,
                },
                &mut raw,
            )
            .await
            .unwrap();
        let kc = rec
            .header
            .tlvs
            .iter()
            .find(|t| t.typ == TLV_KEY_CONTEXT)
            .expect("a sealed record carries KEY_CONTEXT");
        beps.push(
            nv_stx_kms_proto::envelope::KeyContext::from_bytes(&kc.value)
                .unwrap()
                .bep,
        );
    }
    beps
}

/// S4.10d (SEAM-05 INV-IO-09, INV-IO-13, INV-IO-15; SEAM-15 INV-KEY-03; nv-stx5's SEAM-05 ruling of 22 November 2026),
/// the storage half of a CopyObject between two encrypted buckets of one namespace under different BEPs, against the
/// real KMS (a `second-bep` bed) over a real CP-014 pool. The copy is a GET of the source and a plain PUT of the
/// destination (the lb's `copy_write`): here the source's GET through the engine with storage's opener under the
/// source bucket's context, then a PUT of exactly the bytes it returned under the destination bucket's context, sealed
/// by `cp011::sealer_for` (the branch `route_put` takes). The two bucket contexts differ in their BEP, the only bucket
/// input the sealer reads besides the namespace and security domain (`cp011::bucket_keys`).
/// ALLOW: the destination's GET returns the source's bytes; every destination record is sealed with the suite and its
/// KEY_CONTEXT names the destination BEP, never the source's, while every source record still names the source BEP (no
/// record shared or rewrapped); no 64-byte window of the plaintext is in any pool file.
/// DENY: a destination whose KMS refuses `IssueDekBatch` (a bucket naming namespace B's BEP, which this namespace does
/// not hold) fails its first record with the explicit, non-retryable `ERR_CONCEALED_DENIED` (S4.10e, #3956), and not one
/// byte under the pool root changes (no sealed record, no raw one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cp011_e2e_s410d_a_copy_reseals_under_its_bep_and_a_refused_batch_writes_nothing() {
    const RECORD: u64 = 64 << 10;
    let (bed, f) = start_bed_tagged("s410d", &["second-bep"], None);
    let second = f
        .second_bep
        .expect("harness: a second-bep bed names its second BEP");
    assert_ne!(second, f.bep, "harness: two BEPs");
    let src_ctx = encrypted_ctx(&f, f.bep);
    let dst_ctx = encrypted_ctx(&f, second);
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (pool_id, alloc) = ([0x96; 16], [0xA6; 16]);
    let (root, store, allocation) = sealed_pool(&f.scope, pool_id, alloc, &ids, "s410d");
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: pool_id,
        allocations: vec![allocation],
        placement: None,
    }];
    set.bind_allocation(alloc, pool_id).unwrap();
    let home = write_scopes(&pools, &dst_ctx, CAP).unwrap()[0].1.clone();
    let limits = EngineLimits {
        record_size: RECORD,
        ..EngineLimits::DEFAULT
    };
    let len = (2 * RECORD + 777) as usize;
    let body: Vec<u8> = (0..len)
        .map(|i| (i % 239) as u8 ^ (i >> 10) as u8)
        .collect();
    // the branch `route_put` takes for an encrypted bucket's PUT
    let sealer = |ctx: &Arc<RequestContext>| -> Box<dyn RecordSealer> {
        Box::new(
            crate::cp011::sealer_for(&f.keys, ctx, false, len as u64, RECORD)
                .unwrap()
                .expect("an encrypted bucket's PUT gets a sealer"),
        )
    };
    let get_key = |key: &[u8]| GetRequest {
        bucket: super::bucket(),
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(key).unwrap(),
        version: VersionSelector::Current,
        range: None.into(),
    };
    let md = Mem::default();
    let src = put_publish(
        &set,
        home.clone(),
        &src_ctx,
        &md,
        b"src",
        &body,
        &limits,
        sealer(&src_ctx),
        0,
    )
    .await;
    assert_eq!(src.len(), 3);
    // the copy's read: the source's GET under the source bucket's context
    let (copied, e) = drain(
        &opening_engine(&md, &set, &f.keys),
        &src_ctx,
        &get_key(b"src"),
        read_scopes(&pools, &src_ctx, CAP).unwrap(),
    )
    .await;
    assert!(e.is_none(), "{e:?}");
    assert!(
        copied == body,
        "{} bytes read from the source",
        copied.len()
    );
    // the copy's write: a PUT of exactly those bytes into the destination bucket
    let dst = put_publish(
        &set,
        home.clone(),
        &dst_ctx,
        &md,
        b"dst",
        &copied,
        &limits,
        sealer(&dst_ctx),
        1,
    )
    .await;
    assert_eq!(dst.len(), 3);
    // ALLOW: the destination reads back the bytes under its own bucket context
    let (got, e) = drain(
        &opening_engine(&md, &set, &f.keys),
        &dst_ctx,
        &get_key(b"dst"),
        read_scopes(&pools, &dst_ctx, CAP).unwrap(),
    )
    .await;
    assert!(e.is_none(), "{e:?}");
    assert!(got == body, "{} bytes read from the destination", got.len());
    // ALLOW: sealed under the destination BEP, never the source's; the source's records keep the source BEP
    let rscope = super::store_scope_only(&pools[0], &dst_ctx);
    assert_eq!(record_beps(&set, &rscope, &dst).await, vec![second; 3]);
    assert_eq!(record_beps(&set, &rscope, &src).await, vec![f.bep; 3]);
    let src_ids: Vec<_> = src.iter().map(|r| r.record_id).collect();
    assert!(
        dst.iter().all(|r| !src_ids.contains(&r.record_id)),
        "no record shared"
    );
    // ALLOW: no plaintext on the pool
    let disk = all_bytes(&root.0);
    for at in [0, 4096, RECORD as usize + 17, 2 * RECORD as usize + 700] {
        assert!(
            !contains(&disk, &body[at..at + 64]),
            "plaintext at {at} is on disk"
        );
    }
    // DENY: the destination KMS refuses IssueDekBatch; explicit, and nothing reaches the pool
    let refused_ctx = encrypted_ctx(&f, f.other_bep);
    let before = pool_sha256(&root.0);
    let mut req = put_req(len as u64, b"refused");
    req.generation = nv_stx_types::id::InternalGenerationId::from_bytes([0x1F; 16]).unwrap();
    let mut s = PutSession::begin_sealed(
        &refused_ctx,
        &*set,
        home.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x4F; 16]).unwrap(),
        sealer(&refused_ctx),
    )
    .unwrap();
    let mut rids = Ids(0xE1, 0);
    let mut failed = None;
    for w in copied.chunks(100_000) {
        if let Err(e) = s.write(w, &mut rids).await {
            failed = Some(e);
            break;
        }
    }
    let e = match failed {
        Some(e) => e,
        None => s
            .finish()
            .map(|_| ())
            .expect_err("a refused batch never finishes the PUT"),
    };
    assert_eq!(e.code(), err::ERR_CONCEALED_DENIED, "{e:?}");
    assert_eq!(
        e.retry(),
        nv_stx_errors::RetryClass::No,
        "a policy deny is never retried"
    );
    assert_eq!(pool_sha256(&root.0), before, "a byte reached the pool");
    drop(bed);
}

/// A 2+1 stripe descriptor of the bed's namespace in security domain `sd` (S4.12b C2b-2).
fn descriptor_of(f: &Fixture, sd: [u8; 16]) -> nv_stx_format::stripe::StripeDescriptorV1 {
    use nv_stx_format::stripe::{
        CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, StripeDescriptorV1,
        StripeFragment, StripeMember,
    };
    StripeDescriptorV1 {
        k: 2,
        m: 1,
        coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
        coding_matrix_version: CODING_MATRIX_VERSION_1,
        stripe_id: [0xE5; 16],
        tenant_id: *f.scope.tenant.as_bytes(),
        namespace_id: *f.scope.namespace.as_bytes(),
        security_domain_id: sd,
        stripe_generation: 1,
        topology_generation: 1,
        stripe_data_length: 10,
        fragment_length: 5,
        members: (0..3u8)
            .map(|i| StripeMember {
                record_id: [0xA0 + i; 16],
                group_offset: u64::from(i) * 5,
                span: 5,
            })
            .collect(),
        fragments: (0..3u8)
            .map(|i| StripeFragment {
                fragment_index: i,
                fragment_crc32c: u32::from(i) + 7,
            })
            .collect(),
        group_sha256: [0x9C; 32],
    }
}

/// The bed's provider, as storage's host-wide authenticator holds it.
fn auth_of(f: &Fixture) -> crate::stripe_auth::KmsDescriptorAuth {
    let KeyProviderHandle::Present(p) = &f.keys else {
        panic!("harness: the bed's provider is present");
    };
    crate::stripe_auth::KmsDescriptorAuth::new(Arc::clone(p))
}

/// S4.12b C2b-2 (SEAM-15 manifest-auth, keys deny + allow), storage's stripe-descriptor authenticator against the real
/// `nv-stx-kms serve`.
/// ALLOW (a `manifest-auth` genesis): a sealed stripe's descriptor is tagged under a real mode-1 working-key lease
/// (v2, its key the domain's working-key lineage at version 1) and checks out on read; a one-byte change is an
/// integrity failure (the read's `IO_INTEGRITY_FAILURE`, before any byte).
/// DENY, no lease: a descriptor of a security domain with no manifest-auth key cannot be tagged, so the write is refused
/// (nothing to publish). DENY, revoked (a `manifest-auth-revoked` genesis): no current key, so the write is refused;
/// and a descriptor tagged under the revoked version is an integrity failure on read, never verified.
#[test]
fn cp011_e2e_stripe_descriptor_tag_against_a_real_kms() {
    use nv_stx_format::stripe::{
        STRIPE_AUTH_TAG_LEN, StripeAuthKey, decode_stripe_descriptor_authenticated,
        encode_stripe_descriptor_v2,
    };
    use nv_stx_object_io::pipeline::stripe_auth::{
        DescriptorRefusal, check_descriptor, encode_descriptor,
    };
    let (bed, f) = start_bed_with(Some("manifest-auth"), None);
    let auth = auth_of(&f);
    let working = f
        .working_id
        .expect("harness: a manifest-auth bed names its working key");
    let d = descriptor_of(&f, *f.security_domain.as_bytes());
    let bytes = encode_descriptor(&d, true, Some(&auth)).expect("a sealed stripe is tagged");
    let (_, tag) = decode_stripe_descriptor_authenticated(&bytes).unwrap();
    let tag = tag.expect("a sealed stripe's descriptor is v2");
    assert_eq!(
        (tag.key.key_id, tag.key.key_version),
        (working, 1),
        "tagged under the domain's working-key lineage, version 1"
    );
    assert_eq!(
        check_descriptor(&bytes, true, Some(&auth)).ok(),
        Some(d.clone()),
        "the tag verifies under the leased key"
    );
    // one tag byte changed (the tag sits just before the CRC32C), the CRC32C recomputed so the keyed check is reached
    let mut tampered = bytes.clone();
    let end = tampered.len() - 4;
    tampered[end - 1] ^= 0x01;
    let crc = nv_stx_format::crc32c::crc32c(&tampered[..end]);
    tampered[end..].copy_from_slice(&crc.to_le_bytes());
    assert!(
        matches!(
            check_descriptor(&tampered, true, Some(&auth)),
            Err(DescriptorRefusal::Integrity(_))
        ),
        "a changed descriptor does not verify"
    );
    let other = descriptor_of(&f, [0x77; 16]);
    assert!(
        encode_descriptor(&other, true, Some(&auth)).is_err(),
        "no manifest-auth key for the domain: the write is refused"
    );
    // S4.10e (the review's MED on the sibling path): the KMS's policy deny of that lease is the concealed,
    // non-retryable deny on the PUT's tag and on the GET's check, never a retryable 503
    {
        use nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth as _;
        let denied = |e: nv_stx_errors::NvStxError, what: &str| {
            assert_eq!(e.code(), err::ERR_CONCEALED_DENIED, "{what}: {e:?}");
            assert_eq!(e.retry(), nv_stx_errors::RetryClass::No, "{what}");
        };
        denied(
            auth.signing_key(&other).unwrap_err(),
            "the PUT's signing key",
        );
        let key = StripeAuthKey {
            key_id: working,
            key_version: 1,
        };
        denied(
            auth.verify(&other, &key, b"descriptor", &[0; STRIPE_AUTH_TAG_LEN])
                .unwrap_err(),
            "the GET's tag check",
        );
        // PRESERVE: the key authority unreachable is still unavailable, with backoff
        let KeyProviderHandle::Present(p) = crate::cp011::tests::unreachable_keys("s410e-desc")
        else {
            unreachable!()
        };
        let e = crate::stripe_auth::KmsDescriptorAuth::new(p)
            .signing_key(&d)
            .unwrap_err();
        assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE, "{e:?}");
        assert_eq!(e.retry(), nv_stx_errors::RetryClass::Backoff);
    }
    drop(bed);

    let (bed, f) = start_bed_with(Some("manifest-auth-revoked"), None);
    let auth = auth_of(&f);
    let working = f
        .working_id
        .expect("harness: a manifest-auth bed names its working key");
    let d = descriptor_of(&f, *f.security_domain.as_bytes());
    assert!(
        encode_descriptor(&d, true, Some(&auth)).is_err(),
        "the working key is revoked: the write is refused"
    );
    let stale = encode_stripe_descriptor_v2(
        &d,
        StripeAuthKey {
            key_id: working,
            key_version: 1,
        },
        |_| Ok::<_, ()>([0x5A; STRIPE_AUTH_TAG_LEN]),
    )
    .unwrap()
    .unwrap();
    assert!(
        matches!(
            check_descriptor(&stale, true, Some(&auth)),
            Err(DescriptorRefusal::Integrity(_))
        ),
        "a descriptor tagged under a revoked key is an integrity failure, never verified"
    );
    drop(bed);
}

/// Set in the child process of [`cp011_e2e_od_key_23_a_key_holder_is_not_dumpable_and_still_serves_keys`].
const OD_KEY_23_CHILD: &str = "NVSTX_OD_KEY_23_CHILD";

/// S4.12b C3, SEAM-15 OD-KEY-23 (a) (XO ruling, 15 November 2026; keys deny + allow) through storage's start step
/// [`crate::kms::hold`], which `kms::at_start` returns every provider through. Non-dumpable is process-wide, so the
/// cases run in a fresh process of this test binary that runs this test alone; the parent requires exactly one pass.
/// PRESERVE: with no key provider (`Absent`, the raw path) the process stays dumpable. DENY: holding the real bed's
/// provider, the process is not dumpable (`PR_SET_DUMPABLE` = 0: the kernel writes no core and refuses another
/// user's ptrace or `/proc/<pid>/mem`). ALLOW: the protected process still serves keys, a sealed stripe's descriptor
/// tagged under a real manifest-auth lease and verified.
#[test]
fn cp011_e2e_od_key_23_a_key_holder_is_not_dumpable_and_still_serves_keys() {
    use nv_stx_object_io::pipeline::stripe_auth::{check_descriptor, encode_descriptor};
    use rustix::process::{DumpableBehavior, dumpable_behavior};
    const NAME: &str = "cp011_e2e_od_key_23_a_key_holder_is_not_dumpable_and_still_serves_keys";
    if std::env::var_os(OD_KEY_23_CHILD).is_none() {
        let path = module_path!()
            .split_once("::")
            .map(|(_, rest)| format!("{rest}::{NAME}"))
            .unwrap();
        let out = Command::new(std::env::current_exe().unwrap())
            .args([path.as_str(), "--exact", "--test-threads=1", "--nocapture"])
            .env(OD_KEY_23_CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "the child failed:\n{stdout}\n{stderr}"
        );
        // never vacuous: the child ran exactly this one test, and it passed
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed"),
            "harness: NO DATA, the child did not run exactly this test:\n{stdout}\n{stderr}"
        );
        return;
    }
    assert_eq!(
        dumpable_behavior().unwrap(),
        DumpableBehavior::Dumpable,
        "harness: the child starts dumpable"
    );
    // PRESERVE: the raw path changes nothing
    let absent = crate::kms::hold(KeyProviderHandle::Absent).expect("Absent is held");
    assert!(matches!(absent, KeyProviderHandle::Absent));
    assert_eq!(
        dumpable_behavior().unwrap(),
        DumpableBehavior::Dumpable,
        "no key provider: the process stays dumpable"
    );
    // DENY: a process holding a key provider is not dumpable
    let (bed, f) = start_bed_with(Some("manifest-auth"), None);
    let keys = crate::kms::hold(f.keys.clone()).expect("PR_SET_DUMPABLE is accepted");
    assert!(keys == f.keys, "the same provider comes back");
    assert_eq!(
        dumpable_behavior().unwrap(),
        DumpableBehavior::NotDumpable,
        "a key holder is not dumpable"
    );
    // ALLOW: the protected process still serves keys
    let auth = auth_of(&f);
    let d = descriptor_of(&f, *f.security_domain.as_bytes());
    let bytes = encode_descriptor(&d, true, Some(&auth)).expect("a sealed stripe is still tagged");
    assert_eq!(
        check_descriptor(&bytes, true, Some(&auth)).ok(),
        Some(d),
        "and verified"
    );
    drop(bed);
}

// S4.3 slices (a)+(b): the key-rewrap step end to end on this bed
#[cfg(test)]
mod s43;

/// (S4.18 T2-1e-2b) What the backup e2e (`recovery_host::e2e_tests`) needs of sealed PUTs against the real KMS bed:
/// the drive set over the one CP-011 pool, its WRITE scope, the namespace's kernel READ scopes, every published
/// RecordDirectory row with its stored key, and the bed and pool root, kept alive with it.
pub(in crate::exec) struct SealedBed {
    pub(in crate::exec) set: Arc<DriveSet<XfsStore>>,
    pub(in crate::exec) write: nv_stx_encoded_store::store::StoreScope,
    pub(in crate::exec) read: Vec<nv_stx_encoded_store::store::StoreScope>,
    pub(in crate::exec) rows: Vec<(
        Vec<u8>,
        nv_stx_metadata::records::record_directory::RecordDirectoryEntry,
    )>,
    _keep: (Bed, Root),
}

/// (S4.18 T2-1e-2b) Sealed PUTs (CP-011, AES-256-GCM v1, DEKs from the real `nv-stx-kms serve` bed pinned to `scope`) of
/// `objects` (key, body), each in records of `record` bytes, onto one real CP-014 pool, published into one [`Mem`]: the
/// [`SealedBed`]. The KMS is called only here, by the PUT's sealer.
pub(in crate::exec) fn sealed_rows(
    scope: NamespaceScope,
    objects: &[(&[u8], &[u8])],
    record: u64,
    rt: &tokio::runtime::Runtime,
) -> SealedBed {
    let (bed, f) = start_bed_with(None, Some(scope));
    let ctx = encrypted_ctx(&f, f.bep);
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (pool_id, alloc) = ([0x94; 16], [0xA4; 16]);
    let (root, store, allocation) = sealed_pool(&f.scope, pool_id, alloc, &ids, "backup");
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: pool_id,
        allocations: vec![allocation],
        placement: None,
    }];
    set.bind_allocation(alloc, pool_id).unwrap();
    let write = write_scopes(&pools, &ctx, CAP).unwrap()[0].1.clone();
    let limits = EngineLimits {
        record_size: record,
        ..EngineLimits::DEFAULT
    };
    let md = Mem::default();
    for (n, (key, body)) in (0u8..).zip(objects) {
        let records = (body.len() as u64).div_ceil(record);
        let sealer = Cp011Sealer::new(f.keys.clone(), &ctx, records).unwrap();
        rt.block_on(put_publish(
            &set,
            write.clone(),
            &ctx,
            &md,
            key,
            body,
            &limits,
            Box::new(sealer),
            n,
        ));
    }
    let read = pools
        .iter()
        .filter_map(|p| {
            crate::exec::serve::store_scope(
                &p.allocations,
                &ctx,
                CAP,
                nv_stx_encoded_store::store::StoreOps::READ,
            )
        })
        .collect();
    SealedBed {
        set,
        write,
        read,
        rows: md.keyed_rows_of(),
        _keep: (bed, root),
    }
}

// S4.10c: the encrypted bucket a user creates (registration, PATCH, CreateBucket, read-back, sealed PUT, GET) over the
// pinned real TiKV/PD and this module's KMS bed (`#[ignore]`, run with `--ignored`)
#[cfg(test)]
mod s410c;
