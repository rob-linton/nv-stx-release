//! S4.17 end to end (XO rulings, 13 November 2026): the agent's feed client ([`source::start_feed`], presenting the
//! node's `MK` certificate) reads the revocation feed from a REAL `nv-stx-verifier serve` process, and the KmsAdmin
//! relay admits a valid CP-023 leaf once the member-signed snapshot is installed.
//!
//! - The verifier is the shipping binary, built once by this test binary with the cargo that runs the tests (`$CARGO`,
//!   feature `dev-host-verifier`, operator ruling q74 (c)) into its own nested target directory, and taken from cargo's
//!   `compiler-artifact` message (the precedent of `storage_revocation_feed.rs` and `real_console_e2e.rs`); a build
//!   timeout or failure panics, never a skip.
//! - The trust bundle is signed by a run-scoped root (`bed_pki::sign_bundle`): its trust domain and cluster are the
//!   verifier's (a development domain), its `svc` plane the verifier's development root (the verifier's leaf) and the
//!   bed CA (CP-023's leaf), its one member the verifier's published member key (`bed_pki::issue_for_point`), kept
//!   across restarts by `--member-key`.
//! - The relay route is driven directly with `development` true (the domain is `dev-*`; this host has no development
//!   state machine to put in development), over the real route function.
//!
//! ALLOW: the node is in the verifier's `--associations` and nothing else: no challenge, no evidence, no device
//! decision. Association alone opens the feed, and the relay goes to 200. RESTART (WP-D3-17 L2b, operator ruling
//! q122): the relay is at 200, the verifier process is killed; once the feed is older than the relay's staleness bound
//! the alert `revocation_feed_stale` is raised and the route keeps relaying (200), through an outage of several bounds;
//! the verifier restarts on the same address with the same member key, the feed client reconnects within its retry
//! interval ([`BACKOFF_MAX`]) and the alert clears, with no manual step.

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_config::bootstrap::{FeedVoter, IdentityFeed, IdentityStore};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::bed_pki::sign_bundle;
use nv_stx_identity::cert::dev_root::DevRoot;
use nv_stx_identity::revocation::client::BACKOFF_MAX;
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256,
};
use nv_stx_types::id::NodeId;
use rustls::sign::CertifiedKey;

use super::super::{ADMIN_REQUESTS_PATH, KmsRelay, route, source};
use super::{Bed, CP023_NODE, Recorder, TmpDir, bed, now_s, opaque, rt, tmp};
use crate::mgmt::local::{Headers, Refusal};
use crate::mgmt::session::{Answer, Head};

const WAIT: Duration = Duration::from_secs(20);
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// The feed client's restart read retries within `BACKOFF_MAX` (5 s); this bounds the wait for the first snapshot.
const OPEN_WITHIN: Duration = Duration::from_secs(30);

/// The verifier executable, built once per test binary.
fn verifier_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(build_verifier)
}

/// The nested build's own target directory beside this test binary's (`<target>/debug/deps/<test>` → `<target>`),
/// never the shared one (storage's precedent: another feature set there would overwrite the verifier's own tests').
fn nested_target_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("harness: no current_exe");
    exe.ancestors()
        .nth(3)
        .expect("harness: test binary is not under <target>/<profile>/deps")
        .join("nvstx-nested-dev-host-verifier")
}

fn build_verifier() -> PathBuf {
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
            "nv-stx-verifier",
            "--bin",
            "nv-stx-verifier",
            // operator ruling q74 (c): `serve` is compiled only with this feature; a test-harness build only
            "--features",
            "dev-host-verifier",
            "--message-format=json-render-diagnostics",
        ])
        .arg("--target-dir")
        .arg(nested_target_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("harness: cannot run {cargo:?} build: {e}"));
    // both pipes drained on their own threads, so a chatty build never blocks on a full pipe
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > BUILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "harness: the nested verifier build passed {BUILD_TIMEOUT:?} (NO DATA):\n{}",
                err_t.join().unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(
        status.success(),
        "harness: the nested verifier build failed ({status}) (NO DATA):\n{stderr}"
    );
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "nv-stx-verifier")
        .filter(|m| {
            m["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"))
        })
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .expect("harness: cargo named no nv-stx-verifier executable")
}

/// The verifier process, killed on drop.
struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Proc {
    fn alive(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
}

struct Run {
    addr: SocketAddr,
    member_id: [u8; 16],
    member_public: Vec<u8>,
    trust_domain: String,
    feed_cluster: [u8; 16],
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn read_run_file(path: &Path, verifier: &mut Proc, log: &Path) -> Run {
    let start = Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let get = |k: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(&format!("{k}=")))
                    .unwrap()
                    .to_owned()
            };
            return Run {
                addr: get("listen").parse().unwrap(),
                member_id: unhex(&get("member_id")).try_into().unwrap(),
                member_public: unhex(&get("member_public_key")),
                trust_domain: get("trust_domain"),
                feed_cluster: unhex(&get("feed_cluster_id")).try_into().unwrap(),
            };
        }
        if let Ok(Some(status)) = verifier.0.try_wait() {
            panic!(
                "harness: the verifier exited before binding ({status}) (NO DATA):\n{}",
                std::fs::read_to_string(log).unwrap_or_default()
            );
        }
        assert!(
            start.elapsed() < WAIT,
            "harness: the verifier wrote no run file (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A free `127.0.0.1` port below the kernel's ephemeral range, as `IP:PORT`.
///
/// The e2e cases stop the verifier and start it again on the address it first bound. A port the kernel handed out for
/// `:0` is ephemeral: once the first verifier exits, any other socket of the parallel suite can take it as its own local
/// port, and the restart's bind then fails (train 032314Z and 050803Z under union load: "exited before binding"). A port
/// below `ip_local_port_range` is never handed out implicitly, so only another explicit bind can hold it; the probe
/// below skips one that is bound, and the start points are spread by pid across the separate test processes.
fn restartable_listen() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let low = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<u32>().ok())
        .unwrap_or(32_768)
        .clamp(12_000, 61_000);
    let (base, span) = (10_000_u32, low - 10_000);
    let seed = std::process::id().wrapping_mul(2_654_435_761);
    for _ in 0..span {
        let port = base + (seed.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed)) % span);
        let Ok(port) = u16::try_from(port) else {
            continue;
        };
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return format!("127.0.0.1:{port}");
        }
    }
    panic!("harness: no free port below the ephemeral range (NO DATA)");
}

/// One verifier, its development root and the node's association (the bed's `MK` pin), in `dir`.
struct Verifier {
    dir: TmpDir,
    root: DevRoot,
    vnode: NodeId,
}

impl Verifier {
    fn new(tag: &str, b: &Bed) -> Verifier {
        let dir = tmp(tag);
        let root = DevRoot::create(&dir.0.join("dev-root"), IssueTime(now_s())).unwrap();
        std::fs::write(
            dir.0.join("associations"),
            format!(
                "{} {} 1\n",
                b.id.node_id.to_text(),
                b.pin().fingerprint.display()
            ),
        )
        .unwrap();
        Verifier {
            dir,
            root,
            vnode: NodeId::from_bytes([0x11; 16]).unwrap(),
        }
    }

    fn log(&self) -> PathBuf {
        self.dir.0.join("verifier.log")
    }

    fn log_text(&self) -> String {
        std::fs::read_to_string(self.log()).unwrap_or_default()
    }

    /// `serve` on `listen`, with the member key in `dir` (drawn at the first start, read at a restart).
    fn spawn(&self, listen: &str) -> (Proc, Run) {
        self.spawn_with(listen, &[])
    }

    /// [`Verifier::spawn`] with `extra` arguments. A `127.0.0.1:0` start is given a free port below the kernel's
    /// ephemeral range ([`restartable_listen`]), so a restart on the same address can always bind it again.
    fn spawn_with(&self, listen: &str, extra: &[&str]) -> (Proc, Run) {
        let listen = if listen == "127.0.0.1:0" {
            restartable_listen()
        } else {
            listen.to_owned()
        };
        let listen = listen.as_str();
        let run_file = self.dir.0.join("serve.run");
        let _ = std::fs::remove_file(&run_file);
        let mut p = Proc(
            Command::new(verifier_bin())
                .args(["serve", "--dir"])
                .arg(self.dir.0.join("dev-root"))
                .arg("--node")
                .arg(self.vnode.to_text())
                .args(["--listen", listen, "--associations"])
                .arg(self.dir.0.join("associations"))
                .arg("--run-file")
                .arg(&run_file)
                .arg("--member-key")
                .arg(self.dir.0.join("member.key"))
                .args(["--heartbeat-ms", "200"])
                .args(extra)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(self.log())
                        .unwrap(),
                )
                .spawn()
                .unwrap(),
        );
        let run = read_run_file(&run_file, &mut p, &self.log());
        (p, run)
    }
}

/// `[identity.store]` for the cluster's signed bundle (test provisioning): the verifier's domain and cluster, its
/// development root and the bed CA as the svc plane, its member key as the one admission and feed signer.
fn signed_store(v: &Verifier, run: &Run, b: &Bed) -> IdentityStore {
    let member =
        b.ca.issue_for_point(
            "verifier member",
            &run.member_public,
            now_s() - 300,
            now_s() + 3600,
        )
        .unwrap();
    let content = TrustBundleContent {
        trust_domain: run.trust_domain.clone(),
        cluster_id: run.feed_cluster,
        generation: 1,
        issued_at_ms: now_s() * 1000,
        planes: vec![(
            Plane::Svc,
            vec![
                v.root.certificate().as_ref().to_vec(),
                b.ca.cert_der().to_vec(),
            ],
        )],
        feed_signers: vec![cert_spki_sha256(&member).unwrap()],
        members: vec![BundleMember {
            id: run.member_id,
            node: *v.vnode.as_bytes(),
            cert: member,
            capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
        }],
        retired: Vec::new(),
        min_peer_bundle: 1,
        nvidia_roots: Vec::new(),
    };
    let (bytes, pin) = sign_bundle(&content).unwrap();
    let path = v.dir.0.join("bundle.cbor");
    std::fs::write(&path, bytes).unwrap();
    IdentityStore {
        root_spki_sha256: pin,
        trust_bundle: path,
    }
}

/// `[identity.feed]` naming `v`'s one member at `run`.
fn feed_of(v: &Verifier, run: &Run) -> IdentityFeed {
    IdentityFeed {
        voters: vec![FeedVoter {
            member_id: run.member_id,
            node: v.vnode,
            addr: run.addr,
        }],
        cluster_id: run.feed_cluster,
        max_staleness_s: 120,
        max_clock_skew_s: 300,
    }
}

/// The relay over the agent's feed client against `run`, fresh while the feed is at most `staleness_ms` old, and the
/// CP-023 leaf it admits.
fn relay_against(
    v: &Verifier,
    run: &Run,
    b: &Bed,
    rec: &Arc<Recorder>,
    staleness_ms: u64,
) -> (Arc<KmsRelay>, Arc<CertifiedKey>) {
    let (trust, bundle) = source::load_trust(&signed_store(v, run, b), 0).unwrap();
    // The agent's feed client, presenting its MK certificate, against the live verifier.
    let held = source::start_feed(
        &feed_of(v, run),
        &bundle,
        &b.id.keys,
        b.id.certified.cert[1].as_ref(),
    )
    .unwrap();
    let relay = Arc::new(
        KmsRelay::new(Some(trust), rec.clone()).with_feed(Some(Arc::new(held)), staleness_ms),
    );
    let leaf = Bed::leaf_of(
        &b.ca,
        &run.trust_domain,
        run.feed_cluster,
        NodeId::from_bytes(CP023_NODE).unwrap(),
        "plugin-worker",
        Some("cp-023"),
    );
    (relay, leaf)
}

/// The relay route for `leaf`, posting `body`, on a node in development (the bundle's domain is `dev-*`).
fn post(relay: &Arc<KmsRelay>, leaf: &Arc<CertifiedKey>, body: &[u8]) -> Answer {
    let head = Head::for_channel(
        "POST",
        ADMIN_REQUESTS_PATH.to_owned(),
        Headers::from_pairs(vec![("content-length".to_owned(), body.len().to_string())]),
        body.len(),
    );
    let mut r = body;
    rt().block_on(route(&mut r, head, Some(leaf.cert.as_slice()), true, relay))
}

fn refused(a: &Answer) -> Option<nv_stx_errors::ErrorCode> {
    match a {
        Answer::Refused(Refusal::Problem { code, .. }) => Some(*code),
        _ => None,
    }
}

/// Waits until `relay`'s closed reason is `want`, at most `within`, with the verifier (when running) alive.
fn wait_for(
    relay: &KmsRelay,
    want: Option<&'static str>,
    within: Duration,
    v: &Verifier,
    p: Option<&mut Proc>,
) -> Duration {
    let start = Instant::now();
    let mut p = p;
    while relay.closed_reason(true) != want {
        if let Some(p) = p.as_deref_mut() {
            assert!(
                p.alive(),
                "harness: the verifier exited (NO DATA):\n{}",
                v.log_text()
            );
        }
        assert!(
            start.elapsed() < within,
            "the relay never reached {want:?} within {within:?}: {:?}\n{}",
            relay.closed_reason(true),
            v.log_text()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    start.elapsed()
}

/// WP-D3-17 L2b: waits until `relay`'s alert advisory is `want`, at most `within` (the verifier is down meanwhile).
fn wait_alert(
    relay: &KmsRelay,
    want: Option<nv_stx_config::readiness::AdvisoryCode>,
    within: Duration,
    v: &Verifier,
) {
    let start = Instant::now();
    while relay.alert_advisory() != want {
        assert!(
            start.elapsed() < within,
            "the relay's alert never became {want:?} within {within:?}\n{}",
            v.log_text()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn assert_relayed(relay: &Arc<KmsRelay>, leaf: &Arc<CertifiedKey>, body: &[u8]) {
    match post(relay, leaf, body) {
        Answer::Text(200, _, got) => assert_eq!(got, b"relayed"),
        other => panic!(
            "not relayed: {:?}",
            refused(&other).map(nv_stx_errors::ErrorCode::get)
        ),
    }
}

#[test]
fn s4_17_e2e_the_real_verifier_feed_opens_the_relay() {
    let b = bed("e2e");
    let v = Verifier::new("e2e-verifier", &b);
    let (mut verifier, run) = v.spawn("127.0.0.1:0");
    let rec = Recorder::new(Ok(b"relayed".to_vec()));
    let (relay, leaf) = relay_against(&v, &run, &b, &rec, 120_000);

    // ALLOW: the node is associated and nothing else (no challenge, no evidence, no device decision); the feed client's
    // first pass installs the member-signed snapshot and the relay opens
    wait_for(&relay, None, OPEN_WITHIN, &v, Some(&mut verifier));
    assert_relayed(&relay, &leaf, &opaque(10));
    assert_eq!(rec.seen(), vec![opaque(10)]);
}

#[test]
fn s4_17_e2e_a_verifier_restart_reopens_the_relay_within_the_retry_interval() {
    // the relay's staleness bound for this run: short, so the outage is seen as stale well inside the test
    const STALE_MS: u64 = 1_500;
    let b = bed("e2e-restart");
    let v = Verifier::new("e2e-restart-verifier", &b);
    let (mut verifier, run) = v.spawn("127.0.0.1:0");
    let rec = Recorder::new(Ok(b"relayed".to_vec()));
    let (relay, leaf) = relay_against(&v, &run, &b, &rec, STALE_MS);
    wait_for(&relay, None, OPEN_WITHIN, &v, Some(&mut verifier));
    assert_relayed(&relay, &leaf, &opaque(10));

    // WP-D3-17 L2b, a ruled behaviour change (operator ruling q122): this half asserted 503 while stale. The verifier
    // process goes away: once the feed is older than the bound, the alert is raised (readiness advisory) and the relay
    // keeps relaying, never closed
    drop(verifier);
    const STALE: nv_stx_config::readiness::AdvisoryCode =
        nv_stx_identity::revocation::watch::FEED_STALE_ADVISORY;
    wait_alert(
        &relay,
        Some(STALE),
        Duration::from_millis(STALE_MS) + Duration::from_secs(5),
        &v,
    );
    assert_eq!(relay.closed_reason(true), None, "a stale feed never closes");
    assert_relayed(&relay, &leaf, &opaque(11));
    // ALLOW: an outage of several bounds (scaled: 4 x the 1.5 s bound stands in for more than 15 minutes against the
    // 120 s default) keeps the relay serving, the alert still raised
    std::thread::sleep(Duration::from_millis(STALE_MS * 4));
    assert_eq!(relay.alert_advisory(), Some(STALE));
    assert_relayed(&relay, &leaf, &opaque(12));
    assert_eq!(
        rec.seen(),
        vec![opaque(10), opaque(11), opaque(12)],
        "relayed while stale"
    );

    // RECOVERY: the same verifier restarts on the same address with the same member key: the bundle still names it
    let (mut again, run2) = v.spawn(&run.addr.to_string());
    assert_eq!(
        (run2.addr, run2.member_id, &run2.member_public),
        (run.addr, run.member_id, &run.member_public)
    );
    // the feed client reconnects on its own within its retry interval (BACKOFF_MAX), and the alert clears with no
    // manual step
    let bound = BACKOFF_MAX + Duration::from_secs(2);
    let took = wait_for(&relay, None, bound, &v, Some(&mut again));
    wait_alert(&relay, None, bound, &v);
    assert_relayed(&relay, &leaf, &opaque(13));
    assert_eq!(
        rec.seen(),
        vec![opaque(10), opaque(11), opaque(12), opaque(13)],
        "still at 200 after {took:?}"
    );
}

/// WP-D3-17 L1: the device attestation loop against the same real verifier.
mod attest;
mod service;
