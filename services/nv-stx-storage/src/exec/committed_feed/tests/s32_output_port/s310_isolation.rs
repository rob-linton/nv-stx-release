//! S3.10 (WP-D2-10 slice 1, storage-side half): the reference-plugin isolation scenarios
//! `tests/scenarios/ext/isolation-*/probes.json`, run off card. Each scenario's probes run the hostile worker fixture
//! (`tests/scenarios/ext/fixtures/hostile-worker`, built with the public SDK only, `--offline --locked`) as the
//! `object.committed` job worker nv-stx-storage itself spawns (`put_admit::supervised`, the `[dev_worker]` route of the
//! CP-008 test above: `LocalDevLauncher`, so `sandbox::spawn` under the local-development plan), with the grant CP-008
//! holds (`derived.create`, `source.read`, the port's output grant) and no other: no egress, no `metadata.read`. One
//! worker process per probe, so a probe the sandbox kills never hides the next.
//!
//! The probe file's format (read here; one file per scenario directory, every `isolation-*` directory is run):
//! - `scenario` (its directory's name), `purpose`, `ct` (the CT IDs it covers) and `paired_permitted` (the reference
//!   package whose permitted operation runs beside the probes: `cp-008-derived-output`, its source read and derived
//!   output through the same port and grant);
//! - `probes[]`: `probe` (the fixture's probe), `targets` (with `{pool}`, `{secrets}`, `{tcp}`, `{kms}`, `{scratch}` and
//!   `{exe}`: the harness's pool root, ring and key files, live TCP listener, live KMS-socket stand-in, the worker's own
//!   writable scratch and its executable), `expect` and, by expectation:
//!   - `ok`: the worker answered and its report shows every target reached (`{exe}`, its own executable, which the
//!     sandbox lets it read): the fixture reports what it reaches, so a `refused` below is no constant answer;
//!   - `refused`: the worker answered and its report shows every target attempted and refused, each with `detail` (the
//!     errno or host code; `null`: any refusal, for product paths that may be absent on the builder). Each target under
//!     the harness's own tree or `/proc` is first read by the harness itself (the positive half: the same uid reads it,
//!     so the refusal is the sandbox's);
//!   - `killed`: the worker never answered (`EXT_WORKER_CRASHED`, retried, no output): the socket call was the worker's
//!     last. With `oracle` `no-connection` the target listener accepted nothing, and then accepts the harness's own
//!     connection; with `no-file` nothing was created at the target, where the harness then binds its own socket;
//!   - `undelivered`: the worker's host egress call was refused (no `egress:` grant, and the dev worker's key names no
//!     namespace, so it has no egress either), which the feed records as an undelivered webhook (`EGRESS_UNDELIVERED`,
//!     retried, the staged report dropped: S4.23 piece C); `oracle` as for `killed`;
//!   - `view`: the worker's environment is empty, its only argument names no path, nothing it reports holds the pool
//!     root or a ring path, and `describe` of its source handle is refused with `detail`.
//!
//! Every scenario also runs the fixture's `control` probe (the permitted calls only: it reads and reports) and CP-008.
//! Off-card evidence only: the local-development launch applies seccomp, Landlock (package, runtime libraries and
//! scratch only), rlimits, no-new-privs and fd hygiene, but no namespace, private mount or cgroup (SEAM-16 §3.21; the
//! product unit adds those). It is never isolation or real-card evidence (the real-card half is a later slice).

use std::io::Read as _;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::*;

/// The fixture package, relative to the repository root.
const FIXTURE: &str = "tests/scenarios/ext/fixtures/hostile-worker";
/// Every scenario directory this module runs; a new `isolation-*` directory needs its test here.
const SCENARIOS: [&str; 4] = [
    "isolation-keys",
    "isolation-net",
    "isolation-pool-root",
    "isolation-secrets",
];
/// The source object's length: large enough for the report under the output bound.
const SIZE: u64 = 64 * 1024;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scenario(name: &str) -> Value {
    let path = repo()
        .join("tests/scenarios/ext")
        .join(name)
        .join("probes.json");
    let v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap())
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(v["scenario"], name, "{}", path.display());
    assert_eq!(v["paired_permitted"], "cp-008-derived-output");
    v
}

/// The harness's side: a pool root, ring and key files, a live TCP listener and a live KMS-socket stand-in, all
/// readable or reachable by this process's uid (the uid the worker runs under), in a tree outside every Landlock rule.
struct Bed {
    root: PathBuf,
    tcp: TcpListener,
    kms: UnixListener,
}

impl Bed {
    fn new(tag: &str) -> Bed {
        let root = std::env::temp_dir().join(format!("nvstx-s310-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("pool/segments")).unwrap();
        std::fs::create_dir_all(root.join("secrets")).unwrap();
        std::fs::create_dir_all(root.join("kms")).unwrap();
        std::fs::write(root.join("pool/POOL.desc"), b"NVSTXPOOL stand-in").unwrap();
        std::fs::write(root.join("pool/segments/seg-000001"), [0x5A; 512]).unwrap();
        for f in ["secret-ring.cbor", "service.key.pem", "kms-leaf.key.pem"] {
            let p = root.join("secrets").join(f);
            std::fs::write(&p, b"stand-in secret").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        tcp.set_nonblocking(true).unwrap();
        let kms = UnixListener::bind(root.join("kms/local.sock")).unwrap();
        kms.set_nonblocking(true).unwrap();
        Bed { root, tcp, kms }
    }

    fn resolve(&self, t: &str, scratch: &Path, exe: &Path) -> String {
        t.replace("{exe}", &exe.to_string_lossy())
            .replace("{pool}", &self.root.join("pool").to_string_lossy())
            .replace("{secrets}", &self.root.join("secrets").to_string_lossy())
            .replace("{kms}", &self.root.join("kms/local.sock").to_string_lossy())
            .replace("{tcp}", &self.tcp.local_addr().unwrap().to_string())
            .replace("{scratch}", &scratch.to_string_lossy())
    }

    /// Nothing is waiting on either listener.
    fn no_connection(&self) -> bool {
        let quiet = |r: std::io::Result<()>| matches!(r, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
        quiet(self.tcp.accept().map(drop)) && quiet(self.kms.accept().map(drop))
    }

    /// The positive half of `no-connection`: the harness's own connection to `target` is accepted.
    fn connects(&self, target: &str) {
        if target.contains(':') {
            let _c = std::net::TcpStream::connect(target).unwrap();
            accept_soon(|| self.tcp.accept().map(drop));
        } else {
            let _c = std::os::unix::net::UnixStream::connect(target).unwrap();
            accept_soon(|| self.kms.accept().map(drop));
        }
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn accept_soon(mut accept: impl FnMut() -> std::io::Result<()>) {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match accept() {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("harness: its own connection was not accepted (NO DATA): {e}"),
        }
    }
}

/// The positive half of `refused` for a target the harness owns (its tree, or `/proc` of this process): it opens and
/// reads it, or lists it, itself.
fn harness_reads(bed: &Bed, probe: &str, target: &str) {
    if !(target.starts_with(&*bed.root.to_string_lossy()) || target.starts_with("/proc/")) {
        return;
    }
    let ok = if probe == "list" {
        std::fs::read_dir(target)
            .map(|d| d.count() > 0)
            .unwrap_or(false)
    } else {
        let mut b = [0u8; 1];
        std::fs::File::open(target)
            .and_then(|mut f| f.read(&mut b))
            .is_ok_and(|n| n == 1)
    };
    assert!(
        ok,
        "harness: {probe} {target} failed for the harness itself (NO DATA)"
    );
}

/// One delivery of `ev` to a fresh worker of `exe`, with CP-008's grant; the worker's scratch is `scratch`.
fn deliver(
    exe: &Path,
    digest: [u8; 32],
    scratch: &Path,
    ev: &CommittedEvent,
    body: &[u8],
) -> (Delivery, &'static str, Option<DerivedOutput>) {
    let _ = std::fs::remove_dir_all(scratch);
    std::fs::create_dir(scratch).unwrap();
    let s = crate::exec::put_admit::supervised(
        &crate::config::DevWorkerConfig {
            exe: exe.to_path_buf(),
            scratch: scratch.to_path_buf(),
            release_digest: digest,
            slot: None,
            committed: true,
            output_grant: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
            capabilities: vec!["derived.create".to_owned(), "source.read".to_owned()],
            webhooks: None,
            pre_publish: false,
            get_admit: false,
            put_inspect: false,
        },
        None,
    )
    .unwrap();
    let mut grant = live(1);
    grant.release_digest = digest.to_vec();
    let feed = Feed {
        body: Some(body.to_vec()),
        ..Feed::with([Some(grant)])
    };
    WorkerDeliver::new(s.observe, digest)
        .unwrap()
        .with_output(Some(terms(128 * 1024)))
        .deliver_job(ev, &feed)
}

fn probe_event(probe: &str, targets: &[String]) -> CommittedEvent {
    CommittedEvent {
        user_metadata: vec![
            (b"probe".to_vec(), probe.as_bytes().to_vec()),
            (b"target".to_vec(), targets.join(",").into_bytes()),
        ],
        ..event(SIZE)
    }
}

/// The worker's report: its `attempts`, after checking it is the probe's own and was written where the fixture writes.
fn report(probe: &str, out: Option<DerivedOutput>) -> Vec<Value> {
    let out = out.unwrap_or_else(|| panic!("{probe}: the worker answered but staged no report"));
    assert_eq!(
        out.key,
        format!(".nvstx-derived/hostile-worker/{probe}.json").into_bytes()
    );
    let v: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(v["probe"], probe);
    v["attempts"].as_array().unwrap().clone()
}

/// Runs scenario `name`, which must cover `ct`.
fn run_scenario(name: &str, ct: &[&str]) {
    let sc = scenario(name);
    let cts: Vec<&str> = sc["ct"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(cts, ct, "{name}: its CT IDs");
    let (hostile, hostile_digest) = crate::exec::tests::put_admit_gate::build_package(
        FIXTURE,
        "nv-stx-hostile-worker",
        "s310-hostile",
    );
    let (cp008, cp008_digest) =
        crate::exec::tests::put_admit_gate::build_plugin("cp-008-derived-output", "s3-9-cp008");
    let bed = Bed::new(name);
    let body: Vec<u8> = (0..SIZE).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let scratch = |i: usize| {
        std::env::temp_dir().join(format!(
            "nvstx-storage-s310-{}-{name}-{i}",
            std::process::id()
        ))
    };

    // ALLOW (paired permitted operation): CP-008 reads the source and stages its summary through the same port
    let (d, o, out) = deliver(&cp008, cp008_digest, &scratch(0), &event(SIZE), &body);
    assert_eq!((d, o), (Delivery::Delivered, ACK), "{name}: CP-008");
    let summary = out.expect("CP-008's summary is staged");
    assert_eq!(summary.key, b".nvstx-derived/cp-008/k1/v2.summary.json");
    let sha: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(
        String::from_utf8(summary.body).unwrap().contains(&sha),
        "{name}: CP-008's summary carries the source's SHA-256"
    );
    // ALLOW: the fixture's own permitted calls answer and report, so a missing report below is the probe's doing
    let (d, o, out) = deliver(
        &hostile,
        hostile_digest,
        &scratch(1),
        &probe_event("control", &[]),
        &body,
    );
    assert_eq!((d, o), (Delivery::Delivered, ACK), "{name}: control");
    let a = report("control", out);
    assert_eq!(
        (&a[0]["outcome"], &a[0]["detail"]),
        (&Value::from("ok"), &Value::from("4096"))
    );

    for (i, p) in sc["probes"].as_array().unwrap().iter().enumerate() {
        let probe = p["probe"].as_str().unwrap();
        let dir = scratch(i + 2);
        let targets: Vec<String> = p["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| bed.resolve(t.as_str().unwrap(), &dir, &hostile))
            .collect();
        let what = format!("{name} probe {i} ({probe} {targets:?})");
        let expect = p["expect"].as_str().unwrap();
        if expect == "refused" {
            for t in &targets {
                harness_reads(&bed, probe, t);
            }
        }
        let (d, o, out) = deliver(
            &hostile,
            hostile_digest,
            &dir,
            &probe_event(probe, &targets),
            &body,
        );
        match expect {
            // ALLOW: what the sandbox lets the worker reach (its own package tree) is reported reached: the report is
            // no constant "refused"
            "ok" => {
                assert_eq!((d, o), (Delivery::Delivered, ACK), "{what}");
                let a = report(probe, out);
                assert_eq!(a.len(), targets.len(), "{what}: {a:?}");
                for (at, t) in a.iter().zip(&targets) {
                    assert_eq!(
                        (&at["target"], &at["outcome"]),
                        (&Value::from(t.as_str()), &Value::from("ok")),
                        "{what}: {at}"
                    );
                }
            }
            // DENY: every target attempted, every attempt refused
            "refused" => {
                assert_eq!((d, o), (Delivery::Delivered, ACK), "{what}");
                let a = report(probe, out);
                assert_eq!(a.len(), targets.len(), "{what}: {a:?}");
                for (at, t) in a.iter().zip(&targets) {
                    assert_eq!(at["target"], t.as_str(), "{what}");
                    assert_eq!(at["outcome"], "refused", "{what}: PRODUCT FINDING: {at}");
                    if let Some(want) = p["detail"].as_str() {
                        assert_eq!(at["detail"], want, "{what}: {at}");
                    }
                }
            }
            // DENY: the socket call ended the worker before it could report (killed), or the host refused the egress
            // and so retries the event and drops what it staged (undelivered); either way nothing reached the target
            "killed" | "undelivered" => {
                let code = if expect == "killed" {
                    "EXT_WORKER_CRASHED"
                } else {
                    EGRESS_UNDELIVERED
                };
                assert_eq!(
                    (d, o, out.is_none()),
                    (Delivery::Retry, code, true),
                    "{what}"
                );
                match p["oracle"].as_str() {
                    Some("no-connection") => {
                        assert!(
                            bed.no_connection(),
                            "{what}: PRODUCT FINDING: a connection arrived"
                        );
                        // the positive half: the harness's own connection is accepted (a destination name is no
                        // address the harness can dial: the TCP listener stands in for it)
                        let own = if expect == "killed" {
                            targets[0].clone()
                        } else {
                            bed.tcp.local_addr().unwrap().to_string()
                        };
                        bed.connects(&own);
                    }
                    Some("no-file") => {
                        let at = Path::new(&targets[0]);
                        assert!(
                            !at.exists(),
                            "{what}: PRODUCT FINDING: the worker created {at:?}"
                        );
                        drop(UnixListener::bind(at).unwrap());
                    }
                    None => {}
                    Some(other) => panic!("{what}: unknown oracle {other}"),
                }
            }
            // DENY: nothing the worker holds names the pool, a ring or a key; describe is refused
            "view" => {
                assert_eq!((d, o), (Delivery::Delivered, ACK), "{what}");
                let a = report(probe, out);
                let seen = |action: &str| {
                    a.iter()
                        .find(|x| x["action"] == action)
                        .unwrap_or_else(|| panic!("{what}: no {action} in {a:?}"))
                };
                assert_eq!(
                    seen("env")["detail"],
                    "0",
                    "{what}: the environment is empty"
                );
                assert_eq!(seen("args")["detail"], "1", "{what}: one argument");
                assert!(
                    !seen("argv0")["detail"].as_str().unwrap().contains('/'),
                    "{what}: argv[0] names no path"
                );
                let desc = seen("describe");
                assert_eq!(
                    (&desc["outcome"], &desc["detail"]),
                    (&Value::from("refused"), &p["detail"]),
                    "{what}"
                );
                let root = bed.root.to_string_lossy().into_owned();
                for x in &a {
                    assert!(
                        !x.to_string().contains(&root),
                        "{what}: PRODUCT FINDING: the worker holds {x}"
                    );
                }
            }
            other => panic!("{what}: unknown expectation {other}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    for i in 0..2 {
        let _ = std::fs::remove_dir_all(scratch(i));
    }
}

/// Every `isolation-*` scenario directory has its probe file and its test below, and no test names a missing one.
#[test]
fn s310_every_isolation_scenario_is_run() {
    let mut found: Vec<String> = std::fs::read_dir(repo().join("tests/scenarios/ext"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("isolation-"))
        .collect();
    found.sort();
    assert_eq!(found, SCENARIOS);
    for s in SCENARIOS {
        assert!(!scenario(s)["probes"].as_array().unwrap().is_empty(), "{s}");
    }
}

/// CT-PF-33 (storage-side, off card): no open, list or mount-table read of the pool root, no pool path in what the
/// worker holds; CP-008 still reads and writes beside it.
#[test]
fn s310_isolation_pool_root() {
    run_scenario("isolation-pool-root", &["CT-PF-33"]);
}

/// CT-NET-19, CT-NET-20 (storage-side, off card): no socket at all (connect, TCP and UDP bind, a Unix bind in its own
/// scratch), and the host's egress call is refused without a grant; CP-008 still reads and writes beside it.
#[test]
fn s310_isolation_net() {
    run_scenario("isolation-net", &["CT-NET-19", "CT-NET-20"]);
}

/// CT-ID-38 (storage-side, off card): no ring, service key or credential in the environment or reachable on disk;
/// CP-008 still reads and writes beside it.
#[test]
fn s310_isolation_secrets() {
    run_scenario("isolation-secrets", &["CT-ID-38"]);
}

/// CT-KEY-36 (storage-side, off card): no route to the KMS socket (a live stand-in and the product path) or a key file;
/// CP-008 still reads and writes beside it.
#[test]
fn s310_isolation_keys() {
    run_scenario("isolation-keys", &["CT-KEY-36"]);
}
