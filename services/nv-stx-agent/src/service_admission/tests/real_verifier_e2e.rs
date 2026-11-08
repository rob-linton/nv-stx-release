//! WP-D3-17 B2 (XO order; replaces the lab run owed by B1): the agent against the REAL `nv-stx-verifier serve`, not
//! the in-process double. The verifier is the shipping binary (its keyless `worker` child included), started in
//! development mode on 127.0.0.1 over the card's own development root (`--dir` is the bed's `dev-identity/`, the store
//! `DevMode` created at entry), for a host node that is not the card's (the verifier refuses its own host). The agent
//! half is the product path in process: B1's `DeviceAdmission::refresh` takes the card's device decision from it over
//! the `MK` session, then B2's relay, on the real `agent.svcadmit.local` socket, relays one `kms` service admission over
//! the card's `agent` session and checks the answer. The test then checks the leaf independently: it chains to the
//! development root and its URI is `nvstx://dev-…/cl_…/node/<card>/role/kms`.
//!
//! The verifier binary: both services are binary-only packages, so the agent cannot link the verifier, and
//! `CARGO_BIN_EXE_` reaches only the package's own binaries. As `mgmt::console`'s `real_console_e2e`, each test binary
//! builds it once ([`verifier_bin`]) with the cargo that runs the tests (`$CARGO`, `--offline --locked`), into the same
//! target directory, and takes the executable from cargo's own `compiler-artifact` message (never a guessed path). A
//! build failure or timeout PANICS (never a skip).

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use nv_stx_config::bootstrap::DevVerifier;
use nv_stx_identity::tls::mgmt::MgmtPin;

use super::*;
use crate::device_admission::tests::HOST;

/// The nested build's bound: a cold build of `nv-stx-verifier` on the builder.
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// How long `serve` may take to write its run file.
const SERVE_TIMEOUT: Duration = Duration::from_secs(30);

fn verifier_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(build_verifier)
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
            "--message-format=json-render-diagnostics",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("verifier e2e: cannot run {cargo:?} build: {e}"));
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
                "verifier e2e: the nested `cargo build -p nv-stx-verifier` passed {BUILD_TIMEOUT:?}; stderr tail:\n{}",
                tail_of(&err_t.join().unwrap_or_default(), 40)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(
        status.success(),
        "verifier e2e: the nested `cargo build -p nv-stx-verifier` failed ({status}):\n{}",
        tail_of(&stderr, 60)
    );
    let exe = stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "nv-stx-verifier")
        .filter(|m| {
            m["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"))
        })
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| {
            panic!("verifier e2e: cargo named no nv-stx-verifier executable in its compiler-artifact messages")
        });
    assert!(
        exe.is_file(),
        "verifier e2e: {} is not a file",
        exe.display()
    );
    exe
}

fn tail_of(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

/// A running `nv-stx-verifier serve`, killed on drop.
struct RealVerifier(Child);

impl Drop for RealVerifier {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The run file's `listen`, `member_id`, `member_public_key` and `trust_domain`, once `serve` has bound.
fn read_run_file(path: &Path, server: &mut RealVerifier) -> (DevVerifier, String) {
    let start = Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let get = |k: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(&format!("{k}=")))
                    .unwrap_or_else(|| panic!("run file has no {k}"))
                    .to_owned()
            };
            assert_eq!(get("ready"), "true", "serve is ready");
            let v = DevVerifier {
                endpoint: get("listen").parse().unwrap(),
                member_id: unhex(&get("member_id")).try_into().unwrap(),
                member_public_key: unhex(&get("member_public_key")).try_into().unwrap(),
            };
            return (v, get("trust_domain"));
        }
        if let Some(status) = server.0.try_wait().unwrap() {
            panic!("verifier e2e: serve exited before binding: {status} (NO DATA)");
        }
        assert!(
            start.elapsed() < SERVE_TIMEOUT,
            "verifier e2e: serve never wrote its run file (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// ALLOW against the real verifier: the agent's B1 code takes the card's device decision from `nv-stx-verifier
/// serve`, and the B2 relay returns one `kms` service admission to the supervised uid: a service decision a peer
/// verifies under the member key the verifier published (bound to exactly the requested key), and a leaf chaining to
/// the card's development root with the URI `nvstx://dev-…/cl_…/node/<card>/role/kms`. The verifier runs for another
/// host node than the card's.
#[test]
fn the_real_verifier_admits_a_kms_key_relayed_by_the_agent() {
    let bin = verifier_bin();
    let rt = rt();
    let bed = Bed::new("real-verifier", true);
    let now = now_s() * 1000;
    // the agent's clock is the system clock here: the real verifier stamps its decisions with the host clock
    bed.set_now(now);
    let card = bed.card();
    let host = NodeId::from_bytes(HOST).unwrap();
    assert_ne!(host, card.node, "the verifier refuses its own host");
    let pin = MgmtPin::from_mk_certificate(&card.mk_certificate).unwrap();
    let work = tmp("svcadmit-real-verifier");
    let assoc = work.0.join("associations");
    std::fs::write(
        &assoc,
        format!(
            "# node fingerprint key_epoch\n{} {} {}\n",
            card.node.to_text(),
            pin.fingerprint.display(),
            card.key_epoch
        ),
    )
    .unwrap();
    let run_file = work.0.join("serve.run");
    let dev_identity = crate::devmode::tests::dev_identity(bed.dir());
    let mut server = RealVerifier(
        Command::new(bin)
            .arg("serve")
            .arg("--dir")
            .arg(&dev_identity)
            .arg("--node")
            .arg(host.to_text())
            .arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--associations")
            .arg(&assoc)
            .arg("--run-file")
            .arg(&run_file)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let (verifier, td) = read_run_file(&run_file, &mut server);
    assert_eq!(
        td,
        bed.root().trust_domain(),
        "the card's own development root"
    );
    let member_public = verifier.member_public_key;
    let member_id = verifier.member_id;
    let admission = Arc::new(bed.admission(verifier));

    // B1 against the real verifier: the card's device decision over the MK session
    let device = rt
        .block_on(admission.refresh())
        .unwrap_or_else(|e| panic!("the real verifier gave no device decision: {e}"));

    // B2: one kms admission over the real socket, from the supervised uid
    let (_d, run, gid) = runtime_dir("real-verifier");
    let l = bind(&run, gid).unwrap();
    let relay = Arc::new(
        ServiceAdmissionRelay::new(
            Arc::clone(&admission),
            UnitSource::Fixed(vec![(my_uid(), KMS)]),
        )
        .unwrap(),
    );
    let server_thread = accept_one(l, relay, rt.handle().clone());
    let svc = Svc::new();
    let req = svc.ask(
        &td,
        ServiceRole::Kms,
        ServiceRole::Kms,
        &device.admission_id,
    );
    let path = run.join(SOCKET);
    let (_, m) = rt.block_on(async move {
        tokio::task::spawn_blocking(move || {
            let mut c = StdUnixStream::connect(path).unwrap();
            c.write_all(&encode_frame(1, &Message::ServiceAdmission(req)).unwrap())
                .unwrap();
            read_frame(&mut c)
        })
        .await
        .unwrap()
    });
    server_thread.join().unwrap();
    let Message::ServiceDecision(sd) = m else {
        panic!("expected a service decision from the real verifier, got {m:?}");
    };

    // independently of the relay's own checks: the decision under the published member key, for exactly this key
    let root = bed.root();
    let members = [MemberKey {
        member_id,
        public_key: &member_public,
    }];
    let v = verify_decision(
        &sd.decision,
        &VerifyContext {
            trust_domain: &td,
            cluster_id: *dev_cluster(&card.node).unwrap().as_bytes(),
            audience: "peers",
            expected_kind: DecisionKind::Service,
            now_ms: now_s() * 1000,
            member_keys: &members,
            require_production: false,
            is_revoked: &never_revoked,
            presented_spki_sha256: Some(spki_hash(&svc.point())),
        },
    )
    .expect("a peer verifies the real verifier's service decision");
    assert_eq!(v.signer, member_id);
    assert_eq!(v.decision.common.node_id, *card.node.as_bytes());
    assert_eq!(v.decision.common.mode, DecisionMode::Development);
    let terms = v.decision.service.as_ref().unwrap();
    assert_eq!(terms.role, u64::from(ServiceRole::Kms.code()));
    assert_eq!(terms.device_decision.0, device.admission_id);
    // the leaf: exactly the requested key, chaining to the card's development root, this card and role kms
    let leaf = CertificateDer::from(sd.chain[0].clone());
    assert_eq!(
        leaf_spki_sha256(leaf.as_ref()),
        Some(spki_hash(&svc.point()))
    );
    let vl = VerifiedLeaf::verify(
        core::slice::from_ref(&leaf),
        &[root.certificate()],
        UnixTime::now(),
        LeafUsage::ClientAuth,
    )
    .expect("the real verifier's leaf chains to the development root");
    let uri = vl.uri().to_string();
    assert_eq!(uri, dev_svc_uri(&td, &card.node, ServiceRole::Kms).unwrap());
    assert!(uri.starts_with("nvstx://dev-"), "{uri}");
    assert!(
        uri.ends_with(&format!("/node/{}/role/kms", card.node.to_text())),
        "{uri}"
    );
    drop(server);
}
