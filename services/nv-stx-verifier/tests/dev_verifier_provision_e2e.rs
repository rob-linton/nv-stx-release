//! Card row 47 harness (SEAM-13 CT-ID-12, lab tooling): `nv-stx-identity`'s `dev-verifier-provision` example end to
//! end against a real development `nv-stx-verifier serve` on 127.0.0.1, the flow the row's kit runs on the card:
//! `root` → `card` (the card, the verifier's own node and a bystander X) → `serve` → `admit storage` → `admit lb` →
//! `signers` → `feed` → X's `MK` rotation (SIGHUP) → `feed --expect-node X` → `admit lb --new-key` →
//! `feed --expect-node <card>`.
//!
//! - ALLOW: every line is one JSON object; each admission's files load as a peer loads them (the leaf chains to the
//!   `--trust-out` bundle, the decision verifies under the `signers` file's member and is bound to the leaf, the key is
//!   the leaf's, 0600); the storage identity reads the verifier's feed through the real `FeedClient` (a `storage` leaf
//!   is a feed reader of a development verifier), and before the re-admission the feed revokes neither decision.
//! - The feed oracle (`feed`, the card's `MK` reading the feed through the same `FeedClient`, the publication record the
//!   row's kit keeps because the verifier writes no log line): before the rotation it reads the feed with no entry for
//!   X; after X's key epoch goes 1 → 2 in `--associations` and a SIGHUP, `--expect-node X` sees X's `Node` entry below
//!   key epoch 2 (exit 0), the same entry the storage reader applied, and both roles' decisions still verify (the
//!   bystander's entry revokes neither). After `admit lb --new-key`, `--expect-node <card>` sees the `Service` entry for
//!   (card, lb) below the new generation, the same entry the storage reader applied, no earlier than `t_send_ns`.
//! - DENY: the re-admission of the lb with a new key (`admit --new-key`) makes the verifier publish a `Service` entry
//!   for (card, lb) below the new generation; the running `FeedClient` applies it and its view refuses the old lb decision
//!   with `ID_ADMISSION_REVOKED`. `feed` is no false oracle: an expectation the feed never meets (the verifier's own
//!   node) ends at the timeout with exit 3 and `"seen": false` after a completed read, and a card the verifier does not
//!   associate reads nothing (exit 3, `"restart_read": false`).
//! - PRESERVE: the new lb decision and the storage decision still verify through the same view.
//! - The tool's own interlock: a second `admit lb` without `--new-key` is refused (it would revoke the live lb), as is
//!   `--new-key` before any lb admission; neither leaves a file behind.
//!
//! The tool is a binary of another package, so this test binary builds it once with the cargo that runs the tests
//! (`$CARGO`, the precedent of nv-stx-storage's `storage_revocation_feed.rs`) into a target directory of its own, and
//! takes the executable from cargo's `compiler-artifact` message; a timeout or failure panics, never a skip. `serve`
//! exists only with the feature `dev-host-verifier` (operator ruling q74 (c)), so this file is compiled only there:
//! `cargo test -p nv-stx-verifier --features dev-host-verifier --test dev_verifier_provision_e2e`, or ci's
//! `--all-features` step.
#![cfg(all(target_os = "linux", feature = "dev-host-verifier"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)] // an integration-test file; SEAM-01 §3.11

use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nv_stx_identity::cert::trust_anchors;
use nv_stx_identity::decision::signers::decode_admission_signers;
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionError, DecisionKind, MemberKey, VerifyContext, verify_decision,
};
use nv_stx_identity::keystore::{Pkcs8KeyStore, ServiceKeyStore};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_identity::revocation::Subject;
use nv_stx_identity::revocation::client::{
    FeedClient, FeedClientConfig, FeedVoter, svc_leaf_client_config,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};
use serde_json::Value;

const VERIFIER: &str = env!("CARGO_BIN_EXE_nv-stx-verifier");
const WAIT: Duration = Duration::from_secs(20);
const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// The card (its lb and storage) and the verifier's own node: two associated cards, as on fsp01-bf3.
const CARD: [u8; 16] = [0x21; 16];
const HOST: [u8; 16] = [0x11; 16];
/// The bystander whose `MK` rotation is the ALLOW publication (associated, never admitted), and a card the verifier does
/// not associate.
const BYSTANDER: [u8; 16] = [0x31; 16];
const STRANGER: [u8; 16] = [0x41; 16];
/// The storage key's name in its key store (the feed client signs its TLS handshake through it).
const STORAGE_KEY: &str = "storage-service";

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A child killed on drop.
struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tail(path: &Path) -> String {
    let s = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(30)..].join("\n")
}

// ---- the tool, built once

/// The nested build's own target directory beside this test binary's (`<target>/<profile>/deps/<test>` → `<target>`),
/// never the shared one, which the running `cargo test` holds.
fn nested_target_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("harness: no current_exe");
    exe.ancestors()
        .nth(3)
        .expect("harness: test binary is not under <target>/<profile>/deps")
        .join("nvstx-nested-dev-verifier-provision")
}

fn build_tool() -> PathBuf {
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
            "nv-stx-identity",
            "--example",
            "dev-verifier-provision",
            "--features",
            "bed-files",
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
                "harness: the nested tool build passed {BUILD_TIMEOUT:?} (NO DATA):\n{}",
                err_t.join().unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(
        status.success(),
        "harness: the nested tool build failed ({status}) (NO DATA):\n{stderr}"
    );
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|m| {
            m["reason"] == "compiler-artifact" && m["target"]["name"] == "dev-verifier-provision"
        })
        .filter(|m| {
            m["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "example"))
        })
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .expect("harness: cargo named no dev-verifier-provision executable")
}

struct Tool(PathBuf);

struct Out {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Tool {
    fn run(&self, args: &[&str]) -> Out {
        let o = Command::new(&self.0)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let out = Out {
            code: o.status.code(),
            stdout: String::from_utf8(o.stdout).unwrap(),
            stderr: String::from_utf8(o.stderr).unwrap(),
        };
        // never a key on either stream, whatever the outcome
        for s in [&out.stdout, &out.stderr] {
            assert!(
                !s.contains("PRIVATE KEY") && !s.contains("-----BEGIN"),
                "{s}"
            );
        }
        out
    }

    /// Exit 0 and exactly one JSON object on stdout.
    fn line(&self, args: &[&str]) -> Value {
        let o = self.run(args);
        assert_eq!(o.code, Some(0), "{args:?}: {}", o.stderr);
        let lines: Vec<&str> = o.stdout.lines().collect();
        assert_eq!(lines.len(), 1, "{args:?}: one line, got {:?}", o.stdout);
        let v: Value = serde_json::from_str(lines[0]).unwrap();
        assert!(v.is_object(), "{v}");
        v
    }

    /// Exit 1 with a reason on stderr and nothing on stdout.
    fn refused(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert_eq!(o.code, Some(1), "{args:?} must be refused: {}", o.stdout);
        assert!(o.stdout.is_empty(), "{}", o.stdout);
        o.stderr
    }

    /// `feed`: its exit code and its one JSON line (on stdout at exit 0 and at exit 3), the shape the row's kit records.
    fn feed(&self, args: &[&str]) -> (Option<i32>, Value) {
        let o = self.run(args);
        assert!(
            matches!(o.code, Some(0 | 3)),
            "feed {args:?}: exit {:?}: {}",
            o.code,
            o.stderr
        );
        let lines: Vec<&str> = o.stdout.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "feed {args:?}: one line, got {:?}",
            o.stdout
        );
        let v: Value = serde_json::from_str(lines[0]).unwrap();
        for k in [
            "card",
            "verifier_node",
            "member_id",
            "restart_read",
            "feed_generation",
            "last_applied_seq",
            "entries",
            "expect_node",
            "seen",
            "matched",
            "t_start_ns",
            "t_seen_ns",
            "timeout_ms",
        ] {
            assert!(v.get(k).is_some(), "feed line has no {k}: {v}");
        }
        assert_eq!(
            v["seen"] == true,
            o.code == Some(0),
            "exit 0 exactly when seen: {v}"
        );
        assert_eq!(v["t_seen_ns"].is_u64(), v["seen"] == true, "{v}");
        for e in v["entries"].as_array().unwrap() {
            for k in [
                "id",
                "kind",
                "node",
                "node_hex",
                "role",
                "role_name",
                "qualifier",
                "below_key_epoch",
                "below_generation",
                "admission_id",
                "serial",
                "reason",
                "effective_generation",
                "effective_from_ms",
                "issued_by",
            ] {
                assert!(e.get(k).is_some(), "feed entry has no {k}: {e}");
            }
        }
        (o.code, v)
    }
}

/// The applied entries of a `feed` line whose ID is in its `matched` list.
fn matched_entries(v: &Value) -> Vec<Value> {
    let ids = v["matched"].as_array().unwrap();
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| ids.contains(&e["id"]))
        .cloned()
        .collect()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

// ---- the verifier

struct Run {
    addr: SocketAddr,
    member_id: [u8; 16],
    member_public: [u8; 65],
    trust_domain: String,
    feed_cluster: [u8; 16],
}

fn read_run_file(path: &Path, verifier: &mut Proc, log: &Path) -> Run {
    let start = Instant::now();
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            let get = |k: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(&format!("{k}=")))
                    .unwrap()
                    .to_owned()
            };
            return Run {
                addr: get("listen").parse().unwrap(),
                member_id: unhex(&get("member_id")).try_into().unwrap(),
                member_public: unhex(&get("member_public_key")).try_into().unwrap(),
                trust_domain: get("trust_domain"),
                feed_cluster: unhex(&get("feed_cluster_id")).try_into().unwrap(),
            };
        }
        assert!(
            verifier.0.try_wait().unwrap().is_none(),
            "harness: the verifier exited before binding (NO DATA):\n{}",
            tail(log)
        );
        assert!(
            start.elapsed() < WAIT,
            "harness: the verifier wrote no run file (NO DATA)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- one admission's files, loaded as a peer loads them

struct Identity {
    leaf: CertificateDer<'static>,
    decision: Vec<u8>,
    key_pem: Vec<u8>,
}

fn load_identity(
    line: &Value,
    trust_pem: &[u8],
    run: &Run,
    card: &NodeId,
) -> (Identity, AdmissionDecision) {
    let (key, cert, cose) = (
        Path::new(line["key"].as_str().unwrap()),
        Path::new(line["cert"].as_str().unwrap()),
        Path::new(line["decision"].as_str().unwrap()),
    );
    for p in [key, cert, cose] {
        assert_eq!(mode(p), 0o600, "{} is created 0600", p.display());
    }
    let id = Identity {
        leaf: CertificateDer::from_pem_file(cert).unwrap(),
        decision: fs::read(cose).unwrap(),
        key_pem: fs::read(key).unwrap(),
    };
    // the leaf chains to the trust bundle `signers --trust-out` wrote (the lb presents it as a client, storage as a
    // server)
    let root = CertificateDer::from_pem_slice(trust_pem).unwrap();
    VerifiedLeaf::verify(
        std::slice::from_ref(&id.leaf),
        &[root],
        UnixTime::since_unix_epoch(Duration::from_millis(now_ms())),
        if line["role"] == "lb" {
            LeafUsage::ClientAuth
        } else {
            LeafUsage::ServerAuth
        },
    )
    .expect("the issued leaf chains to the development root");
    // the key is the leaf's: the same uncompressed P-256 point ends the store's SPKI DER and the leaf's SPKI value
    let store = Pkcs8KeyStore::from_pem("k", &id.key_pem).unwrap();
    let (spki, leaf_key) = (
        store.public_key_spki("k").unwrap(),
        leaf_spki(id.leaf.as_ref()).unwrap(),
    );
    assert!(spki.len() >= 65 && leaf_key.len() >= 65);
    assert_eq!(
        spki[spki.len() - 65..],
        leaf_key[leaf_key.len() - 65..],
        "the key file holds the leaf's key"
    );
    // the decision as a peer verifies it, bound to the leaf
    let v = verify_decision(
        &id.decision,
        &peer_ctx(run, card, &id, &[member(run)], &never),
    )
    .unwrap();
    let c = &v.decision.common;
    assert_eq!(line["admission_id"], hex(&c.admission_id));
    assert_eq!(line["generation"], c.generation);
    assert_eq!(c.node_id, *card.as_bytes());
    (id, v.decision)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn member(run: &Run) -> MemberKey<'_> {
    MemberKey {
        member_id: run.member_id,
        public_key: &run.member_public,
    }
}

fn never(_: &[u8; 16], _: u64) -> bool {
    false
}

fn peer_ctx<'a>(
    run: &'a Run,
    card: &NodeId,
    id: &Identity,
    keys: &'a [MemberKey<'a>],
    is_revoked: &'a dyn Fn(&[u8; 16], u64) -> bool,
) -> VerifyContext<'a> {
    VerifyContext {
        trust_domain: &run.trust_domain,
        // a development decision's cluster is its card's dev_cluster: the node's 128 bits
        cluster_id: *card.as_bytes(),
        audience: "peers",
        expected_kind: DecisionKind::Service,
        now_ms: now_ms(),
        member_keys: keys,
        require_production: false,
        is_revoked,
        presented_spki_sha256: leaf_spki_sha256(id.leaf.as_ref()),
    }
}

/// Polls `f` every 100 ms until it answers `Some`, within `within`.
fn until<T>(within: Duration, what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + within;
    loop {
        if let Some(t) = f() {
            return t;
        }
        assert!(Instant::now() < deadline, "no {what} within {within:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn row47_provisioning_admits_both_roles_and_a_new_lb_key_revokes_the_old_lb_through_the_feed() {
    let dir = PathBuf::from(format!("/tmp/nvdvp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _scratch = Scratch(dir.clone());
    fs::create_dir_all(dir.join("id")).unwrap();
    fs::set_permissions(dir.join("id"), fs::Permissions::from_mode(0o700)).unwrap();
    let tool = Tool(build_tool());
    let card = NodeId::from_bytes(CARD).unwrap();
    let host = NodeId::from_bytes(HOST).unwrap();

    // root, then the two cards
    let root_dir = dir.join("root");
    let r = tool.line(&["root", s(&root_dir)]);
    let td = r["trust_domain"].as_str().unwrap().to_owned();
    assert!(td.starts_with("dev-") && td.len() == 20, "{td}");
    let bystander = NodeId::from_bytes(BYSTANDER).unwrap();
    let stranger = NodeId::from_bytes(STRANGER).unwrap();
    let c = tool.line(&["card", s(&dir.join("card")), &card.to_text()]);
    let h = tool.line(&["card", s(&dir.join("host")), &host.to_text()]);
    let x = tool.line(&["card", s(&dir.join("bystander")), &bystander.to_text()]);
    // made like the others, never associated with the verifier
    tool.line(&["card", s(&dir.join("stranger")), &stranger.to_text()]);
    assert_eq!(c["cluster_hex"], hex(&CARD));
    assert_eq!(c["node"], card.to_text());
    // a second root or card over an existing directory is refused
    tool.refused(&["root", s(&root_dir)]);
    tool.refused(&["card", s(&dir.join("card")), &card.to_text()]);

    // the verifier, on loopback, with both cards associated from the tool's lines
    let assoc = dir.join("associations");
    let assoc_text = |x_line: &str| {
        format!(
            "# node fingerprint key_epoch\n{}\n{}\n{x_line}\n",
            c["association"].as_str().unwrap(),
            h["association"].as_str().unwrap()
        )
    };
    let x_assoc = x["association"].as_str().unwrap().to_owned();
    assert!(x_assoc.ends_with(" 1"), "{x_assoc}");
    fs::write(&assoc, assoc_text(&x_assoc)).unwrap();
    let run_file = dir.join("verifier.run");
    let vlog = dir.join("verifier.log");
    let mut verifier = Proc(
        Command::new(VERIFIER)
            .args(["serve", "--dir", s(&root_dir), "--node", &host.to_text()])
            .args(["--listen", "127.0.0.1:0", "--associations", s(&assoc)])
            .args([
                "--run-file",
                s(&run_file),
                "--member-key",
                s(&dir.join("member.key")),
            ])
            .args(["--heartbeat-ms", "200"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&vlog).unwrap())
            .spawn()
            .unwrap(),
    );
    let run = read_run_file(&run_file, &mut verifier, &vlog);
    assert_eq!(run.trust_domain, td);
    assert!(run.addr.ip().is_loopback());

    let admit = |role: &str, out: &str, new_key: bool| {
        let mut a = vec![
            "admit".to_owned(),
            "--run-file".into(),
            s(&run_file).into(),
            "--root".into(),
            s(&root_dir).into(),
            "--card".into(),
            s(&dir.join("card")).into(),
            "--role".into(),
            role.into(),
            "--out".into(),
            s(&dir.join("id").join(out)).into(),
        ];
        if new_key {
            a.push("--new-key".into());
        }
        a
    };
    fn args(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    let no_files = |out: &str| {
        for ext in ["key", "crt", "cose"] {
            let p = dir.join("id").join(format!("{out}.{ext}"));
            assert!(!p.exists(), "{} was left behind", p.display());
        }
    };

    // DENY (the interlock): --new-key before any lb admission has nothing to supersede
    let e = tool.refused(&args(&admit("lb", "lb0", true)));
    assert!(e.contains("nothing to supersede"), "{e}");
    no_files("lb0");

    // ALLOW: storage, then the lb (the one the bed runs with)
    let st = tool.line(&args(&admit("storage", "storage", false)));
    let lb1 = tool.line(&args(&admit("lb", "lb", false)));
    for (l, role) in [(&st, "storage"), (&lb1, "lb")] {
        assert_eq!(l["role"], role);
        assert_eq!(l["node"], card.to_text());
        assert_eq!(l["supersedes"], Value::Null);
        let (t0, t1) = (
            l["t_send_ns"].as_u64().unwrap(),
            l["t_reply_ns"].as_u64().unwrap(),
        );
        assert!(t0 > 0 && t0 <= t1, "{l}");
        assert!(t1 - t0 < 20_000_000_000, "{l}");
    }
    // DENY (the interlock): a second plain lb admission would revoke the live lb, and is refused without a file
    let e = tool.refused(&args(&admit("lb", "lb-again", false)));
    assert!(e.contains("--new-key"), "{e}");
    no_files("lb-again");

    // the signers file and the trust bundle
    let (signers_path, trust_path) = (dir.join("id/signers.cbor"), dir.join("id/trust.pem"));
    let sg = tool.line(&[
        "signers",
        "--run-file",
        s(&run_file),
        "--root",
        s(&root_dir),
        "--card",
        s(&dir.join("card")),
        "--out",
        s(&signers_path),
        "--trust-out",
        s(&trust_path),
    ]);
    assert_eq!(sg["member_id"], hex(&run.member_id));
    assert_eq!((mode(&signers_path), mode(&trust_path)), (0o600, 0o600));
    let signers = decode_admission_signers(&fs::read(&signers_path).unwrap()).unwrap();
    assert_eq!(signers.trust_domain(), td);
    assert_eq!(*signers.cluster_id(), CARD);
    let keys = signers.member_keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(
        (keys[0].member_id, keys[0].public_key),
        (run.member_id, &run.member_public[..])
    );
    let trust_pem = fs::read(&trust_path).unwrap();

    let (st_id, st_d) = load_identity(&st, &trust_pem, &run, &card);
    let (lb1_id, lb1_d) = load_identity(&lb1, &trust_pem, &run, &card);
    assert_eq!(
        st_d.service.as_ref().unwrap().role,
        u64::from(ServiceRole::Storage.code())
    );
    assert_eq!(
        lb1_d.service.as_ref().unwrap().role,
        u64::from(ServiceRole::Lb.code())
    );

    // the storage identity reads the verifier's feed through the real FeedClient (one voter: the verifier's member, its
    // leaf naming the host node), as storage's `[identity.feed]` would
    let store = Arc::new(Pkcs8KeyStore::from_pem(STORAGE_KEY, &st_id.key_pem).unwrap());
    let tls = svc_leaf_client_config(
        store as Arc<dyn ServiceKeyStore + Send + Sync>,
        STORAGE_KEY,
        &[st_id.leaf.as_ref().to_vec()],
        trust_anchors(&trust_pem).unwrap(),
        &td,
        host,
    )
    .unwrap();
    let feed = FeedClient::spawn(FeedClientConfig {
        voters: vec![FeedVoter {
            member_id: run.member_id,
            node: host,
            addr: run.addr,
            public_key: run.member_public.to_vec(),
            tls,
        }],
        trust_domain: td.clone(),
        cluster_id: run.feed_cluster,
        bundle_generation: 1,
        max_staleness_ms: 120_000,
        max_skew_ms: 300_000,
        now_ms,
    })
    .unwrap();
    until(WAIT, "restart read of the feed", || {
        feed.with_view(|v| v.generation()).or_else(|| {
            assert!(verifier.0.try_wait().unwrap().is_none(), "{}", tail(&vlog));
            None
        })
    });
    let keys = [member(&run)];
    let through_feed = |id: &Identity| {
        feed.with_view(|v| {
            v.verify_decision(&id.decision, &peer_ctx(&run, &card, id, &keys, &never))
                .map(|_| ())
        })
    };
    // PRESERVE: before the re-admission the feed revokes neither decision
    assert_eq!(through_feed(&lb1_id), Ok(()));
    assert_eq!(through_feed(&st_id), Ok(()));

    // the feed oracle, read as the card's MK (`feed`)
    let feed_args = |card_dir: &str, extra: &[&str]| -> Vec<String> {
        let mut a: Vec<String> = [
            "feed",
            "--run-file",
            s(&run_file),
            "--root",
            s(&root_dir),
            "--card",
            s(&dir.join(card_dir)),
        ]
        .iter()
        .map(|x| (*x).to_owned())
        .collect();
        a.extend(extra.iter().map(|x| (*x).to_owned()));
        a
    };
    let (code, before) = tool.feed(&args(&feed_args("card", &[])));
    assert_eq!(code, Some(0), "{before}");
    assert_eq!(before["restart_read"], true);
    assert_eq!(before["card"], card.to_text());
    assert_eq!(before["verifier_node"], host.to_text());
    assert_eq!(before["member_id"], hex(&run.member_id));
    assert!(
        before["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["node"] != bystander.to_text()),
        "an entry for X before its rotation: {before}"
    );
    // no false oracle: an expectation the feed never meets times out after a completed read (exit 3, seen false)
    let (code, never_seen) = tool.feed(&args(&feed_args(
        "card",
        &["--expect-node", &host.to_text(), "--timeout-ms", "1500"],
    )));
    assert_eq!(code, Some(3), "{never_seen}");
    assert_eq!(
        (&never_seen["restart_read"], &never_seen["seen"]),
        (&Value::Bool(true), &Value::Bool(false))
    );
    assert!(never_seen["t_seen_ns"].is_null() && never_seen["matched"] == serde_json::json!([]));
    // DENY: a card the verifier does not associate reads nothing (its MK handshake is refused)
    let (code, stranger_read) = tool.feed(&args(&feed_args("stranger", &["--timeout-ms", "1500"])));
    assert_eq!(code, Some(3), "{stranger_read}");
    assert_eq!(stranger_read["restart_read"], false, "{stranger_read}");
    assert!(
        stranger_read["feed_generation"].is_null()
            && stranger_read["entries"] == serde_json::json!([])
    );

    // ALLOW: X's MK key epoch 1 -> 2 (same fingerprint) and a SIGHUP, the row's A step; the verifier appends a Node entry
    let x_rotated = format!("{} 2", x_assoc.strip_suffix(" 1").unwrap());
    fs::write(&assoc, assoc_text(&x_rotated)).unwrap();
    let hup = Command::new("kill")
        .args(["-HUP", &verifier.0.id().to_string()])
        .status()
        .unwrap();
    assert!(hup.success(), "harness: kill -HUP (NO DATA)");
    let (code, allow) = tool.feed(&args(&feed_args(
        "card",
        &[
            "--expect-node",
            &bystander.to_text(),
            "--timeout-ms",
            "10000",
        ],
    )));
    assert_eq!(
        code,
        Some(0),
        "X's entry never appeared: {allow}\n{}",
        tail(&vlog)
    );
    assert_eq!(allow["expect_node"], bystander.to_text());
    let xs = matched_entries(&allow);
    assert_eq!(xs.len(), 1, "{allow}");
    assert_eq!(xs[0]["kind"], "node");
    assert_eq!(xs[0]["node"], bystander.to_text());
    assert_eq!(xs[0]["node_hex"], hex(&BYSTANDER));
    assert_eq!(xs[0]["below_key_epoch"], 2);
    assert_eq!(xs[0]["issued_by"], hex(&run.member_id));
    let t_seen = allow["t_seen_ns"].as_u64().unwrap();
    assert!(t_seen >= allow["t_start_ns"].as_u64().unwrap(), "{allow}");
    // the same entry the storage reader applied (its own session, its own key)
    let x_id = until(
        Duration::from_secs(10),
        "X's entry at the storage reader",
        || {
            feed.with_view(|v| {
            v.entries()
                .iter()
                .find(|e| matches!(&e.subject, Subject::Node { node_id, .. } if *node_id == BYSTANDER))
                .map(|e| hex(&e.id))
        })
        },
    );
    assert_eq!(xs[0]["id"], x_id);
    // PRESERVE: the bystander's entry revokes neither of the card's decisions
    assert_eq!(through_feed(&lb1_id), Ok(()));
    assert_eq!(through_feed(&st_id), Ok(()));

    // DENY: the lb re-admitted with a new key (the row's D step)
    let lb2 = tool.line(&args(&admit("lb", "lb2", true)));
    assert_eq!(lb2["supersedes"], lb1["admission_id"]);
    assert_ne!(lb2["admission_id"], lb1["admission_id"]);
    let g1 = lb1["generation"].as_u64().unwrap();
    let g2 = lb2["generation"].as_u64().unwrap();
    assert!(g2 > g1, "{g1} -> {g2}");
    let (lb2_id, _) = load_identity(&lb2, &trust_pem, &run, &card);
    assert_ne!(
        leaf_spki(lb2_id.leaf.as_ref()),
        leaf_spki(lb1_id.leaf.as_ref()),
        "--new-key draws a new key"
    );
    // the running client applies the superseding entry: the old lb decision is ID_ADMISSION_REVOKED
    let refused = until(
        Duration::from_secs(10),
        "revocation of the old lb decision",
        || through_feed(&lb1_id).err(),
    );
    assert_eq!(refused, DecisionError::Revoked);
    assert_eq!(refused.code().to_string(), "ID_ADMISSION_REVOKED");
    // the entry is the verifier's Service entry for (card, lb) below the new generation
    let entry = feed.with_view(|v| {
        v.entries()
            .iter()
            .find(|e| matches!(&e.subject, Subject::Service { node_id, .. } if *node_id == CARD))
            .cloned()
    });
    match entry.map(|e| e.subject) {
        Some(Subject::Service {
            role,
            qualifier: None,
            below_generation,
            ..
        }) => {
            assert_eq!(role, u64::from(ServiceRole::Lb.code()));
            assert!(
                below_generation > g1 && below_generation <= g2,
                "{below_generation}"
            );
        }
        other => panic!("no Service entry for the card's lb: {other:?}"),
    }
    // the feed oracle sees the same supersede entry, read as the card's MK, no earlier than the request was sent
    let (code, deny) = tool.feed(&args(&feed_args(
        "card",
        &["--expect-node", &card.to_text(), "--timeout-ms", "10000"],
    )));
    assert_eq!(code, Some(0), "the lb entry never appeared: {deny}");
    let ns = matched_entries(&deny);
    assert_eq!(ns.len(), 1, "{deny}");
    assert_eq!(ns[0]["kind"], "service");
    assert_eq!(ns[0]["node"], card.to_text());
    assert_eq!(ns[0]["role"], u64::from(ServiceRole::Lb.code()));
    assert_eq!(ns[0]["role_name"], "lb");
    assert!(ns[0]["qualifier"].is_null());
    let below = ns[0]["below_generation"].as_u64().unwrap();
    assert!(below > g1 && below <= g2, "{below}");
    let lb_entry_id = feed.with_view(|v| {
        v.entries()
            .iter()
            .find(|e| matches!(&e.subject, Subject::Service { node_id, .. } if *node_id == CARD))
            .map(|e| hex(&e.id))
    });
    assert_eq!(Some(ns[0]["id"].as_str().unwrap().to_owned()), lb_entry_id);
    assert!(
        deny["t_seen_ns"].as_u64().unwrap() >= lb2["t_send_ns"].as_u64().unwrap(),
        "{deny} {lb2}"
    );
    // X's entry is still there: the feed only grows
    assert!(
        deny["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["id"] == x_id)
    );
    // PRESERVE: the new lb decision and storage's still verify through the same view
    assert_eq!(through_feed(&lb2_id), Ok(()));
    assert_eq!(through_feed(&st_id), Ok(()));
    assert!(verifier.0.try_wait().unwrap().is_none(), "{}", tail(&vlog));
}
