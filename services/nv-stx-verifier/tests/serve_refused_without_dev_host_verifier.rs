//! Operator ruling q74 (c), 9 November 2026: "The DEV identity root's private key stays on the card only; no copy is
//! ever placed on the fsp01 host or anywhere else." A build without the feature `dev-host-verifier` has no host
//! development verifier: `nv-stx-verifier serve` given a development-only argument (`--dir`, `--time-source`,
//! `--device-ttl-ms`, `--service-ttl-ms`) refuses at start with exit 78 (`CONFIG`) and `ID_DEVELOPMENT_MODE_FORBIDDEN`,
//! before any other argument is checked and before any file is read, so it never opens the development root under
//! `--dir`. (S5.4 slice 3: the production `serve`, which takes none of them, exists in this build:
//! `tests/verifier_prod_serve_e2e.rs`.)
//!
//! DENY: `serve` with a complete, valid argument set (a real development root made by `DevRoot::create`, a real
//! association, a free loopback address and a run file) exits 78 promptly and never writes its run file, so it never
//! bound; on a tree without the gate the same command loads the root, binds and keeps serving, and this test fails at
//! its deadline. `serve --dir X` alone, with every required argument missing, also exits 78 (without the gate: 64,
//! the usage error), so the refusal precedes the rest of argument checking and with it any read of `--dir`; each other
//! development-only argument, alone, gets the same refusal, and so does a missing `--dir`. PRESERVE: `serve` with no
//! argument at all is now a usage error (64), not the q74 refusal: it names no development argument.
//! ALLOW (the legitimate case still works): with the feature, `tests/verifier_serve_e2e.rs` serves and admits; in this
//! build the binary still starts with no subcommand and links its providers (exit 0).
#![cfg(not(feature = "dev-host-verifier"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nv_stx_identity::cert::dev_root::DevRoot;
use nv_stx_identity::cert::{IssueTime, issue_mgmt_chain};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_types::id::NodeId;

/// `nv_stx_runtime::exit::CONFIG`.
const EXIT_CONFIG: i32 = 78;
/// `nv_stx_runtime::exit::USAGE`.
const EXIT_USAGE: i32 = 64;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn verifier() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nv-stx-verifier"));
    c.stdin(Stdio::null());
    c
}

/// Wait for the child to exit, at most `limit`; `None` if it is still running (then it is killed on drop).
fn wait_exit(server: &mut Server, limit: Duration) -> Option<ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            return Some(status);
        }
        if start.elapsed() >= limit {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn serve_without_dev_host_verifier_refuses_before_reading_the_dev_root() {
    let base = std::env::temp_dir().join(format!("nvstx-verifier-q74-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let _tmp = Tmp(base.clone());

    // A real development root and a real association: the arguments a gate-less `serve` would accept and serve on.
    let root_dir = base.join("dev-root");
    let root = DevRoot::create(&root_dir, IssueTime(now_s())).unwrap();
    assert!(root.trust_domain().starts_with("dev-"), "harness: dev root");
    let node = NodeId::from_bytes([0x11; 16]).unwrap();
    let store = FileKeyStore::create(base.join("host")).unwrap();
    store.generate("mk").unwrap();
    let chain = issue_mgmt_chain(&store, "mk", "mtk", &node, &[], IssueTime(now_s())).unwrap();
    let pin = MgmtPin::from_mk_certificate(&chain.chain[1]).unwrap();
    let assoc = base.join("associations");
    fs::write(
        &assoc,
        format!("{} {} 1\n", node.to_text(), pin.fingerprint.display()),
    )
    .unwrap();
    let run_file = base.join("serve.run");

    // DENY: the complete argument set is refused with CONFIG, promptly, and nothing was bound
    let mut server = Server(
        verifier()
            .arg("serve")
            .arg("--dir")
            .arg(&root_dir)
            .arg("--node")
            .arg(node.to_text())
            .arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--associations")
            .arg(&assoc)
            .arg("--run-file")
            .arg(&run_file)
            .spawn()
            .unwrap(),
    );
    let status = wait_exit(&mut server, Duration::from_secs(20));
    assert!(
        !run_file.exists(),
        "serve bound and published its run file: the development root was loaded (q74 (c))"
    );
    let status =
        status.expect("serve kept running: a default build must refuse at start (q74 (c))");
    assert_eq!(status.code(), Some(EXIT_CONFIG), "{status}");

    // DENY: the refusal precedes the rest of argument checking (a gate-less build answers USAGE, 64, here: --node,
    // --listen and --associations are missing); the same for each development-only argument alone
    for flag in [
        "--dir",
        "--time-source",
        "--device-ttl-ms",
        "--service-ttl-ms",
    ] {
        let out = verifier()
            .arg("serve")
            .arg(flag)
            .arg(&root_dir)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(EXIT_CONFIG),
            "{flag}: {}",
            out.status
        );
        // the operator sees the code, the argument and the q74 reason on stderr, and nothing on stdout
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("ID_DEVELOPMENT_MODE_FORBIDDEN")
                && err.contains("q74")
                && err.contains(flag),
            "{flag}: stderr: {err:?}"
        );
        assert!(out.stdout.is_empty(), "{flag}: stdout: {:?}", out.stdout);
    }
    // PRESERVE: no argument names no development argument, so it is the usage error of the production serve
    let out = verifier().arg("serve").output().unwrap();
    assert_eq!(out.status.code(), Some(EXIT_USAGE), "{}", out.status);
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("ID_DEVELOPMENT_MODE_FORBIDDEN"),
        "no development argument, no q74 refusal"
    );

    // DENY: the same refusal for a --dir that does not exist (never a missing-root error)
    let mut server = Server(
        verifier()
            .arg("serve")
            .arg("--dir")
            .arg(base.join("no-such-root"))
            .arg("--node")
            .arg(node.to_text())
            .arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--associations")
            .arg(&assoc)
            .spawn()
            .unwrap(),
    );
    let status = wait_exit(&mut server, Duration::from_secs(20)).expect("serve exits");
    assert_eq!(status.code(), Some(EXIT_CONFIG), "{status}");

    // The root is unchanged and still loads
    assert_eq!(
        DevRoot::load(&root_dir).unwrap().fingerprint_hex(),
        root.fingerprint_hex()
    );

    // ALLOW: the binary still starts and links its providers with no subcommand
    let status = verifier().status().unwrap();
    assert_eq!(status.code(), Some(0), "{status}");
}
