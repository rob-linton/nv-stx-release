//! `nv-stx-kms` startup refusals reach an operator (the serve e2e found the binary silent: it installs no tracing
//! subscriber, as the lb's and storage's product builds). Every startup refusal of `serve`, and an unknown
//! subcommand, writes exactly one line `nv-stx-kms <subcommand>: <kind>: <reason>` to stderr, keeps its exit code and
//! leaves stdout empty. The oracle is the real binary's streams and exit status.
//!
//! The no-secret check for a refusal line lives in `backup_export_cli.rs`
//! (`export_refusal_lines_carry_no_share_bytes`): an export refused after its shares were read. No `serve` startup
//! refusal here has read a secret: the `--share-fd` descriptors are read only after the AuSK public key, and the key
//! file only after the state store unseals and verifies, which these cases never reach.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test target; SEAM-01 §3.11

// the development genesis of the product-build peer refusal (S5.7 slice 4b)
#[cfg(not(feature = "dev-admission-signers"))]
#[allow(dead_code)]
#[path = "../src/test_fixtures.rs"]
mod test_fixtures;

use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-kms");

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_remove("NOTIFY_SOCKET")
        .env_remove("RUST_LOG")
        .output()
        .expect("harness: the kms binary runs")
}

/// The exit code, stdout empty, and the one stderr line, which starts with `prefix`.
#[track_caller]
fn assert_refusal_line(o: &Output, code: i32, prefix: &str) -> String {
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(code), "stderr: {err}");
    assert!(o.stdout.is_empty(), "stdout stays empty: {:?}", o.stdout);
    assert_eq!(err.lines().count(), 1, "exactly one line: {err}");
    assert!(err.ends_with('\n'), "{err}");
    assert!(err.starts_with(prefix), "{err}");
    err
}

/// DENY: `serve` with an unknown flag, with no flag at all (the first requirement is `--share-fd` or, for a sealed
/// start, `--agent-uid`), and with only `--share-fd` are usage refusals (exit 64) naming the cause.
#[test]
fn serve_usage_refusals_write_one_stderr_line() {
    let err = assert_refusal_line(
        &run(&["serve", "--bogus", "x"]),
        64,
        "nv-stx-kms serve: usage: ",
    );
    assert!(err.contains("unknown option --bogus"), "{err}");
    let err = assert_refusal_line(&run(&["serve"]), 64, "nv-stx-kms serve: usage: ");
    assert!(
        err.contains("--share-fd (one per officer share, k in all) or --agent-uid (a sealed start) is required"),
        "{err}"
    );
    let err = assert_refusal_line(
        &run(&["serve", "--share-fd", "3"]),
        64,
        "nv-stx-kms serve: usage: ",
    );
    assert!(err.contains("--client-uid is required"), "{err}");
}

/// DENY: `serve` with every flag but inputs that do not exist is a configuration refusal (exit 78) naming the input.
#[test]
fn serve_missing_config_is_a_config_refusal_on_stderr() {
    let dir = std::env::temp_dir().join(format!("nvstx-kms-startup-{}", std::process::id()));
    let p = |name: &str| -> String {
        let path: PathBuf = dir.join(name);
        path.to_str().unwrap().to_owned()
    };
    let (state, ausk, chain, key, ca) = (
        p("state"),
        p("ausk.pub"),
        p("chain.pem"),
        p("key.pem"),
        p("ca.pem"),
    );
    let o = run(&[
        "serve",
        "--state-dir",
        &state,
        "--ausk-public",
        &ausk,
        "--share-fd",
        "3",
        "--client-uid",
        "1000",
        "--separation",
        "host",
        "--cert-chain",
        &chain,
        "--key-file",
        &key,
        "--client-ca",
        &ca,
    ]);
    let err = assert_refusal_line(&o, 78, "nv-stx-kms serve: config: refused to start: ");
    assert!(err.contains(&ausk), "names the missing input: {err}");
    assert!(!dir.exists(), "nothing was created");
}

/// DENY: `serve --config` naming a file that does not exist is a configuration refusal (exit 78) naming the file.
#[test]
fn serve_config_refusal_writes_one_stderr_line() {
    let path = std::env::temp_dir().join(format!(
        "nvstx-kms-startup-config-{}.json",
        std::process::id()
    ));
    let shown = path.to_str().unwrap().to_owned();
    let err = assert_refusal_line(
        &run(&["serve", "--config", &shown]),
        78,
        "nv-stx-kms serve: config: the configuration is refused: ",
    );
    assert!(err.contains(&shown), "names the file: {err}");
    assert!(!path.exists(), "nothing was created");
}

/// DENY: an unknown subcommand is a usage refusal (exit 64) on stderr; the word itself is not echoed.
#[test]
fn an_unknown_subcommand_writes_one_stderr_line() {
    let err = assert_refusal_line(&run(&["frobnicate"]), 64, "nv-stx-kms: usage: ");
    assert!(err.contains("unknown subcommand"), "{err}");
    assert!(!err.contains("frobnicate"), "{err}");
}

/// PRESERVE: no subcommand still exits 0 with nothing on either stream (the skeleton's behaviour).
#[test]
fn no_subcommand_stays_silent_and_succeeds() {
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(0));
    assert!(o.stdout.is_empty() && o.stderr.is_empty());
}

/// DENY (S5.7 slice 4b, product build): a build without `dev-admission-signers` has no peer membership source, so a
/// `serve` naming the `kms.peer` inputs (`--peer-members` among them) is refused at start with exit 78, after the
/// state checks passed (a valid genesis and its officer share), with one stderr line naming the missing feature: a
/// product KMS takes no part in peer unseal. The peer files need not exist: the refusal comes before any is read.
#[cfg(not(feature = "dev-admission-signers"))]
#[test]
fn a_product_build_refuses_the_peer_inputs_with_exit_78() {
    use std::os::unix::fs::DirBuilderExt;
    let scratch = test_fixtures::Scratch::new("startup-peer-product");
    let state = scratch.0.join("state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .unwrap();
    let f = test_fixtures::genesis(&state, test_fixtures::DEV);
    let ausk = scratch.0.join("ausk.pub");
    test_fixtures::write_file(&ausk, &f.ausk_public, 0o644);
    let share = scratch.0.join("share-0");
    test_fixtures::write_file(&share, &f.shares[0], 0o600);
    let p = |n: &str| scratch.0.join(n).display().to_string();
    let o = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"share=$1; shift; exec "$0" "$@" 3<"$share""#)
        .arg(BIN)
        .arg(&share)
        .args(["serve", "--share-fd", "3", "--separation", "dpu"])
        .args(["--state-dir", &state.display().to_string()])
        .args(["--ausk-public", &ausk.display().to_string()])
        .args(["--cert-chain", &p("c.pem"), "--key-file", &p("k.pem")])
        .args(["--client-ca", &p("ca.pem"), "--client-uid", "1001"])
        .args(["--member-id", "0123456789abcdef0123456789abcdef"])
        .args([
            "--peer-cert-chain",
            &p("pc.pem"),
            "--peer-key-file",
            &p("pk.pem"),
        ])
        .args([
            "--peer-ca",
            &p("pca.pem"),
            "--peer-admission-result",
            &p("d.cbor"),
        ])
        .args(["--peer-members", &p("members.json")])
        .args(["--peer-listen", "127.0.0.1:7461", "--peer-interface", "lo"])
        .env_remove("NOTIFY_SOCKET")
        .env_remove("RUST_LOG")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let err = assert_refusal_line(&o, 78, "nv-stx-kms serve: config: refused to start: ");
    assert!(
        err.contains("dev-admission-signers"),
        "names the missing feature: {err}"
    );
}
