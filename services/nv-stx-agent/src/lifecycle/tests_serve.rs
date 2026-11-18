//! WP-D0-04 task 1: the service main's argv (SEAM-19 §3.12 "Agent argv and the preflight's place", 0.29), the
//! watchdog's liveness probe (a blocked runtime stops the ping, an idle one keeps it) and the one-shot poll behind the
//! pending-stop check before READY. The process-level halves are in `tests/service_main.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nv_stx_runtime::service::{RuntimeSpec, build_runtime};

use super::serve::{Command, ProbeFactsArgs, ServeArgs, parse_args, poll_once, watchdog_alive};

fn args(a: &[&str]) -> Vec<OsString> {
    a.iter().map(OsString::from).collect()
}

fn serve(config: &str) -> ServeArgs {
    ServeArgs {
        config: PathBuf::from(config),
        #[cfg(feature = "bed-probe-root")]
        probe_root: None,
        #[cfg(feature = "bed-probe-root")]
        preset_dir: None,
        #[cfg(feature = "bed-probe-root")]
        state_root: None,
        #[cfg(feature = "bed-probe-root")]
        bed_storage_token_file: None,
    }
}

/// CT-DEP-28's usage half: `--version` alone, or `--config <path>` once; anything else is a usage error (64).
#[test]
fn argv_is_exactly_config_or_version() {
    assert_eq!(parse_args(args(&["--version"])), Ok(Command::Version));
    assert_eq!(
        parse_args(args(&["--config", "/etc/nv-stx/node.toml"])),
        Ok(Command::Serve(serve("/etc/nv-stx/node.toml")))
    );
    for bad in [
        &[][..],
        &["--version", "--version"],
        &["--version", "--config", "/x"],
        &["--config"],
        &["--config", ""],
        &["--config", "/a", "--config", "/b"],
        &["--config=/a"],
        &["/a"],
        &["--help"],
        &["--config", "/a", "extra"],
    ] {
        assert!(parse_args(args(bad)).is_err(), "{bad:?}");
    }
    let e = parse_args(args(&["--nope"])).unwrap_err();
    assert!(e.to_string().starts_with("usage: nv-stx-agent"), "{e}");
}

/// EX-D0-02 card dry read: `--probe-facts` alone is the read-only report; with any other argument (a second
/// `--probe-facts`, `--version`, `--config`, a stray word, `--preset-dir` or `--state-root`) it is a usage error (64).
#[test]
fn probe_facts_is_alone_or_a_usage_error() {
    assert_eq!(
        parse_args(args(&["--probe-facts"])),
        Ok(Command::ProbeFacts(ProbeFactsArgs::default()))
    );
    for bad in [
        &["--probe-facts", "--probe-facts"][..],
        &["--probe-facts", "--version"],
        &["--version", "--probe-facts"],
        &["--probe-facts", "--config", "/a"],
        &["--config", "/a", "--probe-facts"],
        &["--probe-facts", "extra"],
        &["--probe-facts", "--preset-dir", "/s"],
        &["--probe-facts", "--state-root", "/t"],
        &["--probe-facts="],
    ] {
        assert!(parse_args(args(bad)).is_err(), "{bad:?}");
    }
    let e = parse_args(args(&["--probe-facts", "x"])).unwrap_err();
    assert!(e.to_string().starts_with("usage: nv-stx-agent"), "{e}");
}

/// `--probe-facts --probe-root <dir>`: accepted once with a non-empty value in the `bed-probe-root` build only.
#[test]
fn probe_facts_takes_the_probe_root_only_in_the_feature_build() {
    let r = parse_args(args(&["--probe-facts", "--probe-root", "/r"]));
    #[cfg(feature = "bed-probe-root")]
    {
        assert_eq!(
            r,
            Ok(Command::ProbeFacts(ProbeFactsArgs {
                probe_root: Some(PathBuf::from("/r"))
            }))
        );
        assert_eq!(
            parse_args(args(&["--probe-root", "/r", "--probe-facts"])),
            r
        );
        for bad in [
            &["--probe-facts", "--probe-root"][..],
            &["--probe-facts", "--probe-root", ""],
            &["--probe-facts", "--probe-root", "/r", "--probe-root", "/q"],
        ] {
            assert!(parse_args(args(bad)).is_err(), "{bad:?}");
        }
    }
    #[cfg(not(feature = "bed-probe-root"))]
    assert!(r.is_err(), "{r:?}");
}

/// DENY (default build): the test-only flags do not exist without the sealed feature, so either is a usage error.
#[cfg(not(feature = "bed-probe-root"))]
#[test]
fn the_test_flags_are_usage_errors_without_the_feature() {
    for flag in [
        "--probe-root",
        "--preset-dir",
        "--state-root",
        "--bed-storage-token-file",
    ] {
        assert!(
            parse_args(args(&["--config", "/a", flag, "/r"])).is_err(),
            "{flag}"
        );
    }
}

/// PRESERVE (feature `bed-probe-root`): each test-only flag is accepted once, with a non-empty value.
#[cfg(feature = "bed-probe-root")]
#[test]
fn the_test_flags_are_accepted_once_with_the_feature() {
    assert_eq!(
        parse_args(args(&[
            "--probe-root",
            "/r",
            "--config",
            "/a",
            "--preset-dir",
            "/s",
            "--state-root",
            "/t",
            "--bed-storage-token-file",
            "/k"
        ])),
        Ok(Command::Serve(ServeArgs {
            config: PathBuf::from("/a"),
            probe_root: Some(PathBuf::from("/r")),
            preset_dir: Some(PathBuf::from("/s")),
            state_root: Some(PathBuf::from("/t")),
            bed_storage_token_file: Some(PathBuf::from("/k")),
        }))
    );
    for bad in [
        &["--probe-root", "/r"][..],
        &[
            "--config",
            "/a",
            "--bed-storage-token-file",
            "/k",
            "--bed-storage-token-file",
            "/j",
        ],
        &["--config", "/a", "--bed-storage-token-file", ""],
        &["--config", "/a", "--bed-storage-token-file"],
        &["--config", "/a", "--probe-root", "/r", "--probe-root", "/q"],
        &["--config", "/a", "--state-root", "/t", "--state-root", "/u"],
        &["--config", "/a", "--preset-dir", ""],
        &["--config", "/a", "--preset-dir"],
    ] {
        assert!(parse_args(args(bad)).is_err(), "{bad:?}");
    }
}

/// The liveness probe over a real runtime: false within its bound while every worker is blocked (so the watchdog stops
/// pinging and systemd restarts the unit), true again once a worker is free.
#[test]
fn the_watchdog_liveness_probe_fails_on_a_blocked_runtime_and_passes_on_an_idle_one() {
    let rt =
        build_runtime(&RuntimeSpec::new("nvstx-test-wd").with_worker_threads(NonZeroUsize::MIN))
            .unwrap();
    let handle = rt.handle().clone();
    let spawn = move |task: Box<dyn FnOnce() + Send>| {
        drop(handle.spawn(async move { task() }));
    };
    let interval = Duration::from_millis(400);
    let alive = watchdog_alive(spawn, interval);
    // PRESERVE: idle runtime
    assert!(alive(), "an idle runtime answers the probe");

    // DENY: the one worker is stuck in a blocking call
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    drop(rt.spawn(async move {
        started_tx.send(()).unwrap();
        // deliberately blocks the worker thread (the hang the probe must see)
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
    }));
    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("harness: the blocking task never started (NO DATA)");
    let t = Instant::now();
    assert!(!alive(), "a blocked runtime must not look alive");
    let took = t.elapsed();
    assert!(
        took >= interval / 4 && took < interval,
        "the probe waits its bound (a quarter of the interval), no longer: {took:?}"
    );
    release_tx.send(()).unwrap();
    // the probe that timed out may still run once the worker frees; a fresh probe answers
    let deadline = Instant::now() + Duration::from_secs(5);
    while !alive() {
        assert!(
            Instant::now() < deadline,
            "the freed runtime never answered"
        );
    }
    rt.shutdown_timeout(Duration::from_secs(1));
}

/// The pending-stop check before READY polls the signal future once: a ready future yields its value, a pending one
/// yields nothing and is dropped without waiting.
#[test]
fn poll_once_takes_a_ready_value_and_never_waits() {
    assert_eq!(poll_once(std::future::ready(7)), Some(7));
    assert_eq!(poll_once(std::future::pending::<u8>()), None);
}

/// Storage launch token (nv-stx3's review point 2): the storage launch never waits for the KMS launch. A KMS launch
/// that hangs (here: blocked on a channel the test holds) leaves the storage launch to run at once, after this start's
/// UnitControl requests; with no KMS launch at all, storage still launches.
#[test]
fn role_launches_storage_runs_while_kms_hangs_and_after_unit_control() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let unit_done = Arc::new(AtomicBool::new(false));
    let u = Arc::clone(&unit_done);
    let unit_control = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        u.store(true, Ordering::SeqCst);
    });
    let (release_kms, kms_gate) = mpsc::channel::<()>();
    let (ran_tx, ran_rx) = mpsc::channel::<bool>();
    let u = Arc::clone(&unit_done);
    super::serve::run_role_launches(
        Some(unit_control),
        Some(move || {
            let _ = kms_gate.recv();
        }),
        Some(move || {
            ran_tx.send(u.load(Ordering::SeqCst)).unwrap();
        }),
        None::<fn()>,
    );
    // the storage launch ran (on this thread, so already) after UnitControl, while the KMS launch is still blocked
    assert_eq!(
        ran_rx.recv_timeout(Duration::from_secs(2)),
        Ok(true),
        "storage launched after UnitControl and without waiting for the KMS launch"
    );
    drop(release_kms);
    // no KMS launch at all: storage still launches
    let (ran_tx, ran_rx) = mpsc::channel::<()>();
    super::serve::run_role_launches(
        None,
        None::<fn()>,
        Some(move || ran_tx.send(()).unwrap()),
        None::<fn()>,
    );
    assert!(ran_rx.recv_timeout(Duration::from_secs(2)).is_ok());
}

/// S4.22: the lb launch runs after this start's UnitControl requests and after the storage launch returned, while a
/// KMS launch still hangs; on an lb-only card (no KMS and no storage launch) the lb still launches.
#[test]
fn role_launches_lb_runs_after_storage_while_kms_hangs() {
    use std::sync::{Arc, Mutex};
    let order = Arc::new(Mutex::new(Vec::<&str>::new()));
    let (o_unit, o_storage, o_lb) = (Arc::clone(&order), Arc::clone(&order), Arc::clone(&order));
    let unit_control = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        o_unit.lock().unwrap().push("unit_control");
    });
    let (release_kms, kms_gate) = mpsc::channel::<()>();
    super::serve::run_role_launches(
        Some(unit_control),
        Some(move || {
            let _ = kms_gate.recv();
        }),
        Some(move || o_storage.lock().unwrap().push("storage")),
        Some(move || o_lb.lock().unwrap().push("lb")),
    );
    // both ran on this thread, so already, in order, while the KMS launch is still blocked
    assert_eq!(*order.lock().unwrap(), ["unit_control", "storage", "lb"]);
    drop(release_kms);
    let (ran_tx, ran_rx) = mpsc::channel::<()>();
    super::serve::run_role_launches(
        None,
        None::<fn()>,
        None::<fn()>,
        Some(move || ran_tx.send(()).unwrap()),
    );
    assert!(ran_rx.recv_timeout(Duration::from_secs(2)).is_ok());
}

/// A valid bed storage token (64 lowercase hex characters, not all zero), distinctive enough to find in any text.
const BED_TOKEN_HEX: &str = "a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4";

/// A 0700 scratch directory for the bed token tests, removed on drop.
struct TokenDir(PathBuf);

impl Drop for TokenDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn token_dir(tag: &str) -> TokenDir {
    use std::os::unix::fs::PermissionsExt as _;
    let d = std::env::temp_dir().join(format!("nvstx-bed-token-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    TokenDir(d)
}

/// Writes `bytes` to `dir/name` and sets `mode` exactly (no umask).
fn put_token(dir: &TokenDir, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let p = dir.0.join(name);
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

/// ALLOW (B2, `--bed-storage-token-file`): a 0600 (or tighter) file of this uid with a valid token, with or without the
/// trailing newline, gives the token, and the storage SCC handle that holds it reports a held launch.
#[test]
fn bed_storage_token_file_0600_with_a_valid_token_is_held() {
    let d = token_dir("allow");
    let with_newline = put_token(&d, "token", format!("{BED_TOKEN_HEX}\n").as_bytes(), 0o600);
    let bare = put_token(&d, "bare", BED_TOKEN_HEX.as_bytes(), 0o400);
    assert!(super::serve::bed_storage_token(&bare).is_ok());
    let token = super::serve::bed_storage_token(&with_newline).unwrap();
    let scc = crate::mgmt::cluster_session::SupervisorStorageScc::new(d.0.join("absent.sock"));
    assert!(!scc.holds_launch(), "a fresh handle holds no launch");
    scc.hold(token);
    assert!(scc.holds_launch(), "the bed token is the held launch");
}

/// DENY (B2): a group- or other-readable file, a symlink (even to a valid 0600 file), a directory, a missing path, a
/// wrong length, non-lowercase-hex, an all-zero token, an empty file and a file over 128 bytes are each refused, and no
/// refusal text carries the token's hex.
#[test]
fn bed_storage_token_file_refusals_name_the_path_never_the_token() {
    let d = token_dir("deny");
    let line = format!("{BED_TOKEN_HEX}\n");
    let good = put_token(&d, "good", line.as_bytes(), 0o600);
    let link = d.0.join("link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    let sub = d.0.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let cases: Vec<(&str, PathBuf)> = vec![
        ("mode 0640", put_token(&d, "g", line.as_bytes(), 0o640)),
        ("mode 0604", put_token(&d, "o", line.as_bytes(), 0o604)),
        ("symlink", link),
        ("directory", sub),
        ("missing", d.0.join("missing")),
        (
            "63 hex",
            put_token(&d, "short", &line.as_bytes()[1..], 0o600),
        ),
        (
            "upper hex",
            put_token(&d, "upper", BED_TOKEN_HEX.to_uppercase().as_bytes(), 0o600),
        ),
        ("not hex", put_token(&d, "nothex", &[b'g'; 64], 0o600)),
        ("all zero", put_token(&d, "zero", &[b'0'; 64], 0o600)),
        (
            "two newlines",
            put_token(&d, "nl2", format!("{BED_TOKEN_HEX}\n\n").as_bytes(), 0o600),
        ),
        ("empty", put_token(&d, "empty", b"", 0o600)),
        (
            "over 128 bytes",
            put_token(&d, "big", BED_TOKEN_HEX.repeat(3).as_bytes(), 0o600),
        ),
    ];
    for (what, p) in &cases {
        let e = super::serve::bed_storage_token(p).unwrap_err();
        assert!(
            e.contains(&p.display().to_string()),
            "{what}: names the path: {e}"
        );
        assert!(
            !e.contains(&BED_TOKEN_HEX[..16]) && !e.contains(&BED_TOKEN_HEX.to_uppercase()[..16]),
            "{what}: the refusal carries token bytes: {e}"
        );
    }
    // PRESERVE: the symlink's target itself is accepted, so the symlink case is refused for being a link
    assert!(super::serve::bed_storage_token(&good).is_ok());
}
