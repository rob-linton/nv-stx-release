//! D36 WP-D0-14 S2-min-a T2 (#423): CP-019's `TikvAuthority` (SEAM-03 §3.7a) against the pinned x86_64 TiKV/PD
//! v8.5.8 over run-scoped mTLS. Real-store evidence, never a mock (INV-MD-46); level generic-host (an x86_64 AWS
//! builder, not a card and not the D35 bed; SEAM-01 §3.22).
//!
//! `tikv_authority_on_pinned_tikv_pd` is `#[ignore]`: it downloads about 490 MB and starts PD and TiKV, so it runs only
//! on request (XO GO, 3 November 2026): `remote-cargo -- cargo test -p nv-stx-cp-019-tikv-metadata --all-features
//! --test tikv_authority -- --ignored --nocapture`. The target requires the `test-doubles` feature (S9-S11 stand in
//! guard values through the sealed `GuardStandIns` door, SEAM-03 OD-MD-29); `--all-features` also builds S10.
//! - **Artifacts.** Both tarballs come from the TiUP mirror. Each is checked against its pinned length and sha256
//!   (`verify::PINS`, `tikv-pd-METHOD.md` §1.1), and each extracted binary against its sha256 recorded in METHOD.md and
//!   its ELF facts. Any mismatch fails before anything executes.
//! - **Isolation of the run.** Everything lives in a fresh 0700 directory under `CARGO_TARGET_TMPDIR` (the lane's
//!   workspace), and every listener is on 127.0.0.1 (`config.rs`), on ports claimed for this run (below). The test
//!   never adopts or stops anything it did not start: it signals only the children it spawned (`Kids`), and its PD
//!   health probe must be unhealthy before start through the run's own mTLS client.
//! - **Ports** (XO ruling Q2, 5 November 2026). Copies of this test in several lanes run side by side on the shared
//!   builder, so there is no fixed port and no host-wide `pgrep` refusal. Each run claims its PD client, PD peer and
//!   TiKV ports in `REAL_BAND` (21000-23499, below the kernel's ephemeral range, which is never autobound) through an
//!   `flock` on `/tmp/nvstx-tikv-port-claims-<euid>/<port>`, the one directory every lane shares (same euid). It
//!   checks each port with a bind and holds the claims until its children have stopped. A claimed port taken before
//!   start, too little `MemAvailable`, or no claimable port is NO DATA, never a fallback to `bind(0)`, whose released
//!   ephemeral port another process can take (the t1 flake, `t1_bed.py` `claim_port`).
//! - **Harness gate.** The TLS PD health probe must be unhealthy before start and healthy after start and before stop.
//!   Otherwise the result is NO DATA (the panic message starts `NO DATA`), never a pass and never a product failure.
//! - **Scenarios** (`examples/tikv-pd-fit/scenarios.rs`), both halves:
//!   - S3: B's `resolve`/`get` of A's object finds nothing (`ERR_CONCEALED_NOT_FOUND`, `None`), and A still resolves.
//!   - S6: B's record planted at A's key is refused to A (`MD_OWNERSHIP_MISMATCH`), and A's own publication there
//!     resolves.
//!   - S1, S2, S4 and S5: publication, duplicate marker, stale revision, and `commit(None)` refused.
//! - **Meta health** (OQ-D0-17 (B) slice 1): `meta_health_on_pinned_tikv_pd`, also `#[ignore]`, starts its own 1+1 and
//!   reads it through CP-019's meta-health reader; run it alone with `-- --ignored meta_health`.
//! - **Teardown.** The children are stopped (SIGTERM, then kill), the run directory is removed, and both facts are
//!   checked and printed in the one JSON evidence line. Drop guards do the same on every panic path.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr
)]

#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/pki.rs"]
mod pki;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/probe.rs"]
mod probe;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/scenarios.rs"]
mod scenarios;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/verify.rs"]
mod verify;

// S3.5 pre-key item 6: the harness (artifacts, port claims, start gate, teardown) is shared with nv-stx-storage's
// derived-output end-to-end test, which includes the same file; its behaviour here is unchanged
mod real_tikv;
#[allow(clippy::wildcard_imports)]
use real_tikv::*;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SCENARIO_LIMIT: Duration = Duration::from_secs(300);

#[test]
fn binary_pins_are_the_method_values() {
    // the test's constants and METHOD.md are one record: neither can change alone
    for (bin, sha) in [
        ("tikv-server", TIKV_SERVER_SHA256),
        ("pd-server", PD_SERVER_SHA256),
    ] {
        assert!(
            METHOD.contains(sha),
            "{bin}: {sha} not in tikv-pd-METHOD.md"
        );
        assert_eq!(binary_sha256(bin), Some(sha));
    }
    for pin in verify::PINS {
        let pp = pin.on(&verify::LINUX_AMD64).unwrap();
        assert!(METHOD.contains(pp.tar_sha256), "{}", pin.component);
    }
    assert_eq!(binary_sha256("tikv-ctl"), None);
}

/// F6: the artifact checks refuse a mismatch and pass a match (the run executes nothing that fails them).
#[test]
fn artifact_checks_refuse_a_mismatch() {
    let data = b"nv-stx pinned artifact".to_vec();
    let sha = verify::sha256_hex(&data);
    // PRESERVE
    verify_digest("x", &data, &sha).unwrap();
    let pp = verify::PlatformPin {
        platform: &verify::LINUX_AMD64,
        tar_len: data.len() as u64,
        tar_sha256: Box::leak(sha.clone().into_boxed_str()),
        needed: &[],
    };
    verify_tarball(&pp, &data).unwrap();
    // DENY: one byte changed, a length change, the wrong recorded digest
    let mut bad = data.clone();
    bad[0] ^= 1;
    assert!(verify_digest("x", &bad, &sha).is_err());
    assert!(verify_tarball(&pp, &bad).is_err());
    assert!(verify_tarball(&pp, &data[1..]).is_err());
    assert!(verify_digest("x", &data, TIKV_SERVER_SHA256).is_err());
}

/// Serialises this file's port tests: they bind real loopback ports in `TEST_BAND`, and a copy of this target in
/// another lane (another remote-cargo slot, the same user, the same /tmp) would take them. Released on drop.
struct SliceLock(#[allow(dead_code)] std::os::fd::OwnedFd);

fn test_slice_lock() -> SliceLock {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let d = claim_dir(Path::new("/tmp")).unwrap_or_else(|e| no_data(e));
    let p = d.join("test-slice.lock");
    let fd = rustix::fs::open(
        &p,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .unwrap_or_else(|e| no_data(format!("{}: {e}", p.display())));
    let t = Instant::now();
    loop {
        match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return SliceLock(fd),
            Err(rustix::io::Errno::WOULDBLOCK) if t.elapsed() < Duration::from_secs(300) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => no_data(format!(
                "the test-slice lock {} not taken in 300 s: {e}",
                p.display()
            )),
        }
    }
}

fn scratch(tag: &str) -> RunDir {
    RunDir::create(
        Path::new(env!("CARGO_TARGET_TMPDIR")),
        &format!("port-claims-{tag}-{}", std::process::id()),
    )
}

fn ports(c: &[PortClaim]) -> Vec<u16> {
    c.iter().map(|p| p.port).collect()
}

/// PRESERVE: claims are distinct, inside the band and outside the kernel's ephemeral range; a second claimant on the
/// same directory gets other ports while the first holds its claims; a released port is claimable again; claimed
/// ports pass the pre-spawn check.
#[test]
fn port_claims_are_distinct_outside_the_ephemeral_range() {
    let _slice = test_slice_lock();
    let base = scratch("preserve");
    let d = claim_dir(&base.0).unwrap();
    let eph = read_ephemeral(Path::new(EPHEMERAL_RANGE)).unwrap();
    let a = claim_ports(3, TEST_BAND, eph, &d).unwrap();
    let pa = ports(&a);
    let mut u = pa.clone();
    u.sort_unstable();
    u.dedup();
    assert_eq!(u.len(), 3, "three distinct ports: {pa:?}");
    for p in &pa {
        assert!((TEST_BAND.0..=TEST_BAND.1).contains(p), "{p} in the band");
        assert!(
            !(eph.0..=eph.1).contains(p),
            "{p} outside the ephemeral range {eph:?}"
        );
    }
    let b = claim_ports(3, TEST_BAND, eph, &d).unwrap();
    assert!(
        ports(&b).iter().all(|p| !pa.contains(p)),
        "{:?} vs {pa:?}",
        ports(&b)
    );
    assert!(claimed_ports_still_free(&b).is_ok());
    let p0 = pa[0];
    assert!(
        claim_ports(1, (p0, p0), eph, &d).is_err(),
        "{p0} is held by the first claimant"
    );
    drop(a);
    let again = claim_ports(1, (p0, p0), eph, &d).unwrap();
    assert_eq!(
        ports(&again),
        vec![p0],
        "a released port is claimable again"
    );
}

/// DENY: a port another claimant holds, a port something listens on, a band inside the ephemeral range, and too few
/// claimable ports are each an error, never a fallback; a refused claim holds nothing afterwards.
#[test]
fn port_claims_refuse_held_busy_and_bad_input() {
    let _slice = test_slice_lock();
    let base = scratch("deny");
    let d = claim_dir(&base.0).unwrap();
    let eph = read_ephemeral(Path::new(EPHEMERAL_RANGE)).unwrap();
    // held by another claimant
    let held = claim_ports(1, TEST_BAND, eph, &d).unwrap();
    let p = held[0].port;
    let e = claim_ports(1, (p, p), eph, &d).err().unwrap();
    assert!(e.contains("only 0 of 1"), "{e}");
    drop(held);
    // a live listener: refused, and the claim file is released (claimable once the listener is gone)
    let l = std::net::TcpListener::bind(("127.0.0.1", p)).unwrap();
    let e = claim_ports(1, (p, p), eph, &d).err().unwrap();
    assert!(e.contains("only 0 of 1"), "{e}");
    drop(l);
    assert_eq!(ports(&claim_ports(1, (p, p), eph, &d).unwrap()), vec![p]);
    // the band inside the ephemeral range
    let e = claim_ports(1, TEST_BAND, TEST_BAND, &d).err().unwrap();
    assert!(e.contains("inside the kernel's ephemeral range"), "{e}");
    // exhaustion: a two-port band that does hold two claims refuses three, and keeps nothing claimed
    let lo = (TEST_BAND.0..TEST_BAND.1)
        .find(|&q| claim_ports(2, (q, q + 1), eph, &d).is_ok())
        .unwrap();
    let e = claim_ports(3, (lo, lo + 1), eph, &d).err().unwrap();
    assert!(e.contains("only 2 of 3"), "{e}");
    assert_eq!(
        claim_ports(2, (lo, lo + 1), eph, &d).unwrap().len(),
        2,
        "the partial claim was released"
    );
    // the ephemeral input
    assert!(read_ephemeral(&base.0.join("absent")).is_err());
    assert_eq!(parse_ephemeral("32768\t60999\n").unwrap(), (32768, 60999));
    for bad in ["", "x y", "5 3", "1 2 3", "70000 70001"] {
        assert!(parse_ephemeral(bad).is_err(), "{bad:?}");
    }
}

/// The claim directory is one literal path per user (never TMPDIR), and refuses a symlink, a non-directory and a
/// directory open to other users; a fresh one is created 0700.
#[test]
fn claim_dir_is_one_literal_path_and_refuses_unsafe_dirs() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    assert_eq!(
        claim_dir_path(Path::new("/tmp"), 1000),
        PathBuf::from("/tmp/nvstx-tikv-port-claims-1000")
    );
    let euid = rustix::process::geteuid().as_raw();
    let ok = scratch("dir-ok");
    let d = claim_dir(&ok.0).unwrap();
    assert_eq!(d, claim_dir_path(&ok.0, euid));
    assert_eq!(
        std::fs::symlink_metadata(&d).unwrap().mode() & 0o7777,
        0o700
    );
    assert_eq!(
        claim_dir(&ok.0).unwrap(),
        d,
        "an existing good directory is reused"
    );

    let sym = scratch("dir-symlink");
    std::os::unix::fs::symlink(&ok.0, claim_dir_path(&sym.0, euid)).unwrap();
    let e = claim_dir(&sym.0).err().unwrap();
    assert!(e.contains("is a symlink"), "{e}");

    let file = scratch("dir-file");
    std::fs::write(claim_dir_path(&file.0, euid), b"x").unwrap();
    let e = claim_dir(&file.0).err().unwrap();
    assert!(e.contains("is not a directory"), "{e}");

    let open = scratch("dir-open");
    let od = claim_dir_path(&open.0, euid);
    std::fs::create_dir(&od).unwrap();
    std::fs::set_permissions(&od, std::fs::Permissions::from_mode(0o755)).unwrap();
    let e = claim_dir(&open.0).err().unwrap();
    assert!(e.contains("open to other users"), "{e}");
}

/// XO condition (b): a claimed port that another process takes before start is NO DATA for this run, and the other
/// process is not signalled: it is still running and still holds the port afterwards.
#[test]
fn taken_claimed_port_is_no_data_and_its_holder_survives() {
    use std::io::BufRead as _;
    let _slice = test_slice_lock();
    let base = scratch("taken");
    let d = claim_dir(&base.0).unwrap();
    let eph = read_ephemeral(Path::new(EPHEMERAL_RANGE)).unwrap();
    let claims = claim_ports(1, TEST_BAND, eph, &d).unwrap();
    let p = claims[0].port;
    // this test's own child, killed and reaped on drop, so a failing assertion never leaves it holding the port
    struct Holder(Child);
    impl Drop for Holder {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut holder = Holder(
        Command::new("python3")
            .args([
            "-I",
            "-c",
            "import socket,sys,time\ns=socket.socket()\ns.bind(('127.0.0.1',int(sys.argv[1])))\ns.listen(1)\n\
             print('held',flush=True)\ntime.sleep(120)",
            &p.to_string(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| no_data(format!("python3: {e}"))),
    );
    let mut line = String::new();
    std::io::BufReader::new(holder.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "held", "the holder bound {p}");
    let e = claimed_ports_still_free(&claims).err().unwrap();
    assert!(
        e.contains(&format!(
            "claimed port 127.0.0.1:{p} was taken before start"
        )),
        "{e}"
    );
    assert!(
        matches!(holder.0.try_wait(), Ok(None)),
        "the holder was not signalled"
    );
    assert!(
        std::net::TcpListener::bind(("127.0.0.1", p)).is_err(),
        "the holder still listens on {p}"
    );
    drop(holder); // killed and reaped
    assert!(
        claimed_ports_still_free(&claims).is_ok(),
        "free again once the holder is gone"
    );
}

/// XO condition: too little `MemAvailable` is NO DATA (an `Err` naming both values); at or above the floor passes;
/// a missing or malformed line is an `Err`, never a pass.
#[test]
fn mem_floor_is_no_data_below_and_passes_above() {
    let at = |kb: u64| {
        format!("MemTotal:       131072000 kB\nMemFree:  1 kB\nMemAvailable:   {kb} kB\n")
    };
    let floor_kb = MIN_MEM_AVAILABLE / 1024;
    let e = mem_floor(&at(floor_kb - 1), MIN_MEM_AVAILABLE)
        .err()
        .unwrap();
    assert!(e.contains("below the 8192 MiB floor"), "{e}");
    assert_eq!(
        mem_floor(&at(floor_kb), MIN_MEM_AVAILABLE).unwrap(),
        MIN_MEM_AVAILABLE
    );
    assert_eq!(
        mem_floor(&at(floor_kb * 4), MIN_MEM_AVAILABLE).unwrap(),
        MIN_MEM_AVAILABLE * 4
    );
    for bad in [
        "MemTotal: 1 kB\n",
        "MemAvailable: lots kB\n",
        "MemAvailable: 99999999 MB\n",
        "MemAvailable:\n",
    ] {
        assert!(mem_floor(bad, MIN_MEM_AVAILABLE).is_err(), "{bad:?}");
    }
}

/// XO condition (a): nothing in this file or the harness it shares (`real_tikv/mod.rs`) signals a process by name or
/// refuses on another lane's process name. The only signals are `Kids::stop`'s SIGTERM to the pid of a `Child` it
/// holds and its `kill()` of that `Child`, plus the drop-time `kill()` of this file's own python holder.
#[test]
fn no_name_based_signal_or_host_wide_process_refusal() {
    let src = [
        include_str!("tikv_authority.rs"),
        include_str!("real_tikv/mod.rs"),
    ]
    .concat();
    let code: Vec<&str> = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    for bad in [
        ["pk", "ill"].concat(),
        ["kill", "all"].concat(),
        ["pg", "rep"].concat(),
        ["pid", "of"].concat(),
    ] {
        let hits: Vec<&&str> = code.iter().filter(|l| l.contains(bad.as_str())).collect();
        assert!(hits.is_empty(), "{bad}: {hits:?}");
    }
    // the one kill(1) call: SIGTERM to the pid of the Child being stopped, nothing else
    let cmd = ["Command::new(\"ki", "ll\")"].concat();
    let at: Vec<usize> = (0..code.len())
        .filter(|&i| code[i].contains(cmd.as_str()))
        .collect();
    assert_eq!(at.len(), 1, "one kill(1) call: {at:?}");
    let next = code[at[0]..]
        .iter()
        .take(4)
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        next.contains(".arg(\"-TERM\")") && next.contains(".arg(c.id().to_string())"),
        "kill(1) targets the held Child's pid only: {next}"
    );
    let kill = [".ki", "ll()"].concat();
    let kills: Vec<&&str> = code.iter().filter(|l| l.contains(kill.as_str())).collect();
    assert_eq!(
        kills.len(),
        2,
        "Kids::stop and this file's own python holder only: {kills:?}"
    );
    // XO condition C2: the claim dir every lane shares is the literal /tmp one at both call sites (the real run and
    // the test-slice lock), never TMPDIR or another per-process temp dir
    let real = ["claim_dir(Path::new(\"/t", "mp\"))"].concat();
    assert_eq!(
        code.iter().filter(|l| l.contains(real.as_str())).count(),
        2,
        "both claim_dir call sites use /tmp"
    );
    for bad in [["temp", "_dir()"].concat(), ["\"TMP", "DIR\""].concat()] {
        let hits: Vec<&&str> = code.iter().filter(|l| l.contains(bad.as_str())).collect();
        assert!(hits.is_empty(), "{bad}: {hits:?}");
    }
}

/// A stderr subscriber for nv-stx's WARN and ERROR events (targets `nv_stx*`), one line each with every field, so a
/// scenario failure carries the product's own error-path record. No dependency beyond the crate's `tracing`.
struct StderrWarn;

impl tracing::Subscriber for StderrWarn {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        *m.level() <= tracing::Level::WARN && m.target().starts_with("nv_stx")
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        struct Line(String);
        impl tracing::field::Visit for Line {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                use std::fmt::Write as _;
                let _ = write!(self.0, " {}={v:?}", f.name());
            }
        }
        let mut l = Line(String::new());
        e.record(&mut l);
        let m = e.metadata();
        eprintln!("tracing {} {}:{}", m.level(), m.target(), l.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
#[ignore = "real TiKV/PD: downloads the pinned x86_64 v8.5.8 and starts PD and TiKV; run with --ignored (XO GO 3 Nov 2026)"]
fn tikv_authority_on_pinned_tikv_pd() {
    // nv-stx's own WARN and ERROR records reach this run's stderr (the product's error-path lines)
    let _ = tracing::subscriber::set_global_default(StderrWarn);
    // 1.-4. the shared harness: pinned artifacts, claimed ports, run-scoped mTLS, the gated start (NO DATA on any
    // harness failure)
    let t = real_tikv::start(Path::new(env!("CARGO_TARGET_TMPDIR")), "tikv-authority");

    // 5. the scenarios, through CP-019 over mTLS with the run's storage/q/cp-019 leaf (INV-MD-01)
    let tls = nv_stx_cp_019_tikv_metadata::client::MetaTls {
        ca: nv_stx_cp_019_tikv_metadata::client::MetaCaBundle::from_meta_plane_pem(t.ca.clone()),
        cert: t.client_cert.clone(),
        key: t.client_key.clone(),
    };
    let t1 = Instant::now();
    // D37 S17-S18: PD's own TSO counter and its split API, over the run's meta-plane mTLS
    let pd_post = |path: &str, body: &str| {
        t.pd_post(path, body)
            .ok_or_else(|| format!("PD POST {path}: no 200 answer"))
    };
    let pd_get = |path: &str| {
        t.pd_get(path)
            .ok_or_else(|| format!("PD GET {path}: no 200 answer"))
    };
    // one PD member here: every member's answer is its answer
    let pd_get_all = |path: &str| pd_get(path).map(|b| vec![b]);
    let server = scenarios::ServerProbe {
        pd_get: &pd_get,
        pd_get_all: &pd_get_all,
        pd_post: &pd_post,
    };
    let results =
        scenarios::connect_and_run(&t.pd_addr.to_string(), &tls, SCENARIO_LIMIT, Some(&server));
    let scenarios_s = t1.elapsed().as_secs_f64();

    // 6. teardown: the harness gate, stop both processes, delete everything
    let (artifacts, binds, port_claims) =
        (t.artifacts.clone(), t.binds.clone(), t.port_claims.clone());
    let (pd_spawned_unix_s, mem_before_tikv_b, nofile) =
        (t.pd_spawned_unix_s, t.mem_before_tikv_b, t.nofile);
    let (pd_ready_s, tikv_up_s, started_s) = (t.pd_ready_s, t.tikv_up_s, t.started_s);
    let post_start = t.post_start.clone();
    let end = t.finish(results.iter().any(|(_, r)| r.is_err()));
    let (pre_stop, stopped, stopped_unix_s, data_removed, healthy, failed_logs) = (
        end.pre_stop,
        end.stopped,
        end.stopped_unix_s,
        end.data_removed,
        end.healthy,
        end.logs,
    );
    let (v, reason) = scenarios::verdict(&results, healthy);
    let mut cases: serde_json::Map<String, serde_json::Value> = results
        .iter()
        .map(|(n, r)| {
            let s = r
                .as_ref()
                .map_or_else(|e| format!("fail: {e}"), |()| "pass".to_owned());
            ((*n).to_owned(), serde_json::Value::String(s))
        })
        .collect();
    // empty here (this target requires test-doubles); kept so the writer never drops a scenario silently
    for n in scenarios::not_built() {
        cases.insert(
            (*n).to_owned(),
            serde_json::Value::String(scenarios::NOT_BUILT_REASON.to_owned()),
        );
    }
    let evidence = serde_json::json!({
        "tool": "tests/tikv_authority.rs", "verdict": v, "reason": reason,
        "harness": if healthy { "healthy" } else { "unhealthy" },
        "host": "generic-host (x86_64 AWS builder; not a card, not the D35 bed)",
        "artifacts": artifacts, "mirror": MIRROR,
        "binds": binds, "port_claims": port_claims,
        "pd_spawned_unix_s": pd_spawned_unix_s, "stopped_unix_s": stopped_unix_s,
        "mem_available_before_tikv_mib": mem_before_tikv_b >> 20,
        "client": {"identity": "storage/q/cp-019 (run-scoped meta CA)", "tls": "mTLS, aws-lc-rs"},
        "probe": {"pre": "unhealthy", "post_start": post_start.err().unwrap_or_else(|| "healthy".into()),
                  "pre_stop": pre_stop.err().unwrap_or_else(|| "healthy".into())},
        "scenarios": cases, "not_built": scenarios::not_built(), "nofile_soft": nofile,
        "pd_ready_s": pd_ready_s, "tikv_up_after_pd_s": tikv_up_s, "started_s": started_s,
        "scenarios_s": scenarios_s, "stopped": stopped, "data_removed": data_removed,
        "logs_on_failure": failed_logs,
    });
    println!("TIKV-AUTHORITY-EVIDENCE {evidence}");
    match v {
        "no-data" => no_data(reason),
        "pass" => {
            assert!(stopped, "PD/TiKV did not stop");
            assert!(data_removed, "the run directory was not removed");
        }
        _ => panic!("PRODUCT FAILURE: {reason}"),
    }
}

/// Whether the host of `url_or_addr` (`scheme://host:port` or `host:port`) is a loopback IP: every listener of the 1+1
/// harness is on 127.0.0.1, so this is the agent's local-identity rule on this host.
fn loopback_host(url_or_addr: &str) -> bool {
    let rest = url_or_addr
        .split_once("://")
        .map_or(url_or_addr, |(_, r)| r);
    let host = rest.rsplit_once(':').map_or(rest, |(h, _)| h);
    host.trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// OQ-D0-17 (B) slice 1, the DENY on the real pinned 1+1 PD/TiKV. CP-019's meta-health reader, over the run's
/// meta-plane mTLS with the storage/q/cp-019 leaf (the credential storage holds, never an agent one), reads one PD
/// member healthy, one store Up, `max-replicas` 1 and no degraded region; the harness's own PD client (another TLS
/// client and parser) must agree on the member and the store. The view crosses the broker codec unchanged, and SEAM-11's
/// member-roll verdict, which the agent applies, refuses both a PD and a TiKV roll on it (Unsafe): restarting either
/// member of a 1+1 cluster loses its quorum.
#[test]
#[ignore = "real TiKV/PD: downloads the pinned x86_64 v8.5.8 and starts PD and TiKV; run with --ignored (XO GO 3 Nov 2026)"]
fn meta_health_on_pinned_tikv_pd() {
    use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
    use nv_stx_cp_019_tikv_metadata::meta_health::{MetaHealthReader, READ_BUDGET};
    use nv_stx_metadata::broker::{self, BrokerAnswer};
    use nv_stx_topology::meta_quorum::{
        MemberHealth, MetaQuorumView, MetaRollTarget, StoreHealth, Verdict, meta_roll_verdict,
    };
    let _ = tracing::subscriber::set_global_default(StderrWarn);
    let t = real_tikv::start(Path::new(env!("CARGO_TARGET_TMPDIR")), "meta-health");
    let link = MetaLink::Mtls(MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(t.ca.clone()),
        cert: t.client_cert.clone(),
        key: t.client_key.clone(),
    });
    let reader = MetaHealthReader::new(vec![t.pd_addr.to_string()], link);
    let t0 = Instant::now();
    let read = reader.read(Instant::now() + READ_BUDGET);
    let read_ms = t0.elapsed().as_millis();
    // the independent oracle: the harness's probe client and a plain JSON read of the same routes
    let oracle_health: Option<serde_json::Value> = t
        .pd_get("/pd/api/v1/health")
        .and_then(|b| serde_json::from_str(&b).ok());
    let oracle_stores: Option<serde_json::Value> = t
        .pd_get("/pd/api/v1/stores")
        .and_then(|b| serde_json::from_str(&b).ok());
    let end = t.finish(read.is_err());
    if !end.healthy {
        no_data(format!("the harness gate failed: {:?}", end.pre_stop));
    }
    let view = read.unwrap_or_else(|e| {
        panic!(
            "PRODUCT FAILURE: no meta-health view from the real PD ({}); logs {:?}",
            e.code(),
            end.logs
        )
    });
    // the view as read
    assert_eq!(view.members.len(), 1, "{view:?}");
    assert!(view.members[0].healthy, "{view:?}");
    assert_eq!(view.stores.len(), 1, "{view:?}");
    assert!(view.stores[0].up, "{view:?}");
    assert_eq!(view.max_replicas, 1);
    assert_eq!((view.down_peer_regions, view.miss_peer_regions), (0, 0));
    // the oracle agrees on the member and the store
    let oh = oracle_health.expect("NO DATA: the harness's PD health read");
    assert_eq!(oh[0]["name"].as_str(), Some(view.members[0].name.as_str()));
    assert_eq!(oh[0]["health"].as_bool(), Some(true));
    let os = oracle_stores.expect("NO DATA: the harness's PD stores read");
    assert_eq!(
        os["stores"][0]["store"]["id"].as_u64(),
        Some(view.stores[0].id)
    );
    assert_eq!(
        os["stores"][0]["store"]["address"].as_str(),
        Some(view.stores[0].address.as_str())
    );
    // the view crosses the broker codec unchanged
    let wire = broker::encode_answer(&BrokerAnswer::Health(view.clone())).unwrap();
    assert_eq!(
        broker::decode_health_answer(&wire).unwrap(),
        BrokerAnswer::Health(view.clone())
    );
    // the verdict the agent applies, with this host's loopback as the local identity
    let judged = MetaQuorumView {
        members: view
            .members
            .iter()
            .map(|m| MemberHealth {
                local: m.client_urls.iter().any(|u| loopback_host(u)),
                healthy: m.healthy,
            })
            .collect(),
        stores: view
            .stores
            .iter()
            .map(|s| StoreHealth {
                local: loopback_host(&s.address),
                up: s.up,
            })
            .collect(),
        max_replicas: view.max_replicas,
        down_peer_regions: view.down_peer_regions,
        miss_peer_regions: view.miss_peer_regions,
        other_rolls: 0,
    };
    let pd = meta_roll_verdict(MetaRollTarget::Pd, &judged);
    let kv = meta_roll_verdict(MetaRollTarget::Tikv, &judged);
    let evidence = serde_json::json!({
        "tool": "tests/tikv_authority.rs meta_health_on_pinned_tikv_pd",
        "host": "generic-host (x86_64 AWS builder; not a card, not the D35 bed)",
        "client": {"identity": "storage/q/cp-019 (run-scoped meta CA)", "tls": "mTLS 1.3, aws-lc-rs"},
        "read_ms": read_ms,
        "members": view.members.iter().map(|m| serde_json::json!({"name": m.name, "urls": m.client_urls, "healthy": m.healthy})).collect::<Vec<_>>(),
        "stores": view.stores.iter().map(|s| serde_json::json!({"id": s.id, "address": s.address, "up": s.up})).collect::<Vec<_>>(),
        "max_replicas": view.max_replicas, "down_peer_regions": view.down_peer_regions,
        "miss_peer_regions": view.miss_peer_regions,
        "verdict": {"pd": format!("{pd:?}"), "tikv": format!("{kv:?}")},
        "stopped": end.stopped, "data_removed": end.data_removed,
    });
    println!("META-HEALTH-EVIDENCE {evidence}");
    assert!(matches!(pd, Verdict::Unsafe(_)), "{pd:?}");
    assert!(matches!(kv, Verdict::Unsafe(_)), "{kv:?}");
    assert!(end.stopped, "PD/TiKV did not stop");
    assert!(end.data_removed, "the run directory was not removed");
}
