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

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The extracted binaries' sha256 on `linux/amd64`, as recorded in `tikv-pd-METHOD.md` §1.1 (from the D35 phase 0b
/// verify output and a fresh TiUP download on 2 November 2026). `binary_pins_are_the_method_values` ties them to it.
const TIKV_SERVER_SHA256: &str = "e96a21e45487c05a7d5833b3bed5446969038ade8976818a5146597a6a89a94d";
const PD_SERVER_SHA256: &str = "3b75ad40f13f45858a6b5eeb6bef28c8a5503be83ba71d263ec03337b5e664ea";
const METHOD: &str = include_str!("../../../tests/benchmarks/m0/tikv-pd-METHOD.md");
const MIRROR: &str = "https://tiup-mirrors.pingcap.com";
const SCENARIO_LIMIT: Duration = Duration::from_secs(300);

fn binary_sha256(binary: &str) -> Option<&'static str> {
    match binary {
        "tikv-server" => Some(TIKV_SERVER_SHA256),
        "pd-server" => Some(PD_SERVER_SHA256),
        _ => None,
    }
}

/// A downloaded tarball against its pin: exact length and sha256.
fn verify_tarball(pp: &verify::PlatformPin, tar: &[u8]) -> Result<(), String> {
    let got = verify::sha256_hex(tar);
    if tar.len() as u64 != pp.tar_len || got != pp.tar_sha256 {
        return Err(format!(
            "tarball {} B sha256 {got}, pinned {} B {}",
            tar.len(),
            pp.tar_len,
            pp.tar_sha256
        ));
    }
    Ok(())
}

/// An extracted binary's sha256 against the recorded value.
fn verify_digest(name: &str, data: &[u8], want: &str) -> Result<(), String> {
    let got = verify::sha256_hex(data);
    if got != want {
        return Err(format!("{name} sha256 {got}, METHOD.md records {want}"));
    }
    Ok(())
}

/// Panics with the NO DATA marker: the harness, not the product, failed.
fn no_data(why: impl std::fmt::Display) -> ! {
    panic!("NO DATA (harness): {why}")
}

/// The run's private directory, removed on every exit path.
struct RunDir(PathBuf);

impl RunDir {
    fn create(base: &Path, name: &str) -> Self {
        std::fs::create_dir_all(base)
            .unwrap_or_else(|e| no_data(format!("{}: {e}", base.display())));
        let p = base.join(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .unwrap_or_else(|e| no_data(format!("{}: {e}", p.display())));
        Self(p)
    }
    /// Removes the directory now; true when it is gone.
    fn remove(&self) -> bool {
        let _ = std::fs::remove_dir_all(&self.0);
        !self.0.exists()
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The children this run spawned. Stopped with SIGTERM, a grace period, then kill, on every exit path.
struct Kids(Vec<(&'static str, Child)>);

impl Kids {
    /// Stops every child; true when each has exited.
    fn stop(&mut self) -> bool {
        let mut all = true;
        while let Some((_, mut c)) = self.0.pop() {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(c.id().to_string())
                .status();
            let t = Instant::now();
            while t.elapsed() < Duration::from_secs(30) && matches!(c.try_wait(), Ok(None)) {
                std::thread::sleep(Duration::from_millis(200));
            }
            if matches!(c.try_wait(), Ok(None)) {
                let _ = c.kill();
            }
            all &= c.wait().is_ok() && matches!(c.try_wait(), Ok(Some(_)));
        }
        all
    }
}

impl Drop for Kids {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// The real run's port band: below the builder's ephemeral range (32768-60999 on 5 November 2026, slice
/// 1105-133431-01bcc6, and checked again on every claim), clear of t1's band (24000-31999), local_meta's ports
/// (20260, 20280, 23790, 23800) and the fit defaults (2379, 2380, 20160, 20180).
const REAL_BAND: (u16, u16) = (21000, 23499);
/// This file's unit tests claim only here, so they never meet a real run's claims.
const TEST_BAND: (u16, u16) = (23500, 23699);
const EPHEMERAL_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
/// A 6 GiB TiKV limit plus PD and slack (an idle TiKV measured 2.5 GiB RSS, tikv-pd-METHOD.md): below this the run
/// is NO DATA, so copies in several lanes cannot push the shared builder into the OOM killer.
const MIN_MEM_AVAILABLE: u64 = 8 << 30;

/// One claimed loopback port: the `flock` on its claim file is the claim, released when this drops.
struct PortClaim {
    port: u16,
    _lock: std::os::fd::OwnedFd,
}

/// `/tmp/nvstx-tikv-port-claims-<euid>`: a literal path, never derived from `TMPDIR` or the lane's target dir, so
/// every lane on the builder (one user) resolves the same directory and the claims exclude each other.
fn claim_dir_path(base: &Path, euid: u32) -> PathBuf {
    base.join(format!("nvstx-tikv-port-claims-{euid}"))
}

/// Creates (0700) or checks the claim directory under `base`: ours, a real directory, closed to other users.
fn claim_dir(base: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt as _;
    let euid = rustix::process::geteuid().as_raw();
    let d = claim_dir_path(base, euid);
    match DirBuilder::new().mode(0o700).create(&d) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(format!(
                "cannot create the port claim directory {}: {e}",
                d.display()
            ));
        }
    }
    let m = std::fs::symlink_metadata(&d)
        .map_err(|e| format!("cannot lstat the port claim directory {}: {e}", d.display()))?;
    if m.file_type().is_symlink() {
        return Err(format!(
            "the port claim directory {} is a symlink (remove it)",
            d.display()
        ));
    }
    if !m.is_dir() {
        return Err(format!(
            "the port claim directory {} is not a directory (remove it)",
            d.display()
        ));
    }
    if m.uid() != euid {
        return Err(format!(
            "the port claim directory {} belongs to uid {}, not {euid}",
            d.display(),
            m.uid()
        ));
    }
    if m.mode() & 0o077 != 0 {
        return Err(format!(
            "the port claim directory {} is open to other users (mode {:o})",
            d.display(),
            m.mode() & 0o7777
        ));
    }
    Ok(d)
}

/// The kernel's ephemeral port range from the text of `ip_local_port_range` ("lo<ws>hi").
fn parse_ephemeral(text: &str) -> Result<(u16, u16), String> {
    let v: Vec<u16> = text
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("the ephemeral port range {text:?} is not two ports: {e}"))?;
    match v[..] {
        [lo, hi] if lo <= hi => Ok((lo, hi)),
        _ => Err(format!("the ephemeral port range {text:?} is not lo hi")),
    }
}

fn read_ephemeral(path: &Path) -> Result<(u16, u16), String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "cannot read the ephemeral port range {}: {e}",
            path.display()
        )
    })?;
    parse_ephemeral(&text)
}

/// Claims `n` loopback ports in `band` outside `ephemeral`, through `dir`: per candidate (in random order) an
/// exclusive non-blocking `flock` on `<dir>/<port>` (skipped when another claimant holds it), then a bind (skipped
/// when anything listens there). Fewer than `n` is an error and every partial claim is released: never a fallback.
fn claim_ports(
    n: usize,
    band: (u16, u16),
    ephemeral: (u16, u16),
    dir: &Path,
) -> Result<Vec<PortClaim>, String> {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    let mut candidates: Vec<u16> = (band.0..=band.1)
        .filter(|p| !(ephemeral.0..=ephemeral.1).contains(p))
        .collect();
    if candidates.is_empty() {
        return Err(format!(
            "the port band {}-{} lies inside the kernel's ephemeral range {}-{}",
            band.0, band.1, ephemeral.0, ephemeral.1
        ));
    }
    // Fisher-Yates from the system CSPRNG, so concurrent claimants rarely contend for one port
    let mut r = vec![0u8; candidates.len() * 4];
    aws_lc_rs::rand::fill(&mut r).map_err(|_| "random source".to_owned())?;
    for i in (1..candidates.len()).rev() {
        let w = u32::from_be_bytes([r[i * 4], r[i * 4 + 1], r[i * 4 + 2], r[i * 4 + 3]]);
        candidates.swap(i, (w as usize) % (i + 1));
    }
    let mut out = Vec::with_capacity(n);
    for port in candidates {
        if out.len() == n {
            break;
        }
        let path = dir.join(port.to_string());
        // CLOEXEC: PD and TiKV must not inherit (and so extend) the claim
        let fd = rustix::fs::open(
            &path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| format!("cannot open the port claim file {}: {e}", path.display()))?;
        match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => continue, // another claimant holds it
            Err(e) => return Err(format!("flock {}: {e}", path.display())),
        }
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_err() {
            continue; // something that does not claim (a listener, a fixed-port program) has it; fd drops: released
        }
        out.push(PortClaim { port, _lock: fd });
    }
    if out.len() < n {
        return Err(format!(
            "only {} of {n} loopback ports claimable in {}-{} (all held or in use)",
            out.len(),
            band.0,
            band.1
        ));
    }
    Ok(out)
}

/// Just before the first spawn: every claimed port must still bind. A port another (non-claiming) process took
/// since the claim is NO DATA for this run; nothing is signalled.
fn claimed_ports_still_free(claims: &[PortClaim]) -> Result<(), String> {
    for c in claims {
        if let Err(e) = std::net::TcpListener::bind(("127.0.0.1", c.port)) {
            return Err(format!(
                "claimed port 127.0.0.1:{} was taken before start ({e})",
                c.port
            ));
        }
    }
    Ok(())
}

/// `MemAvailable` in bytes from the text of `/proc/meminfo`.
fn mem_available(meminfo: &str) -> Result<u64, String> {
    let line = meminfo
        .lines()
        .find(|l| l.starts_with("MemAvailable:"))
        .ok_or("no MemAvailable line in /proc/meminfo")?;
    let mut f = line.split_whitespace().skip(1);
    match (f.next().map(str::parse::<u64>), f.next()) {
        (Some(Ok(kb)), Some("kB")) => kb
            .checked_mul(1024)
            .ok_or_else(|| format!("MemAvailable {kb} kB overflows")),
        _ => Err(format!("malformed MemAvailable line {line:?}")),
    }
}

/// `Ok(available)` at or above `floor`, else the NO DATA reason naming both values.
fn mem_floor(meminfo: &str, floor: u64) -> Result<u64, String> {
    let have = mem_available(meminfo)?;
    if have < floor {
        return Err(format!(
            "MemAvailable {} MiB is below the {} MiB floor for one PD + TiKV",
            have >> 20,
            floor >> 20
        ));
    }
    Ok(have)
}

/// Wall-clock seconds for the evidence line only (two copies' overlap is read across processes); never a decision.
fn unix_s() -> f64 {
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Raises this process's soft open-file limit to `need` (children inherit it); `Err` when the hard limit is lower.
fn raise_nofile(need: u64) -> Result<u64, String> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let l = getrlimit(Resource::Nofile);
    if l.current.is_none_or(|c| c >= need) {
        return Ok(l.current.unwrap_or(u64::MAX));
    }
    if l.maximum.is_some_and(|m| m < need) {
        return Err(format!(
            "hard NOFILE {:?} below the {need} TiKV needs",
            l.maximum
        ));
    }
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(need),
            maximum: l.maximum,
        },
    )
    .map_err(|e| format!("setrlimit NOFILE {need}: {e}"))?;
    Ok(need)
}

fn wait_until(limit: Duration, mut ok: impl FnMut() -> bool) -> Option<f64> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if ok() {
            return Some(t.elapsed().as_secs_f64());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    None
}

fn log_tail(p: &Path, lines: usize) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(lines)
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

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

/// XO condition (a): nothing in this file signals a process by name or refuses on another lane's process name. The
/// only signals are `Kids::stop`'s SIGTERM to the pid of a `Child` it holds and its `kill()` of that `Child`, plus
/// the drop-time `kill()` of this file's own python holder.
#[test]
fn no_name_based_signal_or_host_wide_process_refusal() {
    let src = include_str!("tikv_authority.rs");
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
    let platform = verify::host_platform()
        .filter(|p| **p == verify::LINUX_AMD64)
        .unwrap_or_else(|| no_data("the x86_64 pins only: not an x86_64 host"));
    nv_stx_cp_019_tikv_metadata::client::install_crypto_provider()
        .unwrap_or_else(|e| no_data(format!("crypto provider: {e:?}")));
    // the per-copy memory floor first, before the ~490 MB download (checked again right before TiKV starts)
    let meminfo = std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_else(|e| no_data(format!("/proc/meminfo: {e}")));
    let mem_available_b = mem_floor(&meminfo, MIN_MEM_AVAILABLE).unwrap_or_else(|e| no_data(e));
    let mut tagb = [0u8; 4];
    aws_lc_rs::rand::fill(&mut tagb).unwrap_or_else(|_| no_data("random source"));
    let tag = format!(
        "tikv-authority-{}-{}",
        std::process::id(),
        verify::sha256_hex(&tagb).get(..8).unwrap_or("x")
    );
    // declared first, so it drops last: the children stop before their directory goes
    let run = RunDir::create(Path::new(env!("CARGO_TARGET_TMPDIR")), &tag);
    let (dl, bin, data, cfg) = (
        run.0.join("dl"),
        run.0.join("bin"),
        run.0.join("data"),
        run.0.join("cfg"),
    );
    for d in [&dl, &bin, &data, &cfg] {
        std::fs::create_dir_all(d).unwrap_or_else(|e| no_data(format!("{}: {e}", d.display())));
    }

    // 1. the pinned artifacts: nothing runs unless every check holds
    let mut artifacts = Vec::new();
    for pin in verify::PINS {
        let pp = pin.on(platform).expect("an amd64 pin per component");
        let tar_name = format!(
            "{}-{}-linux-{}.tar.gz",
            pin.component, pin.version, platform.tar_arch
        );
        let tar_path = dl.join(&tar_name);
        let ok = Command::new("curl")
            .args([
                "-fsS",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--retry",
                "2",
                "-o",
            ])
            .arg(&tar_path)
            .arg(format!("{MIRROR}/{tar_name}"))
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            no_data(format!("download of {tar_name} failed"));
        }
        let tar = std::fs::read(&tar_path).unwrap_or_else(|e| no_data(e));
        verify_tarball(pp, &tar)
            .unwrap_or_else(|e| panic!("REFUSED: {} {e}; nothing was run", pin.component));
        let ok = Command::new("tar")
            .arg("-xzf")
            .arg(&tar_path)
            .arg("-C")
            .arg(&bin)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            no_data(format!("extracting {tar_name} failed"));
        }
        let exe = std::fs::read(bin.join(pin.binary))
            .unwrap_or_else(|e| panic!("REFUSED: {} not in {tar_name}: {e}", pin.binary));
        let want = binary_sha256(pin.binary).expect("a recorded digest per binary");
        verify_digest(pin.binary, &exe, want)
            .unwrap_or_else(|e| panic!("REFUSED: {e}; nothing was run"));
        let facts = verify::elf_facts(&exe).unwrap_or_else(|e| panic!("REFUSED: {e}"));
        verify::check_elf(pin, pp, &facts).unwrap_or_else(|e| panic!("REFUSED: {e}"));
        artifacts.push(
            serde_json::json!({"component": pin.component, "version": pin.version,
            "tar_sha256": pp.tar_sha256, "binary_sha256": want, "binary_sha256_verified": true}),
        );
        let _ = std::fs::remove_file(&tar_path);
    }

    // 2. preconditions on a shared builder (other lanes' copies may run beside this one; memory was checked before
    // the download): this run's own claimed ports. Declared before `kids`, so the claims drop only after the
    // children have stopped.
    let ephemeral = read_ephemeral(Path::new(EPHEMERAL_RANGE)).unwrap_or_else(|e| no_data(e));
    let claim_d = claim_dir(Path::new("/tmp")).unwrap_or_else(|e| no_data(e));
    let claims = claim_ports(3, REAL_BAND, ephemeral, &claim_d).unwrap_or_else(|e| no_data(e));
    let claim_mode = {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::symlink_metadata(&claim_d).map_or_else(
            |e| format!("lstat: {e}"),
            |m| format!("{:o}", m.mode() & 0o7777),
        )
    };
    let mut c = config::FitConfig::starting(data.to_str().unwrap());
    c.pd_client_port = claims[0].port;
    c.pd_peer_port = claims[1].port;
    c.tikv_port = claims[2].port;
    let port_claims = serde_json::json!({
        "band": format!("{}-{}", REAL_BAND.0, REAL_BAND.1), "ephemeral": format!("{}-{}", ephemeral.0, ephemeral.1),
        "dir": claim_d.display().to_string(), "dir_mode": claim_mode,
        "ports": claims.iter().map(|p| p.port).collect::<Vec<_>>(), "mem_available_mib": mem_available_b >> 20,
    });
    c.reserve_space = "1GiB".into();
    c.reserve_raft_space = "512MiB".into();
    let nofile = raise_nofile(c.open_files_needed()).unwrap_or_else(|e| no_data(e));

    // 3. run-scoped meta-plane PKI and the SEAM-13 listener rule (OD-ID-16): status listener off, cert-allowed-cn
    let pki = pki::RunPki::generate(&tag).unwrap_or_else(|e| no_data(e));
    let tls_dir = pki::TlsDir::create(&run.0.join("tls")).unwrap_or_else(|e| no_data(e));
    let files = tls_dir.write(&pki).unwrap_or_else(|e| no_data(e));
    let (client_cert, client_key) = tls_dir
        .write_client(&pki.client_meta)
        .unwrap_or_else(|e| no_data(e));
    c.tls = Some(files.clone());
    c.cert_allowed_cn = pki::meta_cns(&tag);
    c.tikv_status = false;
    // S24's CT-MD-66 probe needs the history below the GC safe point actually gone: the eager GC worker
    c.gc_compaction_filter = false;
    let (pd_cfg, tikv_cfg) = (cfg.join("pd.toml"), cfg.join("tikv.toml"));
    let (pd_text, tikv_text) = (c.render_pd(), c.render_tikv());
    // the evidence names the binds the rendered configuration actually holds, and every one is loopback
    let binds = serde_json::json!({
        "pd_client": format!("127.0.0.1:{}", c.pd_client_port),
        "pd_peer": format!("127.0.0.1:{}", c.pd_peer_port),
        "tikv": format!("127.0.0.1:{}", c.tikv_port),
        "tikv_status": "off (status-addr = \"\", SEAM-13 OD-ID-16 rule)",
    });
    let loopback_only = [&pd_text, &tikv_text].iter().all(|t| {
        t.lines()
            .filter(|l| l.contains("://") || l.starts_with("addr"))
            .all(|l| l.contains("127.0.0.1"))
    }) && tikv_text.contains("status-addr = \"\"");
    if !loopback_only {
        panic!("REFUSED: a rendered listener is not on 127.0.0.1; nothing was run");
    }
    std::fs::write(&pd_cfg, pd_text).unwrap_or_else(|e| no_data(e));
    std::fs::write(&tikv_cfg, tikv_text).unwrap_or_else(|e| no_data(e));
    for d in [c.pd_dir(), c.tikv_dir()] {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| no_data(e));
    }

    // 4. start, gated by the TLS health probe (unhealthy before start, healthy after)
    let clients = probe::Clients::new(&pki).unwrap_or_else(|e| no_data(e));
    let pd_addr = std::net::SocketAddr::from(([127, 0, 0, 1], c.pd_client_port));
    let get = |p: &str| probe::tls_http_get(pd_addr, p, std::sync::Arc::clone(&clients.health));
    if health::probe_with(get).is_ok() {
        no_data("the health probe is healthy with nothing started");
    }
    let (pd_log, tikv_log) = (run.0.join("pd-server.log"), run.0.join("tikv-server.log"));
    let spawn = |name: &str, cfg: &Path, log: &Path| -> Child {
        Command::new(bin.join(name))
            .arg("--config")
            .arg(cfg)
            .arg("--log-file")
            .arg(log)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| no_data(format!("spawn {name}: {e}")))
    };
    claimed_ports_still_free(&claims).unwrap_or_else(|e| no_data(e));
    let mut kids = Kids(Vec::new());
    let t0 = Instant::now();
    let pd_spawned_unix_s = unix_s();
    kids.0
        .push(("pd-server", spawn("pd-server", &pd_cfg, &pd_log)));
    let pd_ready_s = wait_until(Duration::from_secs(60), || health::pd_healthy_with(get))
        .unwrap_or_else(|| {
            no_data(format!(
                "PD not healthy in 60 s: {:?}",
                log_tail(&pd_log, 5)
            ))
        });
    // the floor again, immediately before this copy's TiKV starts: another lane's copy may have started its own
    // since the precondition check (the floor is per copy, checked before each TiKV)
    let mem_before_tikv_b = std::fs::read_to_string("/proc/meminfo")
        .map_err(|e| format!("/proc/meminfo: {e}"))
        .and_then(|m| mem_floor(&m, MIN_MEM_AVAILABLE))
        .unwrap_or_else(|e| no_data(e));
    kids.0
        .push(("tikv-server", spawn("tikv-server", &tikv_cfg, &tikv_log)));
    let tikv_up_s = wait_until(Duration::from_secs(120), || health::probe_with(get).is_ok())
        .unwrap_or_else(|| {
            no_data(format!(
                "TiKV store not Up in 120 s: {:?}",
                log_tail(&tikv_log, 5)
            ))
        });
    let post_start = health::probe_with(get);
    let started_s = t0.elapsed().as_secs_f64();

    // 5. the scenarios, through CP-019 over mTLS with the run's storage/q/cp-019 leaf (INV-MD-01)
    let tls = nv_stx_cp_019_tikv_metadata::client::MetaTls {
        ca: nv_stx_cp_019_tikv_metadata::client::MetaCaBundle::from_meta_plane_pem(PathBuf::from(
            &files.ca,
        )),
        cert: PathBuf::from(client_cert),
        key: PathBuf::from(client_key),
    };
    let t1 = Instant::now();
    // D37 S17-S18: PD's own TSO counter and its split API, over the run's meta-plane mTLS
    let pd_post = |path: &str, body: &str| {
        probe::tls_http_post(pd_addr, path, body, std::sync::Arc::clone(&clients.health))
            .ok_or_else(|| format!("PD POST {path}: no 200 answer"))
    };
    let pd_get = |path: &str| {
        probe::tls_http_get(pd_addr, path, std::sync::Arc::clone(&clients.health))
            .ok_or_else(|| format!("PD GET {path}: no 200 answer"))
    };
    let server = scenarios::ServerProbe {
        pd_get: &pd_get,
        pd_post: &pd_post,
    };
    let results =
        scenarios::connect_and_run(&pd_addr.to_string(), &tls, SCENARIO_LIMIT, Some(&server));
    let scenarios_s = t1.elapsed().as_secs_f64();

    // 6. teardown: the harness gate, stop both processes, delete everything
    let pre_stop = health::probe_with(get);
    let failed_logs = results
        .iter()
        .any(|(_, r)| r.is_err())
        .then(|| (log_tail(&pd_log, 10), log_tail(&tikv_log, 10)));
    let stopped = kids.stop();
    let stopped_unix_s = unix_s();
    drop(tls_dir);
    let data_removed = run.remove();
    let healthy = post_start.is_ok() && pre_stop.is_ok();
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
