//! The pinned real TiKV/PD harness (D36 WP-D0-14 S2-min-a T2, #423), shared by CP-019's `tests/tikv_authority.rs` and
//! nv-stx-storage's derived-output end-to-end test (S3.5 pre-key item 6, `exec::serve::lineage_e2e_tests`), which include
//! this file with the five `examples/tikv-pd-fit` modules (`config`, `health`, `pki`, `probe`, `verify`) as its
//! siblings. Test tooling only (SEAM-01 INV-WS-50); real-store evidence, never a mock (INV-MD-46).
//!
//! [`start`] does what `tikv_authority_on_pinned_tikv_pd` did before its scenarios, unchanged: the per-copy memory
//! floor, the pinned TiUP artifacts (length and sha256 of each tarball, sha256 and ELF facts of each binary, before
//! anything executes), the claimed loopback ports (`REAL_BAND`, `flock` claims in the one per-user directory), the
//! run-scoped meta-plane mTLS, and the start gate (the TLS health probe unhealthy before start, healthy after).
//! [`RealTikv::finish`] is its teardown: the probe again before stop, the children stopped (SIGTERM, then kill), the
//! run directory removed. Every harness failure panics with a message that starts `NO DATA`, never a pass and never a
//! product failure; a pin mismatch panics `REFUSED` with nothing run.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr
)]

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::{config, health, pki, probe, verify};

/// The extracted binaries' sha256 on `linux/amd64`, as recorded in `tikv-pd-METHOD.md` §1.1 (from the D35 phase 0b
/// verify output and a fresh TiUP download on 2 November 2026). `binary_pins_are_the_method_values` ties them to it.
pub(crate) const TIKV_SERVER_SHA256: &str =
    "e96a21e45487c05a7d5833b3bed5446969038ade8976818a5146597a6a89a94d";
pub(crate) const PD_SERVER_SHA256: &str =
    "3b75ad40f13f45858a6b5eeb6bef28c8a5503be83ba71d263ec03337b5e664ea";
pub(crate) const METHOD: &str = include_str!("../../../../tests/benchmarks/m0/tikv-pd-METHOD.md");
pub(crate) const MIRROR: &str = "https://tiup-mirrors.pingcap.com";

pub(crate) fn binary_sha256(binary: &str) -> Option<&'static str> {
    match binary {
        "tikv-server" => Some(TIKV_SERVER_SHA256),
        "pd-server" => Some(PD_SERVER_SHA256),
        _ => None,
    }
}

/// A downloaded tarball against its pin: exact length and sha256.
pub(crate) fn verify_tarball(pp: &verify::PlatformPin, tar: &[u8]) -> Result<(), String> {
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
pub(crate) fn verify_digest(name: &str, data: &[u8], want: &str) -> Result<(), String> {
    let got = verify::sha256_hex(data);
    if got != want {
        return Err(format!("{name} sha256 {got}, METHOD.md records {want}"));
    }
    Ok(())
}

/// Panics with the NO DATA marker: the harness, not the product, failed.
pub(crate) fn no_data(why: impl std::fmt::Display) -> ! {
    panic!("NO DATA (harness): {why}")
}

/// The run's private directory, removed on every exit path.
pub(crate) struct RunDir(pub(crate) PathBuf);

impl RunDir {
    pub(crate) fn create(base: &Path, name: &str) -> Self {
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
    pub(crate) fn remove(&self) -> bool {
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
pub(crate) struct Kids(pub(crate) Vec<(&'static str, Child)>);

impl Kids {
    /// Stops every child; true when each has exited.
    pub(crate) fn stop(&mut self) -> bool {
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
pub(crate) const REAL_BAND: (u16, u16) = (21000, 23499);
/// `tikv_authority.rs`' unit tests claim only here, so they never meet a real run's claims.
pub(crate) const TEST_BAND: (u16, u16) = (23500, 23699);
pub(crate) const EPHEMERAL_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
/// A 6 GiB TiKV limit plus PD and slack (an idle TiKV measured 2.5 GiB RSS, tikv-pd-METHOD.md): below this the run
/// is NO DATA, so copies in several lanes cannot push the shared builder into the OOM killer.
pub(crate) const MIN_MEM_AVAILABLE: u64 = 8 << 30;

/// One claimed loopback port: the `flock` on its claim file is the claim, released when this drops.
pub(crate) struct PortClaim {
    pub(crate) port: u16,
    _lock: std::os::fd::OwnedFd,
}

/// `/tmp/nvstx-tikv-port-claims-<euid>`: a literal path, never derived from `TMPDIR` or the lane's target dir, so
/// every lane on the builder (one user) resolves the same directory and the claims exclude each other.
pub(crate) fn claim_dir_path(base: &Path, euid: u32) -> PathBuf {
    base.join(format!("nvstx-tikv-port-claims-{euid}"))
}

/// Creates (0700) or checks the claim directory under `base`: ours, a real directory, closed to other users.
pub(crate) fn claim_dir(base: &Path) -> Result<PathBuf, String> {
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
pub(crate) fn parse_ephemeral(text: &str) -> Result<(u16, u16), String> {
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

pub(crate) fn read_ephemeral(path: &Path) -> Result<(u16, u16), String> {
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
pub(crate) fn claim_ports(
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
pub(crate) fn claimed_ports_still_free(claims: &[PortClaim]) -> Result<(), String> {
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
pub(crate) fn mem_available(meminfo: &str) -> Result<u64, String> {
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
pub(crate) fn mem_floor(meminfo: &str, floor: u64) -> Result<u64, String> {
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
pub(crate) fn unix_s() -> f64 {
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Raises this process's soft open-file limit to `need` (children inherit it); `Err` when the hard limit is lower.
pub(crate) fn raise_nofile(need: u64) -> Result<u64, String> {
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

pub(crate) fn wait_until(limit: Duration, mut ok: impl FnMut() -> bool) -> Option<f64> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if ok() {
            return Some(t.elapsed().as_secs_f64());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    None
}

pub(crate) fn log_tail(p: &Path, lines: usize) -> Vec<String> {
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

/// One started PD + TiKV, healthy at start. Fields drop in order: the children stop first, then the TLS files, then
/// the port claims are released, and the run directory goes last (on every panic path too).
pub(crate) struct RealTikv {
    pub(crate) kids: Kids,
    tls_dir: Option<pki::TlsDir>,
    claims: Vec<PortClaim>,
    pub(crate) run: RunDir,
    /// The run tag (directory name, PKI subjects and trust domain).
    pub(crate) tag: String,
    pub(crate) pki: pki::RunPki,
    pub(crate) clients: probe::Clients,
    pub(crate) pd_addr: std::net::SocketAddr,
    /// The meta-plane CA bundle, the CP-019 client chain and its key, as files of the run.
    pub(crate) ca: PathBuf,
    pub(crate) client_cert: PathBuf,
    pub(crate) client_key: PathBuf,
    pd_log: PathBuf,
    tikv_log: PathBuf,
    // the evidence line's harness fields
    pub(crate) artifacts: Vec<serde_json::Value>,
    pub(crate) binds: serde_json::Value,
    pub(crate) port_claims: serde_json::Value,
    pub(crate) pd_spawned_unix_s: f64,
    pub(crate) mem_before_tikv_b: u64,
    pub(crate) nofile: u64,
    pub(crate) pd_ready_s: f64,
    pub(crate) tikv_up_s: f64,
    pub(crate) started_s: f64,
    pub(crate) post_start: Result<(), String>,
}

/// What [`RealTikv::finish`] observed.
pub(crate) struct Finished {
    pub(crate) pre_stop: Result<(), String>,
    pub(crate) stopped: bool,
    pub(crate) stopped_unix_s: f64,
    pub(crate) data_removed: bool,
    /// The health probe held after start and before stop.
    pub(crate) healthy: bool,
    /// The last ten lines of PD's and TiKV's logs, when asked for.
    pub(crate) logs: Option<(Vec<String>, Vec<String>)>,
}

impl RealTikv {
    /// One PD GET over the run's meta-plane mTLS (`None`: no 200 answer).
    pub(crate) fn pd_get(&self, path: &str) -> Option<String> {
        probe::tls_http_get(
            self.pd_addr,
            path,
            std::sync::Arc::clone(&self.clients.health),
        )
    }

    /// One PD POST over the run's meta-plane mTLS (`None`: no 200 answer).
    pub(crate) fn pd_post(&self, path: &str, body: &str) -> Option<String> {
        probe::tls_http_post(
            self.pd_addr,
            path,
            body,
            std::sync::Arc::clone(&self.clients.health),
        )
    }

    /// The teardown: the harness gate's probe before stop, the logs when `want_logs`, both children stopped, the TLS
    /// files and the run directory removed.
    pub(crate) fn finish(mut self, want_logs: bool) -> Finished {
        let pre_stop = health::probe_with(|p| self.pd_get(p));
        let logs = want_logs.then(|| (log_tail(&self.pd_log, 10), log_tail(&self.tikv_log, 10)));
        let stopped = self.kids.stop();
        let stopped_unix_s = unix_s();
        drop(self.tls_dir.take());
        let data_removed = self.run.remove();
        let healthy = self.post_start.is_ok() && pre_stop.is_ok();
        Finished {
            pre_stop,
            stopped,
            stopped_unix_s,
            data_removed,
            healthy,
            logs,
        }
    }
}

/// Downloads, checks and starts the pinned PD and TiKV under a fresh 0700 run directory in `base` (the lane's own
/// target space), named `<prefix>-<pid>-<random>`. Any harness failure panics `NO DATA`; a pin mismatch `REFUSED`.
pub(crate) fn start(base: &Path, prefix: &str) -> RealTikv {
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
        "{prefix}-{}-{}",
        std::process::id(),
        verify::sha256_hex(&tagb).get(..8).unwrap_or("x")
    );
    let run = RunDir::create(base, &tag);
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
    let artifacts = fetch_pinned(platform, &dl, &bin);
    start_from(run, tag, &bin, &data, &cfg, mem_available_b, artifacts)
}

/// The pinned PD and TiKV of `platform` downloaded into `dl` and extracted into `bin`: each tarball's length and sha256,
/// then each binary's sha256 and ELF facts, checked before anything executes (a mismatch panics `REFUSED`, a failed
/// download or extraction `NO DATA`). The evidence rows, one per component.
pub(crate) fn fetch_pinned(
    platform: &'static verify::Platform,
    dl: &Path,
    bin: &Path,
) -> Vec<serde_json::Value> {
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
            .arg(bin)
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
    artifacts
}

/// [`start`] after its artifacts: ports, PKI, configuration and the gated start of the 1+1.
fn start_from(
    run: RunDir,
    tag: String,
    bin: &Path,
    data: &Path,
    cfg: &Path,
    mem_available_b: u64,
    artifacts: Vec<serde_json::Value>,
) -> RealTikv {
    // 2. preconditions on a shared builder (other lanes' copies may run beside this one; memory was checked before
    // the download): this run's own claimed ports, released only after the children have stopped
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
    RealTikv {
        kids,
        tls_dir: Some(tls_dir),
        claims,
        run,
        tag,
        pki,
        clients,
        pd_addr,
        ca: PathBuf::from(&files.ca),
        client_cert: PathBuf::from(client_cert),
        client_key: PathBuf::from(client_key),
        pd_log,
        tikv_log,
        artifacts,
        binds,
        port_claims,
        pd_spawned_unix_s,
        mem_before_tikv_b,
        nofile,
        pd_ready_s,
        tikv_up_s,
        started_s,
        post_start,
    }
}
