//! Worker units (SEAM-19 §3.5, OD-DEP-06; SEAM-16 §12.2 R-02; OD-EXT-04 (a)): a broker starts, stops and kills its
//! slots' worker units through systemd. It holds no capability for this. A polkit rule lets the broker's account do
//! exactly these three verbs on an in-range unit of its own pool, and nothing else: `50-nv-stx-worker.rules` for
//! nv-stx-storage's `nvstx-worker@<uid>.service`, `51-nv-stx-lbworker.rules` for nv-stx-lb's
//! `nvstx-lbworker@<uid>.service`.
//!
//! - **The pool** ([`SlotPool`]) is the broker's one range check and names each slot's unit and broker socket. The
//!   service builds it from its own slot type in `nv_stx_config::worker_slots` (`SlotUid` or `LbSlotUid`); this crate
//!   holds no range.
//! - **The check before systemd:** the uid must be a slot of the pool; anything else, root and the other pool's slots
//!   included, is refused here and no child runs. The polkit rule is the second, independent check.
//! - **The call:** `/usr/bin/systemctl --no-ask-password <verb> <unit>`, by absolute path, with a cleared
//!   environment, a fixed argv, no shell and a bounded wait (the agent's `footprint/host.rs` pattern). systemctl makes
//!   the StartUnit, StopUnit or KillUnit call on the system bus, which polkit authorizes with the verbs `start`,
//!   `stop` and `kill` (kit `wp-m0-15-tierp2`, T-02 and T-03).
//! - **Kill** is `SIGKILL` to every process of the unit (`--kill-whom=all`); a graceful end is `stop`.
//!
//! Blocking: a caller on the async runtime runs these under `spawn_blocking`. Nothing here writes a userdb record:
//! the records are static (`packaging/storage/libexec/nv-stx-worker-slots-userdb`) and a slot's release touches none.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_extension_api::errors::ExtError;

use super::{HostGrant, PinnedExecutable, UnitControl, UnitTarget, start_in_unit};
use crate::supervisor::{BindingConfigOffer, LiveWorker, WorkerKey, WorkerLauncher};

/// systemctl, by absolute path (never looked up on `PATH`).
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// How long one request may take before the child is killed and the request reported as timed out.
const TIMEOUT: Duration = Duration::from_secs(30);

/// How often the wait polls the child.
const POLL: Duration = Duration::from_millis(10);

/// The most stderr kept for a refusal.
const STDERR_BYTES: u64 = 4096;

/// How long the broker waits for a started unit's launcher to connect. An implementation bound: systemd has already
/// executed the launcher when `start` returns (`Type=exec`), so this covers only its connect.
pub const ACCEPT_DEADLINE: Duration = Duration::from_secs(10);

/// One broker's pool of worker slots.
#[derive(Debug, Clone, Copy)]
pub struct SlotPool {
    /// The slot's unit name, or `None` when the uid is not a slot of this pool.
    unit_of: fn(u32) -> Option<String>,
    /// The directory of the broker's per-slot sockets, `<dir>/<uid>.sock`.
    socket_dir: &'static str,
}

impl SlotPool {
    /// A pool whose range check and unit names are `unit_of`, with its broker sockets in `socket_dir`.
    #[must_use]
    pub const fn new(unit_of: fn(u32) -> Option<String>, socket_dir: &'static str) -> Self {
        Self {
            unit_of,
            socket_dir,
        }
    }

    /// The unit of slot `uid`, or `None` when `uid` is not a slot of this pool.
    #[must_use]
    pub fn unit(&self, uid: u32) -> Option<String> {
        (self.unit_of)(uid)
    }

    /// The broker socket of slot `uid`, `<socket_dir>/<uid>.sock`.
    #[must_use]
    pub fn socket(&self, uid: u32) -> PathBuf {
        Path::new(self.socket_dir).join(format!("{uid}.sock"))
    }
}

/// What the broker asks systemd to do with a worker unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Start,
    Stop,
    Kill,
}

/// Why a request did not complete.
#[derive(Debug, PartialEq, Eq)]
pub enum WorkerUnitError {
    /// The uid is not a slot of the pool (root, every out-of-range uid, the other pool's slots); nothing was run.
    NotASlot(u32),
    /// systemctl did not start.
    Spawn(std::io::ErrorKind),
    /// systemctl did not finish within the bound; it was killed. The unit's state is unknown.
    Timeout,
    /// systemctl exited non-zero (polkit's "Access denied", a failed start, an unknown unit) or by a signal.
    Refused { code: Option<i32>, stderr: String },
}

/// Starts, stops and kills the worker units of one pool.
#[derive(Debug, Clone)]
pub struct WorkerUnits {
    pool: SlotPool,
    /// The program and any leading arguments; `[SYSTEMCTL]` in production.
    program: Vec<OsString>,
    timeout: Duration,
}

impl WorkerUnits {
    /// The production client of `pool`: `/usr/bin/systemctl`.
    #[must_use]
    pub fn system(pool: SlotPool) -> Self {
        Self {
            pool,
            program: vec![OsString::from(SYSTEMCTL)],
            timeout: TIMEOUT,
        }
    }

    /// Starts slot `uid`'s unit.
    ///
    /// # Errors
    /// See [`WorkerUnitError`].
    pub fn start(&self, uid: u32) -> Result<(), WorkerUnitError> {
        self.request(Verb::Start, uid)
    }

    /// Stops slot `uid`'s unit.
    ///
    /// # Errors
    /// See [`WorkerUnitError`].
    pub fn stop(&self, uid: u32) -> Result<(), WorkerUnitError> {
        self.request(Verb::Stop, uid)
    }

    /// Kills every process of slot `uid`'s unit with `SIGKILL`.
    ///
    /// # Errors
    /// See [`WorkerUnitError`].
    pub fn kill(&self, uid: u32) -> Result<(), WorkerUnitError> {
        self.request(Verb::Kill, uid)
    }

    /// The systemctl arguments for `verb` on `unit`; nothing in them comes from outside but the checked slot's unit.
    fn args(verb: Verb, unit: String) -> Vec<String> {
        let mut args = vec!["--no-ask-password".to_owned()];
        match verb {
            Verb::Start => args.push("start".to_owned()),
            Verb::Stop => args.push("stop".to_owned()),
            Verb::Kill => args.extend([
                "kill".to_owned(),
                "--kill-whom=all".to_owned(),
                "--signal=SIGKILL".to_owned(),
            ]),
        }
        args.push(unit);
        args
    }

    fn request(&self, verb: Verb, uid: u32) -> Result<(), WorkerUnitError> {
        // the slot check comes first: a uid outside the pool, root included, never reaches systemd
        let unit = self.pool.unit(uid).ok_or(WorkerUnitError::NotASlot(uid))?;
        let (program, lead) = self
            .program
            .split_first()
            .ok_or(WorkerUnitError::Spawn(std::io::ErrorKind::NotFound))?;
        let mut child = Command::new(program)
            .args(lead)
            .args(Self::args(verb, unit))
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| WorkerUnitError::Spawn(e.kind()))?;
        // stderr is drained on its own thread, so a chatty child never blocks on a full pipe
        let stderr = child.stderr.take().map(|err| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = err.take(STDERR_BYTES).read_to_end(&mut buf);
                String::from_utf8_lossy(&buf).into_owned()
            })
        });
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < self.timeout => std::thread::sleep(POLL),
                Ok(None) | Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(WorkerUnitError::Timeout);
                }
            }
        };
        if status.success() {
            return Ok(());
        }
        let stderr = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
        Err(WorkerUnitError::Refused {
            code: status.code(),
            stderr,
        })
    }
}

/// systemd as the extension host's unit control (SEAM-16 §12.2 R-02, R-04): start is `StartUnit`, end is `KillUnit`
/// (`SIGKILL`, the whole unit) then `StopUnit`.
impl UnitControl for WorkerUnits {
    fn start(&self, uid: u32) -> std::io::Result<()> {
        WorkerUnits::start(self, uid).map_err(|e| std::io::Error::other(format!("{e:?}")))
    }

    fn end(&self, uid: u32) {
        // kill first: stop alone would wait out the worker's own shutdown
        if let Err(e) = self.kill(uid) {
            tracing::warn!(uid, error = ?e, "worker unit: kill failed");
        }
        if let Err(e) = self.stop(uid) {
            tracing::warn!(uid, error = ?e, "worker unit: stop failed");
        }
    }
}

/// The production worker launcher (SEAM-16 §12.2; SEAM-19 §3.5): one slot's unit, started through systemd and
/// polkit, its launcher checked by uid and cgroup and served its executable. One slot serves one worker at a time,
/// which is all the supervisor runs.
pub struct SystemdLauncher {
    units: Arc<WorkerUnits>,
    target: UnitTarget,
    exe: Exe,
    grants: Option<GrantResolver>,
}

/// What a [`SystemdLauncher`] serves.
enum Exe {
    /// A bare executable whose bytes must be the key's digest (the development worker, `[dev_worker]`).
    Bare(PathBuf),
    /// One release's entrypoint (S2.7 3e): its bytes must be the release manifest's entry, and it serves only keys
    /// that pin that release.
    Release(PinnedExecutable),
}

/// (S4.23 piece B) The host grant of the worker a key names, read at each launch: `None` grants nothing (every host
/// call denied).
pub type GrantResolver = Arc<dyn Fn(&WorkerKey) -> Option<HostGrant> + Send + Sync>;

impl SystemdLauncher {
    /// The launcher of slot `uid` of `units`' pool, serving `exe`.
    ///
    /// # Errors
    /// [`WorkerUnitError::NotASlot`] when `uid` is not a slot of the pool.
    pub fn new(units: WorkerUnits, uid: u32, exe: PathBuf) -> Result<Self, WorkerUnitError> {
        let unit = units.pool.unit(uid).ok_or(WorkerUnitError::NotASlot(uid))?;
        let socket = units.pool.socket(uid);
        Ok(Self {
            units: Arc::new(units),
            target: UnitTarget { uid, unit, socket },
            exe: Exe::Bare(exe),
            grants: None,
        })
    }

    /// The launcher of slot `uid` of `units`' pool, serving the release entrypoint `exe` (S2.7 3e): a key that pins
    /// another release starts nothing.
    ///
    /// # Errors
    /// [`WorkerUnitError::NotASlot`] when `uid` is not a slot of the pool.
    pub fn for_release(
        units: WorkerUnits,
        uid: u32,
        exe: PinnedExecutable,
    ) -> Result<Self, WorkerUnitError> {
        let mut l = Self::new(units, uid, PathBuf::new())?;
        l.exe = Exe::Release(exe);
        Ok(l)
    }

    /// This launcher with each worker's host policy from `grants` (S4.23 piece B); without it, none.
    #[must_use]
    pub fn with_grants(mut self, grants: GrantResolver) -> Self {
        self.grants = Some(grants);
        self
    }

    /// The unit, uid and broker socket this launcher starts.
    #[must_use]
    pub fn target(&self) -> &UnitTarget {
        &self.target
    }
}

impl WorkerLauncher for SystemdLauncher {
    fn launch(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        let exe = match &self.exe {
            Exe::Bare(path) => PinnedExecutable::bare(path.clone(), key.digest),
            Exe::Release(e) if e.release == key.digest => e.clone(),
            // SEAM-16 INV-EXT-29: a release's launcher never starts a worker for a key that pins another release
            Exe::Release(_) => {
                tracing::warn!(unit = %self.target.unit, "worker unit: not started (the key pins another release)");
                return Err(ExtError::ProviderUnavailable);
            }
        };
        let control: Arc<dyn UnitControl> = self.units.clone();
        let grant = self.grants.as_ref().and_then(|g| g(key));
        match start_in_unit(control, &self.target, &exe, ACCEPT_DEADLINE, config, grant) {
            Ok(w) => {
                if w.refused_peers() > 0 {
                    // a peer that was not the unit's launcher was refused and dropped (SEAM-19 §3.4)
                    tracing::warn!(unit = %self.target.unit, refused = w.refused_peers(), "worker unit: refused peers on the broker socket");
                }
                tracing::info!(unit = %self.target.unit, pid = w.pid(), "worker unit: started and serving");
                Ok(Box::new(w))
            }
            Err(e) => {
                // the supervisor answers EXT_PROVIDER_UNAVAILABLE and backs off; the reason is only here
                tracing::warn!(unit = %self.target.unit, error = ?e, "worker unit: not started");
                Err(ExtError::ProviderUnavailable)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // unit tests; SEAM-01 §3.11
mod tests {
    use super::*;

    /// A test pool with storage's range and unit name (the services' own pools are tested in their crates).
    fn test_unit(uid: u32) -> Option<String> {
        (1_000_000..=1_001_023)
            .contains(&uid)
            .then(|| format!("nvstx-worker@{uid}.service"))
    }

    const POOL: SlotPool = SlotPool::new(test_unit, "/run/nv-stx/workers");

    /// A scratch directory holding a stand-in systemctl: `/bin/sh <script>`, so no freshly written file is ever
    /// exec'd (no ETXTBSY race with other tests' forks). The script appends its arguments and `HOME` to `calls`.
    fn fake(tag: &str, body: &str) -> (WorkerUnits, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("nvstx-worker-units-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("systemctl.sh");
        std::fs::write(
            &script,
            format!(
                "printf '%s|HOME=%s\\n' \"$*\" \"${{HOME-unset}}\" >> '{}'\n{body}\n",
                dir.join("calls").display()
            ),
        )
        .unwrap();
        let units = WorkerUnits {
            pool: POOL,
            program: vec![OsString::from("/bin/sh"), script.into_os_string()],
            timeout: Duration::from_secs(10),
        };
        (units, dir)
    }

    fn calls(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("calls"))
            .map(|s| s.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    #[test]
    fn deny_root_and_out_of_range_uids_never_reach_systemd() {
        let (units, dir) = fake("deny", "exit 0");
        for uid in [0, 1, 995, 65534, 999_999, 1_001_024, 1_065_535, u32::MAX] {
            assert_eq!(
                units.start(uid),
                Err(WorkerUnitError::NotASlot(uid)),
                "start {uid}"
            );
            assert_eq!(
                units.stop(uid),
                Err(WorkerUnitError::NotASlot(uid)),
                "stop {uid}"
            );
            assert_eq!(
                units.kill(uid),
                Err(WorkerUnitError::NotASlot(uid)),
                "kill {uid}"
            );
        }
        assert!(calls(&dir).is_empty(), "no child ran: {:?}", calls(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn allow_an_in_range_slot_is_started_and_killed() {
        let (units, dir) = fake("allow", "exit 0");
        for uid in [1_000_000, 1_001_023] {
            assert_eq!(units.start(uid), Ok(()));
            assert_eq!(units.kill(uid), Ok(()));
            assert_eq!(units.stop(uid), Ok(()));
        }
        // the exact argv systemd sees, and a cleared environment (HOME unset in the child)
        assert_eq!(
            calls(&dir),
            [
                "--no-ask-password start nvstx-worker@1000000.service|HOME=unset",
                "--no-ask-password kill --kill-whom=all --signal=SIGKILL nvstx-worker@1000000.service|HOME=unset",
                "--no-ask-password stop nvstx-worker@1000000.service|HOME=unset",
                "--no-ask-password start nvstx-worker@1001023.service|HOME=unset",
                "--no-ask-password kill --kill-whom=all --signal=SIGKILL nvstx-worker@1001023.service|HOME=unset",
                "--no-ask-password stop nvstx-worker@1001023.service|HOME=unset",
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_refusal_by_systemd_or_polkit_is_an_error_with_its_stderr() {
        let (units, dir) = fake(
            "refused",
            "echo 'Failed to start nvstx-worker@1000000.service: Access denied' >&2\nexit 4",
        );
        match units.start(1_000_000) {
            Err(WorkerUnitError::Refused { code, stderr }) => {
                assert_eq!(code, Some(4));
                assert!(stderr.contains("Access denied"), "{stderr}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_hung_systemctl_is_killed_and_reported_as_a_timeout() {
        let (mut units, dir) = fake("timeout", "exec /bin/sleep 30");
        units.timeout = Duration::from_millis(200);
        let t = Instant::now();
        assert_eq!(units.stop(1_000_000), Err(WorkerUnitError::Timeout));
        assert!(t.elapsed() < Duration::from_secs(5));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The unit control ends a unit with kill (SIGKILL, the whole unit) and then stop, in that order, and a refused
    /// start is an error (the supervisor answers EXT_PROVIDER_UNAVAILABLE).
    #[test]
    fn unit_control_ends_with_kill_then_stop_and_reports_a_refused_start() {
        let (units, dir) = fake("control", "exit 0");
        assert!(UnitControl::start(&units, 1_000_000).is_ok());
        UnitControl::end(&units, 1_000_000);
        assert_eq!(
            calls(&dir),
            [
                "--no-ask-password start nvstx-worker@1000000.service|HOME=unset",
                "--no-ask-password kill --kill-whom=all --signal=SIGKILL nvstx-worker@1000000.service|HOME=unset",
                "--no-ask-password stop nvstx-worker@1000000.service|HOME=unset",
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
        let (units, dir) = fake("control-refused", "exit 4");
        assert!(UnitControl::start(&units, 1_000_000).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// DENY (SEAM-16 INV-EXT-29): an executable that is not the key's release starts no unit: systemctl is never
    /// run, and the gate answers EXT_PROVIDER_UNAVAILABLE.
    #[test]
    fn deny_the_systemd_launcher_starts_nothing_for_a_wrong_release() {
        let (units, dir) = fake("launcher", "exit 0");
        let launcher = SystemdLauncher::new(units, 1_000_000, dir.join("systemctl.sh")).unwrap();
        let key = WorkerKey {
            binding: [0; 16],
            generation: 1,
            digest: [0x5a; 32],
            namespace: None,
        };
        assert!(matches!(
            launcher.launch(&key, &BindingConfigOffer::default()),
            Err(ExtError::ProviderUnavailable)
        ));
        assert!(calls(&dir).is_empty(), "{:?}", calls(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// DENY (S2.7 3e, INV-EXT-29): a release's launcher starts nothing for a key that pins another release, and
    /// nothing for its own release when the executable's bytes are not the manifest's entry; systemctl never runs.
    #[test]
    fn deny_a_release_launcher_starts_nothing_for_another_release_or_other_bytes() {
        let (units, dir) = fake("launcher-release", "exit 0");
        let exe = dir.join("systemctl.sh");
        let launcher = SystemdLauncher::for_release(
            units,
            1_000_000,
            PinnedExecutable::of_release(exe, [0x11; 32], [0x22; 32]),
        )
        .unwrap();
        for digest in [[0x33; 32], [0x22; 32]] {
            let key = WorkerKey {
                binding: [2; 16],
                generation: 1,
                digest,
                namespace: None,
            };
            assert!(matches!(
                launcher.launch(&key, &BindingConfigOffer::default()),
                Err(ExtError::ProviderUnavailable)
            ));
        }
        assert!(calls(&dir).is_empty(), "{:?}", calls(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// DENY (S4.23 slice 1b, fail closed): a binding's settings the broker would refuse (here not a JSON object) start
    /// no unit, even for the right release: systemctl is never run, and the gate answers EXT_PROVIDER_UNAVAILABLE.
    #[test]
    fn deny_the_systemd_launcher_starts_nothing_for_unreadable_settings() {
        let (units, dir) = fake("launcher-config", "exit 0");
        let exe = dir.join("systemctl.sh");
        let d =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &std::fs::read(&exe).unwrap());
        let mut digest = [0u8; 32];
        digest.copy_from_slice(d.as_ref());
        let launcher = SystemdLauncher::new(units, 1_000_000, exe).unwrap();
        let key = WorkerKey {
            binding: [1; 16],
            generation: 1,
            digest,
            namespace: None,
        };
        for bad in [&b"[]"[..], b"\xff{", b""] {
            let config = BindingConfigOffer {
                settings_json: bad.to_vec(),
            };
            assert!(matches!(
                launcher.launch(&key, &config),
                Err(ExtError::ProviderUnavailable)
            ));
        }
        assert!(calls(&dir).is_empty(), "{:?}", calls(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The launcher's target comes from the pool: its unit and its socket in the pool's directory; a uid outside the
    /// pool builds no launcher.
    #[test]
    fn the_launcher_target_is_the_pools_unit_and_socket() {
        let lb = SlotPool::new(
            |uid| (uid == 1_065_536).then(|| format!("nvstx-lbworker@{uid}.service")),
            "/run/nv-stx/lbworkers",
        );
        let l =
            SystemdLauncher::new(WorkerUnits::system(lb), 1_065_536, PathBuf::from("/x")).unwrap();
        assert_eq!(l.target().uid, 1_065_536);
        assert_eq!(l.target().unit, "nvstx-lbworker@1065536.service");
        assert_eq!(
            l.target().socket,
            Path::new("/run/nv-stx/lbworkers/1065536.sock")
        );
        assert!(matches!(
            SystemdLauncher::new(WorkerUnits::system(lb), 1_000_000, PathBuf::from("/x")),
            Err(WorkerUnitError::NotASlot(1_000_000))
        ));
    }

    #[test]
    fn the_production_client_is_systemctl_by_absolute_path() {
        assert_eq!(
            WorkerUnits::system(POOL).program,
            [OsString::from("/usr/bin/systemctl")]
        );
        assert_eq!(WorkerUnits::system(POOL).timeout, TIMEOUT);
    }
}
