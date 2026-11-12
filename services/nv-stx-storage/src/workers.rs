//! Worker units (SEAM-19 §3.5, OD-DEP-06; SEAM-16 §12.2 R-02): storage starts, stops and kills
//! `nvstx-worker@<uid>.service` through systemd. It holds no capability for this. The polkit rule
//! `50-nv-stx-worker.rules` lets `nvstx-storage` do exactly these three verbs on an in-range unit, and nothing else.
//!
//! - **The check before systemd:** the uid must be a slot (`nv_stx_config::worker_slots::SlotUid`, [1000000,
//!   1001023]); anything else, root included, is refused here and no child runs. The polkit rule is the second,
//!   independent check.
//! - **The call:** `/usr/bin/systemctl --no-ask-password <verb> nvstx-worker@<uid>.service`, by absolute path, with a
//!   cleared environment, a fixed argv, no shell and a bounded wait (the agent's `footprint/host.rs` pattern).
//!   systemctl makes the StartUnit, StopUnit or KillUnit call on the system bus, which polkit authorizes with the
//!   verbs `start`, `stop` and `kill` (kit `wp-m0-15-tierp2`, T-02 and T-03).
//! - **Kill** is `SIGKILL` to every process of the unit (`--kill-whom=all`); a graceful end is `stop`.
//!
//! Blocking: a caller on the async runtime runs these under `spawn_blocking`. Nothing here writes a userdb record:
//! the records are static (`packaging/storage/libexec/nv-stx-worker-slots-userdb`) and a slot's release touches none.

use std::ffi::OsString;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nv_stx_config::worker_slots::SlotUid;

/// systemctl, by absolute path (never looked up on `PATH`).
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// How long one request may take before the child is killed and the request reported as timed out.
const TIMEOUT: Duration = Duration::from_secs(30);

/// How often the wait polls the child.
const POLL: Duration = Duration::from_millis(10);

/// The most stderr kept for a refusal.
const STDERR_BYTES: u64 = 4096;

/// What storage asks systemd to do with a worker unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verb {
    Start,
    Stop,
    Kill,
}

/// Why a request did not complete.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WorkerUnitError {
    /// The uid is not a worker slot (root and every out-of-range uid); nothing was run.
    NotASlot(u32),
    /// systemctl did not start.
    Spawn(std::io::ErrorKind),
    /// systemctl did not finish within the bound; it was killed. The unit's state is unknown.
    Timeout,
    /// systemctl exited non-zero (polkit's "Access denied", a failed start, an unknown unit) or by a signal.
    Refused { code: Option<i32>, stderr: String },
}

/// Starts, stops and kills worker units.
#[derive(Debug, Clone)]
pub(crate) struct WorkerUnits {
    /// The program and any leading arguments; `[SYSTEMCTL]` in production.
    program: Vec<OsString>,
    timeout: Duration,
}

impl WorkerUnits {
    /// The production client: `/usr/bin/systemctl`.
    pub(crate) fn system() -> Self {
        Self {
            program: vec![OsString::from(SYSTEMCTL)],
            timeout: TIMEOUT,
        }
    }

    pub(crate) fn start(&self, uid: u32) -> Result<SlotUid, WorkerUnitError> {
        self.request(Verb::Start, uid)
    }

    pub(crate) fn stop(&self, uid: u32) -> Result<SlotUid, WorkerUnitError> {
        self.request(Verb::Stop, uid)
    }

    pub(crate) fn kill(&self, uid: u32) -> Result<SlotUid, WorkerUnitError> {
        self.request(Verb::Kill, uid)
    }

    /// The systemctl arguments for `verb` on `slot`'s unit; nothing in them comes from outside but the checked slot.
    fn args(verb: Verb, slot: SlotUid) -> Vec<String> {
        let unit = slot.unit_name();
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

    fn request(&self, verb: Verb, uid: u32) -> Result<SlotUid, WorkerUnitError> {
        // the slot check comes first: a uid outside the range, root included, never reaches systemd
        let slot = SlotUid::new(uid).ok_or(WorkerUnitError::NotASlot(uid))?;
        let (program, lead) = self
            .program
            .split_first()
            .ok_or(WorkerUnitError::Spawn(std::io::ErrorKind::NotFound))?;
        let mut child = Command::new(program)
            .args(lead)
            .args(Self::args(verb, slot))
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
            return Ok(slot);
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
impl nv_stx_extension::sandbox::unit_launch::UnitControl for WorkerUnits {
    fn start(&self, uid: u32) -> std::io::Result<()> {
        WorkerUnits::start(self, uid)
            .map(|_| ())
            .map_err(|e| std::io::Error::other(format!("{e:?}")))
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

/// How long storage waits for a started unit's launcher to connect. An implementation bound: systemd has already
/// executed the launcher when `start` returns (`Type=exec`), so this covers only its connect.
pub(crate) const ACCEPT_DEADLINE: Duration = Duration::from_secs(10);

/// The production worker launcher (SEAM-16 §12.2; SEAM-19 §3.5): one slot's `nvstx-worker@<uid>.service`, started
/// through systemd and polkit, its launcher checked by uid and cgroup and served `exe` (whose bytes must be the
/// key's digest). One slot serves one worker at a time, which is all the supervisor runs.
pub(crate) struct SystemdLauncher {
    units: std::sync::Arc<WorkerUnits>,
    target: nv_stx_extension::sandbox::unit_launch::UnitTarget,
    exe: std::path::PathBuf,
}

impl SystemdLauncher {
    pub(crate) fn new(units: WorkerUnits, slot: SlotUid, exe: std::path::PathBuf) -> Self {
        Self {
            units: std::sync::Arc::new(units),
            target: nv_stx_extension::sandbox::unit_launch::UnitTarget {
                uid: slot.get(),
                unit: slot.unit_name(),
                socket: nv_stx_extension::sandbox::unit_launch::socket_path(slot.get()),
            },
            exe,
        }
    }
}

impl nv_stx_extension::supervisor::WorkerLauncher for SystemdLauncher {
    fn launch(
        &self,
        key: &nv_stx_extension::supervisor::WorkerKey,
    ) -> Result<
        Box<dyn nv_stx_extension::supervisor::LiveWorker>,
        nv_stx_extension_api::errors::ExtError,
    > {
        let control: std::sync::Arc<dyn nv_stx_extension::sandbox::unit_launch::UnitControl> =
            self.units.clone();
        match nv_stx_extension::sandbox::unit_launch::start_in_unit(
            control,
            &self.target,
            &self.exe,
            key.digest,
            ACCEPT_DEADLINE,
        ) {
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
                Err(nv_stx_extension_api::errors::ExtError::ProviderUnavailable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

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
            assert_eq!(units.start(uid).map(SlotUid::get), Ok(uid));
            assert_eq!(units.kill(uid).map(SlotUid::get), Ok(uid));
            assert_eq!(units.stop(uid).map(SlotUid::get), Ok(uid));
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

    /// t2b-2: the unit control ends a unit with kill (SIGKILL, the whole unit) and then stop, in that order, and a
    /// refused start is an error (the supervisor answers EXT_PROVIDER_UNAVAILABLE).
    #[test]
    fn unit_control_ends_with_kill_then_stop_and_reports_a_refused_start() {
        use nv_stx_extension::sandbox::unit_launch::UnitControl;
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

    /// t2b-2 DENY (SEAM-16 INV-EXT-29): an executable that is not the key's release starts no unit: systemctl is
    /// never run, and the gate answers EXT_PROVIDER_UNAVAILABLE.
    #[test]
    fn deny_the_systemd_launcher_starts_nothing_for_a_wrong_release() {
        use nv_stx_extension::supervisor::{WorkerKey, WorkerLauncher};
        let (units, dir) = fake("launcher", "exit 0");
        let launcher = SystemdLauncher::new(
            units,
            SlotUid::new(1_000_000).unwrap(),
            dir.join("systemctl.sh"),
        );
        let key = WorkerKey {
            binding: [0; 16],
            generation: 1,
            digest: [0x5a; 32],
        };
        assert!(matches!(
            launcher.launch(&key),
            Err(nv_stx_extension_api::errors::ExtError::ProviderUnavailable)
        ));
        assert!(calls(&dir).is_empty(), "{:?}", calls(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_production_client_is_systemctl_by_absolute_path() {
        assert_eq!(
            WorkerUnits::system().program,
            [OsString::from("/usr/bin/systemctl")]
        );
        assert_eq!(WorkerUnits::system().timeout, TIMEOUT);
    }
}
