//! Worker units (SEAM-19 §3.5, OD-DEP-06; SEAM-16 §12.2 R-02; OD-EXT-04 (a)): a broker starts, stops and kills its
//! slots' worker units through systemd. It holds no capability for this and runs no systemctl itself: it asks its
//! role's root helper `nv-stx-worker-ctl` over the pool's socket ([`super::worker_ctl`]; S4.23 task 5), one path on
//! every polkit version (polkit 0.105 runs no JavaScript rule, so the broker's own call was refused there). The helper
//! does exactly these three verbs on an in-range unit of its own pool for its own pool's account, and nothing else:
//! nv-stx-storage's `nvstx-worker@<uid>.service` on `/run/nv-stx/worker-ctl/storage.sock`, nv-stx-lb's
//! `nvstx-lbworker@<uid>.service` on `/run/nv-stx/worker-ctl/lb.sock`.
//!
//! - **The pool** ([`SlotPool`]) is the broker's one range check and names each slot's unit, broker socket and the
//!   helper's socket. The service builds it from its own slot type in `nv_stx_config::worker_slots` (`SlotUid` or
//!   `LbSlotUid`); this crate holds no range.
//! - **The check before the helper:** the uid must be a slot of the pool; anything else, root and the other pool's
//!   slots included, is refused here and nothing is sent. The helper's own checks (peer account, request, its pool's
//!   range) are the second, independent ones.
//! - **The call:** one fixed-size request (verb and slot uid, never a unit name) and one fixed-size reply, within
//!   [`super::worker_ctl::REPLY_DEADLINE`]. The helper runs `/usr/bin/systemctl --no-ask-password <verb> <unit>`.
//! - **Kill** is `SIGKILL` to every process of the unit (`--kill-who=all`: systemd 249's spelling, which Ubuntu 22.04
//!   ships; `--kill-whom=` exists only from 252, and newer systemctl still parses `--kill-who=`); a graceful end is
//!   `stop`.
//!
//! Blocking: a caller on the async runtime runs these under `spawn_blocking`. Nothing here writes a userdb record:
//! the records are static (`packaging/storage/libexec/nv-stx-worker-slots-userdb`) and a slot's release touches none.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nv_stx_extension_api::errors::ExtError;

use super::worker_ctl::{self, Request, Status};
use super::{HostGrant, PinnedExecutable, UnitControl, UnitTarget, start_in_unit};
use crate::supervisor::{BindingConfigOffer, LiveWorker, WorkerKey, WorkerLauncher};

pub use super::worker_ctl::Verb;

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
    /// The pool's `nv-stx-worker-ctl` socket ([`worker_ctl::STORAGE_SOCKET`] or [`worker_ctl::LB_SOCKET`]).
    ctl_socket: &'static str,
}

impl SlotPool {
    /// A pool whose range check and unit names are `unit_of`, with its broker sockets in `socket_dir` and its units
    /// controlled through the helper on `ctl_socket`.
    #[must_use]
    pub const fn new(
        unit_of: fn(u32) -> Option<String>,
        socket_dir: &'static str,
        ctl_socket: &'static str,
    ) -> Self {
        Self {
            unit_of,
            socket_dir,
            ctl_socket,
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

    /// The pool's `nv-stx-worker-ctl` socket.
    #[must_use]
    pub fn ctl_socket(&self) -> &'static str {
        self.ctl_socket
    }
}

/// Why a request did not complete.
#[derive(Debug, PartialEq, Eq)]
pub enum WorkerUnitError {
    /// The uid is not a slot of the pool (root, every out-of-range uid, the other pool's slots); nothing was sent.
    NotASlot(u32),
    /// The helper's socket could not be reached, the exchange failed, or the reply was malformed. Whether the helper
    /// ran anything is unknown.
    Unreachable(std::io::ErrorKind),
    /// No reply within the bound, or systemctl did not finish within the helper's bound and was killed. The unit's
    /// state is unknown.
    Timeout,
    /// The helper refused the request (`status` [`Status::Peer`], [`Status::NotASlot`], [`Status::BadRequest`],
    /// [`Status::Unavailable`]: nothing ran), systemctl did not start ([`Status::Spawn`]), or systemctl exited non-zero
    /// ([`Status::Failed`], a failed start or an unknown unit; `code` its exit code, -1 for a signal).
    Refused { status: Status, code: i32 },
}

/// Starts, stops and kills the worker units of one pool.
#[derive(Debug, Clone)]
pub struct WorkerUnits {
    pool: SlotPool,
    /// The helper's socket: the pool's own in production.
    ctl: PathBuf,
    /// How long one request waits for the helper's reply.
    timeout: Duration,
}

impl WorkerUnits {
    /// The production client of `pool`: the pool's `nv-stx-worker-ctl` socket.
    #[must_use]
    pub fn system(pool: SlotPool) -> Self {
        Self {
            pool,
            ctl: PathBuf::from(pool.ctl_socket),
            timeout: worker_ctl::REPLY_DEADLINE,
        }
    }

    /// This client with the helper at `path` instead of the pool's socket: a stand-in helper's, for a service's own
    /// tests of its pool. It grants nothing: the real helper checks every request itself.
    #[must_use]
    pub fn with_ctl_socket(mut self, path: PathBuf) -> Self {
        self.ctl = path;
        self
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

    fn request(&self, verb: Verb, uid: u32) -> Result<(), WorkerUnitError> {
        // the slot check comes first: a uid outside the pool, root included, never reaches the helper
        if self.pool.unit(uid).is_none() {
            return Err(WorkerUnitError::NotASlot(uid));
        }
        let req = Request {
            verb,
            slot_uid: uid,
        };
        let reply =
            worker_ctl::request(&self.ctl, req, self.timeout).map_err(|e| match e.kind() {
                // the receive or send timeout ran out
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                    WorkerUnitError::Timeout
                }
                kind => WorkerUnitError::Unreachable(kind),
            })?;
        match reply.status {
            Status::Done => Ok(()),
            Status::Timeout => Err(WorkerUnitError::Timeout),
            status => Err(WorkerUnitError::Refused {
                status,
                code: reply.code,
            }),
        }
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

/// The production worker launcher (SEAM-16 §12.2; SEAM-19 §3.5): one slot's unit, started through systemd by the
/// role's `nv-stx-worker-ctl` helper, its launcher checked by uid and cgroup and served its executable. One slot serves one worker at a time,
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

    const POOL: SlotPool = SlotPool::new(
        test_unit,
        "/run/nv-stx/workers",
        "/run/nv-stx/worker-ctl/storage.sock",
    );

    /// A stand-in helper on `<dir>/ctl.sock`: it accepts `n` connections, records each request's raw bytes and answers
    /// each with `answer(request)` (`None`: no reply, the connection held for 2 s then closed), then waits 300 ms for
    /// one more connection, recorded too, so an unexpected request shows. `join` gives the records.
    struct Stub {
        units: WorkerUnits,
        dir: PathBuf,
        handle: std::thread::JoinHandle<Vec<Vec<u8>>>,
    }

    type Answer = fn(&[u8]) -> Option<Vec<u8>>;

    fn stub(tag: &str, n: usize, answer: Answer) -> Stub {
        use rustix::net::sockopt::{Timeout, set_socket_timeout};
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let dir =
            std::env::temp_dir().join(format!("nvstx-worker-units-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ctl.sock");
        let listener = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        rustix::net::bind(&listener, &SocketAddrUnix::new(&path).unwrap()).unwrap();
        rustix::net::listen(&listener, 8).unwrap();
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for i in 0..=n {
                let wait = if i < n {
                    Duration::from_secs(10)
                } else {
                    Duration::from_millis(300)
                };
                set_socket_timeout(&listener, Timeout::Recv, Some(wait)).unwrap();
                let Ok(conn) = rustix::net::accept(&listener) else {
                    break;
                };
                let mut buf = [0_u8; 64];
                let (len, _) =
                    rustix::net::recv(&conn, &mut buf, rustix::net::RecvFlags::empty()).unwrap();
                let got = buf[..len].to_vec();
                match answer(&got) {
                    Some(reply) => {
                        rustix::net::send(&conn, &reply, rustix::net::SendFlags::empty()).unwrap();
                    }
                    None => std::thread::sleep(Duration::from_secs(2)),
                }
                seen.push(got);
            }
            seen
        });
        let units = WorkerUnits {
            pool: POOL,
            ctl: path,
            timeout: Duration::from_secs(10),
        };
        Stub { units, dir, handle }
    }

    impl Stub {
        fn join(self) -> Vec<Vec<u8>> {
            let seen = self.handle.join().unwrap();
            std::fs::remove_dir_all(&self.dir).unwrap();
            seen
        }
    }

    fn done(_: &[u8]) -> Option<Vec<u8>> {
        Some(vec![0, 0, 0, 0, 0])
    }

    /// The exact request bytes, written out by hand: version 1, the verb byte, the slot uid little-endian.
    const START_1000000: [u8; 6] = [1, 1, 0x40, 0x42, 0x0f, 0x00];
    const STOP_1000000: [u8; 6] = [1, 2, 0x40, 0x42, 0x0f, 0x00];
    const KILL_1000000: [u8; 6] = [1, 3, 0x40, 0x42, 0x0f, 0x00];

    #[test]
    fn deny_root_and_out_of_range_uids_never_reach_the_helper() {
        let s = stub("deny", 0, done);
        let units = s.units.clone();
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
        let seen = s.join();
        assert!(seen.is_empty(), "nothing was sent: {seen:?}");
    }

    /// ALLOW: an in-range slot's start, kill and stop each send exactly one fixed request (no unit name), and the
    /// helper's Done is success.
    #[test]
    fn allow_an_in_range_slot_sends_the_fixed_request() {
        let s = stub("allow", 6, done);
        let units = s.units.clone();
        for uid in [1_000_000, 1_001_023] {
            assert_eq!(units.start(uid), Ok(()));
            assert_eq!(units.kill(uid), Ok(()));
            assert_eq!(units.stop(uid), Ok(()));
        }
        assert_eq!(
            s.join(),
            [
                START_1000000.to_vec(),
                KILL_1000000.to_vec(),
                STOP_1000000.to_vec(),
                vec![1, 1, 0x3f, 0x46, 0x0f, 0x00],
                vec![1, 3, 0x3f, 0x46, 0x0f, 0x00],
                vec![1, 2, 0x3f, 0x46, 0x0f, 0x00],
            ]
        );
    }

    /// DENY: each refusal the helper answers stays a refusal with its status and code; the helper's timeout is a
    /// timeout.
    #[test]
    fn a_refusal_by_the_helper_stays_a_refusal() {
        fn by_slot(req: &[u8]) -> Option<Vec<u8>> {
            // the slot's low byte picks the answer
            Some(match req.get(2) {
                Some(0x40) => vec![5, 0, 0, 0, 0], // Peer
                Some(0x41) => vec![6, 0, 0, 0, 0], // NotASlot
                Some(0x42) => vec![1, 4, 0, 0, 0], // Failed, systemctl exit 4
                Some(0x43) => vec![3, 0, 0, 0, 0], // Spawn
                Some(0x44) => vec![4, 0, 0, 0, 0], // BadRequest
                Some(0x45) => vec![7, 0, 0, 0, 0], // Unavailable
                _ => vec![2, 0, 0, 0, 0],          // Timeout
            })
        }
        let s = stub("refused", 7, by_slot);
        let units = s.units.clone();
        for (uid, status, code) in [
            (1_000_000, Status::Peer, 0),
            (1_000_001, Status::NotASlot, 0),
            (1_000_002, Status::Failed, 4),
            (1_000_003, Status::Spawn, 0),
            (1_000_004, Status::BadRequest, 0),
            (1_000_005, Status::Unavailable, 0),
        ] {
            assert_eq!(
                units.start(uid),
                Err(WorkerUnitError::Refused { status, code }),
                "{uid}"
            );
        }
        assert_eq!(units.stop(1_000_006), Err(WorkerUnitError::Timeout));
        assert_eq!(s.join().len(), 7);
    }

    /// DENY: a malformed reply, a reply of an unknown status, no reply at all and an absent helper socket are errors,
    /// never success.
    #[test]
    fn a_malformed_missing_or_absent_reply_is_an_error() {
        fn bad(req: &[u8]) -> Option<Vec<u8>> {
            Some(match req.get(2) {
                Some(0x40) => vec![0, 0, 0, 0],       // short
                Some(0x41) => vec![0, 0, 0, 0, 0, 0], // long
                Some(0x42) => vec![9, 0, 0, 0, 0],    // unknown status
                _ => Vec::new(),                      // empty
            })
        }
        let s = stub("malformed", 4, bad);
        let units = s.units.clone();
        for uid in [1_000_000, 1_000_001, 1_000_002, 1_000_003] {
            assert_eq!(
                units.start(uid),
                Err(WorkerUnitError::Unreachable(
                    std::io::ErrorKind::InvalidData
                )),
                "{uid}"
            );
        }
        s.join();
        let mut units = WorkerUnits::system(POOL);
        units.ctl =
            std::env::temp_dir().join(format!("nvstx-no-such-ctl-{}.sock", std::process::id()));
        assert_eq!(
            units.start(1_000_000),
            Err(WorkerUnitError::Unreachable(std::io::ErrorKind::NotFound))
        );
    }

    /// A helper that never answers is a timeout at the client's bound.
    #[test]
    fn a_silent_helper_is_a_timeout() {
        let s = stub("silent", 1, |_| None);
        let mut units = s.units.clone();
        units.timeout = Duration::from_millis(200);
        let t = std::time::Instant::now();
        assert_eq!(units.stop(1_000_000), Err(WorkerUnitError::Timeout));
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(s.join(), [STOP_1000000.to_vec()]);
    }

    /// The unit control ends a unit with kill (SIGKILL, the whole unit) and then stop, in that order, and a refused
    /// start is an error (the supervisor answers EXT_PROVIDER_UNAVAILABLE).
    #[test]
    fn unit_control_ends_with_kill_then_stop_and_reports_a_refused_start() {
        let s = stub("control", 3, done);
        let units = s.units.clone();
        assert!(UnitControl::start(&units, 1_000_000).is_ok());
        UnitControl::end(&units, 1_000_000);
        assert_eq!(
            s.join(),
            [
                START_1000000.to_vec(),
                KILL_1000000.to_vec(),
                STOP_1000000.to_vec()
            ]
        );
        let s = stub("control-refused", 1, |_| Some(vec![1, 4, 0, 0, 0]));
        assert!(UnitControl::start(&s.units, 1_000_000).is_err());
        s.join();
    }

    /// A scratch executable for the launcher tests (never run: each test refuses before any start).
    fn exe(s: &Stub) -> PathBuf {
        let p = s.dir.join("worker.bin");
        std::fs::write(&p, b"not a worker").unwrap();
        p
    }

    /// DENY (SEAM-16 INV-EXT-29): an executable that is not the key's release starts no unit: the helper is never
    /// asked, and the gate answers EXT_PROVIDER_UNAVAILABLE.
    #[test]
    fn deny_the_systemd_launcher_starts_nothing_for_a_wrong_release() {
        let s = stub("launcher", 0, done);
        let launcher = SystemdLauncher::new(s.units.clone(), 1_000_000, exe(&s)).unwrap();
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
        let seen = s.join();
        assert!(seen.is_empty(), "{seen:?}");
    }

    /// DENY (S2.7 3e, INV-EXT-29): a release's launcher starts nothing for a key that pins another release, and
    /// nothing for its own release when the executable's bytes are not the manifest's entry; the helper is never
    /// asked.
    #[test]
    fn deny_a_release_launcher_starts_nothing_for_another_release_or_other_bytes() {
        let s = stub("launcher-release", 0, done);
        let exe = exe(&s);
        let launcher = SystemdLauncher::for_release(
            s.units.clone(),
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
        let seen = s.join();
        assert!(seen.is_empty(), "{seen:?}");
    }

    /// DENY (S4.23 slice 1b, fail closed): a binding's settings the broker would refuse (here not a JSON object) start
    /// no unit, even for the right release: the helper is never asked, and the gate answers EXT_PROVIDER_UNAVAILABLE.
    #[test]
    fn deny_the_systemd_launcher_starts_nothing_for_unreadable_settings() {
        let s = stub("launcher-config", 0, done);
        let exe = exe(&s);
        let d =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &std::fs::read(&exe).unwrap());
        let mut digest = [0u8; 32];
        digest.copy_from_slice(d.as_ref());
        let launcher = SystemdLauncher::new(s.units.clone(), 1_000_000, exe).unwrap();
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
        let seen = s.join();
        assert!(seen.is_empty(), "{seen:?}");
    }

    /// The launcher's target comes from the pool: its unit and its socket in the pool's directory; a uid outside the
    /// pool builds no launcher.
    #[test]
    fn the_launcher_target_is_the_pools_unit_and_socket() {
        let lb = SlotPool::new(
            |uid| (uid == 1_065_536).then(|| format!("nvstx-lbworker@{uid}.service")),
            "/run/nv-stx/lbworkers",
            worker_ctl::LB_SOCKET,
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

    /// The production client asks the pool's own helper socket, within the client's bound, and runs nothing itself.
    #[test]
    fn the_production_client_is_the_pools_helper_socket() {
        let units = WorkerUnits::system(POOL);
        assert_eq!(units.ctl, Path::new("/run/nv-stx/worker-ctl/storage.sock"));
        assert_eq!(units.timeout, worker_ctl::REPLY_DEADLINE);
        assert_eq!(POOL.ctl_socket(), worker_ctl::STORAGE_SOCKET);
    }
}
