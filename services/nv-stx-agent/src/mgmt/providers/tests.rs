//! S1.18 slice 1 (R3), the supervisor over a real Unix socket in a temporary bed, with CP-023's own serve loop
//! (`nv_stx_cp_023_admin::provider`) on a thread as the provider. ALLOW: hosted and up is `running`; a provider that
//! goes away is `unavailable`, and `running` again within the backoff once it is back. DENY: nothing hosted never
//! dials (a counting listener sees no connection); a HELLO digest other than the admitted release `<d>` (S1.18 slice
//! 2a, R-D: the `releases/<d>` directory name, never an executable hash), another provider account, and a missing or
//! unadmitted release are each `unavailable`, never `running`.
//!
//! WP-D3-21 slice 3: the same for CP-020's management session, with CP-020's own management session function
//! (`nv_stx_cp_020_rack_telemetry::provider::serve_mgmt_one`, which its main's loop runs for every session on
//! `mgmt.sock`) as the provider and the independent oracle of the family and the account. CP-020's admitted release
//! comes from the same rule as CP-023's (its own `installations/cp-020/active -> ../../releases/<d20>`); without one
//! nothing is dialled. The agent dials only `provider-mgmt/cp-020/mgmt.sock` (a counting listener on
//! `providers/cp-020/nvpv.sock` sees nothing); a provider of another family there, or one whose HELLO adds another
//! family, is never `running`; the two instances are independent.

use super::*;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::time::Instant;

use nv_stx_cp_020_rack_telemetry::provider as cp020;
use nv_stx_cp_023_admin::provider::{self as cp023, ProviderConfig};

use crate::release::tests::{D, lay_out};

/// CP-020's release name in the bed: a digest the test chose (another release than CP-023's [`D`]), so the oracle is
/// this constant, not the walker.
const D20: &str = "2fcfed6f65261bf3d79f5cde883e79f97e4e2e5e74fded5812dea42551ebd3e9";

/// CP-020's entrypoint, written here independently of the table.
const CP020_ENTRYPOINT: &str = "nv-stx-cp-020-rack-telemetry";

/// CP-020's nvpv socket below the run directory: the agent must never dial it.
const CP020_NVPV: &str = "providers/cp-020/nvpv.sock";

/// CP-006's release name in the bed (S4.22 S2a): a third digest the test chose.
const D06: &str = "06c0ffee06c0ffee06c0ffee06c0ffee06c0ffee06c0ffee06c0ffee06c0ffee";

/// CP-006's entrypoint, written here independently of the table.
const CP006_ENTRYPOINT: &str = "nv-stx-cp-006-telemetry-export";

/// CP-006's family, written here independently of the table (SEAM-18 ruling Q1).
const CP006_FAMILY: &str = "nv-stx.telemetry-export.v1";

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A temporary bed: `releases/<D>/bin/nv-stx-cp-023-admin`, `installations/cp-023/active -> ../../releases/<D>`
/// (the shared layout of `release.rs`'s tests), CP-020's `releases/<D20>/bin/nv-stx-cp-020-rack-telemetry` and
/// `installations/cp-020/active -> ../../releases/<D20>`, and the run directories of the provider sockets. Removed on
/// drop.
struct Bed(PathBuf);

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bed(tag: &str) -> Bed {
    let d = std::env::temp_dir().join(format!(
        "sup-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    lay_out(&d, &[]);
    // WP-D3-21 slice 3: CP-020's own release, laid out by the same rule (umask-proof: 0555 entrypoint, 0755 dirs)
    let bin = d.join(format!("releases/{D20}/bin"));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join(CP020_ENTRYPOINT), b"exe").unwrap();
    std::fs::set_permissions(
        bin.join(CP020_ENTRYPOINT),
        std::fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    std::fs::create_dir_all(d.join("installations/cp-020")).unwrap();
    std::os::unix::fs::symlink(
        format!("../../releases/{D20}"),
        d.join("installations/cp-020/active"),
    )
    .unwrap();
    for p in [
        bin,
        d.join(format!("releases/{D20}")),
        d.join("installations/cp-020"),
    ] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // S4.22 S2a: CP-006's own release, by the same rule
    let bin06 = d.join(format!("releases/{D06}/bin"));
    std::fs::create_dir_all(&bin06).unwrap();
    std::fs::write(bin06.join(CP006_ENTRYPOINT), b"exe").unwrap();
    std::fs::set_permissions(
        bin06.join(CP006_ENTRYPOINT),
        std::fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    std::fs::create_dir_all(d.join("installations/cp-006")).unwrap();
    std::os::unix::fs::symlink(
        format!("../../releases/{D06}"),
        d.join("installations/cp-006/active"),
    )
    .unwrap();
    for p in [
        bin06,
        d.join(format!("releases/{D06}")),
        d.join("installations/cp-006"),
    ] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::create_dir_all(d.join("run/providers/cp-023")).unwrap();
    std::fs::create_dir_all(d.join("run/providers/cp-020")).unwrap();
    std::fs::create_dir_all(d.join("run/provider-mgmt/cp-020")).unwrap();
    std::fs::create_dir_all(d.join("run/providers/cp-006")).unwrap();
    Bed(d)
}

fn own_uid(b: &Bed) -> u32 {
    std::fs::metadata(&b.0).unwrap().uid()
}

/// The independent oracle: the bytes of a hex name the bed chose, decoded here, not through `release.rs`.
fn decode(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&name[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// CP-023's admitted release in the bed.
fn exe_digest() -> [u8; 32] {
    decode(D)
}

/// CP-020's admitted release in the bed.
fn exe020_digest() -> [u8; 32] {
    decode(D20)
}

/// CP-006's admitted release in the bed.
fn exe006_digest() -> [u8; 32] {
    decode(D06)
}

fn fast(b: &Bed, uid: u32) -> SupervisorConfig {
    fast_for(b, uid, &CP023)
}

fn fast_for(b: &Bed, uid: u32, spec: &'static ProviderSpec) -> SupervisorConfig {
    fast_at(&b.0, uid, spec)
}

fn fast_at(dir: &Path, uid: u32, spec: &'static ProviderSpec) -> SupervisorConfig {
    SupervisorConfig {
        backoff: Backoff {
            initial: Duration::from_millis(50),
            cap: Duration::from_millis(400),
        },
        ..SupervisorConfig::bed(dir, uid, spec)
    }
}

/// A [`ProviderSet`] over the bed, node.toml hosting `hosted`, with the fast backoff.
fn provider_set(b: &Bed, uid: u32, hosted: &[&str]) -> ProviderSet {
    let dir = b.0.clone();
    ProviderSet::new(
        Providers {
            hosted: hosted.iter().map(|s| (*s).to_owned()).collect(),
        },
        Box::new(move |spec| fast_at(&dir, uid, spec)),
    )
}

/// CP-023's serve loop on a thread at the bed's socket path.
struct Provider {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Provider {
    fn start(b: &Bed, digest: [u8; 32], host_uid: u32) -> Self {
        Self::start_at(&b.0, digest, host_uid)
    }

    /// [`Provider::start`] on the bed directory `dir`.
    fn start_at(dir: &Path, digest: [u8; 32], host_uid: u32) -> Self {
        let path = dir.join("run").join(SOCKET);
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let cfg = ProviderConfig {
            release_digest: digest,
            host_uid,
            frontend: None,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let thread = std::thread::spawn(move || cp023::serve_listener(&listener, &cfg, &s));
        Self {
            path,
            stop,
            thread: Some(thread),
        }
    }

    /// Stops the loop and returns how many sessions it ran.
    fn finish(mut self) -> u64 {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        let n = self.thread.take().unwrap().join().unwrap();
        let _ = std::fs::remove_file(&self.path);
        n
    }
}

fn wait_for(status: &ProviderStatus, want: ProviderState, within: Duration) -> bool {
    let until = Instant::now() + within;
    while Instant::now() < until {
        if status.get() == want {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    status.get() == want
}

/// Never `running` during `window`.
fn never_running(status: &ProviderStatus, window: Duration) -> bool {
    let until = Instant::now() + window;
    while Instant::now() < until {
        if status.get() == ProviderState::Running {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

#[test]
fn the_admitted_release_is_the_name_of_the_release_dir_active_resolves_to() {
    let b = bed("admit");
    let cfg = SupervisorConfig::bed(&b.0, own_uid(&b), &CP023);
    // ALLOW: the release directory's name, equal to the oracle's decoding of it
    assert_eq!(admitted(&cfg).unwrap(), exe_digest());
    // the card configuration walks / with root as the owner
    let card = SupervisorConfig::production(Path::new("/run/nv-stx"), &CP023);
    assert_eq!(
        (
            card.release_root.as_path(),
            card.release_state,
            card.release_owner
        ),
        (Path::new("/"), &["var", "lib", "nv-stx"][..], 0)
    );
    // DENY: another owner, a group-writable release directory, an entrypoint that is a directory, a missing one
    let mut other = SupervisorConfig::bed(&b.0, own_uid(&b), &CP023);
    other.release_owner = own_uid(&b).wrapping_add(1);
    assert!(admitted(&other).is_err());
    let rel = b.0.join(format!("releases/{D}"));
    std::fs::set_permissions(&rel, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(admitted(&cfg).unwrap_err().contains("writable"));
    std::fs::set_permissions(&rel, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(admitted(&cfg).is_ok());
    let exe = rel.join("bin/nv-stx-cp-023-admin");
    std::fs::remove_file(&exe).unwrap();
    assert!(admitted(&cfg).is_err());
    std::fs::create_dir(&exe).unwrap();
    assert!(admitted(&cfg).is_err());
}

#[test]
fn the_provider_account_comes_from_passwd() {
    let b = bed("passwd");
    let p = b.0.join("passwd");
    std::fs::write(
        &p,
        "root:x:0:0:root:/root:/bin/bash\nnvstx-cp023:x:991:990::/nonexistent:/usr/sbin/nologin\n",
    )
    .unwrap();
    assert_eq!(
        provider_uid(&ProviderUid::Account(p.clone()), CP023.account),
        Ok(991)
    );
    assert_eq!(provider_uid(&ProviderUid::Fixed(7), CP023.account), Ok(7));
    // WP-D3-21 slice 3: CP-020's account is its own; a passwd with only nvstx-cp023 does not resolve it
    assert!(provider_uid(&ProviderUid::Account(p.clone()), CP020.account).is_err());
    std::fs::write(
        &p,
        "root:x:0:0:root:/root:/bin/bash\nnvstx-cp023:x:991:990::/nonexistent:/usr/sbin/nologin\n\
         nvstx-cp020:x:992:990::/nonexistent:/usr/sbin/nologin\n",
    )
    .unwrap();
    assert_eq!(
        provider_uid(&ProviderUid::Account(p.clone()), CP023.account),
        Ok(991)
    );
    assert_eq!(
        provider_uid(&ProviderUid::Account(p.clone()), CP020.account),
        Ok(992)
    );
    // DENY: no such account, a malformed file and no file are unresolvable (unavailable)
    std::fs::write(&p, "root:x:0:0:root:/root:/bin/bash\n").unwrap();
    assert!(provider_uid(&ProviderUid::Account(p.clone()), CP023.account).is_err());
    std::fs::write(&p, "nvstx-cp023:x:notanumber:0::/:/bin/false\n").unwrap();
    assert!(provider_uid(&ProviderUid::Account(p.clone()), CP023.account).is_err());
    assert!(provider_uid(&ProviderUid::Account(b.0.join("absent")), CP023.account).is_err());
}

#[test]
fn the_backoff_doubles_from_one_second_to_thirty() {
    let b = Backoff::PRODUCTION;
    let mut d = b.initial;
    let mut seen = vec![d];
    for _ in 0..7 {
        d = b.next(d);
        seen.push(d);
    }
    let secs: Vec<u64> = seen.iter().map(Duration::as_secs).collect();
    assert_eq!(secs, [1, 2, 4, 8, 16, 30, 30, 30]);
}

#[test]
fn nothing_hosted_is_not_installed_and_never_dials() {
    let b = bed("nothosted");
    // a counting listener at the socket path: any dial would be an accept
    let path = b.0.join("run").join(SOCKET);
    let counter = UnixListener::bind(&path).unwrap();
    counter.set_nonblocking(true).unwrap();
    let (status, sup) = Supervisor::start(false, fast(&b, own_uid(&b)));
    assert!(sup.is_none());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(status.get(), ProviderState::NotInstalled);
    assert_eq!(status.get().as_str(), "not_installed");
    // DENY: zero accepts
    assert!(counter.accept().is_err(), "the socket path was dialled");
    // the paired positive: the same listener does count a dial
    let _c = UnixStream::connect(&path).unwrap();
    assert!(counter.accept().is_ok());
}

#[test]
fn hosted_and_up_is_running_lost_is_unavailable_and_it_comes_back() {
    let b = bed("allow");
    let uid = own_uid(&b);
    // phase 1: one session the test can kill (its own accept, CP-023's serve_one)
    let path = b.0.join("run").join(SOCKET);
    let listener = UnixListener::bind(&path).unwrap();
    let held: Arc<Mutex<Option<UnixStream>>> = Arc::new(Mutex::new(None));
    let h = Arc::clone(&held);
    let one = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        *h.lock().unwrap() = Some(s.try_clone().unwrap());
        cp023::serve_one(
            &mut s,
            &ProviderConfig {
                release_digest: exe_digest(),
                host_uid: uid,
                frontend: None,
            },
        );
        // the listener goes with the thread: the provider is down
    });
    let (status, sup) = Supervisor::start(true, fast(&b, uid));
    assert!(
        wait_for(&status, ProviderState::Running, Duration::from_secs(5)),
        "ALLOW: hosted and up is running"
    );
    assert_eq!(status.get().as_str(), "running");
    // kill the provider's session and its listener
    held.lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .shutdown(Shutdown::Both)
        .unwrap();
    one.join().unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(
        wait_for(&status, ProviderState::Unavailable, Duration::from_secs(5)),
        "a lost session is unavailable"
    );
    assert!(never_running(&status, Duration::from_millis(300)));
    // phase 2: restarted, it is running again within the backoff (cap 400 ms here)
    let p = Provider::start(&b, exe_digest(), uid);
    assert!(
        wait_for(&status, ProviderState::Running, Duration::from_secs(5)),
        "a restarted provider is running again"
    );
    // agent shutdown: SHUTDOWN is sent and the supervisor ends
    sup.unwrap().stop();
    assert!(p.finish() >= 1);
}

#[test]
fn a_hello_digest_other_than_the_admitted_release_is_never_running() {
    let b = bed("digest");
    let uid = own_uid(&b);
    let mut other = exe_digest();
    other[0] ^= 0xFF;
    let p = Provider::start(&b, other, uid);
    let (status, sup) = Supervisor::start(true, fast(&b, uid));
    assert!(never_running(&status, Duration::from_millis(1500)));
    assert_eq!(status.get(), ProviderState::Unavailable);
    sup.unwrap().stop();
    // not vacuous: the provider was reached and its sessions refused by the host
    assert!(p.finish() >= 1);
}

#[test]
fn another_provider_account_is_never_running() {
    let b = bed("uid");
    let uid = own_uid(&b);
    let p = Provider::start(&b, exe_digest(), uid);
    // DENY: the expected provider account is another uid than the one serving the socket (the release layout's owner
    // stays the bed's, so the release is admitted and the provider is reached)
    let mut cfg = fast(&b, uid.wrapping_add(1));
    cfg.release_owner = uid;
    let (status, sup) = Supervisor::start(true, cfg);
    assert!(never_running(&status, Duration::from_millis(1500)));
    assert_eq!(status.get(), ProviderState::Unavailable);
    sup.unwrap().stop();
    assert!(p.finish() >= 1);
}

#[test]
fn a_missing_executable_is_unavailable_and_nothing_is_dialled() {
    let b = bed("noexe");
    std::fs::remove_file(b.0.join("installations/cp-023/active")).unwrap();
    let path = b.0.join("run").join(SOCKET);
    let counter = UnixListener::bind(&path).unwrap();
    counter.set_nonblocking(true).unwrap();
    let (status, sup) = Supervisor::start(true, fast(&b, own_uid(&b)));
    assert!(never_running(&status, Duration::from_millis(500)));
    assert_eq!(status.get(), ProviderState::Unavailable);
    assert!(
        counter.accept().is_err(),
        "nothing is dialled without an admitted release"
    );
    sup.unwrap().stop();
}

/// R1's session test from the host's side: the provider's HELLO is admitted for the family and digest, a DISPATCH that
/// is not a served route is answered `ERR_FEATURE_PLANNED`, and after the host disconnects the provider serves a second
/// session. (KMS 2e (ii-a2)) Method 1 is now `METHOD_ROUTE`: a route naming an operation CP-023 does not serve is still
/// planned, and a route body that is not a `DispatchRequest` is `ERR_MALFORMED_MESSAGE`; any other method stays planned.
#[test]
fn a_dispatch_is_answered_feature_planned_and_a_second_session_is_served() {
    use nv_stx_extension_api::provider_channel::host::DispatchIds;
    let b = bed("dispatch");
    let uid = own_uid(&b);
    let p = Provider::start(&b, exe_digest(), uid);
    let expect = ProviderExpectation {
        admitted_digest: exe_digest(),
        families: vec![FamilyRef {
            id: FAMILY.0.to_owned(),
            major: FAMILY.1,
        }],
        peer_uid: Some(uid),
    };
    for _ in 0..2 {
        let mut s = HostSession::connect(&p.path, &expect, Timeouts::default()).unwrap();
        assert!(s.accepts(0));
        let ids = DispatchIds::new(
            nv_stx_errors::ReconcileRef::Operation { operation_id: 7 },
            [0x3C; 32],
        )
        .unwrap();
        let reply = s
            .dispatch(0, 2, b"{}", Duration::from_secs(5), &ids)
            .unwrap();
        assert_eq!(reply.status, "ERR_FEATURE_PLANNED");
        let unserved = nv_stx_mgmt_api::dispatch::DispatchRequest {
            request_id: vec![0x41; 16],
            operation: "namespaces.delete".to_owned(),
            deadline_unix_ms: nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK,
            ..Default::default()
        };
        let reply = s
            .dispatch(
                0,
                nv_stx_mgmt_api::dispatch::METHOD_ROUTE,
                &prost::Message::encode_to_vec(&unserved),
                Duration::from_secs(5),
                &ids,
            )
            .unwrap();
        assert_eq!(reply.status, "ERR_FEATURE_PLANNED");
        let reply = s
            .dispatch(
                0,
                nv_stx_mgmt_api::dispatch::METHOD_ROUTE,
                b"{}",
                Duration::from_secs(5),
                &ids,
            )
            .unwrap();
        assert_eq!(reply.status, "ERR_MALFORMED_MESSAGE");
        // the host disconnects without SHUTDOWN
        drop(s);
    }
    assert_eq!(p.finish(), 2);
}

// ---------------------------------------------------------------------------------------------------------------
// WP-D3-21 slice 3: CP-020's management session
// ---------------------------------------------------------------------------------------------------------------

/// A provider's sessions on a thread at `path`, each served by a provider's own per-session function, while the test
/// keeps a clone of the live stream so [`Killable::finish`] can kill a live session, as a provider crash would: the
/// providers' own loops block in an open session until the host ends it.
struct Killable {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    live: Arc<Mutex<Option<UnixStream>>>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

/// CP-020's management sessions at the bed's `mgmt.sock`, each through `cp020::serve_mgmt_one`, the per-session
/// function of CP-020's own management loop (`serve_mgmt_listener`). `agent_uid` is the account it serves; the nvpv
/// host (nv-stx-lb) is another account.
struct Cp020;

impl Cp020 {
    fn start(b: &Bed, digest: [u8; 32], agent_uid: u32) -> Killable {
        let cfg = cp020::ProviderConfig {
            release_digest: digest,
            host_uid: agent_uid.wrapping_add(1),
            agent_uid,
        };
        Killable::start(b.0.join("run").join(CP020.socket), move |c| {
            cp020::serve_mgmt_one(c, &cfg);
        })
    }
}

/// CP-023's sessions at the bed's `nvpv.sock`, each through `cp023::serve_one`.
fn cp023_killable(b: &Bed, digest: [u8; 32], host_uid: u32) -> Killable {
    let cfg = ProviderConfig {
        release_digest: digest,
        host_uid,
        frontend: None,
    };
    Killable::start(b.0.join("run").join(SOCKET), move |c| {
        cp023::serve_one(c, &cfg);
    })
}

impl Killable {
    fn start(path: PathBuf, mut serve: impl FnMut(&mut UnixStream) + Send + 'static) -> Self {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let live = Arc::new(Mutex::new(None));
        let (s, l) = (Arc::clone(&stop), Arc::clone(&live));
        let thread = std::thread::spawn(move || {
            let mut sessions = 0u64;
            while !s.load(std::sync::atomic::Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    continue;
                };
                if s.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                sessions += 1;
                *l.lock().unwrap() = c.try_clone().ok();
                serve(&mut c);
                *l.lock().unwrap() = None;
            }
            sessions
            // the listener goes with the thread: the provider is down
        });
        Self {
            path,
            stop,
            live,
            thread: Some(thread),
        }
    }

    /// Kills a live session, stops the loop, removes its socket and returns how many sessions it ran.
    fn finish(mut self) -> u64 {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(c) = self.live.lock().unwrap().as_ref() {
            let _ = c.shutdown(Shutdown::Both);
        }
        let _ = UnixStream::connect(&self.path);
        let n = self.thread.take().unwrap().join().unwrap();
        let _ = std::fs::remove_file(&self.path);
        n
    }
}

/// A counting listener at CP-020's `nvpv.sock`: any dial by the agent would be an accept.
fn nvpv_counter(b: &Bed) -> UnixListener {
    let l = UnixListener::bind(b.0.join("run").join(CP020_NVPV)).unwrap();
    l.set_nonblocking(true).unwrap();
    l
}

/// The table: CP-020's session is the management socket, never `nvpv.sock`; its account, family and release key are
/// its own; its release is walked from the same card root as CP-023's; and the supervisable instances are exactly
/// node.toml's closed list, in its order (an independent source: `nv_stx_config::bootstrap::HOSTABLE_PROVIDERS`).
#[test]
fn the_cp020_entry_dials_only_its_management_socket() {
    assert_eq!(CP020.instance, "cp-020");
    assert_eq!(CP020.account, "nvstx-cp020");
    assert_eq!(CP020.family, ("nv-stx.mgmt-handler.v1", 1));
    // a mgmt.sock HELLO may list only the mgmt family
    assert_eq!(
        (CP020.socket, CP020.exclusive),
        ("provider-mgmt/cp-020/mgmt.sock", true)
    );
    assert!(!CP020.socket.contains("nvpv"));
    // its admitted release is `installations/cp-020/active -> releases/<d>` with its own entrypoint
    assert_eq!(CP020.release, ("cp-020", CP020_ENTRYPOINT));
    let prod = SupervisorConfig::production(Path::new("/run/nv-stx"), &CP020);
    assert_eq!(
        prod.socket,
        Path::new("/run/nv-stx/provider-mgmt/cp-020/mgmt.sock")
    );
    assert_eq!(
        (
            prod.release_root.as_path(),
            prod.release_state,
            prod.release_owner
        ),
        (Path::new("/"), &["var", "lib", "nv-stx"][..], 0)
    );
    // CP-023 is unchanged, and its release key is the helper's (one rule, one constant)
    assert_eq!(
        (CP023.instance, CP023.account, CP023.socket, CP023.exclusive),
        ("cp-023", "nvstx-cp023", "providers/cp-023/nvpv.sock", false)
    );
    assert_eq!(CP023.release, ("cp-023", "nv-stx-cp-023-admin"));
    assert_eq!(
        format!("bin/{}", CP023.release.1),
        nv_stx_config::bootstrap::INTERIM_CP023_ENTRYPOINT
    );
    assert_eq!(
        SupervisorConfig::production(Path::new("/run/nv-stx"), &CP023).socket,
        Path::new("/run/nv-stx/providers/cp-023/nvpv.sock")
    );
    // every entry's release key names its own instance
    for s in HOSTED {
        assert_eq!(s.release.0, s.instance);
    }
    // WP-D3-07 slice 4b: the closed list is the supervised instances, then the login broker's provider
    let mut all: Vec<&str> = HOSTED.map(|s| s.instance).to_vec();
    all.push(AUTHN_REF.instance);
    assert_eq!(all, nv_stx_config::bootstrap::HOSTABLE_PROVIDERS);
    assert_eq!(AUTHN_REF.release.0, AUTHN_REF.instance);
    assert!(!HOSTED.contains(&&AUTHN_REF));
}

/// CP-020's admitted release by the shared rule. ALLOW: its own `releases/<D20>` name, equal to the oracle's
/// decoding, and not CP-023's. DENY, each against an otherwise intact bed: another owner, a group-writable release
/// directory, its entrypoint missing, `active` pointing at CP-023's release (no CP-020 entrypoint there), `active`
/// dangling (its release directory gone, so `releases/` holds only CP-023's), and no `active` at all.
#[test]
fn cp020_admitted_release_is_its_own_release_dir() {
    let b = bed("c20admit");
    let uid = own_uid(&b);
    let cfg = SupervisorConfig::bed(&b.0, uid, &CP020);
    assert_eq!(admitted(&cfg).unwrap(), exe020_digest());
    assert_ne!(admitted(&cfg).unwrap(), exe_digest());
    let mut other = SupervisorConfig::bed(&b.0, uid, &CP020);
    other.release_owner = uid.wrapping_add(1);
    assert!(admitted(&other).is_err());
    let rel = b.0.join(format!("releases/{D20}"));
    std::fs::set_permissions(&rel, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(admitted(&cfg).unwrap_err().contains("writable"));
    std::fs::set_permissions(&rel, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(admitted(&cfg).is_ok(), "harness: restored, it is admitted");
    let exe = rel.join(format!("bin/{CP020_ENTRYPOINT}"));
    std::fs::rename(&exe, rel.join("bin/moved")).unwrap();
    assert!(admitted(&cfg).is_err(), "no CP-020 entrypoint was admitted");
    std::fs::rename(rel.join("bin/moved"), &exe).unwrap();
    let link = b.0.join("installations/cp-020/active");
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(format!("../../releases/{D}"), &link).unwrap();
    assert!(
        admitted(&cfg).is_err(),
        "CP-023's release was admitted as CP-020's"
    );
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(format!("../../releases/{D20}"), &link).unwrap();
    assert!(admitted(&cfg).is_ok(), "harness: relinked, it is admitted");
    std::fs::remove_dir_all(&rel).unwrap();
    assert!(admitted(&cfg).is_err(), "a dangling active was admitted");
    std::fs::remove_file(&link).unwrap();
    assert!(admitted(&cfg).is_err(), "no active was admitted");
    // CP-023's release is untouched by all of it
    assert_eq!(
        admitted(&SupervisorConfig::bed(&b.0, uid, &CP023)).unwrap(),
        exe_digest()
    );
}

/// DENY, at the supervisor (CP-023's `a_missing_executable_is_unavailable_and_nothing_is_dialled` for CP-020):
/// without an admitted CP-020 release (no `active`; `active` dangling; `active` pointing at CP-023's release) CP-020
/// is `unavailable`, never `running`, and its `mgmt.sock` is never dialled (zero accepts on a counting listener; the
/// paired positive shows the listener counts a dial). The paired ALLOW is
/// `cp020_hosted_with_its_mgmt_loop_is_running_and_nvpv_is_never_dialled`, on the same bed shape.
#[test]
fn cp020_without_an_admitted_release_is_unavailable_and_nothing_is_dialled() {
    type Breaker = (&'static str, fn(&Bed));
    let cases: [Breaker; 3] = [
        ("no active", |b| {
            std::fs::remove_file(b.0.join("installations/cp-020/active")).unwrap();
        }),
        ("dangling active", |b| {
            std::fs::remove_dir_all(b.0.join(format!("releases/{D20}"))).unwrap();
        }),
        ("active at cp-023's release", |b| {
            let link = b.0.join("installations/cp-020/active");
            std::fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(format!("../../releases/{D}"), &link).unwrap();
        }),
    ];
    for (what, break_it) in cases {
        let b = bed("c20norel");
        break_it(&b);
        let path = b.0.join("run").join(CP020.socket);
        let counter = UnixListener::bind(&path).unwrap();
        counter.set_nonblocking(true).unwrap();
        let nvpv = nvpv_counter(&b);
        let (status, sup) = Supervisor::start(true, fast_for(&b, own_uid(&b), &CP020));
        assert!(
            never_running(&status, Duration::from_millis(500)),
            "{what}: running"
        );
        assert_eq!(status.get(), ProviderState::Unavailable, "{what}");
        assert!(
            counter.accept().is_err(),
            "{what}: CP-020's mgmt.sock was dialled without an admitted release"
        );
        assert!(nvpv.accept().is_err(), "{what}: nvpv.sock was dialled");
        sup.unwrap().stop();
        let _c = UnixStream::connect(&path).unwrap();
        assert!(
            counter.accept().is_ok(),
            "{what}: harness: the counter counts a dial"
        );
    }
}

/// ALLOW: hosted, with CP-020's own management loop up, is `running`; the provider gone is `unavailable`; back, it is
/// `running` again. Throughout, the agent never dials CP-020's `nvpv.sock` (zero accepts on a counting listener; the
/// paired positive shows the listener does count a dial).
#[test]
fn cp020_hosted_with_its_mgmt_loop_is_running_and_nvpv_is_never_dialled() {
    let b = bed("c20allow");
    let uid = own_uid(&b);
    let counter = nvpv_counter(&b);
    let p = Cp020::start(&b, exe020_digest(), uid);
    let (status, sup) = Supervisor::start(true, fast_for(&b, uid, &CP020));
    assert!(
        wait_for(&status, ProviderState::Running, Duration::from_secs(5)),
        "ALLOW: hosted and up is running"
    );
    assert!(p.finish() >= 1);
    assert!(
        wait_for(&status, ProviderState::Unavailable, Duration::from_secs(5)),
        "the provider gone is unavailable"
    );
    assert!(never_running(&status, Duration::from_millis(300)));
    let p = Cp020::start(&b, exe020_digest(), uid);
    assert!(
        wait_for(&status, ProviderState::Running, Duration::from_secs(5)),
        "back, it is running again"
    );
    sup.unwrap().stop();
    assert!(p.finish() >= 1);
    // DENY: the agent never touched nvpv.sock
    assert!(counter.accept().is_err(), "CP-020's nvpv.sock was dialled");
    let _c = UnixStream::connect(b.0.join("run").join(CP020_NVPV)).unwrap();
    assert!(
        counter.accept().is_ok(),
        "harness: the counter counts a dial"
    );
}

/// Not hosted: `not_installed`, no thread, and neither of CP-020's sockets is dialled.
#[test]
fn cp020_not_hosted_is_not_installed_and_dials_nothing() {
    let b = bed("c20off");
    let nvpv = nvpv_counter(&b);
    let mgmt = UnixListener::bind(b.0.join("run").join(CP020.socket)).unwrap();
    mgmt.set_nonblocking(true).unwrap();
    let (status, sup) = Supervisor::start(false, fast_for(&b, own_uid(&b), &CP020));
    assert!(sup.is_none());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(status.get().as_str(), "not_installed");
    assert!(mgmt.accept().is_err() && nvpv.accept().is_err());
}

/// DENY: a provider of another family on CP-020's `mgmt.sock`, here CP-020's own nvpv loop (`nv-stx.telemetry.v1`
/// only) with the right digest and serving this test's account, is never `running`, and the provider was reached
/// (not vacuous). The paired ALLOW is `cp020_hosted_with_its_mgmt_loop_is_running_and_nvpv_is_never_dialled`.
#[test]
fn cp020_mgmt_sock_with_another_family_is_never_running() {
    let b = bed("c20fam");
    let uid = own_uid(&b);
    let path = b.0.join("run").join(CP020.socket);
    let listener = UnixListener::bind(&path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    let cfg = cp020::ProviderConfig {
        release_digest: exe020_digest(),
        host_uid: uid,
        agent_uid: uid.wrapping_add(1),
    };
    let t = std::thread::spawn(move || {
        let mut st = cp020::ProviderState::start(Default::default()).unwrap();
        cp020::serve_listener(&listener, &cfg, &mut st, &s)
    });
    let (status, sup) = Supervisor::start(true, fast_for(&b, uid, &CP020));
    assert!(never_running(&status, Duration::from_millis(1500)));
    assert_eq!(status.get(), ProviderState::Unavailable);
    sup.unwrap().stop();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = UnixStream::connect(&path);
    assert!(t.join().unwrap() >= 1, "the provider was reached");
}

/// A raw provider on CP-020's `mgmt.sock`: each session sends a `HELLO` with CP-020's digest offering `families`,
/// records the type of the agent's answer, and holds the session open until the end. The `HELLO` body is encoded
/// here by hand from `schemas/rpc/ext-provider/v1/channel.proto` (fields 1, 2, 4, 5), not through prost.
struct RawMgmt {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    answers: Arc<Mutex<Vec<u8>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn hello_body(digest: &[u8; 32], families: &[(&str, u8)]) -> Vec<u8> {
    let mut b = vec![0x0A, 32];
    b.extend_from_slice(digest);
    for (id, major) in families {
        let mut f = vec![0x0A, u8::try_from(id.len()).unwrap()];
        f.extend_from_slice(id.as_bytes());
        f.extend_from_slice(&[0x10, *major, 0x18, 0]);
        b.extend_from_slice(&[0x12, u8::try_from(f.len()).unwrap()]);
        b.extend_from_slice(&f);
    }
    b.extend_from_slice(&[0x20, 1, 0x28, 1]);
    b
}

impl RawMgmt {
    fn start(b: &Bed, families: &'static [(&'static str, u8)]) -> Self {
        Self::start_at(
            b.0.join("run").join(CP020.socket),
            hello_body(&exe020_digest(), families),
        )
    }

    /// The same raw provider at any socket `path`, sending `body` as its `HELLO` (S4.22 S2a: CP-006's `nvpv.sock`).
    fn start_at(path: PathBuf, body: Vec<u8>) -> Self {
        use nv_stx_extension_api::provider_channel::frame::{FrameType, HELLO_MAX};
        use nv_stx_extension_api::provider_channel::{read_frame, write_frame};
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let answers = Arc::new(Mutex::new(Vec::new()));
        let (s, a) = (Arc::clone(&stop), Arc::clone(&answers));
        let thread = std::thread::spawn(move || {
            let mut held = Vec::new();
            while !s.load(std::sync::atomic::Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    continue;
                };
                if s.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                write_frame(&mut c, FrameType::Hello, 0, 0, &body).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                if let Ok((h, _)) = read_frame(&mut c, HELLO_MAX) {
                    a.lock().unwrap().push(h.frame_type as u8);
                }
                held.push(c);
            }
        });
        Self {
            path,
            stop,
            answers,
            thread: Some(thread),
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        self.thread.take().unwrap().join().unwrap();
        let _ = std::fs::remove_file(&self.path);
        self.answers.lock().unwrap().clone()
    }
}

/// CT-EXT-80's protocol half at the agent: on CP-020's `mgmt.sock` a `HELLO` that lists `nv-stx.mgmt-handler.v1`
/// AND another family gets `SESSION_ERROR` (0x05) and is never `running`, whichever order the families come in.
/// ALLOW (paired, the same hand-encoded HELLO with only the mgmt family): `HELLO_ACK` (0x02) and `running`.
#[test]
fn cp020_a_mgmt_hello_with_an_extra_family_is_refused() {
    use nv_stx_extension_api::provider_channel::frame::FrameType;
    const MIXED: [&[(&str, u8)]; 2] = [
        &[("nv-stx.mgmt-handler.v1", 1), ("nv-stx.telemetry.v1", 1)],
        &[("nv-stx.telemetry.v1", 1), ("nv-stx.mgmt-handler.v1", 1)],
    ];
    let b = bed("c20mixed");
    let uid = own_uid(&b);
    for offer in MIXED {
        let p = RawMgmt::start(&b, offer);
        let (status, sup) = Supervisor::start(true, fast_for(&b, uid, &CP020));
        assert!(
            never_running(&status, Duration::from_millis(1000)),
            "{offer:?}"
        );
        sup.unwrap().stop();
        let answers = p.finish();
        assert!(!answers.is_empty(), "{offer:?}: the provider was reached");
        assert!(
            answers.iter().all(|t| *t == FrameType::SessionError as u8),
            "{offer:?}: {answers:?}"
        );
    }
    let p = RawMgmt::start(&b, &[("nv-stx.mgmt-handler.v1", 1)]);
    let (status, sup) = Supervisor::start(true, fast_for(&b, uid, &CP020));
    assert!(
        wait_for(&status, ProviderState::Running, Duration::from_secs(5)),
        "harness: the hand-encoded mgmt-only HELLO is admitted"
    );
    sup.unwrap().stop();
    assert_eq!(p.finish().first(), Some(&(FrameType::HelloAck as u8)));
}

/// DENY: a HELLO digest other than CP-020's admitted release, and another provider account, are never `running` on
/// `mgmt.sock`; the provider was reached each time.
#[test]
fn cp020_another_digest_or_account_is_never_running() {
    let b = bed("c20deny");
    let uid = own_uid(&b);
    let mut other = exe020_digest();
    other[0] ^= 0xFF;
    let p = Cp020::start(&b, other, uid);
    let (status, sup) = Supervisor::start(true, fast_for(&b, uid, &CP020));
    assert!(never_running(&status, Duration::from_millis(1200)));
    sup.unwrap().stop();
    assert!(p.finish() >= 1);
    // CP-023's release is not CP-020's either
    let p = Cp020::start(&b, exe_digest(), uid);
    let (status, sup) = Supervisor::start(true, fast_for(&b, uid, &CP020));
    assert!(never_running(&status, Duration::from_millis(1200)));
    sup.unwrap().stop();
    assert!(p.finish() >= 1);
    // another account (the release layout's owner stays the bed's, so the release is admitted and the provider is
    // reached)
    let p = Cp020::start(&b, exe020_digest(), uid);
    let mut cfg = fast_for(&b, uid.wrapping_add(1), &CP020);
    cfg.release_owner = uid;
    let (status, sup) = Supervisor::start(true, cfg);
    assert!(never_running(&status, Duration::from_millis(1200)));
    sup.unwrap().stop();
    assert!(p.finish() >= 1);
}

/// Both in the run set (`ProviderSet`, which the service main drives; here node.toml hosts both and the journal has
/// no record): two supervisors, each `running` against its own provider. Stopping CP-020 leaves CP-023 `running`, and
/// stopping CP-023 leaves CP-020 `running`.
#[test]
fn both_hosted_are_independent_both_ways() {
    let b = bed("both");
    let uid = own_uid(&b);
    let p23 = cp023_killable(&b, exe_digest(), uid);
    let p20 = Cp020::start(&b, exe020_digest(), uid);
    let set = provider_set(&b, uid, &["cp-023", "cp-020"]);
    set.reconcile(&journal_of(Vec::new(), false));
    let [s23, s20, _, _, _, _] = set.statuses();
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    assert!(wait_for(
        &s20,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    // CP-020 down: only its entry changes
    assert!(p20.finish() >= 1);
    assert!(wait_for(
        &s20,
        ProviderState::Unavailable,
        Duration::from_secs(5)
    ));
    assert_eq!(s23.get(), ProviderState::Running);
    let p20 = Cp020::start(&b, exe020_digest(), uid);
    assert!(wait_for(
        &s20,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    // CP-023 down: only its entry changes
    assert!(p23.finish() >= 1);
    assert!(wait_for(
        &s23,
        ProviderState::Unavailable,
        Duration::from_secs(5)
    ));
    assert_eq!(s20.get(), ProviderState::Running);
    set.stop_all();
    assert!(p20.finish() >= 1);
    // only CP-023 hosted: CP-020 not installed, one supervisor
    let p23 = Provider::start(&b, exe_digest(), uid);
    let set = provider_set(&b, uid, &["cp-023"]);
    set.reconcile(&journal_of(Vec::new(), false));
    let [s23, s20, s06, _, _, _] = set.statuses();
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    assert_eq!(s20.get(), ProviderState::NotInstalled);
    assert_eq!(s06.get(), ProviderState::NotInstalled);
    set.stop_all();
    assert!(p23.finish() >= 1);
}

// ---------------------------------------------------------------------------------------------------------------
// S4.22 S2a: CP-006, hosted by the agent on its own nvpv.sock
// ---------------------------------------------------------------------------------------------------------------

/// A fake CP-006 on its `nvpv.sock`: the hand-encoded `HELLO` of [`hello_body`] with `digest` and `families` (not
/// CP-006's own code; that code's HELLO is proven against the same `HostSession` expectation in the provider crate's
/// tests), holding each session open until it is finished.
fn fake_cp006(b: &Bed, digest: [u8; 32], families: &[(&str, u8)]) -> RawMgmt {
    RawMgmt::start_at(
        b.0.join("run").join(CP006.socket),
        hello_body(&digest, families),
    )
}

/// The table: CP-006 is agent-hosted on `providers/cp-006/nvpv.sock` (SEAM-12 0x0062; rulings Q11 and C1, no
/// management-handler socket), with its own account, family, release key and thread, not exclusive (that is CP-020's
/// `mgmt.sock` rule), walked from the same card root; and it is the third of `[providers]`'s closed list.
#[test]
fn the_cp006_entry_is_agent_hosted_on_its_nvpv_socket() {
    assert_eq!(CP006.instance, "cp-006");
    assert_eq!(CP006.account, "nvstx-cp006");
    assert_eq!(CP006.family, (CP006_FAMILY, 1));
    assert_eq!(
        (CP006.socket, CP006.exclusive),
        ("providers/cp-006/nvpv.sock", false)
    );
    assert!(!CP006.socket.contains("provider-mgmt"));
    assert_eq!(CP006.release, ("cp-006", CP006_ENTRYPOINT));
    assert_eq!(CP006.thread, "nvstx-cp006-supervisor");
    let prod = SupervisorConfig::production(Path::new("/run/nv-stx"), &CP006);
    assert_eq!(
        prod.socket,
        Path::new("/run/nv-stx/providers/cp-006/nvpv.sock")
    );
    assert_eq!(
        (
            prod.release_root.as_path(),
            prod.release_state,
            prod.release_owner
        ),
        (Path::new("/"), &["var", "lib", "nv-stx"][..], 0)
    );
    assert_eq!(HOSTED[2], &CP006);
    // S4.18 B4: CP-005's management session, CP-020's shape (exclusive, on provider-mgmt/cp-005/mgmt.sock)
    assert_eq!(HOSTED[3], &CP005);
    assert_eq!(CP005, CP005_SHAPE);
    assert_eq!(CP005.socket, "provider-mgmt/cp-005/mgmt.sock");
    assert_eq!(CP005.release, ("cp-005", "nv-stx-cp-005-backup"));
    // S4.28 slice 1: the DTS adapter, CP-006's shape but exclusive to its descriptor's family
    assert_eq!(HOSTED[4], &NVI06DTS);
    assert_eq!(NVI06DTS, NVI06DTS_SHAPE);
    // S4.28 R2: the BMC adapter, the DTS adapter's shape on its own socket and account
    assert_eq!(HOSTED[5], &NVI11BMC);
    assert_eq!(NVI11BMC, NVI11BMC_SHAPE);
    assert_eq!(
        HOSTED.map(|s| s.instance),
        [
            "cp-023",
            "cp-020",
            "cp-006",
            "cp-005",
            "nvi-06-dts",
            "nvi-11-bmc"
        ],
        "an independent spelling of the closed list"
    );
    assert_eq!(
        INTEGRATION_ADAPTERS.map(|s| s.instance),
        ["nvi-06-dts", "nvi-11-bmc"]
    );
}

/// S4.28 R2: the BMC adapter's entry, spelled out independently of the table (the account by SEAM-19 §3.2's rule:
/// `nvstx-` and the instance without its dashes).
const NVI11BMC_SHAPE: ProviderSpec = ProviderSpec {
    instance: "nvi-11-bmc",
    account: "nvstx-nvi11bmc",
    family: ("nv-stx.telemetry.v1", 1),
    release: ("nvi-11-bmc", "nv-stx-nvi-11-bmc"),
    socket: "providers/nvi-11-bmc/nvpv.sock",
    unit_socket: "providers/nvi-11-bmc/nvpv.sock",
    exclusive: true,
    thread: "nvstx-nvi11-supervisor",
    dump: nv_stx_config::dev_dump::DumpPolicy::Refused,
};

/// S4.28 R2, DENY: `integration_status` is refused to every provider but the two hosted adapters (CP-023, CP-020,
/// CP-006, CP-005 and the login broker's provider get `ERR_UNSUPPORTED`); each adapter reports only its own entry (the
/// DTS adapter's session sending the BMC report, or the BMC adapter's sending the DTS one, is refused), only
/// the BMC adapter may send an inventory, and an identifier-shaped inventory text refuses the report; nothing is
/// kept. ALLOW: the BMC adapter's own report with its inventory summary is kept in its own context, and its
/// configuration carries the context.
#[test]
fn the_integration_status_handler_keeps_each_adapters_own_report_only() {
    use nv_stx_platform::status::{
        FirmwareVersion, InventorySummary, Observation, ObservationReport,
    };
    let mk = |integration: &str, inventory: Option<InventorySummary>| ObservationReport {
        integration: integration.to_owned(),
        declared_cadence_ms: 60_000,
        measured_cadence_ms: None,
        last_success_age_ms: Some(5),
        reads_ok: 1,
        reads_failed: 0,
        counter_resets: 0,
        latest: Observation::Observed {
            families: Vec::new(),
            missing: Vec::new(),
        },
        inventory,
    };
    let summary = InventorySummary {
        system_model: Some("BlueField-3 DPU".to_owned()),
        power_state: Some("On".to_owned()),
        firmware: vec![FirmwareVersion {
            name: "BMC_Firmware".to_owned(),
            version: Some("BF-24.04-5".to_owned()),
        }],
        manager_firmware: Vec::new(),
        truncated: false,
        firmware_total: 1,
    };
    let bmc = mk("nvi-11-bmc", Some(summary.clone()));
    let body = bmc.encode().unwrap();
    let ctx = IntegrationContext::default();
    for other in [&CP023, &CP020, &CP006, &CP005, &AUTHN_REF] {
        assert_eq!(
            integration_answer(other, &ctx, &body),
            Err("ERR_UNSUPPORTED"),
            "{}",
            other.instance
        );
    }
    // the DTS adapter's session cannot feed the BMC entry, nor send an inventory for its own
    assert_eq!(
        integration_answer(&NVI06DTS, &ctx, &body),
        Err("ERR_MALFORMED_MESSAGE")
    );
    let dts_with_inventory = mk("nvi-06-dts", Some(summary.clone())).encode().unwrap();
    assert_eq!(
        integration_answer(&NVI06DTS, &ctx, &dts_with_inventory),
        Err("ERR_MALFORMED_MESSAGE")
    );
    // the BMC adapter's session cannot feed the DTS entry
    let dts = mk("nvi-06-dts", None).encode().unwrap();
    assert_eq!(
        integration_answer(&NVI11BMC, &ctx, &dts),
        Err("ERR_MALFORMED_MESSAGE")
    );
    // a MAC-shaped text in the inventory (built past the encoder) refuses the whole report
    let mut v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    v["inventory"]["system_model"] = serde_json::json!("a0:88:c2:01:02:03");
    assert_eq!(
        integration_answer(&NVI11BMC, &ctx, &serde_json::to_vec(&v).unwrap()),
        Err("ERR_MALFORMED_MESSAGE")
    );
    assert!(ctx.last().is_none());
    // ALLOW
    assert_eq!(integration_answer(&NVI11BMC, &ctx, &body), Ok(Vec::new()));
    assert_eq!(ctx.last().map(|r| r.report), Some(bmc));
    let cfg = SupervisorConfig::production(Path::new("/run/nv-stx"), &NVI11BMC)
        .with_integration(Some(Arc::new(IntegrationContext::default())));
    assert!(cfg.integration.is_some());
    assert_eq!(
        cfg.socket,
        Path::new("/run/nv-stx/providers/nvi-11-bmc/nvpv.sock")
    );
}

/// S4.28 slice 1: the DTS adapter's entry, spelled out independently of the table.
const NVI06DTS_SHAPE: ProviderSpec = ProviderSpec {
    instance: "nvi-06-dts",
    account: "nvstx-nvi06dts",
    family: ("nv-stx.telemetry.v1", 1),
    release: ("nvi-06-dts", "nv-stx-nvi-06-dts"),
    socket: "providers/nvi-06-dts/nvpv.sock",
    unit_socket: "providers/nvi-06-dts/nvpv.sock",
    exclusive: true,
    thread: "nvstx-nvi06-supervisor",
    dump: DumpPolicy::NoKeyMaterial,
};

/// S4.28 slice 1, DENY: the integration status host method refuses every provider but the hosted DTS adapter (CP-006,
/// CP-023, CP-020, CP-005 and the login broker's provider each get `ERR_UNSUPPORTED`, and nothing is kept), and a
/// configuration attaches the context only to the adapter's own spec; a malformed, oversized or foreign report is
/// refused and keeps nothing. ALLOW: the adapter's own report is kept and answered with an empty body.
#[test]
fn the_integration_status_handler_serves_only_the_hosted_dts_adapter() {
    use nv_stx_platform::status::{Observation, ObservationReport, REPORT_MAX};
    let report = ObservationReport {
        integration: "nvi-06-dts".to_owned(),
        declared_cadence_ms: 10_000,
        measured_cadence_ms: None,
        last_success_age_ms: Some(5),
        reads_ok: 1,
        reads_failed: 0,
        counter_resets: 0,
        latest: Observation::Observed {
            families: Vec::new(),
            missing: Vec::new(),
        },
        inventory: None,
    };
    let body = report.encode().unwrap();
    let ctx = IntegrationContext::default();
    for other in [&CP023, &CP020, &CP006, &CP005, &AUTHN_REF] {
        assert_eq!(
            integration_answer(other, &ctx, &body),
            Err("ERR_UNSUPPORTED"),
            "{}",
            other.instance
        );
        assert!(ctx.last().is_none(), "{}", other.instance);
        // the context is attached to no other instance's configuration
        let cfg = SupervisorConfig::production(Path::new("/run/nv-stx"), other)
            .with_integration(Some(Arc::new(IntegrationContext::default())));
        assert!(cfg.integration.is_none(), "{}", other.instance);
    }
    let mut foreign = report.clone();
    foreign.integration = "nvi-07-flow".to_owned();
    for (bad, code) in [
        (b"{".to_vec(), "ERR_MALFORMED_MESSAGE"),
        (vec![b' '; REPORT_MAX + 1], "ERR_LIMIT_EXCEEDED"),
        (foreign.encode().unwrap(), "ERR_MALFORMED_MESSAGE"),
    ] {
        assert_eq!(integration_answer(&NVI06DTS, &ctx, &bad), Err(code));
        assert!(ctx.last().is_none());
    }
    // ALLOW
    assert_eq!(integration_answer(&NVI06DTS, &ctx, &body), Ok(Vec::new()));
    assert_eq!(ctx.last().map(|r| r.report), Some(report));
    let cfg = SupervisorConfig::production(Path::new("/run/nv-stx"), &NVI06DTS)
        .with_integration(Some(Arc::new(IntegrationContext::default())));
    assert!(cfg.integration.is_some());
    assert_eq!(
        cfg.socket,
        Path::new("/run/nv-stx/providers/nvi-06-dts/nvpv.sock")
    );
}

/// S4.18 B4: CP-005's entry, spelled out independently of the table (CP-020's shape on its own socket).
const CP005_SHAPE: ProviderSpec = ProviderSpec {
    instance: "cp-005",
    account: "nvstx-cp005",
    family: ("nv-stx.mgmt-handler.v1", 1),
    release: ("cp-005", "nv-stx-cp-005-backup"),
    socket: "provider-mgmt/cp-005/mgmt.sock",
    unit_socket: "providers/cp-005/nvpv.sock",
    exclusive: true,
    thread: "nvstx-cp005-supervisor",
    dump: DumpPolicy::Refused,
};

/// S2.11 slice 2 (the XO's ruling of 18 November 2026): the dump marker is positive and closed. Exactly CP-023 and the
/// DTS adapter are `NoKeyMaterial`, spelled out here independently of the specs; CP-020, CP-006, CP-005, the BMC
/// adapter and the login broker's provider are `Refused`; and the helper's own list (`NO_KEY_MATERIAL_PROVIDERS`,
/// which it checks without these specs) names the same instances.
#[test]
fn s211_only_cp023_and_the_dts_adapter_may_be_dumped() {
    let marked = |p: DumpPolicy| -> Vec<&str> {
        let mut v: Vec<&str> = HOSTED
            .iter()
            .copied()
            .chain([&AUTHN_REF])
            .filter(|s| s.dump == p)
            .map(|s| s.instance)
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(marked(DumpPolicy::NoKeyMaterial), ["cp-023", "nvi-06-dts"]);
    assert_eq!(
        marked(DumpPolicy::Refused),
        [
            "authn-reference",
            "cp-005",
            "cp-006",
            "cp-020",
            "nvi-11-bmc"
        ]
    );
    let mut helper = nv_stx_config::dev_dump::NO_KEY_MATERIAL_PROVIDERS.to_vec();
    helper.sort_unstable();
    assert_eq!(helper, marked(DumpPolicy::NoKeyMaterial));
}

/// DENY: not named by `[providers]`, CP-006 is `not_installed`, no supervisor runs and its `nvpv.sock` is never dialled
/// (zero accepts on a counting listener), alone and through the provider set with the other two hosted; the paired
/// positive shows the counter counts a dial.
#[test]
fn cp006_not_hosted_is_not_installed_and_its_socket_is_never_touched() {
    let b = bed("c06off");
    let uid = own_uid(&b);
    let path = b.0.join("run").join(CP006.socket);
    let counter = UnixListener::bind(&path).unwrap();
    counter.set_nonblocking(true).unwrap();
    let (status, sup) = Supervisor::start(false, fast_for(&b, uid, &CP006));
    assert!(sup.is_none());
    let set = provider_set(&b, uid, &["cp-023", "cp-020"]);
    set.reconcile(&journal_of(Vec::new(), false));
    let [_, _, s06, _, _, _] = set.statuses();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(status.get().as_str(), "not_installed");
    assert_eq!(s06.get().as_str(), "not_installed");
    set.stop_all();
    assert!(counter.accept().is_err(), "CP-006's nvpv.sock was dialled");
    let _c = UnixStream::connect(&path).unwrap();
    assert!(
        counter.accept().is_ok(),
        "harness: the counter counts a dial"
    );
}

/// ALLOW: named by `[providers]` (through the provider set, as the service main drives it), with a fake provider
/// offering `nv-stx.telemetry-export.v1` and CP-006's admitted release on its `nvpv.sock`, CP-006 is `running` and the
/// agent answered `HELLO_ACK`; the provider gone is `unavailable`; back, it is `running` again.
#[test]
fn cp006_hosted_with_a_provider_on_its_socket_is_running() {
    use nv_stx_extension_api::provider_channel::frame::FrameType;
    let b = bed("c06allow");
    let uid = own_uid(&b);
    let p = fake_cp006(&b, exe006_digest(), &[(CP006_FAMILY, 1)]);
    let set = provider_set(&b, uid, &["cp-006"]);
    set.reconcile(&journal_of(Vec::new(), false));
    let [s23, s20, s06, _, _, _] = set.statuses();
    assert!(
        wait_for(&s06, ProviderState::Running, Duration::from_secs(5)),
        "ALLOW: hosted and up is running"
    );
    assert_eq!(
        (s23.get(), s20.get()),
        (ProviderState::NotInstalled, ProviderState::NotInstalled)
    );
    assert_eq!(p.finish().first(), Some(&(FrameType::HelloAck as u8)));
    assert!(
        wait_for(&s06, ProviderState::Unavailable, Duration::from_secs(5)),
        "the provider gone is unavailable"
    );
    assert!(never_running(&s06, Duration::from_millis(300)));
    let p = fake_cp006(&b, exe006_digest(), &[(CP006_FAMILY, 1)]);
    assert!(
        wait_for(&s06, ProviderState::Running, Duration::from_secs(5)),
        "back, it is running again"
    );
    set.stop_all();
    assert!(!p.finish().is_empty());
}

/// DENY (paired with `cp006_hosted_with_a_provider_on_its_socket_is_running`, the same fake and bed): a `HELLO`
/// without CP-006's family (only the management family, or only CP-020's), a digest other than CP-006's admitted
/// release (another digest, CP-023's), and another provider account are each never `running`, and the provider was
/// reached each time; without an admitted CP-006 release nothing is dialled at all.
#[test]
fn cp006_without_its_family_release_or_account_is_never_running() {
    let b = bed("c06deny");
    let uid = own_uid(&b);
    let mut other = exe006_digest();
    other[0] ^= 0xFF;
    type Case = (&'static str, [u8; 32], &'static [(&'static str, u8)]);
    let cases: [Case; 4] = [
        (
            "mgmt family only",
            exe006_digest(),
            &[("nv-stx.mgmt-handler.v1", 1)],
        ),
        (
            "cp-020's family only",
            exe006_digest(),
            &[("nv-stx.telemetry.v1", 1)],
        ),
        ("another digest", other, &[(CP006_FAMILY, 1)]),
        ("cp-023's release", exe_digest(), &[(CP006_FAMILY, 1)]),
    ];
    for (what, digest, families) in cases {
        let p = fake_cp006(&b, digest, families);
        let (status, sup) = Supervisor::start(true, fast_for(&b, uid, &CP006));
        assert!(
            never_running(&status, Duration::from_millis(1000)),
            "{what}"
        );
        assert_eq!(status.get(), ProviderState::Unavailable, "{what}");
        sup.unwrap().stop();
        assert!(!p.finish().is_empty(), "{what}: the provider was reached");
    }
    // another account: the release layout's owner stays the bed's, so the release is admitted and the provider reached
    let p = fake_cp006(&b, exe006_digest(), &[(CP006_FAMILY, 1)]);
    let mut cfg = fast_for(&b, uid.wrapping_add(1), &CP006);
    cfg.release_owner = uid;
    let (status, sup) = Supervisor::start(true, cfg);
    assert!(never_running(&status, Duration::from_millis(1000)));
    sup.unwrap().stop();
    assert!(
        !p.finish().is_empty(),
        "another account: the provider was reached"
    );
    // no admitted release: unavailable and the socket is never dialled
    std::fs::remove_file(b.0.join("installations/cp-006/active")).unwrap();
    let path = b.0.join("run").join(CP006.socket);
    let counter = UnixListener::bind(&path).unwrap();
    counter.set_nonblocking(true).unwrap();
    let (status, sup) = Supervisor::start(true, fast_for(&b, uid, &CP006));
    assert!(never_running(&status, Duration::from_millis(500)));
    assert_eq!(status.get(), ProviderState::Unavailable);
    sup.unwrap().stop();
    assert!(
        counter.accept().is_err(),
        "CP-006's nvpv.sock was dialled without an admitted release"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// S4.22 S2b-2: the CP-006 session served: CONFIG_APPLY of the stored configuration and the metrics_snapshot method
// ---------------------------------------------------------------------------------------------------------------

/// The agent's series as a fixed source: one system-scope sample and one opaque sample, which must never cross.
struct FixedMemory;

impl SystemMetricSource for FixedMemory {
    fn families(&self) -> Vec<nv_stx_telemetry::export::prometheus::Family> {
        use nv_stx_telemetry::export::prometheus::{ExportScope, Family, Number, Sample, Value};
        let sample = |scope, kind: &str, v| Sample {
            scope,
            labels: vec![("service", "agent".to_owned()), ("kind", kind.to_owned())],
            value: Value::Gauge(Number::U64(v)),
        };
        vec![Family {
            desc: &nv_stx_telemetry::metric::metrics::CORE_MEMORY_BYTES,
            samples: vec![
                sample(ExportScope::System, "rss", 4096),
                sample(ExportScope::Opaque, "pss", 8192),
            ],
        }]
    }
}

/// CP-006's own session loop ([`nv_stx_cp_006_telemetry_export::provider::serve_listener_with`]) on its socket.
struct Cp006 {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    rt: nv_stx_cp_006_telemetry_export::provider::Runtime,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Cp006 {
    fn start(b: &Bed, host_uid: u32) -> Self {
        use nv_stx_cp_006_telemetry_export::provider;
        let path = b.0.join("run").join(CP006.socket);
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let cfg = provider::ProviderConfig {
            release_digest: exe006_digest(),
            host_uid,
        };
        let rt = provider::Runtime::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (s, r) = (Arc::clone(&stop), rt.clone());
        let thread =
            std::thread::spawn(move || provider::serve_listener_with(&listener, &cfg, &s, &r));
        Self {
            path,
            stop,
            rt,
            thread: Some(thread),
        }
    }
}

// S2.2 task 5d-b-1: the run set over a journal, and the supervisors that follow it.

/// A journal double holding `frames`, read-only when `read_only`.
struct Frames(Vec<nv_stx_journal::frame::Frame>, bool);

impl Journal for Frames {
    fn append_batch(
        &mut self,
        _: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, crate::journal::store::PersistError> {
        panic!("the run set never appends");
    }
    fn frames(&self) -> &[nv_stx_journal::frame::Frame] {
        &self.0
    }
    fn read_only(&self) -> bool {
        self.1
    }
}

fn journal_of(
    frames: Vec<nv_stx_journal::frame::Frame>,
    read_only: bool,
) -> Arc<Mutex<dyn Journal>> {
    Arc::new(Mutex::new(Frames(frames, read_only)))
}

/// A `0x8032` frame at `seq` of `instance` in `state`, through the one codec (`payload_version` as given).
fn install_frame(
    seq: u64,
    instance: &str,
    state: nv_stx_config::installation_record::InstallationState,
    payload_version: u16,
) -> nv_stx_journal::frame::Frame {
    let mut f = record_frame(seq, &install_record(0x17, 1, instance, state));
    f.payload_version = payload_version;
    f
}

/// Installation `id` (its ID bytes) of `instance` at `generation`, in `state`, desired enabled.
fn install_record(
    id: u8,
    generation: u64,
    instance: &str,
    state: nv_stx_config::installation_record::InstallationState,
) -> nv_stx_config::installation_record::InstallationRecord {
    use nv_stx_config::installation_record::{DesiredState, InstallationRecord, InstallationState};
    InstallationRecord {
        installation_id: nv_stx_types::id::InstallationId::from_bytes([id; 16]).unwrap(),
        instance: nv_stx_config::installation_record::Instance::Hosted(instance.parse().unwrap()),
        artifact: exe_digest(),
        generation,
        state,
        dep_code: (state == InstallationState::Failed).then(|| "DEP_HELPER_REFUSED".to_owned()),
        floor: (state == InstallationState::Revoked).then_some(generation),
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    }
}

/// A `0x8032` frame at `seq` holding `r`, through the one codec, at `r`'s own payload version.
fn record_frame(
    seq: u64,
    r: &nv_stx_config::installation_record::InstallationRecord,
) -> nv_stx_journal::frame::Frame {
    use nv_stx_config::installation_record as irec;
    nv_stx_journal::frame::Frame {
        flags: 0,
        seq,
        record_type: irec::RECORD_TYPE,
        payload_version: r.payload_version(),
        payload: irec::encode(r).unwrap(),
    }
}

/// Plan decision 1, over the agent's journal: the journal wins (an active record runs with node.toml hosting nothing;
/// a later removal stops it with node.toml hosting it); no record ever falls back to node.toml. A1: a read-only
/// journal, or an undecodable `0x8032` frame, yields no run set.
#[test]
fn s22_5db1_the_run_set_takes_the_journal_over_node_toml() {
    use nv_stx_config::installation_record::InstallationState::{Activating, Active, Removed};
    let none = Providers::default();
    let both = Providers {
        hosted: vec!["cp-023".to_owned(), "cp-020".to_owned()],
    };
    let rs = |frames: Vec<nv_stx_journal::frame::Frame>, ro: bool, h: &Providers| {
        run_set(&Frames(frames, ro), h)
    };
    assert_eq!(
        rs(
            vec![
                install_frame(3, "cp-023", Activating, 1),
                install_frame(4, "cp-023", Active, 1)
            ],
            false,
            &none
        ),
        Ok(RunSet::from([("cp-023", RunSource::Journal { seq: 4 })]))
    );
    assert_eq!(
        rs(
            vec![
                install_frame(4, "cp-023", Active, 1),
                install_frame(5, "cp-023", Removed, 1)
            ],
            false,
            &both
        ),
        Ok(RunSet::from([("cp-020", RunSource::NodeToml)]))
    );
    assert_eq!(
        rs(Vec::new(), false, &both),
        Ok(RunSet::from([
            ("cp-020", RunSource::NodeToml),
            ("cp-023", RunSource::NodeToml)
        ]))
    );
    // A1 DENY: never the node.toml fallback
    assert!(
        rs(Vec::new(), true, &both)
            .unwrap_err()
            .contains("read-only")
    );
    let mut bad = install_frame(4, "cp-023", Active, 1);
    bad.payload = vec![0xff];
    assert!(rs(vec![bad], false, &both).unwrap_err().contains("seq 4"));
}

/// Plan decision 1: supervisors are added and removed to match the run set. An instance entering it is supervised
/// (`running` once its provider answers); leaving it ends supervision (`not_installed`); entering again resumes.
#[test]
fn s22_5db1_the_provider_set_follows_the_run_set() {
    let b = bed("runset");
    let uid = own_uid(&b);
    let p23 = Provider::start(&b, exe_digest(), uid);
    let set = provider_set(&b, uid, &[]);
    let [s23, s20, _, _, _, _] = set.statuses();
    assert_eq!(set.state("cp-023"), ProviderState::NotInstalled);
    set.apply(&Ok(RunSet::from([(
        "cp-023",
        RunSource::Journal { seq: 4 },
    )])));
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    assert_eq!(set.state("cp-023"), ProviderState::Running);
    assert_eq!(s20.get(), ProviderState::NotInstalled);
    // the same run set again changes nothing
    set.apply(&Ok(RunSet::from([(
        "cp-023",
        RunSource::Journal { seq: 4 },
    )])));
    assert_eq!(s23.get(), ProviderState::Running);
    // out of the run set: supervision ends
    set.apply(&Ok(RunSet::new()));
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    // back in: supervised again
    set.apply(&Ok(RunSet::from([("cp-023", RunSource::NodeToml)])));
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    set.stop_all();
    assert!(p23.finish() >= 1);
}

/// A1: an undecodable `0x8032` frame plus a node.toml-hosted CP-023 does not start CP-023 (nothing is dialled: the
/// provider's serve loop sees no session); and on a running set, an unreadable journal keeps what runs and starts
/// nothing new.
#[test]
fn s22_5db1_a1_an_undecodable_0x8032_frame_starts_nothing_and_keeps_what_runs() {
    use nv_stx_config::installation_record::InstallationState::Active;
    let b = bed("a1");
    let uid = own_uid(&b);
    let p23 = Provider::start(&b, exe_digest(), uid);
    let mut bad = install_frame(4, "cp-020", Active, 1);
    bad.payload = vec![0xff];
    let set = provider_set(&b, uid, &["cp-023", "cp-020"]);
    set.reconcile(&journal_of(vec![bad.clone()], false));
    let [s23, s20, _, _, _, _] = set.statuses();
    assert!(never_running(&s23, Duration::from_millis(600)));
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    assert_eq!(s20.get(), ProviderState::NotInstalled);
    // a version-2 0x8032 frame that is not a desired-disabled record (no key 8: DesiredShape) is the same refusal
    set.reconcile(&journal_of(
        vec![install_frame(4, "cp-023", Active, 2)],
        false,
    ));
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    // PRESERVE: the clean journal starts it
    set.reconcile(&journal_of(
        vec![install_frame(4, "cp-023", Active, 1)],
        false,
    ));
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    // the clean journal has no cp-020 record, so node.toml's hosted decides for it: supervised, with no provider up
    assert_eq!(s20.get(), ProviderState::Unavailable);
    // A1 on a running set: an unreadable journal (an undecodable frame, a read-only store) stops nothing
    set.reconcile(&journal_of(
        vec![install_frame(4, "cp-023", Active, 1), bad],
        false,
    ));
    set.reconcile(&journal_of(Vec::new(), true));
    assert_eq!(s23.get(), ProviderState::Running);
    assert_eq!(s20.get(), ProviderState::Unavailable);
    // ... and starts nothing: a set that was empty stays empty
    let fresh = provider_set(&b, uid, &["cp-023", "cp-020"]);
    fresh.reconcile(&journal_of(Vec::new(), true));
    assert_eq!(
        fresh.statuses().map(|s| s.get()),
        [ProviderState::NotInstalled; HOSTED_N]
    );
    set.stop_all();
    assert!(
        p23.finish() >= 1,
        "the clean journal's supervisor never reached the provider"
    );
}

// S2.2 task 5d-b-1 fix (fsp01, 10 November 2026): a refused Start was never re-issued.

/// The starts a test's [`Starter`] was asked for, in order.
type Asked = Arc<Mutex<Vec<(HostedInstance, u64)>>>;

/// Polls until `asked` holds at least `n` entries (or `within` passes); the count then.
fn asked_at_least(asked: &Asked, n: usize, within: Duration) -> usize {
    let until = Instant::now() + within;
    while asked.lock().unwrap().len() < n && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    asked.lock().unwrap().len()
}

/// Polls until the set's supervisor reports the socket missing.
fn wait_missing(set: &ProviderSet) -> bool {
    let until = Instant::now() + Duration::from_secs(5);
    while !set.any_missing() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    set.any_missing()
}

/// ALLOW: CP-023 in the run set from the journal (active at seq 4) with no socket: its Start is re-issued bound to seq
/// 4; the first is refused and re-issued after the restart interval, never sooner (rate limit); the second executes
/// (the starter binds the socket, as systemd's socket start would) and the supervisor's session comes up, after which
/// nothing more is re-issued.
#[test]
fn s22_5db1_a_refused_start_is_reissued_by_reconcile_and_the_second_starts_it() {
    use nv_stx_config::installation_record::InstallationState::Active;
    let b = bed("restart");
    let uid = own_uid(&b);
    // longer than the fast backoff's 400 ms cap, so the supervisor redials the new socket before the next re-issue
    let interval = Duration::from_millis(1200);
    let set = Arc::new(
        provider_set(&b, uid, &[]).with_restart_timing(interval, Duration::from_millis(20)),
    );
    let journal = journal_of(vec![install_frame(4, "cp-023", Active, 1)], false);
    set.reconcile(&journal);
    assert!(
        wait_missing(&set),
        "the supervisor never reported the socket missing"
    );
    let asked: Asked = Arc::default();
    let provider: Arc<Mutex<Option<Provider>>> = Arc::default();
    let (a, p, dir) = (Arc::clone(&asked), Arc::clone(&provider), b.0.clone());
    let started = Instant::now();
    set.start_restarts(
        Arc::clone(&journal),
        Arc::new(move |instance: HostedInstance, seq: u64| {
            let mut a = a.lock().unwrap();
            a.push((instance, seq));
            if a.len() == 1 {
                return false; // the helper refused it
            }
            *p.lock().unwrap() = Some(Provider::start_at(&dir, exe_digest(), uid));
            true
        }),
    );
    assert!(asked_at_least(&asked, 1, Duration::from_secs(5)) >= 1);
    let first = started.elapsed();
    assert!(asked_at_least(&asked, 2, Duration::from_secs(5)) >= 2);
    let second = started.elapsed();
    assert!(
        second.saturating_sub(first) >= interval.saturating_sub(Duration::from_millis(30)),
        "re-issued {:?} after the first, inside the {interval:?} interval",
        second.saturating_sub(first)
    );
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    assert_eq!(asked.lock().unwrap()[..2], [(cp023, 4), (cp023, 4)]);
    let [s23, s20, _, _, _, _] = set.statuses();
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    assert_eq!(s20.get(), ProviderState::NotInstalled);
    // the socket is there: nothing more is re-issued
    std::thread::sleep(interval.saturating_mul(2));
    assert_eq!(asked.lock().unwrap().len(), 2);
    set.stop_all();
    let p = provider.lock().unwrap().take().unwrap();
    assert!(p.finish() >= 1);
}

/// DENY: a persistent refusal is re-issued at most once per restart interval, never spun.
#[test]
fn s22_5db1_a_persistent_refusal_is_rate_limited() {
    use nv_stx_config::installation_record::InstallationState::Active;
    let b = bed("restart-limit");
    let uid = own_uid(&b);
    let interval = Duration::from_millis(300);
    let set = Arc::new(
        provider_set(&b, uid, &[]).with_restart_timing(interval, Duration::from_millis(5)),
    );
    let journal = journal_of(vec![install_frame(4, "cp-023", Active, 1)], false);
    set.reconcile(&journal);
    assert!(wait_missing(&set));
    let asked: Asked = Arc::default();
    let a = Arc::clone(&asked);
    set.start_restarts(
        Arc::clone(&journal),
        Arc::new(move |instance: HostedInstance, seq: u64| {
            a.lock().unwrap().push((instance, seq));
            false
        }),
    );
    let window = Duration::from_millis(1300);
    std::thread::sleep(window);
    let n = asked.lock().unwrap().len();
    // one at once, then at most one per interval: 1 + 1300/300 = 5 at the very most
    assert!((2..=5).contains(&n), "{n} starts in {window:?}");
    // reconcile itself respects the same limit
    for _ in 0..20 {
        set.reconcile(&journal);
    }
    assert!(asked.lock().unwrap().len() <= n + 1);
    set.stop_all();
}

/// DENY: a node.toml-fallback instance (no `0x8032` record ever) never gets a helper Start, socket missing or not;
/// A1: on an unreadable journal nothing is started either.
#[test]
fn s22_5db1_no_start_for_a_node_toml_instance_or_an_unreadable_journal() {
    use nv_stx_config::installation_record::InstallationState::Active;
    let b = bed("restart-deny");
    let uid = own_uid(&b);
    let tick = Duration::from_millis(10);
    let window = Duration::from_millis(500);
    // node.toml hosts CP-023 and the journal has no record of it
    let set =
        Arc::new(provider_set(&b, uid, &["cp-023"]).with_restart_timing(Duration::ZERO, tick));
    let empty = journal_of(Vec::new(), false);
    set.reconcile(&empty);
    assert!(wait_missing(&set));
    let asked: Asked = Arc::default();
    let a = Arc::clone(&asked);
    set.start_restarts(
        Arc::clone(&empty),
        Arc::new(move |instance: HostedInstance, seq: u64| {
            a.lock().unwrap().push((instance, seq));
            false
        }),
    );
    std::thread::sleep(window);
    set.reconcile(&empty);
    assert!(asked.lock().unwrap().is_empty());
    set.stop_all();

    // A1: CP-023 runs from a clean journal, then the journal becomes read-only: no Start
    let set = Arc::new(provider_set(&b, uid, &[]).with_restart_timing(Duration::ZERO, tick));
    let frames = Arc::new(Mutex::new(Frames(
        vec![install_frame(4, "cp-023", Active, 1)],
        false,
    )));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    set.reconcile(&journal);
    assert!(wait_missing(&set));
    frames.lock().unwrap().1 = true;
    let asked: Asked = Arc::default();
    let a = Arc::clone(&asked);
    set.start_restarts(
        Arc::clone(&journal),
        Arc::new(move |instance: HostedInstance, seq: u64| {
            a.lock().unwrap().push((instance, seq));
            false
        }),
    );
    std::thread::sleep(window);
    set.reconcile(&journal);
    assert!(asked.lock().unwrap().is_empty());
    // PRESERVE: the same set, the journal clean again, re-issues it
    frames.lock().unwrap().1 = false;
    assert!(asked_at_least(&asked, 1, Duration::from_secs(5)) >= 1);
    assert_eq!(asked.lock().unwrap()[0].1, 4);
    set.stop_all();
}

// S2.2 task 5d-b: the reconcile-driven Stop (cancel semantics).

/// A starter that never starts anything (the Stop tests start the ticker through it).
fn no_starts() -> Starter {
    Arc::new(|_: HostedInstance, _: u64| false)
}

/// A stopper that records what it was asked and answers `executed`.
fn stopper(asked: &Asked, executed: bool) -> Stopper {
    let a = Arc::clone(asked);
    Arc::new(move |instance: HostedInstance, seq: u64| {
        a.lock().unwrap().push((instance, seq));
        executed
    })
}

/// A listening socket at `instance`'s socket unit path in the bed, as systemd's socket start leaves it.
fn unit_socket(b: &Bed, instance: &str) -> UnixListener {
    let path = b.0.join(format!("run/providers/{instance}/nvpv.sock"));
    let _ = std::fs::remove_file(&path);
    UnixListener::bind(path).unwrap()
}

/// ALLOW: CP-023 runs from its active record (seq 4), its provider up. A revoked record (seq 9) ends its supervision
/// (`not_installed`) and queues one Stop bound to seq 9; the executed Stop is not asked again for that record, though
/// the socket path stays (no `RemoveOnStop=`). A later failed record (seq 12) is a new record: one Stop at seq 12.
#[test]
fn s22_5db_a_revoked_or_failed_record_with_a_live_socket_is_stopped_and_unsupervised() {
    use nv_stx_config::installation_record::InstallationState::{Active, Failed, Revoked};
    let b = bed("stop");
    let uid = own_uid(&b);
    let p23 = Provider::start(&b, exe_digest(), uid);
    let interval = Duration::from_millis(300);
    let set = Arc::new(
        provider_set(&b, uid, &[]).with_restart_timing(interval, Duration::from_millis(10)),
    );
    let frames = Arc::new(Mutex::new(Frames(
        vec![install_frame(4, "cp-023", Active, 1)],
        false,
    )));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    let asked: Asked = Arc::default();
    set.set_stopper(stopper(&asked, true));
    set.start_restarts(Arc::clone(&journal), no_starts());
    set.reconcile(&journal);
    let [s23, s20, _, _, _, _] = set.statuses();
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    // DENY: active and enabled, socket live: never stopped
    std::thread::sleep(interval);
    assert!(asked.lock().unwrap().is_empty());
    frames
        .lock()
        .unwrap()
        .0
        .push(install_frame(9, "cp-023", Revoked, 1));
    set.reconcile(&journal);
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    assert_eq!(s20.get(), ProviderState::NotInstalled);
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    assert!(asked_at_least(&asked, 1, Duration::from_secs(5)) >= 1);
    assert_eq!(asked.lock().unwrap()[..], [(cp023, 9)]);
    // executed for seq 9: the ticker and reconcile ask nothing more for it, the socket path still there
    std::thread::sleep(interval.saturating_mul(3));
    set.reconcile(&journal);
    assert_eq!(asked.lock().unwrap().len(), 1);
    // a newer record that does not run is stopped in turn, bound to its own seq
    frames
        .lock()
        .unwrap()
        .0
        .push(install_frame(12, "cp-023", Failed, 1));
    set.reconcile(&journal);
    assert!(asked_at_least(&asked, 2, Duration::from_secs(5)) >= 2);
    assert_eq!(asked.lock().unwrap()[..], [(cp023, 9), (cp023, 12)]);
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    set.stop_all();
    assert!(p23.finish() >= 1);
}

/// DENY: a Stop the helper keeps refusing is asked at most once per Stop interval, never spun, and always bound to the
/// latest (removed) record.
#[test]
fn s22_5db_a_persistent_stop_refusal_is_rate_limited() {
    use nv_stx_config::installation_record::InstallationState::{Active, Removed};
    let b = bed("stop-limit");
    let uid = own_uid(&b);
    let _live = unit_socket(&b, "cp-023");
    let interval = Duration::from_millis(300);
    let set = Arc::new(
        provider_set(&b, uid, &[]).with_restart_timing(interval, Duration::from_millis(5)),
    );
    let journal = journal_of(
        vec![
            install_frame(4, "cp-023", Active, 1),
            install_frame(7, "cp-023", Removed, 1),
        ],
        false,
    );
    let asked: Asked = Arc::default();
    set.set_stopper(stopper(&asked, false));
    set.start_restarts(Arc::clone(&journal), no_starts());
    let window = Duration::from_millis(1300);
    std::thread::sleep(window);
    let n = asked.lock().unwrap().len();
    // one at once, then at most one per interval: 1 + 1300/300 = 5 at the very most
    assert!((2..=5).contains(&n), "{n} stops in {window:?}");
    // reconcile itself respects the same limit
    for _ in 0..20 {
        set.reconcile(&journal);
    }
    assert!(asked.lock().unwrap().len() <= n + 1);
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    assert!(asked.lock().unwrap().iter().all(|a| *a == (cp023, 7)));
    set.stop_all();
}

/// DENY: with every socket unit path live, nothing is stopped for an instance with no `0x8032` record (node.toml
/// hosting it or not), one whose latest record is active and enabled, or one whose latest is `activating`; and A1
/// mirror: a journal that is read-only, or holds an undecodable `0x8032` frame, stops nothing, revoked record or not.
/// PRESERVE: the same set, the journal clean again, stops the revoked instance at its record's seq.
#[test]
fn s22_5db_no_stop_for_a_node_toml_or_active_instance_or_an_unreadable_journal() {
    use nv_stx_config::installation_record::InstallationState::{Activating, Active, Revoked};
    let b = bed("stop-deny");
    let uid = own_uid(&b);
    let (_l23, _l20) = (unit_socket(&b, "cp-023"), unit_socket(&b, "cp-020"));
    let tick = Duration::from_millis(10);
    let window = Duration::from_millis(500);
    // no record at all: node.toml hosts CP-023, not CP-020; both sockets live
    let set =
        Arc::new(provider_set(&b, uid, &["cp-023"]).with_restart_timing(Duration::ZERO, tick));
    let empty = journal_of(Vec::new(), false);
    let asked: Asked = Arc::default();
    set.set_stopper(stopper(&asked, true));
    set.start_restarts(Arc::clone(&empty), no_starts());
    set.reconcile(&empty);
    std::thread::sleep(window);
    set.reconcile(&empty);
    assert!(asked.lock().unwrap().is_empty());
    set.stop_all();

    // CP-023 active and enabled, CP-020's latest activating: neither is stopped
    let set = Arc::new(provider_set(&b, uid, &[]).with_restart_timing(Duration::ZERO, tick));
    let journal = journal_of(
        vec![
            install_frame(4, "cp-023", Active, 1),
            install_frame(5, "cp-020", Active, 1),
            install_frame(6, "cp-020", Activating, 1),
        ],
        false,
    );
    set.set_stopper(stopper(&asked, true));
    set.start_restarts(Arc::clone(&journal), no_starts());
    set.reconcile(&journal);
    std::thread::sleep(window);
    set.reconcile(&journal);
    assert!(asked.lock().unwrap().is_empty());
    set.stop_all();

    // A1 mirror: CP-023 revoked at seq 9, but the journal is read-only, then holds an undecodable frame
    let set = Arc::new(provider_set(&b, uid, &[]).with_restart_timing(Duration::ZERO, tick));
    let frames = Arc::new(Mutex::new(Frames(
        vec![
            install_frame(4, "cp-023", Active, 1),
            install_frame(9, "cp-023", Revoked, 1),
        ],
        true,
    )));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    set.set_stopper(stopper(&asked, true));
    set.start_restarts(Arc::clone(&journal), no_starts());
    set.reconcile(&journal);
    std::thread::sleep(window);
    set.reconcile(&journal);
    assert!(asked.lock().unwrap().is_empty());
    let mut bad = install_frame(10, "cp-020", Active, 1);
    bad.payload = vec![0xff];
    {
        let mut f = frames.lock().unwrap();
        f.1 = false;
        f.0.push(bad);
    }
    std::thread::sleep(window);
    set.reconcile(&journal);
    assert!(asked.lock().unwrap().is_empty());
    // PRESERVE: the journal clean again, the ticker stops the revoked instance at seq 9
    frames.lock().unwrap().0.pop();
    assert!(asked_at_least(&asked, 1, Duration::from_secs(5)) >= 1);
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    assert_eq!(asked.lock().unwrap()[0], (cp023, 9));
    set.stop_all();
}

/// The removal record (version 3) of `r`, removed from `r`'s effective state.
fn removal_of(
    r: &nv_stx_config::installation_record::InstallationRecord,
) -> nv_stx_config::installation_record::InstallationRecord {
    use nv_stx_config::installation_record::{
        DesiredState, InstallationRecord, InstallationState, Removal, Teardown,
    };
    InstallationRecord {
        state: InstallationState::Removed,
        dep_code: None,
        desired: DesiredState::Enabled,
        removal: Some(Removal {
            by: nv_stx_types::id::PrincipalId::from_bytes([7; 16]).unwrap(),
            key: "ik_install_remove_01".to_owned(),
            teardown: Teardown::Cancel,
            prior: r.state,
        }),
        ..r.clone()
    }
}

/// S2.2 task 5d-b, two installations on one instance (the 5d-a pilot review's trap). CP-023's installation A
/// (generation 1, seq 4) is replaced by B (generation 2, seq 5), and the provider runs from B. A is then disabled
/// (seq 6) and removed (seq 7): A's records are the instance's newest. ALLOW: CP-023 stays supervised and running,
/// its socket live. DENY: A's records trigger no Stop, through reconcile or the ticker. Mirror: B, the current
/// installation, revoked (seq 8) ends CP-023's supervision and queues one Stop bound to B's revoked record; a later
/// record of A (its removal replayed at seq 9 as the newest record) does not move the binding.
#[test]
fn s22_5db_a_replaced_installations_records_trigger_no_stop() {
    use nv_stx_config::installation_record::{
        DesiredState,
        InstallationState::{Active, Revoked},
    };
    let b = bed("stop-two");
    let uid = own_uid(&b);
    let p23 = Provider::start(&b, exe_digest(), uid);
    let interval = Duration::from_millis(300);
    let set = Arc::new(
        provider_set(&b, uid, &[]).with_restart_timing(interval, Duration::from_millis(10)),
    );
    let a = install_record(0xa1, 1, "cp-023", Active);
    let b2 = install_record(0xb2, 2, "cp-023", Active);
    let frames = Arc::new(Mutex::new(Frames(
        vec![record_frame(4, &a), record_frame(5, &b2)],
        false,
    )));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    let asked: Asked = Arc::default();
    set.set_stopper(stopper(&asked, true));
    set.start_restarts(Arc::clone(&journal), no_starts());
    set.reconcile(&journal);
    let [s23, _, _, _, _, _] = set.statuses();
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    // A replaced, then disabled, then removed: the newest records are A's
    let a_disabled = nv_stx_config::installation_record::InstallationRecord {
        desired: DesiredState::Disabled,
        ..a.clone()
    };
    frames.lock().unwrap().0.push(record_frame(6, &a_disabled));
    set.reconcile(&journal);
    frames
        .lock()
        .unwrap()
        .0
        .push(record_frame(7, &removal_of(&a_disabled)));
    set.reconcile(&journal);
    // DENY: no Stop, through reconcile or across several ticks; ALLOW: B keeps running
    std::thread::sleep(interval.saturating_mul(2));
    set.reconcile(&journal);
    assert!(
        asked.lock().unwrap().is_empty(),
        "{:?}",
        asked.lock().unwrap()
    );
    assert_eq!(s23.get(), ProviderState::Running);
    // mirror: B revoked, then A's record again the newest: one Stop, bound to B's revoked record
    let b_revoked = install_record(0xb2, 2, "cp-023", Revoked);
    frames.lock().unwrap().0.push(record_frame(8, &b_revoked));
    frames
        .lock()
        .unwrap()
        .0
        .push(record_frame(9, &removal_of(&a_disabled)));
    set.reconcile(&journal);
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    assert!(asked_at_least(&asked, 1, Duration::from_secs(5)) >= 1);
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    std::thread::sleep(interval);
    assert_eq!(asked.lock().unwrap()[..], [(cp023, 8)]);
    set.stop_all();
    assert!(p23.finish() >= 1);
}

/// The one missing trigger (5d-b-1 fix 2 and 5d-b, folded), each error as `HostSession::dial` builds it. ALLOW
/// (missing): `Missing`; `ECONNREFUSED` on a stale file (no listener bound). DENY (not missing): `ECONNREFUSED` while
/// a listener is bound at the path (the kernel table says the unit listens); `EACCES`; a timeout; a HELLO failure.
#[test]
fn s22_5db_one_missing_trigger_needs_a_refusal_with_no_listener() {
    let b = bed("one-trigger");
    let path = b.0.join("run/providers/cp-023/nvpv.sock");
    let io = |errno: rustix::io::Errno| {
        ChannelError::Unavailable(format!(
            "{}: connect failed: {}",
            path.display(),
            std::io::Error::from_raw_os_error(errno.raw_os_error())
        ))
    };
    let refused_now = io(rustix::io::Errno::CONNREFUSED);
    assert!(dial_missing(
        &ChannelError::Missing(format!("{}: no provider socket", path.display())),
        &path
    ));
    // stale: the oracle is a plain connect, refused
    drop(stale_socket(&b.0));
    assert!(refused(&refused_now));
    assert!(dial_missing(&refused_now, &path));
    // a listener bound at the path: the refusal alone is not missing
    let _live = unit_socket(&b, "cp-023");
    assert_eq!(listener_bound(&path), Some(true));
    assert!(!dial_missing(&refused_now, &path));
    for e in [
        io(rustix::io::Errno::ACCESS),
        io(rustix::io::Errno::TIMEDOUT),
        ChannelError::Unavailable("handshake refused".to_owned()),
    ] {
        assert!(!dial_missing(&e, &path), "{e:?}");
    }
}

/// S2.2 task 5d-b, the live-socket signal over a fabricated `/proc/net/unix`. ALLOW: a listening stream socket
/// (`__SO_ACCEPTCON`, `SOCK_STREAM`, unconnected) at exactly the path. DENY: the path absent from the table (a stale
/// file), a connected or a datagram socket at it, a listener at another path or a prefix of it, an unparsable row.
#[test]
fn s22_5db_listening_in_reads_only_a_listening_stream_socket_at_the_path() {
    let path = Path::new("/run/nv-stx/providers/cp-023/nvpv.sock");
    let head = "Num       RefCount Protocol Flags    Type St Inode Path\n";
    let row = |flags: &str, ty: &str, st: &str, p: &str| {
        format!("0000000000000000: 00000002 00000000 {flags} {ty} {st} 457459716 {p}\n")
    };
    let p = path.to_str().unwrap();
    assert!(listening_in(
        &format!("{head}{}", row("00010000", "0001", "01", p)),
        path
    ));
    for table in [
        head.to_owned(),
        format!("{head}{}", row("00000000", "0001", "03", p)),
        format!("{head}{}", row("00010000", "0002", "01", p)),
        format!(
            "{head}{}",
            row(
                "00010000",
                "0001",
                "01",
                "/run/nv-stx/providers/cp-020/nvpv.sock"
            )
        ),
        format!(
            "{head}{}",
            row(
                "00010000",
                "0001",
                "01",
                "/run/nv-stx/providers/cp-023/nvpv.sock.old"
            )
        ),
        format!("{head}{}", row("zz", "0001", "01", p)),
        format!("{head}0000000000000000: 00000002 00000000 00010000 0001 01 457459716\n"),
    ] {
        assert!(!listening_in(&table, path), "{table}");
    }
}

/// S2.2 task 5d-b, the live-socket signal over the real kernel table. DENY: a stale socket file (its listener closed:
/// the file stays, as after a socket unit stop without `RemoveOnStop=`) is not live, so a revoked instance gets no
/// Stop. ALLOW: the same path listening again is live, and the Stop is queued, bound to the revoked record.
#[test]
fn s22_5db_a_stale_socket_file_is_not_live() {
    use nv_stx_config::installation_record::InstallationState::{Active, Revoked};
    let b = bed("stop-stale");
    let uid = own_uid(&b);
    let path = b.0.join("run/providers/cp-023/nvpv.sock");
    drop(unit_socket(&b, "cp-023"));
    assert!(
        std::fs::symlink_metadata(&path).is_ok(),
        "the stale file stays"
    );
    assert!(!socket_live(&path));
    let set = Arc::new(
        provider_set(&b, uid, &[])
            .with_restart_timing(Duration::from_millis(100), Duration::from_millis(10)),
    );
    let journal = journal_of(
        vec![
            install_frame(4, "cp-023", Active, 1),
            install_frame(5, "cp-023", Revoked, 1),
        ],
        false,
    );
    let asked: Asked = Arc::default();
    set.set_stopper(stopper(&asked, true));
    set.start_restarts(Arc::clone(&journal), no_starts());
    set.reconcile(&journal);
    std::thread::sleep(Duration::from_millis(400));
    assert!(asked.lock().unwrap().is_empty());
    // PRESERVE: listening again (UnixListener::bind needs the stale file gone first, as systemd's socket start does)
    let _live = unit_socket(&b, "cp-023");
    assert!(socket_live(&path));
    assert!(asked_at_least(&asked, 1, Duration::from_secs(5)) >= 1);
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    assert_eq!(asked.lock().unwrap()[0], (cp023, 5));
    set.stop_all();
}

/// S2.2 task 5d-b, a route's append (a removal, made on the async runtime) asks for a reconcile instead of running
/// one. ALLOW: the ticker runs it at its next tick: CP-023's supervision ends and its Stop is queued, bound to the
/// removal record. DENY: before the request, the appended record changes nothing (the ticker does not fold the journal
/// while CP-023 is supervised and its socket present).
#[test]
fn s22_5db_a_requested_reconcile_runs_at_the_next_tick() {
    use nv_stx_config::installation_record::InstallationState::Active;
    let b = bed("stop-request");
    let uid = own_uid(&b);
    let p23 = Provider::start(&b, exe_digest(), uid);
    let set = Arc::new(
        provider_set(&b, uid, &[])
            .with_restart_timing(Duration::from_millis(300), Duration::from_millis(10)),
    );
    let a = install_record(0xa1, 1, "cp-023", Active);
    let frames = Arc::new(Mutex::new(Frames(vec![record_frame(4, &a)], false)));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    let asked: Asked = Arc::default();
    set.set_stopper(stopper(&asked, true));
    set.start_restarts(Arc::clone(&journal), no_starts());
    set.reconcile(&journal);
    let [s23, _, _, _, _, _] = set.statuses();
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    frames
        .lock()
        .unwrap()
        .0
        .push(record_frame(5, &removal_of(&a)));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(s23.get(), ProviderState::Running);
    assert!(asked.lock().unwrap().is_empty());
    set.request_reconcile();
    assert!(wait_for(
        &s23,
        ProviderState::NotInstalled,
        Duration::from_secs(5)
    ));
    assert!(asked_at_least(&asked, 1, Duration::from_secs(5)) >= 1);
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    assert_eq!(asked.lock().unwrap()[0], (cp023, 5));
    set.stop_all();
    assert!(p23.finish() >= 1);
}

/// S2.2 task 5d-b, the XO ruling (disabled stops), with a fake helper whose Stop ends the provider and leaves its
/// socket path stale (as a socket unit stop without `RemoveOnStop=` does) and whose Start serves it again. CP-023 runs
/// from its active record (seq 4). ALLOW: disabled (seq 5, a route's append, then its requested reconcile), its
/// supervision ends and one Stop is issued, bound to the disable record; no Start while it stays disabled.
/// Re-enabled (seq 6): it is back in the run set, the stale socket counts as missing, one Start is issued bound to the
/// enable record, and the provider runs again. No second Stop.
#[test]
fn s22_5db_a_disabled_current_installation_is_stopped_and_an_enable_starts_it_again() {
    use nv_stx_config::installation_record::{
        DesiredState, InstallationRecord, InstallationState::Active,
    };
    let b = bed("disable-enable");
    let uid = own_uid(&b);
    let provider: Arc<Mutex<Option<Provider>>> =
        Arc::new(Mutex::new(Some(Provider::start(&b, exe_digest(), uid))));
    let interval = Duration::from_millis(300);
    let set = Arc::new(
        provider_set(&b, uid, &[]).with_restart_timing(interval, Duration::from_millis(10)),
    );
    let a = install_record(0xa1, 1, "cp-023", Active);
    let frames = Arc::new(Mutex::new(Frames(vec![record_frame(4, &a)], false)));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    let (stops, starts): (Asked, Asked) = (Arc::default(), Arc::default());
    // the fake helper's Stop: the socket unit and service stop; the path stays, refusing connects
    let (s, p, path) = (
        Arc::clone(&stops),
        Arc::clone(&provider),
        b.0.join("run/providers/cp-023/nvpv.sock"),
    );
    set.set_stopper(Arc::new(move |instance: HostedInstance, seq: u64| {
        s.lock().unwrap().push((instance, seq));
        if let Some(pr) = p.lock().unwrap().take() {
            pr.finish();
        }
        drop(UnixListener::bind(&path).unwrap());
        true
    }));
    // the fake helper's Start: the socket unit listens again
    let (s, p, dir) = (Arc::clone(&starts), Arc::clone(&provider), b.0.clone());
    set.start_restarts(
        Arc::clone(&journal),
        Arc::new(move |instance: HostedInstance, seq: u64| {
            s.lock().unwrap().push((instance, seq));
            *p.lock().unwrap() = Some(Provider::start_at(&dir, exe_digest(), uid));
            true
        }),
    );
    set.reconcile(&journal);
    let [s23, _, _, _, _, _] = set.statuses();
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    // disabled
    let a_disabled = InstallationRecord {
        desired: DesiredState::Disabled,
        ..a.clone()
    };
    frames.lock().unwrap().0.push(record_frame(5, &a_disabled));
    set.request_reconcile();
    assert!(wait_for(
        &s23,
        ProviderState::NotInstalled,
        Duration::from_secs(5)
    ));
    assert!(asked_at_least(&stops, 1, Duration::from_secs(5)) >= 1);
    std::thread::sleep(interval.saturating_mul(2));
    assert_eq!(stops.lock().unwrap()[..], [(cp023, 5)]);
    assert!(starts.lock().unwrap().is_empty());
    assert!(!socket_live(&b.0.join("run/providers/cp-023/nvpv.sock")));
    // re-enabled: the same installation's active, enabled record
    frames.lock().unwrap().0.push(record_frame(6, &a));
    set.request_reconcile();
    assert!(asked_at_least(&starts, 1, Duration::from_secs(5)) >= 1);
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    std::thread::sleep(interval.saturating_mul(2));
    assert_eq!(starts.lock().unwrap()[..], [(cp023, 6)]);
    assert_eq!(stops.lock().unwrap()[..], [(cp023, 5)]);
    set.stop_all();
    if let Some(pr) = provider.lock().unwrap().take() {
        assert!(pr.finish() >= 1);
    }
}

// S2.2 M3: the revoke's mode on the stop path (drain: SHUTDOWN, the grace, then the Stop; cancel or no mode: at once).

/// What a mode test saw, in order: a frame type the stub provider read, or the seq of a Stop the stopper was asked
/// (cp-023 is the only instance in these journals).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Frame(u8),
    Stop(u64),
}

type SeenLog = Arc<Mutex<Vec<(Seen, Instant)>>>;

/// A stub CP-023 at the bed's `nvpv.sock`: each session sends a `HELLO` hand-encoded with CP-023's admitted digest and
/// family ([`hello_body`]), then logs the type of every frame it reads. With `closes` it ends the session when it reads
/// `SHUTDOWN`; otherwise it never closes, and holds the session until the host closes it. One session at a time. The
/// `grace_ms` of every `SHUTDOWN` it reads is kept in `graces`, decoded by hand ([`shutdown_grace_ms`]).
struct StubSession {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    graces: Arc<Mutex<Vec<u32>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// A `SHUTDOWN` body's `grace_ms` (`channel.proto`: `uint32 grace_ms = 1`), decoded here by hand, not through prost:
/// tag `0x08`, then a varint; an empty body is 0.
fn shutdown_grace_ms(body: &[u8]) -> Option<u32> {
    let Some((&0x08, rest)) = body.split_first() else {
        return body.is_empty().then_some(0);
    };
    let mut v = 0u64;
    for (i, b) in rest.iter().take(5).enumerate() {
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return u32::try_from(v).ok();
        }
    }
    None
}

impl StubSession {
    fn start(b: &Bed, closes: bool, log: &SeenLog) -> Self {
        Self::start_at(
            b.0.join("run").join(SOCKET),
            hello_body(
                &exe_digest(),
                &[(CP023.family.0, u8::try_from(CP023.family.1).unwrap())],
            ),
            closes,
            log,
        )
    }

    /// The same stub at the socket `path`, sending `body` as its `HELLO` (S2b-2 merge review HIGH-1: CP-006's).
    fn start_at(path: PathBuf, body: Vec<u8>, closes: bool, log: &SeenLog) -> Self {
        use nv_stx_extension_api::provider_channel::frame::{FrameType, HELLO_MAX};
        use nv_stx_extension_api::provider_channel::{read_frame, write_frame};
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let graces = Arc::new(Mutex::new(Vec::new()));
        let (s, l, g) = (Arc::clone(&stop), Arc::clone(log), Arc::clone(&graces));
        let thread = std::thread::spawn(move || {
            while !s.load(std::sync::atomic::Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    continue;
                };
                if s.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                if write_frame(&mut c, FrameType::Hello, 0, 0, &body).is_err() {
                    continue;
                }
                c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
                while let Ok((h, frame_body)) = read_frame(&mut c, HELLO_MAX) {
                    let t = h.frame_type as u8;
                    if t == FrameType::Shutdown as u8 {
                        g.lock()
                            .unwrap()
                            .push(shutdown_grace_ms(&frame_body).unwrap_or(u32::MAX));
                    }
                    l.lock().unwrap().push((Seen::Frame(t), Instant::now()));
                    if closes && t == FrameType::Shutdown as u8 {
                        break;
                    }
                }
            }
        });
        Self {
            path,
            stop,
            graces,
            thread: Some(thread),
        }
    }
}

impl Cp006 {
    fn generation(&self) -> u64 {
        self.rt.exporter.lock().unwrap().generation()
    }

    fn wait_generation(&self, want: u64, within: Duration) -> bool {
        let until = Instant::now() + within;
        while Instant::now() < until {
            if self.generation() == want {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn finish(mut self) -> u64 {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        let n = self.thread.take().unwrap().join().unwrap();
        let _ = std::fs::remove_file(&self.path);
        n
    }
}

/// `PUT` of `doc` straight to the store, as the route calls it; the answer's body and entity tag.
fn put_config(
    store: &ObservabilityHost,
    if_match: Option<&str>,
    key: &str,
    doc: &str,
) -> (Vec<u8>, String) {
    let answer = store.update(
        nv_stx_types::id::PrincipalId::from_bytes([0x11; 16]).unwrap(),
        key,
        if_match,
        doc.as_bytes(),
        &nv_stx_types::id::RequestId::from_bytes([0x22; 16]).unwrap(),
        nv_stx_mgmt_api::observability::ProviderView {
            instance: "cp-006".to_owned(),
            state: "running".to_owned(),
        },
    );
    match answer {
        super::super::session::Answer::Tagged(200, body, tag) => (body, tag),
        _ => panic!("the PUT was not accepted"),
    }
}

fn sinks_json(body: &[u8]) -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap();
    v["sinks"].as_array().unwrap().clone()
}

/// S4.22 S2b-2, end to end over a real socket with CP-006's own session loop and exporter round:
/// - ALLOW: the stored configuration reaches the provider as `CONFIG_APPLY` (its exporter applies generation 1), and
///   again when the stored generation changes (2). A `metrics_snapshot` request is answered with this agent's
///   system-scope series only (the opaque sample never crosses), decoded by CP-006's own decoder; its round exports
///   (here to a loopback endpoint the production egress policy refuses, so the batch is counted failed and nothing is
///   dialled), and the next request's status reaches `GET`'s view: `export` with the counts and `last_success`.
/// - DENY: an undeclared host method is answered `ERR_UNSUPPORTED` and a malformed body `ERR_MALFORMED_MESSAGE`, and
///   the session serves on; a report for another generation is not shown.
/// - PRESERVE: the report never changes a `PUT` answer (no `export` member) or the entity tag.
#[test]
fn cp006_session_carries_the_configuration_and_answers_metrics_snapshot() {
    use nv_stx_cp_006_telemetry_export::export::{self as cp006_export, ExportEnv, Round};
    use nv_stx_extension_api::provider_channel::host::STATUS_UNSUPPORTED;
    use nv_stx_telemetry::export::channel::{SinkStatus, SnapshotRequest, decode_snapshot};
    use prost::Message as _;

    let b = bed("c06export");
    let uid = own_uid(&b);
    let jdir = b.0.join("journal");
    std::fs::create_dir_all(&jdir).unwrap();
    let journal: Arc<Mutex<dyn crate::bootstrap_store::Journal>> = Arc::new(Mutex::new(
        crate::journal::store::Store::open_settled(&jdir, [0x06; 16]).unwrap(),
    ));
    let store = Arc::new(ObservabilityHost::open(journal, 1_762_400_000_000).unwrap());
    let doc = |path: &str| {
        format!(
            r#"{{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{{"name":"otel","kind":"otlp","endpoint":"https://127.0.0.1:4318{path}","planes":["metrics"],"audit_ack":"none"}}]}}"#
        )
    };
    let (put1, tag1) = put_config(&store, None, "obs-config-key-000001", &doc("/a"));
    assert_eq!(tag1, "\"1\"");

    let p = Cp006::start(&b, uid);
    let status = ExportStatus::default();
    let ctx = Arc::new(ExportContext {
        observability: Arc::clone(&store),
        metrics: Arc::new(FixedMemory),
        status: status.clone(),
        producer_instance: 0x0123_4567_89ab_cdef,
        service_instance_id: "node-under-test".to_owned(),
        audit: None,
    });
    let (s06, sup) = Supervisor::start(true, fast_for(&b, uid, &CP006).with_export(Some(ctx)));
    assert!(wait_for(
        &s06,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    assert!(
        p.wait_generation(1, Duration::from_secs(5)),
        "ALLOW: CONFIG_APPLY carried generation 1"
    );

    // the agent's answer, read by CP-006's own decoder: system scope only, the agent's producer and identity
    let ask = |method: u16, body: &[u8]| {
        p.rt.requester
            .request(0, method, body, Duration::from_secs(5))
            .unwrap()
    };
    let report = SnapshotRequest {
        generation: 1,
        sinks: vec![SinkStatus {
            name: "otel".to_owned(),
            exported_batches: 3,
            last_success_unix_ms: 1_762_400_000_123,
            failed_batches: 0,
            ..SinkStatus::default()
        }],
    };
    let reply = ask(1, &report.encode_to_vec());
    assert_eq!(reply.status, "");
    let snap = decode_snapshot(&reply.body).unwrap();
    assert_eq!(
        (
            snap.producer_instance,
            snap.service_name.as_str(),
            snap.service_instance_id.as_str()
        ),
        (0x0123_4567_89ab_cdef, "nv-stx-agent", "node-under-test")
    );
    assert_eq!(snap.families.len(), 1);
    assert_eq!(snap.families[0].desc.name, "nvstx_core_memory_bytes");
    assert_eq!(
        snap.families[0].samples.len(),
        1,
        "the opaque sample never crosses"
    );

    // GET's view carries the report for the stored generation; the entity tag does not move
    let provider = || nv_stx_mgmt_api::observability::ProviderView {
        instance: "cp-006".to_owned(),
        state: "running".to_owned(),
    };
    let (view, tag) = store.view(provider(), status.get().as_ref());
    assert_eq!(
        tag, tag1,
        "PRESERVE: the report is not part of the revision"
    );
    let e = view.sinks[0]
        .export
        .as_ref()
        .expect("ALLOW: GET shows export");
    assert_eq!(
        (e.exported_batches.as_str(), e.failed_batches.as_str()),
        ("3", "0")
    );
    assert_eq!(
        e.last_success.as_ref().map(|t| String::from(t.clone())),
        Some("2025-11-06T03:33:20.123Z".to_owned())
    );

    // DENY: an undeclared method and a malformed body are refused; the session serves on
    assert_eq!(ask(2, b"").status, STATUS_UNSUPPORTED);
    assert_eq!(ask(1, &[0xff, 0xff]).status, "ERR_MALFORMED_MESSAGE");
    assert_eq!(s06.get(), ProviderState::Running);

    // CP-006's own round: the snapshot decodes and the batch is attempted; the production egress policy refuses the
    // loopback collector, so it is counted failed, and the next round's request reports that to the agent
    let env = ExportEnv {
        sleep: Arc::new(|_| {}),
        ..ExportEnv::production(&[])
    };
    assert!(matches!(
        cp006_export::round(&p.rt.exporter, &p.rt.requester, &env),
        Round::Exported
    ));
    assert!(matches!(
        cp006_export::round(&p.rt.exporter, &p.rt.requester, &env),
        Round::Exported
    ));
    let (view, _) = store.view(provider(), status.get().as_ref());
    let e = view.sinks[0].export.as_ref().unwrap();
    assert_eq!(
        (
            e.exported_batches.as_str(),
            e.failed_batches.as_str(),
            e.last_success.is_none()
        ),
        ("0", "1", true)
    );

    // a new generation is carried again; a report of the old one is not shown, and PUT answers never carry export
    let (put2, tag2) = put_config(&store, Some("\"1\""), "obs-config-key-000002", &doc("/b"));
    assert_eq!(tag2, "\"2\"");
    assert!(
        p.wait_generation(2, Duration::from_secs(5)),
        "ALLOW: CONFIG_APPLY carried generation 2"
    );
    status.set(ExportReport {
        generation: 1,
        sinks: report.sinks.clone(),
    });
    let (view, _) = store.view(provider(), status.get().as_ref());
    assert!(
        view.sinks[0].export.is_none(),
        "DENY: another generation's report"
    );
    for put in [&put1, &put2] {
        assert!(
            sinks_json(put)[0].get("export").is_none(),
            "PRESERVE: a PUT answer never carries export"
        );
    }
    sup.unwrap().stop();
    assert!(p.finish() >= 1);
}

impl StubSession {
    fn finish(mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        self.thread.take().unwrap().join().unwrap();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A stopper that logs the seq it was asked into `log` and answers executed.
fn seen_stopper(log: &SeenLog) -> Stopper {
    seen_stopper_of(log, "cp-023")
}

/// [`seen_stopper`] for `want`, the only instance it may be asked to stop.
fn seen_stopper_of(log: &SeenLog, want: &'static str) -> Stopper {
    let l = Arc::clone(log);
    Arc::new(move |instance: HostedInstance, seq: u64| {
        assert_eq!(instance.as_str(), want);
        l.lock().unwrap().push((Seen::Stop(seq), Instant::now()));
        true
    })
}

/// When `log` first holds `want`, polling up to `within`.
fn seen_at(log: &SeenLog, want: Seen, within: Duration) -> Option<Instant> {
    let until = Instant::now() + within;
    loop {
        if let Some((_, t)) = log.lock().unwrap().iter().find(|(s, _)| *s == want) {
            return Some(*t);
        }
        if Instant::now() >= until {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The seqs of every Stop in `log`, in order.
fn stops_in(log: &SeenLog) -> Vec<u64> {
    log.lock()
        .unwrap()
        .iter()
        .filter_map(|(s, _)| match s {
            Seen::Stop(q) => Some(*q),
            Seen::Frame(_) => None,
        })
        .collect()
}

/// A provider set over the stub, with `grace` and the logging stopper, and CP-023 running from its active record at
/// seq 4 (no ticker: each test reconciles by hand). The journal's frames, the journal and CP-023's status.
#[allow(clippy::type_complexity)] // the test's three handles
fn running_from_seq_4(
    b: &Bed,
    grace: Duration,
    log: &SeenLog,
) -> (
    ProviderSet,
    Arc<Mutex<Frames>>,
    Arc<Mutex<dyn Journal>>,
    ProviderStatus,
) {
    use nv_stx_config::installation_record::InstallationState::Active;
    let set = provider_set(b, own_uid(b), &[])
        .with_restart_timing(Duration::from_millis(300), Duration::from_millis(10))
        .with_drain_grace(grace);
    set.set_stopper(seen_stopper(log));
    let frames = Arc::new(Mutex::new(Frames(
        vec![install_frame(4, "cp-023", Active, 1)],
        false,
    )));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    set.reconcile(&journal);
    let [s23, _, _, _, _, _] = set.statuses();
    assert!(
        wait_for(&s23, ProviderState::Running, Duration::from_secs(5)),
        "harness: the stub's hand-encoded HELLO is admitted"
    );
    (set, frames, journal, s23)
}

/// ALLOW (drain): CP-023 runs from seq 4; its revoke at seq 9 with mode `drain` is handed to the set. The reconcile
/// returns at once (it never waits on the provider) and ends supervision; the stub reads `SHUTDOWN` first, and the
/// Stop bound to seq 9 follows. A provider that never closes is stopped by the grace bound (an injected 500 ms: no
/// sooner than the grace after `SHUTDOWN`, and within it plus slack); one that closes at `SHUTDOWN` is stopped well
/// before its (4 s) grace. One Stop each, never asked again, and the mode is spent.
#[test]
fn a_drain_revoke_shuts_the_session_down_before_its_stop() {
    use nv_stx_config::installation_record::InstallationState::Revoked;
    use nv_stx_extension_api::provider_channel::frame::FrameType;
    let shutdown = Seen::Frame(FrameType::Shutdown as u8);
    for (closes, grace) in [
        (false, Duration::from_millis(500)),
        (true, Duration::from_secs(4)),
    ] {
        let b = bed("drain");
        let log: SeenLog = Arc::default();
        let stub = StubSession::start(&b, closes, &log);
        let (set, frames, journal, s23) = running_from_seq_4(&b, grace, &log);
        frames
            .lock()
            .unwrap()
            .0
            .push(install_frame(9, "cp-023", Revoked, 1));
        set.note_revoke("cp-023", 9, Teardown::Drain);
        let t0 = Instant::now();
        set.reconcile(&journal);
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "closes {closes}: the reconcile waited {:?}",
            t0.elapsed()
        );
        assert_eq!(s23.get(), ProviderState::NotInstalled);
        let stop = seen_at(&log, Seen::Stop(9), grace + Duration::from_secs(5))
            .unwrap_or_else(|| panic!("closes {closes}: no Stop: {:?}", log.lock().unwrap()));
        let sd = seen_at(&log, shutdown, Duration::ZERO)
            .unwrap_or_else(|| panic!("closes {closes}: no SHUTDOWN: {:?}", log.lock().unwrap()));
        assert!(sd <= stop, "closes {closes}: SHUTDOWN after the Stop");
        if closes {
            assert!(
                stop.duration_since(t0) < grace / 2,
                "the closed session's Stop waited {:?}",
                stop.duration_since(t0)
            );
        } else {
            assert!(
                stop.duration_since(sd) >= grace.saturating_sub(Duration::from_millis(50)),
                "the Stop came {:?} after SHUTDOWN, inside the {grace:?} grace",
                stop.duration_since(sd)
            );
            assert!(
                stop.duration_since(t0) < grace + Duration::from_secs(2),
                "the Stop came {:?} after the reconcile",
                stop.duration_since(t0)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
        set.reconcile(&journal);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(stops_in(&log), [9], "closes {closes}");
        assert_eq!(set.pending_revoke("cp-023"), None);
        set.stop_all();
        stub.finish();
    }
}

/// ALLOW (cancel): the same revoke at seq 9 with mode `cancel` stops at once (well inside a 4 s grace) and the stub
/// reads no `SHUTDOWN`: the session closes without one. DENY: no second Stop; the mode is spent.
#[test]
fn a_cancel_revoke_stops_at_once_without_shutdown() {
    use nv_stx_config::installation_record::InstallationState::Revoked;
    use nv_stx_extension_api::provider_channel::frame::FrameType;
    let grace = Duration::from_secs(4);
    let b = bed("cancel");
    let log: SeenLog = Arc::default();
    let stub = StubSession::start(&b, false, &log);
    let (set, frames, journal, s23) = running_from_seq_4(&b, grace, &log);
    frames
        .lock()
        .unwrap()
        .0
        .push(install_frame(9, "cp-023", Revoked, 1));
    set.note_revoke("cp-023", 9, Teardown::Cancel);
    let t0 = Instant::now();
    set.reconcile(&journal);
    let stop = seen_at(&log, Seen::Stop(9), Duration::from_secs(5)).expect("no Stop");
    assert!(
        stop.duration_since(t0) < Duration::from_secs(1),
        "the cancel waited {:?}",
        stop.duration_since(t0)
    );
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    std::thread::sleep(Duration::from_millis(300));
    set.reconcile(&journal);
    assert_eq!(
        seen_at(&log, Seen::Frame(FrameType::Shutdown as u8), Duration::ZERO),
        None,
        "a cancel sends no SHUTDOWN: {:?}",
        log.lock().unwrap()
    );
    assert_eq!(stops_in(&log), [9]);
    assert_eq!(set.pending_revoke("cp-023"), None);
    set.stop_all();
    stub.finish();
}

/// The 43r5 EX17-CANCEL sequence, at the production Stop interval (60 s; no ticker): CP-023 runs from installation A
/// (seq 4); A's removal at seq 9 is drained (the stub closes at `SHUTDOWN`) and its Stop bound to seq 9 executes; then
/// installation B (generation 2, seq 10) is installed and CP-023 runs again from it. The set, the journal's frames, the
/// journal and CP-023's status.
#[allow(clippy::type_complexity)] // the test's four handles
fn drained_then_reinstalled(
    b: &Bed,
    log: &SeenLog,
) -> (
    ProviderSet,
    Arc<Mutex<Frames>>,
    Arc<Mutex<dyn Journal>>,
    ProviderStatus,
) {
    use nv_stx_config::installation_record::InstallationState::Active;
    let set = provider_set(b, own_uid(b), &[]).with_drain_grace(Duration::from_secs(4));
    assert_eq!(
        set.stop_interval, STOP_INTERVAL,
        "harness: production timing"
    );
    set.set_stopper(seen_stopper(log));
    let frames = Arc::new(Mutex::new(Frames(
        vec![install_frame(4, "cp-023", Active, 1)],
        false,
    )));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    set.reconcile(&journal);
    let [s23, _, _, _, _, _] = set.statuses();
    assert!(
        wait_for(&s23, ProviderState::Running, Duration::from_secs(5)),
        "harness: A runs"
    );
    frames.lock().unwrap().0.push(record_frame(
        9,
        &removal_of(&install_record(0x17, 1, "cp-023", Active)),
    ));
    set.note_removal("cp-023", 9, Teardown::Drain, None);
    set.reconcile(&journal);
    seen_at(log, Seen::Stop(9), Duration::from_secs(5))
        .unwrap_or_else(|| panic!("harness: A's drain Stop: {:?}", log.lock().unwrap()));
    // the drain thread clears its in-flight flag just after the Stop returns
    std::thread::sleep(Duration::from_millis(100));
    frames
        .lock()
        .unwrap()
        .0
        .push(record_frame(10, &install_record(0x18, 2, "cp-023", Active)));
    set.reconcile(&journal);
    assert!(
        wait_for(&s23, ProviderState::Running, Duration::from_secs(5)),
        "harness: B runs: {:?}",
        log.lock().unwrap()
    );
    (set, frames, journal, s23)
}

/// SEAM-16 INV-EXT-13, the 43r5 EX17-CANCEL defect. DENY: after [`drained_then_reinstalled`] (a Stop of A's removal
/// queued seconds ago), B's removal at seq 11 with teardown `cancel` and its session up stops the provider at once:
/// the Stop bound to seq 11 is queued by the reconcile that follows, well inside a second and without `SHUTDOWN` (on
/// main it waited out the 60 s Stop interval of the earlier record's Stop, so the next install reused the process).
/// PRESERVE: one Stop per record, never asked again for seq 11 by later reconciles.
#[test]
fn s16_cancel_removal_stops_the_provider_unit_at_once() {
    use nv_stx_config::installation_record::InstallationState::Active;
    use nv_stx_extension_api::provider_channel::frame::FrameType;
    let b = bed("cancel-rm");
    let log: SeenLog = Arc::default();
    let stub = StubSession::start(&b, true, &log);
    let (set, frames, journal, s23) = drained_then_reinstalled(&b, &log);
    let shutdowns = |log: &SeenLog| {
        log.lock()
            .unwrap()
            .iter()
            .filter(|(s, _)| *s == Seen::Frame(FrameType::Shutdown as u8))
            .count()
    };
    let shutdowns_before = shutdowns(&log);
    frames.lock().unwrap().0.push(record_frame(
        11,
        &removal_of(&install_record(0x18, 2, "cp-023", Active)),
    ));
    set.note_removal("cp-023", 11, Teardown::Cancel, None);
    let t0 = Instant::now();
    set.reconcile(&journal);
    let stop = seen_at(&log, Seen::Stop(11), Duration::from_secs(3)).unwrap_or_else(|| {
        panic!(
            "DENY: the cancel removal queued no Stop: {:?}",
            log.lock().unwrap()
        )
    });
    assert!(
        stop.duration_since(t0) < Duration::from_secs(1),
        "the cancel waited {:?}",
        stop.duration_since(t0)
    );
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    std::thread::sleep(Duration::from_millis(200));
    set.reconcile(&journal);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        shutdowns(&log),
        shutdowns_before,
        "a cancel sends no SHUTDOWN"
    );
    assert_eq!(stops_in(&log), [9, 11], "PRESERVE: one Stop per record");
    assert_eq!(set.pending_removal("cp-023"), None);
    set.stop_all();
    stub.finish();
}

/// ALLOW, the same sequence: B's install (seq 10), right after A's drained removal, keeps its provider running; no
/// reconcile queues a Stop for it (only A's seq 9 was ever stopped).
#[test]
fn s16_a_reinstall_after_a_drained_removal_keeps_its_provider_running() {
    let b = bed("reinst-run");
    let log: SeenLog = Arc::default();
    let stub = StubSession::start(&b, true, &log);
    let (set, _frames, journal, s23) = drained_then_reinstalled(&b, &log);
    for _ in 0..5 {
        set.reconcile(&journal);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(s23.get(), ProviderState::Running);
    assert_eq!(stops_in(&log), [9], "no Stop for the running installation");
    set.stop_all();
    stub.finish();
}

// S2b-2 merge review HIGH-1: the export loop holds the session, so a revoke's or removal's quiesce could lose it to the
// supervisor thread's own stopped branch. [`QuiesceRace`] forces that losing order: quiesce sets its flags and waits,
// the supervisor runs its branch first, and only then does quiesce take the session.

/// A provider set whose CP-006 supervisor serves the export loop (an [`ExportContext`] over an empty store, so no
/// `CONFIG_APPLY`) to a [`StubSession`] sending CP-006's `HELLO` at its socket, never closing; CP-006 runs from its
/// active record at seq 4, with `grace` and a stopper that logs CP-006's Stops (no ticker). [`QuiesceRace`] is armed
/// on its supervisor once it is running. The set, the journal's frames, the journal, the race and the stub.
#[allow(clippy::type_complexity)] // the test's five handles
fn cp006_exporting_from_seq_4(
    b: &Bed,
    grace: Duration,
    log: &SeenLog,
) -> (
    ProviderSet,
    Arc<Mutex<Frames>>,
    Arc<Mutex<dyn Journal>>,
    Arc<QuiesceRace>,
    StubSession,
) {
    use nv_stx_config::installation_record::InstallationState::Active;
    let stub = StubSession::start_at(
        b.0.join("run").join(CP006.socket),
        hello_body(&exe006_digest(), &[(CP006_FAMILY, 1)]),
        false,
        log,
    );
    let jdir = b.0.join("journal");
    std::fs::create_dir_all(&jdir).unwrap();
    let obs_journal: Arc<Mutex<dyn crate::bootstrap_store::Journal>> = Arc::new(Mutex::new(
        crate::journal::store::Store::open_settled(&jdir, [0x06; 16]).unwrap(),
    ));
    let ctx = Arc::new(ExportContext {
        observability: Arc::new(ObservabilityHost::open(obs_journal, 1_762_400_000_000).unwrap()),
        metrics: Arc::new(FixedMemory),
        status: ExportStatus::default(),
        producer_instance: 0x0123_4567_89ab_cdef,
        service_instance_id: "node-under-test".to_owned(),
        audit: None,
    });
    let (dir, uid) = (b.0.clone(), own_uid(b));
    let set = ProviderSet::new(
        Providers { hosted: Vec::new() },
        Box::new(move |spec| fast_at(&dir, uid, spec).with_export(Some(Arc::clone(&ctx)))),
    )
    .with_restart_timing(Duration::from_millis(300), Duration::from_millis(10))
    .with_drain_grace(grace);
    set.set_stopper(seen_stopper_of(log, "cp-006"));
    let frames = Arc::new(Mutex::new(Frames(
        vec![install_frame(4, "cp-006", Active, 1)],
        false,
    )));
    let journal: Arc<Mutex<dyn Journal>> = frames.clone();
    set.reconcile(&journal);
    let [_, _, s06, _, _, _] = set.statuses();
    assert!(
        wait_for(&s06, ProviderState::Running, Duration::from_secs(5)),
        "harness: the stub's CP-006 HELLO is admitted"
    );
    let race = Arc::new(QuiesceRace::default());
    assert!(
        set.arm_quiesce_race("cp-006", &race),
        "harness: the race is armed"
    );
    (set, frames, journal, race, stub)
}

/// Both hold points were reached, each on the other side's signal: the losing order really ran.
const RACED: RaceState = RaceState {
    flags_set: true,
    supervisor_ran: true,
    expired: false,
};

/// S2b-2 merge review HIGH-1, drain: CP-006 runs the export loop; its revoke, then (a fresh bed) its removal, at seq 9
/// with teardown `drain` and a 2 s grace, while the supervisor thread runs its stopped branch before the drain's
/// quiesce takes the session ([`QuiesceRace`]). ALLOW: the stub reads exactly one `SHUTDOWN`, carrying the drain's
/// grace (2000 ms, decoded by hand; the supervisor's own is 1000), and the Stop bound to seq 9 comes no sooner than the
/// grace after it; the removal's operation is told `Stopped { forced: true }` (the provider never closed), never the
/// "no live session" stop (`forced: false`). DENY: no second Stop.
#[test]
fn a_drain_of_the_exporting_cp006_keeps_its_grace_when_the_supervisor_runs_first() {
    use nv_stx_config::installation_record::InstallationState::{Active, Revoked};
    use nv_stx_extension_api::provider_channel::frame::FrameType;
    let grace = Duration::from_secs(2);
    for removal in [false, true] {
        let b = bed("drain06");
        let log: SeenLog = Arc::default();
        let (set, frames, journal, race, stub) = cp006_exporting_from_seq_4(&b, grace, &log);
        let (tx, rx) = std::sync::mpsc::channel();
        if removal {
            frames.lock().unwrap().0.push(record_frame(
                9,
                &removal_of(&install_record(0x17, 1, "cp-006", Active)),
            ));
            let on_end: OnTeardownEnd = Box::new(move |end| {
                let _ = tx.send(end);
            });
            set.note_removal("cp-006", 9, Teardown::Drain, Some(on_end));
        } else {
            frames
                .lock()
                .unwrap()
                .0
                .push(install_frame(9, "cp-006", Revoked, 1));
            set.note_revoke("cp-006", 9, Teardown::Drain);
        }
        set.reconcile(&journal);
        let stop = seen_at(&log, Seen::Stop(9), grace + Duration::from_secs(10))
            .unwrap_or_else(|| panic!("removal {removal}: no Stop: {:?}", log.lock().unwrap()));
        assert_eq!(race.state(), RACED, "removal {removal}: harness");
        assert_eq!(
            *stub.graces.lock().unwrap(),
            [2000],
            "removal {removal}: one SHUTDOWN, with the drain's grace"
        );
        let sd = seen_at(&log, Seen::Frame(FrameType::Shutdown as u8), Duration::ZERO)
            .unwrap_or_else(|| panic!("removal {removal}: no SHUTDOWN: {:?}", log.lock().unwrap()));
        assert!(
            stop.duration_since(sd) >= grace.saturating_sub(Duration::from_millis(50)),
            "removal {removal}: the Stop came {:?} after SHUTDOWN, inside the {grace:?} grace",
            stop.duration_since(sd)
        );
        if removal {
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(10)),
                Ok(TeardownEnd::Stopped { forced: true }),
                "the removal reports the drain's outcome"
            );
        }
        assert_eq!(stops_in(&log), [9], "removal {removal}");
        set.stop_all();
        stub.finish();
    }
}

/// S2b-2 merge review HIGH-1, cancel: CP-006 runs the export loop; its revoke at seq 9 with mode `cancel`, while the
/// supervisor thread runs its stopped branch before the cancel's quiesce takes the session ([`QuiesceRace`]). DENY: the
/// stub reads no `SHUTDOWN` at all (a cancel never sends one, and the supervisor leaves the session to it). ALLOW: the
/// Stop bound to seq 9 is queued, once.
#[test]
fn a_cancel_of_the_exporting_cp006_sends_no_shutdown_when_the_supervisor_runs_first() {
    use nv_stx_config::installation_record::InstallationState::Revoked;
    use nv_stx_extension_api::provider_channel::frame::FrameType;
    let b = bed("cancel06");
    let log: SeenLog = Arc::default();
    let (set, frames, journal, race, stub) =
        cp006_exporting_from_seq_4(&b, Duration::from_secs(4), &log);
    frames
        .lock()
        .unwrap()
        .0
        .push(install_frame(9, "cp-006", Revoked, 1));
    set.note_revoke("cp-006", 9, Teardown::Cancel);
    set.reconcile(&journal);
    seen_at(&log, Seen::Stop(9), Duration::from_secs(10))
        .unwrap_or_else(|| panic!("no Stop: {:?}", log.lock().unwrap()));
    assert_eq!(race.state(), RACED, "harness");
    assert_eq!(
        (
            stub.graces.lock().unwrap().clone(),
            seen_at(&log, Seen::Frame(FrameType::Shutdown as u8), Duration::ZERO)
        ),
        (Vec::new(), None),
        "a cancel sends no SHUTDOWN: {:?}",
        log.lock().unwrap()
    );
    assert_eq!(stops_in(&log), [9]);
    set.stop_all();
    stub.finish();
}

/// No mode in this process means cancel (fail closed). The restart case: a fresh set over a journal that already
/// holds CP-023's revoke (active at seq 4, revoked at seq 9), its socket unit live, and no mode handed over. Nothing
/// is supervised or dialled (the stub sees no session) and the Stop bound to seq 9 is queued at once (inside a 4 s
/// grace). The live case: a revoke appended with no mode handed over (a revoke older than this code) is stopped at once
/// too, never after the grace.
#[test]
fn a_revoke_without_an_in_process_mode_is_cancelled() {
    use nv_stx_config::installation_record::InstallationState::{Active, Revoked};
    let grace = Duration::from_secs(4);
    // restart
    let b = bed("nomode-restart");
    let log: SeenLog = Arc::default();
    let stub = StubSession::start(&b, false, &log);
    let set = provider_set(&b, own_uid(&b), &[]).with_drain_grace(grace);
    set.set_stopper(seen_stopper(&log));
    let journal = journal_of(
        vec![
            install_frame(4, "cp-023", Active, 1),
            install_frame(9, "cp-023", Revoked, 1),
        ],
        false,
    );
    let t0 = Instant::now();
    set.reconcile(&journal);
    let stop = seen_at(&log, Seen::Stop(9), Duration::from_secs(5)).expect("no Stop");
    assert!(stop.duration_since(t0) < Duration::from_secs(1));
    let [s23, _, _, _, _, _] = set.statuses();
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .all(|(s, _)| matches!(s, Seen::Stop(_))),
        "no session was opened: {:?}",
        log.lock().unwrap()
    );
    assert_eq!(set.pending_revoke("cp-023"), None);
    set.stop_all();
    stub.finish();
    // live, no mode handed over
    let b = bed("nomode-live");
    let log: SeenLog = Arc::default();
    let stub = StubSession::start(&b, false, &log);
    let (set, frames, journal, s23) = running_from_seq_4(&b, grace, &log);
    frames
        .lock()
        .unwrap()
        .0
        .push(install_frame(9, "cp-023", Revoked, 1));
    let t0 = Instant::now();
    set.reconcile(&journal);
    let stop = seen_at(&log, Seen::Stop(9), Duration::from_secs(5)).expect("no Stop");
    assert!(
        stop.duration_since(t0) < Duration::from_secs(2),
        "the Stop with no mode waited {:?}",
        stop.duration_since(t0)
    );
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    assert_eq!(stops_in(&log), [9]);
    set.stop_all();
    stub.finish();
}

/// DENY: a drain pending on CP-023's revoked record (seq 9; the stub never closes, 800 ms grace) while a newer
/// installation activates at seq 12 (generation 2) is never re-bound to it: the only Stop is bound to seq 9, none to
/// seq 12, which runs (CP-023 is supervised again). The reconcile at seq 12 returns at once. A mode handed over for a
/// record that is not the deciding one (seq 20, while seq 12 decides) is dropped unused, and stops nothing.
#[test]
fn a_pending_drain_never_rebinds_to_a_newer_record() {
    use nv_stx_config::installation_record::InstallationState::{Active, Revoked};
    let grace = Duration::from_millis(800);
    let b = bed("drain-rebind");
    let log: SeenLog = Arc::default();
    let stub = StubSession::start(&b, false, &log);
    let (set, frames, journal, s23) = running_from_seq_4(&b, grace, &log);
    frames
        .lock()
        .unwrap()
        .0
        .push(install_frame(9, "cp-023", Revoked, 1));
    set.note_revoke("cp-023", 9, Teardown::Drain);
    set.reconcile(&journal);
    assert_eq!(s23.get(), ProviderState::NotInstalled);
    // the drain is pending: a re-install activates at generation 2
    assert!(stops_in(&log).is_empty());
    frames
        .lock()
        .unwrap()
        .0
        .push(record_frame(12, &install_record(0xb2, 2, "cp-023", Active)));
    let t0 = Instant::now();
    set.reconcile(&journal);
    assert!(t0.elapsed() < Duration::from_millis(250));
    assert!(seen_at(&log, Seen::Stop(9), grace + Duration::from_secs(5)).is_some());
    std::thread::sleep(grace);
    set.reconcile(&journal);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(stops_in(&log), [9], "never re-bound to seq 12");
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    // a mode for a record that does not decide is dropped, and stops nothing
    set.note_revoke("cp-023", 20, Teardown::Drain);
    set.reconcile(&journal);
    assert_eq!(set.pending_revoke("cp-023"), None);
    // past the grace a drain would have waited: no Stop, and the supervisor of seq 12 keeps its session
    std::thread::sleep(grace + Duration::from_millis(400));
    assert_eq!(stops_in(&log), [9]);
    assert_eq!(s23.get(), ProviderState::Running);
    set.stop_all();
    stub.finish();
}

// S2.2 task 5d-b-1 fix 2 (fsp01, 11 November 2026): a socket file a stopped unit left in /run refused every dial with
// ECONNREFUSED, which was never read as missing, so the owed Start was never re-issued.

/// A socket file nobody listens on at `dir`'s CP-023 socket path: bound, then its listener closed, as a stopped socket
/// unit without `RemoveOnStop=` leaves it. The independent oracle: a plain connect to it is refused
/// (`ConnectionRefused`, not `NotFound`).
fn stale_socket(dir: &Path) -> PathBuf {
    let path = dir.join("run").join(SOCKET);
    let _ = std::fs::remove_file(&path);
    drop(UnixListener::bind(&path).unwrap());
    assert_eq!(
        UnixStream::connect(&path).unwrap_err().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    path
}

/// ALLOW: CP-023 in the run set from the journal (active at seq 4) and a stale socket file at its path: the dial is
/// refused with ECONNREFUSED, which is flagged missing, so its Start is re-issued bound to seq 4. The first is refused
/// (the stale file stays, still refused) and re-issued after the restart interval, never sooner; the second executes
/// (the starter replaces the stale file with a listening socket, as systemd's socket start would) and the session comes
/// up, after which nothing more is re-issued.
#[test]
fn s22_5db1_a_stale_socket_file_is_missing_and_its_start_is_reissued() {
    use nv_stx_config::installation_record::InstallationState::Active;
    let b = bed("stale");
    let uid = own_uid(&b);
    let stale = stale_socket(&b.0);
    let interval = Duration::from_millis(1200);
    let set = Arc::new(
        provider_set(&b, uid, &[]).with_restart_timing(interval, Duration::from_millis(20)),
    );
    let journal = journal_of(vec![install_frame(4, "cp-023", Active, 1)], false);
    set.reconcile(&journal);
    assert!(
        wait_missing(&set),
        "a dial refused with ECONNREFUSED was not flagged missing"
    );
    // flagged from the refusal, not from a NotFound: the file is still there
    assert!(stale.exists());
    let asked: Asked = Arc::default();
    let provider: Arc<Mutex<Option<Provider>>> = Arc::default();
    let (a, p, dir) = (Arc::clone(&asked), Arc::clone(&provider), b.0.clone());
    let started = Instant::now();
    set.start_restarts(
        Arc::clone(&journal),
        Arc::new(move |instance: HostedInstance, seq: u64| {
            let mut a = a.lock().unwrap();
            a.push((instance, seq));
            if a.len() == 1 {
                return false; // the helper refused it; the stale file stays
            }
            *p.lock().unwrap() = Some(Provider::start_at(&dir, exe_digest(), uid));
            true
        }),
    );
    assert!(asked_at_least(&asked, 1, Duration::from_secs(5)) >= 1);
    let first = started.elapsed();
    assert!(asked_at_least(&asked, 2, Duration::from_secs(5)) >= 2);
    let second = started.elapsed();
    assert!(
        second.saturating_sub(first) >= interval.saturating_sub(Duration::from_millis(30)),
        "re-issued {:?} after the first, inside the {interval:?} interval",
        second.saturating_sub(first)
    );
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    assert_eq!(asked.lock().unwrap()[..2], [(cp023, 4), (cp023, 4)]);
    let [s23, s20, _, _, _, _] = set.statuses();
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    assert_eq!(s20.get(), ProviderState::NotInstalled);
    assert!(!set.any_missing());
    // the socket listens: nothing more is re-issued
    std::thread::sleep(interval.saturating_mul(2));
    assert_eq!(asked.lock().unwrap().len(), 2);
    set.stop_all();
    let p = provider.lock().unwrap().take().unwrap();
    assert!(p.finish() >= 1);
}

/// The Starts a storm test's starter was asked for: `(instance, seq, asked at, returned at)`.
type Timed = Arc<Mutex<Vec<(HostedInstance, u64, Instant, Option<Instant>)>>>;

/// Polls until `calls` holds at least `n` entries (or `within` passes); the count then.
fn timed_at_least(calls: &Timed, n: usize, within: Duration) -> usize {
    let until = Instant::now() + within;
    while calls.lock().unwrap().len() < n && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    calls.lock().unwrap().len()
}

/// DENY (no restart storm): a socket that refuses every dial with ECONNREFUSED goes through the same rate limit and
/// one-in-flight guard as a missing one. Across many ticks (and reconciles) inside one interval exactly one Start is
/// queued; while that one is still in flight, past the interval, none more; each later Start comes only after the
/// previous returned and at least an interval after the previous was queued, each bound to seq 4.
#[test]
fn s22_5db1_a_refusing_socket_queues_one_start_per_interval_and_one_in_flight() {
    use nv_stx_config::installation_record::InstallationState::Active;
    let b = bed("refuse-storm");
    let uid = own_uid(&b);
    let stale = stale_socket(&b.0);
    let interval = Duration::from_millis(300);
    let tick = Duration::from_millis(5);
    // the first Start stays in flight for three intervals
    let hold = Duration::from_millis(900);
    let set = Arc::new(provider_set(&b, uid, &[]).with_restart_timing(interval, tick));
    let journal = journal_of(vec![install_frame(4, "cp-023", Active, 1)], false);
    set.reconcile(&journal);
    assert!(wait_missing(&set));
    let calls: Timed = Arc::default();
    let c = Arc::clone(&calls);
    let t0 = Instant::now();
    set.start_restarts(
        Arc::clone(&journal),
        Arc::new(move |instance: HostedInstance, seq: u64| {
            let i = {
                let mut c = c.lock().unwrap();
                c.push((instance, seq, Instant::now(), None));
                c.len() - 1
            };
            if i == 0 {
                std::thread::sleep(hold);
            }
            c.lock().unwrap()[i].3 = Some(Instant::now());
            false // the helper refused it; the socket keeps refusing
        }),
    );
    // inside the first interval: ~40 ticks and 20 reconciles, exactly one Start
    std::thread::sleep(Duration::from_millis(200));
    for _ in 0..20 {
        set.reconcile(&journal);
    }
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "a storm inside one interval"
    );
    // past the interval, the first still in flight: still one
    std::thread::sleep(
        (t0 + hold - Duration::from_millis(150)).saturating_duration_since(Instant::now()),
    );
    for _ in 0..20 {
        set.reconcile(&journal);
    }
    assert_eq!(
        calls.lock().unwrap().len(),
        1,
        "a second Start while the first was in flight"
    );
    assert!(timed_at_least(&calls, 3, Duration::from_secs(5)) >= 3);
    set.stop_all();
    let calls = calls.lock().unwrap();
    let cp023: HostedInstance = "cp-023".parse().unwrap();
    for w in calls.windows(2) {
        let (prev, next) = (&w[0], &w[1]);
        let returned = prev.3.expect("the previous Start returned");
        assert!(
            next.2 >= returned,
            "a Start was queued while one was in flight"
        );
        assert!(
            next.2.duration_since(prev.2) >= interval.saturating_sub(Duration::from_millis(30)),
            "re-issued {:?} after the previous, inside the {interval:?} interval",
            next.2.duration_since(prev.2)
        );
    }
    assert!(calls.iter().all(|(i, seq, ..)| *i == cp023 && *seq == 4));
    // the trigger was the refusal throughout: the stale file is still there
    assert!(stale.exists());
}

/// DENY: a listening socket whose provider fails the HELLO (a digest other than the admitted release) is never
/// flagged missing, and no Start is queued for it, however long it stays unavailable.
#[test]
fn s22_5db1_a_hello_failure_on_a_listening_socket_is_not_missing() {
    use nv_stx_config::installation_record::InstallationState::Active;
    let b = bed("hello-fail");
    let uid = own_uid(&b);
    let mut other = exe_digest();
    other[0] ^= 0xFF;
    let p = Provider::start(&b, other, uid);
    let set = Arc::new(
        provider_set(&b, uid, &[]).with_restart_timing(Duration::ZERO, Duration::from_millis(10)),
    );
    let journal = journal_of(vec![install_frame(4, "cp-023", Active, 1)], false);
    set.reconcile(&journal);
    let asked: Asked = Arc::default();
    let a = Arc::clone(&asked);
    set.start_restarts(
        Arc::clone(&journal),
        Arc::new(move |instance: HostedInstance, seq: u64| {
            a.lock().unwrap().push((instance, seq));
            true
        }),
    );
    let [s23, _, _, _, _, _] = set.statuses();
    let until = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < until {
        assert!(!set.any_missing(), "a HELLO failure was flagged missing");
        assert_ne!(s23.get(), ProviderState::Running);
        std::thread::sleep(Duration::from_millis(10));
    }
    set.reconcile(&journal);
    assert!(
        asked.lock().unwrap().is_empty(),
        "{:?}",
        asked.lock().unwrap()
    );
    assert_eq!(s23.get(), ProviderState::Unavailable);
    set.stop_all();
    // not vacuous: the provider was reached and its sessions refused by the host
    assert!(p.finish() >= 1);
}

/// The bounded CP-023 session wait (storage launch token PR, item 3). DENY: with CP-023's session lock held by another
/// thread past the bound, a routed request answers `RouteFailure::NotSent` (503 `EXT_PROVIDER_UNAVAILABLE`) once the
/// bound has passed on the monotonic clock and well before the holder lets go, with nothing sent: neither the session's
/// release nor the relay is touched. ALLOW: with the lock free, the same request passes the wait at once (the
/// session's release is read; with no session held it then answers not sent).
#[test]
fn cp023_session_wait_held_past_the_bound_is_not_sent_and_a_free_lock_passes() {
    use crate::mgmt::cluster_dispatch::RouteFailure;
    use nv_stx_extension_api::provider_channel::host::{NestedAnswer, NestedRequest};
    let bound = Duration::from_millis(200);
    let control = Arc::new(Control::default());
    let request = nv_stx_mgmt_api::dispatch::DispatchRequest::default();
    let relayed = AtomicBool::new(false);
    let mut relay = |_: &[u8; 32], _: NestedRequest<'_>| -> NestedAnswer {
        relayed.store(true, Ordering::SeqCst);
        NestedAnswer::Respond(Err("ERR_INTERNAL"))
    };
    // DENY: the lock is held by another thread for longer than the bound
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let c = Arc::clone(&control);
    let holder = std::thread::spawn(move || {
        let _g = c.session.lock().unwrap();
        held_tx.send(()).unwrap();
        let _ = go_rx.recv_timeout(Duration::from_secs(10));
    });
    held_rx.recv().unwrap();
    let digest_read = AtomicBool::new(false);
    let t0 = Instant::now();
    let out = route_on(
        CP023.instance,
        &control,
        bound,
        || {
            digest_read.store(true, Ordering::SeqCst);
            Some([0xD7; 32])
        },
        nv_stx_mgmt_api::discovery::ProviderRole::ProductAdmin,
        &request,
        &mut relay,
    );
    let waited = t0.elapsed();
    go_tx.send(()).unwrap();
    holder.join().unwrap();
    assert!(matches!(out, Err(RouteFailure::NotSent)), "{out:?}");
    assert!(waited >= bound, "answered before the bound: {waited:?}");
    assert!(
        waited < Duration::from_secs(5),
        "waited for the holder: {waited:?}"
    );
    assert!(!digest_read.load(Ordering::SeqCst), "passed the wait");
    assert!(!relayed.load(Ordering::SeqCst), "something was relayed");
    // ALLOW: the lock is free: the wait passes at once
    let t0 = Instant::now();
    let out = route_on(
        CP023.instance,
        &control,
        bound,
        || {
            digest_read.store(true, Ordering::SeqCst);
            Some([0xD7; 32])
        },
        nv_stx_mgmt_api::discovery::ProviderRole::ProductAdmin,
        &request,
        &mut relay,
    );
    assert!(t0.elapsed() < bound, "a free lock waited");
    assert!(digest_read.load(Ordering::SeqCst), "the wait did not pass");
    // no session is held in this control, so nothing can be sent either way
    assert!(matches!(out, Err(RouteFailure::NotSent)), "{out:?}");
    assert!(!relayed.load(Ordering::SeqCst));
    // the production bound is 4 s, inside the listener's 10 s request deadline with the session check's 4 s
    assert_eq!(CP023_SESSION_WAIT, Duration::from_secs(4));
    assert!(CP023_SESSION_WAIT.saturating_mul(2) < crate::mgmt::listener::HEAD_TIMEOUT);
}

// ---------------------------------------------------------------------------------------------------------------
// S4.28 slice 1: the DTS adapter's session served: the one host method integration_status
// ---------------------------------------------------------------------------------------------------------------

/// The DTS adapter's release name in the bed: a digest the test chose.
const DNV: &str = "0606d75006d0606d75006d0606d75006d0606d75006d0606d75006d0606d7500";

/// A provider whose `DISPATCH`es are all refused and whose configuration is ignored: the adapter's session shape,
/// written here with the provider SDK alone (the agent never links the adapter crate).
struct ObserveOnly;

impl nv_stx_provider_sdk::nvpv::Session for ObserveOnly {
    fn dispatch(
        &mut self,
        _family: u16,
        _method: u16,
        _body: &[u8],
    ) -> nv_stx_provider_sdk::nvpv::HandlerResult {
        Err("ERR_UNSUPPORTED")
    }
    fn config_apply(&mut self, _family: u16, _generation: u64, _body: &[u8]) {}
}

/// ALLOW: node.toml hosting `nvi-06-dts` with its admitted release in the bed, the supervisor admits a provider whose
/// `HELLO` lists exactly `nv-stx.telemetry.v1`, serves its `integration_status` request and keeps the report in the
/// context, with the session's start. DENY: an undeclared host method of the same family is answered
/// `ERR_UNSUPPORTED` and keeps nothing; after the stop the session start is cleared.
#[test]
fn the_supervisor_keeps_the_dts_adapters_reports() {
    use nv_stx_platform::status::{Observation, ObservationReport};
    use nv_stx_provider_sdk::nvpv::{self as sdk, ProviderHello, Requester};
    let b = bed("nvi06");
    let uid = own_uid(&b);
    // the adapter's release, by the shared rule
    let bin = b.0.join(format!("releases/{DNV}/bin"));
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("nv-stx-nvi-06-dts"), b"exe").unwrap();
    std::fs::set_permissions(
        bin.join("nv-stx-nvi-06-dts"),
        std::fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    std::fs::create_dir_all(b.0.join("installations/nvi-06-dts")).unwrap();
    std::os::unix::fs::symlink(
        format!("../../releases/{DNV}"),
        b.0.join("installations/nvi-06-dts/active"),
    )
    .unwrap();
    for p in [
        bin,
        b.0.join(format!("releases/{DNV}")),
        b.0.join("installations/nvi-06-dts"),
    ] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::create_dir_all(b.0.join("run/providers/nvi-06-dts")).unwrap();
    let listener = UnixListener::bind(b.0.join("run").join(NVI06DTS.socket)).unwrap();
    let requester = Requester::new();
    let provider = {
        let requester = requester.clone();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let hello = ProviderHello {
                release_digest: decode(DNV),
                families: vec![("nv-stx.telemetry.v1".to_owned(), 1, 0)],
                service_identity_ref: String::new(),
            };
            sdk::serve_session(&mut s, &hello, Some(uid), &mut ObserveOnly, &requester)
        })
    };
    let ctx = Arc::new(IntegrationContext::default());
    let set = {
        let (dir, ctx) = (b.0.clone(), Arc::clone(&ctx));
        ProviderSet::new(
            Providers {
                hosted: vec!["nvi-06-dts".to_owned()],
            },
            Box::new(move |spec| fast_at(&dir, uid, spec).with_integration(Some(Arc::clone(&ctx)))),
        )
    };
    set.reconcile(&journal_of(Vec::new(), false));
    let [_, _, _, _, snv, _] = set.statuses();
    assert!(
        wait_for(&snv, ProviderState::Running, Duration::from_secs(5)),
        "harness: the adapter's HELLO is admitted"
    );
    let report = ObservationReport {
        integration: "nvi-06-dts".to_owned(),
        declared_cadence_ms: 10_000,
        measured_cadence_ms: Some(10_001),
        last_success_age_ms: Some(3),
        reads_ok: 2,
        reads_failed: 0,
        counter_resets: 1,
        latest: Observation::Unavailable {
            reason: "connect: connection refused".to_owned(),
        },
        inventory: None,
    };
    // the provider's link is set once its serve loop runs: retry while it says no session
    let until = Instant::now() + Duration::from_secs(5);
    let reply = loop {
        match requester.request(0, 3, &report.encode().unwrap(), Duration::from_secs(5)) {
            Ok(r) => break r,
            Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("no answer: {e:?}"),
        }
    };
    assert_eq!(reply.status, "", "integration_status is answered success");
    assert_eq!(ctx.last().map(|r| r.report), Some(report.clone()));
    assert!(ctx.up_since().is_some());
    // DENY: another method of the family is not a host method
    let mut other = report;
    other.reads_ok = 99;
    let refused = requester
        .request(0, 1, &other.encode().unwrap(), Duration::from_secs(5))
        .unwrap();
    assert_eq!(refused.status, "ERR_UNSUPPORTED");
    assert_eq!(ctx.last().map(|r| r.report.reads_ok), Some(2));
    set.stop_all();
    let _ = provider.join().unwrap();
    assert!(ctx.up_since().is_none());
}
