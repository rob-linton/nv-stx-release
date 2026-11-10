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
    SupervisorConfig {
        backoff: Backoff {
            initial: Duration::from_millis(50),
            cap: Duration::from_millis(400),
        },
        ..SupervisorConfig::bed(&b.0, uid, spec)
    }
}

/// CP-023's serve loop on a thread at the bed's socket path.
struct Provider {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Provider {
    fn start(b: &Bed, digest: [u8; 32], host_uid: u32) -> Self {
        let path = b.0.join("run").join(SOCKET);
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let cfg = ProviderConfig {
            release_digest: digest,
            host_uid,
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

/// R1's session test from the host's side: the provider's HELLO is admitted for the family and digest, a DISPATCH is
/// answered `ERR_FEATURE_PLANNED`, and after the host disconnects the provider serves a second session.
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
            .dispatch(0, 1, b"{}", Duration::from_secs(5), &ids)
            .unwrap();
        assert_eq!(reply.status, "ERR_FEATURE_PLANNED");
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
    assert_eq!(
        HOSTED.map(|s| s.instance),
        nv_stx_config::bootstrap::HOSTABLE_PROVIDERS
    );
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

/// Both hosted (`start_hosted`, the call the service main makes): two supervisors, each `running` against its own
/// provider. Stopping CP-020 leaves CP-023 `running`, and stopping CP-023 leaves CP-020 `running`.
#[test]
fn both_hosted_are_independent_both_ways() {
    let b = bed("both");
    let uid = own_uid(&b);
    let p23 = cp023_killable(&b, exe_digest(), uid);
    let p20 = Cp020::start(&b, exe020_digest(), uid);
    let ([s23, s20, s06], sups) = start_hosted(
        |i| i == "cp-023" || i == "cp-020",
        |spec| fast_for(&b, uid, spec),
    );
    assert_eq!(sups.len(), 2);
    assert_eq!(s06.get(), ProviderState::NotInstalled);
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
    for s in sups {
        s.stop();
    }
    assert!(p20.finish() >= 1);
    // only CP-023 hosted: CP-020 not installed, one supervisor
    let p23 = Provider::start(&b, exe_digest(), uid);
    let ([s23, s20, s06], sups) = start_hosted(|i| i == "cp-023", |spec| fast_for(&b, uid, spec));
    assert_eq!(sups.len(), 1);
    assert!(wait_for(
        &s23,
        ProviderState::Running,
        Duration::from_secs(5)
    ));
    assert_eq!(s20.get(), ProviderState::NotInstalled);
    assert_eq!(s06.get(), ProviderState::NotInstalled);
    for s in sups {
        s.stop();
    }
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
    assert_eq!(
        HOSTED.map(|s| s.instance),
        ["cp-023", "cp-020", "cp-006"],
        "an independent spelling of the closed list"
    );
}

/// DENY: not named by `[providers]`, CP-006 is `not_installed`, no supervisor runs and its `nvpv.sock` is never dialled
/// (zero accepts on a counting listener), alone and through `start_hosted` with the other two hosted; the paired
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
    let ([_, _, s06], sups) = start_hosted(
        |i| i == "cp-023" || i == "cp-020",
        |spec| fast_for(&b, uid, spec),
    );
    assert_eq!(sups.len(), 2);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(status.get().as_str(), "not_installed");
    assert_eq!(s06.get().as_str(), "not_installed");
    for s in sups {
        s.stop();
    }
    assert!(counter.accept().is_err(), "CP-006's nvpv.sock was dialled");
    let _c = UnixStream::connect(&path).unwrap();
    assert!(
        counter.accept().is_ok(),
        "harness: the counter counts a dial"
    );
}

/// ALLOW: named by `[providers]` (through `start_hosted`, the call the service main makes), with a fake provider
/// offering `nv-stx.telemetry-export.v1` and CP-006's admitted release on its `nvpv.sock`, CP-006 is `running` and the
/// agent answered `HELLO_ACK`; the provider gone is `unavailable`; back, it is `running` again.
#[test]
fn cp006_hosted_with_a_provider_on_its_socket_is_running() {
    use nv_stx_extension_api::provider_channel::frame::FrameType;
    let b = bed("c06allow");
    let uid = own_uid(&b);
    let p = fake_cp006(&b, exe006_digest(), &[(CP006_FAMILY, 1)]);
    let ([s23, s20, s06], sups) = start_hosted(|i| i == "cp-006", |spec| fast_for(&b, uid, spec));
    assert_eq!(sups.len(), 1);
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
    for s in sups {
        s.stop();
    }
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
