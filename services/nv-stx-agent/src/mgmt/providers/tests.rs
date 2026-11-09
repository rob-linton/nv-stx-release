//! S1.18 slice 1 (R3), the supervisor over a real Unix socket in a temporary bed, with CP-023's own serve loop
//! (`nv_stx_cp_023_admin::provider`) on a thread as the provider. ALLOW: hosted and up is `running`; a provider that
//! goes away is `unavailable`, and `running` again within the backoff once it is back. DENY: nothing hosted never
//! dials (a counting listener sees no connection); a HELLO digest other than the admitted release `<d>` (S1.18 slice
//! 2a, R-D: the `releases/<d>` directory name, never an executable hash), another provider account, and a missing or
//! unadmitted release are each `unavailable`, never `running`.

use super::*;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::time::Instant;

use nv_stx_cp_023_admin::provider::{self as cp023, ProviderConfig};

use crate::release::tests::{D, lay_out};

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A temporary bed: `releases/<D>/bin/nv-stx-cp-023-admin`, `installations/cp-023/active -> ../../releases/<D>`
/// (the shared layout of `release.rs`'s tests), and the run directory of the provider socket. Removed on drop.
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
    std::fs::create_dir_all(d.join("run/providers/cp-023")).unwrap();
    Bed(d)
}

fn own_uid(b: &Bed) -> u32 {
    std::fs::metadata(&b.0).unwrap().uid()
}

/// The independent oracle: the bytes of the hex name the bed chose, decoded here, not through `release.rs`.
fn exe_digest() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&D[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn fast(b: &Bed, uid: u32) -> SupervisorConfig {
    SupervisorConfig {
        backoff: Backoff {
            initial: Duration::from_millis(50),
            cap: Duration::from_millis(400),
        },
        ..SupervisorConfig::bed(&b.0, uid)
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
    let cfg = SupervisorConfig::bed(&b.0, own_uid(&b));
    // ALLOW: the release directory's name, equal to the oracle's decoding of it
    assert_eq!(admitted(&cfg).unwrap(), exe_digest());
    // the card configuration walks / with root as the owner
    let card = SupervisorConfig::production(Path::new("/run/nv-stx"));
    assert_eq!(
        (
            card.release_root.as_path(),
            card.release_state,
            card.release_owner
        ),
        (Path::new("/"), &["var", "lib", "nv-stx"][..], 0)
    );
    // DENY: another owner, a group-writable release directory, an entrypoint that is a directory, a missing one
    let mut other = SupervisorConfig::bed(&b.0, own_uid(&b));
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
    assert_eq!(provider_uid(&ProviderUid::Account(p.clone())), Ok(991));
    assert_eq!(provider_uid(&ProviderUid::Fixed(7)), Ok(7));
    // DENY: no such account, a malformed file and no file are unresolvable (unavailable)
    std::fs::write(&p, "root:x:0:0:root:/root:/bin/bash\n").unwrap();
    assert!(provider_uid(&ProviderUid::Account(p.clone())).is_err());
    std::fs::write(&p, "nvstx-cp023:x:notanumber:0::/:/bin/false\n").unwrap();
    assert!(provider_uid(&ProviderUid::Account(p.clone())).is_err());
    assert!(provider_uid(&ProviderUid::Account(b.0.join("absent"))).is_err());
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
