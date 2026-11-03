//! `nv_stx_runtime::notify` against a fake systemd: a datagram socket bound on a temp path or an abstract name
//! (SEAM-19 §3.5, §3.12 step 7, §3.10 environment rule; OD-DEP-21).
#![allow(clippy::unwrap_used, clippy::expect_used)] // an integration-test file; SEAM-01 §3.11

use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nv_stx_runtime::notify::{
    MAX_STATUS_BYTES, Notifier, NotifyError, Sent, spawn_watchdog, watchdog_interval,
};

fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |k| {
        pairs
            .iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| (*v).to_owned())
    }
}

/// A fake systemd listening on a fresh temp path; the returned path is what `NOTIFY_SOCKET` would hold.
fn systemd_at_path(tag: &str) -> (UnixDatagram, PathBuf) {
    let dir = std::env::temp_dir().join(format!("nvstx-notify-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("notify.sock");
    let sock = UnixDatagram::bind(&path).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    (sock, path)
}

/// Reads at most a few datagrams already queued (a bounded drain: a pinger that never stops must fail the next
/// assertion, not hang this loop).
fn drain(sock: &UnixDatagram) {
    sock.set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    for _ in 0..4 {
        if recv(sock).is_none() {
            return;
        }
    }
}

fn recv(sock: &UnixDatagram) -> Option<String> {
    let mut buf = [0u8; 4096];
    let n = sock.recv(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

#[test]
fn ready_stopping_and_status_reach_a_path_socket() {
    let (fake, path) = systemd_at_path("path");
    let p = path.to_string_lossy().into_owned();
    let n = Notifier::from_lookup(|k| (k == "NOTIFY_SOCKET").then(|| p.clone())).unwrap();
    assert_eq!(n, Notifier::Path(path.clone()));
    assert_eq!(n.ready().unwrap(), Sent::Delivered);
    assert_eq!(recv(&fake).as_deref(), Some("READY=1"));
    assert_eq!(n.status("binding agent.mgmt").unwrap(), Sent::Delivered);
    assert_eq!(recv(&fake).as_deref(), Some("STATUS=binding agent.mgmt"));
    assert_eq!(n.stopping().unwrap(), Sent::Delivered);
    assert_eq!(recv(&fake).as_deref(), Some("STOPPING=1"));

    // DENY: a status that would smuggle a second assignment, or exceed one datagram, is refused and sends nothing.
    for bad in ["ok\nREADY=1", "a\0b", &"x".repeat(MAX_STATUS_BYTES + 1)] {
        assert!(matches!(n.status(bad), Err(NotifyError::BadStatus)));
    }
    fake.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert_eq!(recv(&fake), None, "nothing was sent for a refused status");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn ready_reaches_an_abstract_socket() {
    use std::os::linux::net::SocketAddrExt;
    let name = format!("nvstx-notify-{}", std::process::id());
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let fake = UnixDatagram::bind_addr(&addr).unwrap();
    fake.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let v = format!("@{name}");
    let n = Notifier::from_lookup(|k| (k == "NOTIFY_SOCKET").then(|| v.clone())).unwrap();
    assert_eq!(n, Notifier::Abstract(name.into_bytes()));
    assert_eq!(n.ready().unwrap(), Sent::Delivered);
    assert_eq!(recv(&fake).as_deref(), Some("READY=1"));
}

#[test]
fn unsupervised_and_bad_sockets_send_nothing() {
    // DENY: no NOTIFY_SOCKET is "not supervised" for every message, never a delivery.
    let n = Notifier::from_lookup(env(&[])).unwrap();
    assert_eq!(n, Notifier::NotSupervised);
    assert_eq!(n.ready().unwrap(), Sent::NotSupervised);
    assert_eq!(n.watchdog().unwrap(), Sent::NotSupervised);
    assert_eq!(n.stopping().unwrap(), Sent::NotSupervised);
    // DENY: an empty, relative or nameless abstract value is refused, never guessed.
    for v in [
        &[("NOTIFY_SOCKET", "")][..],
        &[("NOTIFY_SOCKET", "run/notify")],
        &[("NOTIFY_SOCKET", "@")],
    ] {
        let v: &'static [(&str, &str)] = Box::leak(v.to_vec().into_boxed_slice());
        assert!(matches!(
            Notifier::from_lookup(env(v)),
            Err(NotifyError::BadSocket)
        ));
    }
    // A path that exists in the variable but has no listener is an I/O error, not a delivery.
    let n = Notifier::from_lookup(env(&[("NOTIFY_SOCKET", "/nonexistent/nv-stx/notify.sock")]))
        .unwrap();
    assert!(matches!(n.ready(), Err(NotifyError::Io(_))));
}

#[test]
fn watchdog_interval_is_half_of_watchdog_usec() {
    // PRESERVE: OD-DEP-21's WatchdogSec=60 gives one ping per 30 s; tiny values floor at 1 ms.
    assert_eq!(
        watchdog_interval(env(&[("WATCHDOG_USEC", "60000000")])),
        Some(Duration::from_secs(30))
    );
    assert_eq!(
        watchdog_interval(env(&[("WATCHDOG_USEC", "1000")])),
        Some(Duration::from_millis(1))
    );
    // DENY: absent, zero or not a number arms no watchdog.
    assert_eq!(watchdog_interval(env(&[])), None);
    assert_eq!(watchdog_interval(env(&[("WATCHDOG_USEC", "0")])), None);
    assert_eq!(watchdog_interval(env(&[("WATCHDOG_USEC", "abc")])), None);
}

#[test]
fn watchdog_pings_only_while_alive_and_stops_on_drop() {
    let (fake, path) = systemd_at_path("wd");
    fake.set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let notifier = Notifier::Path(path.clone());
    let alive = Arc::new(AtomicBool::new(true));
    let a = Arc::clone(&alive);
    let wd = spawn_watchdog(notifier, Duration::from_millis(20), move || {
        a.load(Ordering::SeqCst)
    })
    .unwrap();

    // PRESERVE: while alive, pings arrive.
    let mut pings = 0;
    for _ in 0..3 {
        if recv(&fake).as_deref() == Some("WATCHDOG=1") {
            pings += 1;
        }
    }
    assert_eq!(pings, 3, "three pings while alive");

    // DENY: a stalled service (probe false) gets no pings, so systemd's watchdog fires.
    alive.store(false, Ordering::SeqCst);
    drain(&fake); // a ping already in flight when the probe flipped
    fake.set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    assert_eq!(recv(&fake), None, "no ping while the probe says stalled");

    // Alive again, then the handle drops: pings stop at once.
    alive.store(true, Ordering::SeqCst);
    assert_eq!(recv(&fake).as_deref(), Some("WATCHDOG=1"));
    drop(wd);
    drain(&fake);
    fake.set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    assert_eq!(recv(&fake), None, "no ping after the handle dropped");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
