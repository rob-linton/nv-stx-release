//! The node identity at start (WP-D0-05 PR-1): first enable, restart, damage. Oracles independent of this module:
//! `nv_stx_identity::cert::pem_certificates` parses the written PEM, `MgmtPin::from_mk_certificate` reads the pin
//! from it, and the floors fold (`JournalFloorStore`) checks the stored NodeId and MK.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use nv_stx_identity::cert::pem_certificates;
use nv_stx_identity::tls::mgmt::MgmtPin;
use rustls::pki_types::UnixTime;

use super::*;

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let p = std::env::temp_dir().join(format!(
        "nvstx-agent-ident-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    TmpDir(p)
}

static N: AtomicU32 = AtomicU32::new(0);

fn now() -> u64 {
    UnixTime::now().as_secs()
}

fn binds() -> Vec<MgmtSan> {
    sans(&[
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7444),
    ])
}

/// Harness only: a journal `flock` copied into a child another test spawned reads as held for a short window after
/// its owner dropped it (see `Store::open_settled`); retry only that, for a bounded time.
fn start_settled(root: &Path) -> Result<NodeIdentity, IdentityError> {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match start(root, &binds(), now()) {
            Err(IdentityError::Journal(s))
                if s.contains("another writer") && Instant::now() < until =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r,
        }
    }
}

fn file_pin(id: &NodeIdentity) -> MgmtPin {
    let pem = fs::read(&id.ca_file).unwrap();
    let certs = pem_certificates(&pem).unwrap();
    assert_eq!(certs.len(), 1, "exactly the MK certificate");
    MgmtPin::from_mk_certificate(&certs[0]).unwrap()
}

/// PRESERVE: first enable activates, writes a public CA file naming the node's pin, and one address SAN each; a
/// restart keeps the NodeId and fingerprint and issues a fresh MTK.
#[test]
fn first_enable_then_restart_keeps_the_node_id() {
    let d = tmp("keep");
    assert_eq!(binds().len(), 1, "one SAN per distinct address");
    let a = start_settled(&d.0).unwrap();
    assert!(a.first_enable);
    let pin = file_pin(&a);
    assert_eq!((pin.node_id, pin.fingerprint), (a.node_id, a.fingerprint));
    let mode = fs::metadata(&a.ca_file).unwrap().permissions();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
        0o644
    );
    let leaf_a = a.certified.cert[0].clone();
    let (node, fp) = (a.node_id, a.fingerprint);
    drop(a);

    let b = start_settled(&d.0).unwrap();
    assert!(!b.first_enable);
    assert_eq!(
        (b.node_id, b.fingerprint),
        (node, fp),
        "INV-ID-13: NodeId never changes"
    );
    assert_ne!(
        b.certified.cert[0], leaf_a,
        "every start issues its own MTK leaf"
    );
    assert_eq!(file_pin(&b).fingerprint, fp);
}

/// DENY: a journal lost under an existing MK, or an MK lost under an existing journal, refuses the start (69, never
/// restarted) and is never read as a fresh node.
#[test]
fn lost_state_refuses_the_start_and_never_reactivates() {
    let d = tmp("lost-journal");
    let a = start_settled(&d.0).unwrap();
    drop(a);
    fs::remove_dir_all(d.0.join("journal")).unwrap();
    fs::remove_dir_all(d.0.join("audit")).ok();
    let e = start_settled(&d.0).unwrap_err();
    assert!(matches!(e, IdentityError::Damaged(_)), "{e}");
    assert_eq!(e.exit_code(), exit::UNAVAILABLE);

    let d2 = tmp("lost-mk");
    let a = start_settled(&d2.0).unwrap();
    drop(a);
    fs::remove_file(d2.0.join(KEYS_DIR).join(MK_KEY_NAME)).ok();
    for entry in fs::read_dir(d2.0.join(KEYS_DIR)).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("mk"))
        {
            fs::remove_file(p).unwrap();
        }
    }
    let e = start_settled(&d2.0).unwrap_err();
    assert!(
        matches!(
            e,
            IdentityError::Damaged(_) | IdentityError::Floors(FloorError::Damaged(_))
        ),
        "{e}"
    );
    assert_eq!(e.exit_code(), exit::UNAVAILABLE);
    assert!(
        fs::read_dir(d2.0.join(KEYS_DIR)).unwrap().all(|f| !f
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("mk")),
        "no new MK was created over the existing floors"
    );
}

/// The PEM writer against the independent parser, for every length remainder.
#[test]
fn pem_round_trips_through_the_parser() {
    for len in [1usize, 2, 3, 47, 48, 49, 300] {
        let der: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
        let pem = pem_certificate(&CertificateDer::from(der.clone()));
        let back = pem_certificates(pem.as_bytes()).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].as_ref(), der.as_slice(), "len {len}");
        assert!(pem.lines().all(|l| l.len() <= 64));
    }
}
