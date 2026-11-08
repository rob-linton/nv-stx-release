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
    // claim-info's pin: the MK SPKI SHA-256, never the per-start leaf's
    let mk_pin = a.mk_spki_sha256().expect("the MK certificate parses");
    assert_ne!(
        Some(mk_pin),
        nv_stx_identity::peer_binding::leaf_spki_sha256(leaf_a.as_ref())
    );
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
    assert_eq!(
        b.mk_spki_sha256(),
        Some(mk_pin),
        "the pin survives a restart"
    );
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

/// ALLOW (WP-D0-11 (d)): the first enable's J1 `dep.core.enabled` record is in the journal when `start` returns, so
/// before the caller's `READY=1`: one frame, in the first floors' batch, that the SEAM-18 codec reads as the node's
/// core enable by `nv-stxctl core enable`. A restart writes no second one.
#[test]
fn first_enable_writes_its_core_enabled_record_in_the_floors_batch() {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    use nv_stx_telemetry::audit::decode;
    use nv_stx_telemetry::audit::kinds::DEP_CORE_ENABLED;
    use nv_stx_telemetry::audit::proto;

    use crate::journal::store::AUDIT_RECORD;
    use nv_stx_identity::floors::RECORD_TYPE;

    let d = tmp("core-audit");
    let a = start_settled(&d.0).unwrap();
    assert!(a.first_enable);
    let node = *a.node_id.as_bytes();
    {
        let j = a.journal.lock().unwrap();
        let frames = j.frames();
        let audits: Vec<_> = frames
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD)
            .collect();
        assert_eq!(audits.len(), 1, "one audit record");
        let floors = frames
            .iter()
            .find(|f| f.record_type == RECORD_TYPE)
            .unwrap();
        // one batch: the floors open it, the audit record closes it
        assert_eq!(audits[0].seq, floors.seq + 1);
        assert_eq!(floors.flags & FLAG_BATCH_START, FLAG_BATCH_START);
        assert_eq!(floors.flags & FLAG_BATCH_END, 0);
        assert_eq!(audits[0].flags & FLAG_BATCH_END, FLAG_BATCH_END);
        let ev = decode(&audits[0].payload).unwrap();
        let ev = ev.event();
        assert_eq!(ev.kind_code, DEP_CORE_ENABLED);
        assert_eq!(DEP_CORE_ENABLED, 0x000A_0001);
        let stream = ev.stream.as_ref().unwrap();
        assert_eq!(stream.stream_kind, proto::StreamKind::J1 as i32);
        assert_eq!(stream.scope.as_ref().unwrap().node_id, node.to_vec());
        assert_eq!(
            ev.target.as_ref().unwrap().scope.as_ref().unwrap().node_id,
            node.to_vec()
        );
        assert_eq!(
            ev.actor.as_ref().unwrap().actor,
            Some(proto::actor::Actor::System(proto::SystemActor {
                service: "nv-stxctl core enable".into()
            }))
        );
        // core.enable is MGT audit_code 22, never 1 (`unrouted`)
        assert_eq!(ev.action, 22);
        assert_eq!(ev.claim_class, proto::ClaimClass::RuntimeObserved as i32);
        assert!(ev.occurred_unix_ns > 0 && ev.details.is_none());
    }
    drop(a);

    let b = start_settled(&d.0).unwrap();
    assert!(!b.first_enable);
    let j = b.journal.lock().unwrap();
    assert_eq!(
        j.frames()
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD)
            .count(),
        1,
        "a restart is not a core enable"
    );
}
