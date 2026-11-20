//! The `agent.mgmt` leaf's in-process renewal (XO MAJOR, 18 November 2026). Oracles independent of this module: a real
//! rustls handshake with SEAM-13's own client (`mgmt_client_config` over the pin read from the written CA file, its
//! verifier judging validity on the real clock), and the key store's signer for a retired key.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_identity::cert::pem_certificates;
use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
use rustls::SignatureScheme;
use rustls::pki_types::{ServerName, UnixTime};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::*;
use crate::mgmt::listener;

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    TmpDir(std::env::temp_dir().join(format!(
        "nvstx-agent-leaf-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )))
}

static N: AtomicU32 = AtomicU32::new(0);

const YEAR_S: u64 = 365 * 86_400;
/// How far behind the 18 November card's clock was at the agent's start (nv-stx2's reading: notBefore 28 July).
const CARD_BEHIND_S: u64 = 113 * 86_400;
const MS: u64 = 1_000;

fn real_now() -> u64 {
    UnixTime::now().as_secs()
}

fn sans() -> Vec<MgmtSan> {
    identity::sans(&[SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7443)])
}

/// The node identity started on a clock reading `now` (Unix s).
fn node_at(d: &TmpDir, now: u64) -> NodeIdentity {
    // harness: a journal flock copied into another test's child can read as held briefly (Store::open_settled)
    for _ in 0..500 {
        match identity::start(&d.0, &sans(), now) {
            Err(IdentityError::Journal(s)) if s.contains("another writer") => {
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r.unwrap(),
        }
    }
    panic!("harness: the journal stayed locked (NO DATA)");
}

fn file_pin(id: &NodeIdentity) -> MgmtPin {
    let certs = pem_certificates(&std::fs::read(&id.ca_file).unwrap()).unwrap();
    assert_eq!(certs.len(), 1, "exactly the MK certificate");
    MgmtPin::from_mk_certificate(&certs[0]).unwrap()
}

/// One TLS 1.3 handshake against `agent.mgmt`'s server configuration over `leaf`, with SEAM-13's client for `pin`
/// judging the chain on the real clock.
fn handshake(leaf: &Arc<MgmtLeaf>, pin: MgmtPin) -> Result<(), io::Error> {
    let server = listener::tls_config(Arc::clone(leaf)).unwrap();
    let mut client = mgmt_client_config(pin).unwrap();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async move {
            let (c, s) = tokio::io::duplex(64 * 1024);
            let acceptor = TlsAcceptor::from(server);
            let srv = tokio::spawn(async move { acceptor.accept(s).await.map(|_| ()) });
            let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
            let r = TlsConnector::from(Arc::new(client))
                .connect(name, c)
                .await
                .map(|_| ());
            let _ = srv.await;
            r
        })
}

/// RED then GREEN (the 18 November card): an agent started on a clock 113 days behind serves a leaf every client refuses
/// as expired once the clock is right; one tick on the corrected clock re-mints it, and the same handshake, with the
/// same pin from the same CA file, passes with no restart. The `MK` and the node's fingerprint are unchanged.
#[test]
fn a_clock_113_days_behind_at_start_recovers_at_the_next_tick_without_a_restart() {
    let d = tmp("behind");
    let wrong = real_now() - CARD_BEHIND_S;
    let id = node_at(&d, wrong);
    let pin = file_pin(&id);
    let fp = id.fingerprint.display();
    let first = id.leaf.get();

    // RED: what the card served until the operator restarted it
    let e = handshake(&id.leaf, pin)
        .expect_err("a leaf minted 113 days ago (30-day lifetime) must not verify now");
    assert!(e.to_string().contains("xpired"), "{e}");

    let mut r = Renewer::new(&id, sans());
    let t0 = Instant::now();
    // still on the wrong clock: the leaf fits it, nothing happens
    assert_eq!(r.tick((wrong + 30) * MS, t0), None);
    assert!(Arc::ptr_eq(&id.leaf.get(), &first));
    // chrony steps the clock forward by 113 days between two ticks
    let now = real_now();
    assert_eq!(r.tick(now * MS, t0 + TICK), Some(Why::PastRenewal));

    // GREEN: same pin (the CA file names the same MK), the new leaf verifies
    handshake(&id.leaf, file_pin(&id)).unwrap();
    assert_eq!(file_pin(&id), pin, "the pin never changes on a re-mint");
    assert_eq!(id.fingerprint.display(), fp);
    assert_ne!(id.leaf.get().cert[0], first.cert[0], "a fresh leaf");
    assert_eq!(id.leaf.get().cert.len(), 2, "[MTK leaf, MK certificate]");
    assert_eq!(r.issued_at_s(), now);
    // and it is not re-minted again on the next steady tick
    assert_eq!(r.tick((now + 30) * MS, t0 + TICK * 2), None);
}

/// R40 (the same 18 November start, with readiness's clock watch): the node had seen the real time, so the agent
/// started 113 days behind reads `suspect_behind` from its first observation; a tick on the wrong clock keeps it; when
/// chrony steps the clock the renewer re-mints the leaf and feeds the step to the watch, which then reads
/// `no_evidence` with the step (wall move beyond the monotonic move, about +113 days) and the new leaf's notAfter.
#[test]
fn the_renewer_feeds_the_clock_watch_through_the_113_day_step() {
    use crate::mgmt::clock_watch::{ClockWatch, HIGH_WATER_FILE, SyncState};
    let d = tmp("watch");
    let real = real_now();
    let wrong = real - CARD_BEHIND_S;
    let id = node_at(&d, wrong);
    // the mark a card that ran until the power cut leaves (the file's own v1 form, written independently here)
    std::fs::write(
        d.0.join(HIGH_WATER_FILE),
        format!("nvstx-clock-high-water v1 {}\n", real * MS),
    )
    .unwrap();
    let r = Renewer::new(&id, sans());
    let w = ClockWatch::open(&d.0, wrong * MS, r.not_after_s());
    assert_eq!(w.snapshot().state, SyncState::SuspectBehind);
    let mut r = r.with_clock(Arc::clone(&w));
    let t0 = Instant::now();
    assert_eq!(r.tick((wrong + 30) * MS, t0), None);
    assert_eq!(w.snapshot().state, SyncState::SuspectBehind);
    assert_eq!(w.snapshot().last_step, None);

    let now = real_now();
    assert_eq!(r.tick(now * MS, t0 + TICK), Some(Why::PastRenewal));
    let s = w.snapshot();
    assert_eq!(s.state, SyncState::NoEvidence);
    let wall_move = i64::try_from((now - wrong - 30) * MS).unwrap();
    let mono_move = i64::try_from(TICK.as_millis()).unwrap();
    assert_eq!(s.last_step, Some((now * MS, wall_move - mono_move)));
    assert!(wall_move - mono_move > i64::try_from(112 * 86_400 * MS).unwrap());
    assert_eq!(s.leaf_not_after_s, window(now).1);
    assert_eq!(w.readiness().unwrap().sync_state, "no_evidence");
    handshake(&id.leaf, file_pin(&id)).unwrap();
}

/// PRESERVE: on a steady clock the leaf is never re-minted before RN-7's renewal point (one simulated day of ticks).
#[test]
fn a_steady_clock_never_remints() {
    let d = tmp("steady");
    let start = real_now();
    let id = node_at(&d, start);
    let first = id.leaf.get();
    let mut r = Renewer::new(&id, sans());
    let t0 = Instant::now();
    for i in 0..(86_400 / TICK.as_secs()) {
        let el = TICK * u32::try_from(i).unwrap();
        assert_eq!(
            r.tick(start * MS + u64::try_from(el.as_millis()).unwrap(), t0 + el),
            None,
            "tick {i}"
        );
    }
    assert!(Arc::ptr_eq(&id.leaf.get(), &first));
    assert!(r.retired_names().is_empty());
    handshake(&id.leaf, file_pin(&id)).unwrap();
}

/// (b) An agent up past RN-7's renewal point renews before notAfter, on a steady clock: the 30-day leaf no longer
/// expires under a long-running agent. One second before the point nothing happens.
#[test]
fn a_long_running_agent_renews_before_the_leaf_expires() {
    let d = tmp("rn7");
    let start = real_now();
    let id = node_at(&d, start);
    let mut r = Renewer::new(&id, sans());
    let (nb, na) = window(start);
    let point = scheduled_renewal_s(nb, na, RENEW_FRACTION_PM);
    assert!(point < na, "the renewal point is before notAfter");
    let t0 = Instant::now();
    assert_eq!(r.tick(start * MS, t0), None);
    let before = point - 1 - start;
    assert_eq!(
        r.tick((point - 1) * MS, t0 + Duration::from_secs(before)),
        None
    );
    assert_eq!(
        r.tick(point * MS, t0 + Duration::from_secs(before + 1)),
        Some(Why::PastRenewal)
    );
    assert_eq!(r.issued_at_s(), point);
}

/// nv-stx3's case: a BACKWARD step past notBefore (the clock moved earlier than the leaf's start) re-mints too, and
/// the new leaf verifies on the real clock.
#[test]
fn a_backward_step_past_not_before_remints() {
    let d = tmp("back");
    let ahead = real_now() + 3_600;
    let id = node_at(&d, ahead);
    // a leaf minted on a clock an hour ahead is not valid yet on the real one
    assert!(handshake(&id.leaf, file_pin(&id)).is_err());
    let mut r = Renewer::new(&id, sans());
    let t0 = Instant::now();
    assert_eq!(r.tick(ahead * MS, t0), None);
    let now = real_now();
    assert_eq!(r.tick(now * MS, t0 + TICK), Some(Why::BeforeNotBefore));
    handshake(&id.leaf, file_pin(&id)).unwrap();
}

/// Step detection: a wall clock moving 5 s more than the monotonic one between two ticks re-mints even inside the
/// window; a 500 ms difference (scheduling jitter) does not.
#[test]
fn a_small_forward_step_is_detected_and_jitter_is_not() {
    let d = tmp("step");
    let start = real_now();
    let id = node_at(&d, start);
    let mut r = Renewer::new(&id, sans());
    let t0 = Instant::now();
    assert_eq!(r.tick(start * MS, t0), None);
    assert_eq!(r.tick((start + 30) * MS + 500, t0 + TICK), None, "jitter");
    assert_eq!(
        r.tick((start + 60) * MS + 500 + 5_000, t0 + TICK * 2),
        Some(Why::ClockStep)
    );
    handshake(&id.leaf, file_pin(&id)).unwrap();
}

/// A handshake that resolved the old chain before a swap still signs with its key: the replaced MTK stays in the store
/// for RETIRE_GRACE (far longer than HANDSHAKE_TIMEOUT), and only then is destroyed. The new chain signs throughout.
#[test]
fn a_swap_during_a_handshake_keeps_the_old_key_until_the_grace_ends() {
    let d = tmp("grace");
    let wrong = real_now() - YEAR_S;
    let id = node_at(&d, wrong);
    let mut r = Renewer::new(&id, sans());
    let t0 = Instant::now();
    assert_eq!(r.tick(wrong * MS, t0), None);
    // a handshake resolved the chain (rustls's ResolvesServerCert) and has not signed yet
    let resolved = id.leaf.current().unwrap();
    let sign = |ck: &CertifiedKey| {
        ck.key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("a P-256 signer")
            .sign(b"CertificateVerify")
    };
    let (swap_at, w) = (t0 + TICK, real_now() * MS);
    assert_eq!(r.tick(w, swap_at), Some(Why::PastRenewal));
    assert!(!Arc::ptr_eq(&id.leaf.get(), &resolved));
    // mid-handshake, after the swap: the old key still signs
    sign(&resolved).expect("the resolved chain's key is kept during the grace");
    assert_eq!(r.retired_names().len(), 1);
    // a tick inside the grace keeps it (wall and monotonic clocks move alike: no step)
    let grace_ms = u64::try_from(RETIRE_GRACE.as_millis()).unwrap();
    let early = RETIRE_GRACE - Duration::from_secs(1);
    assert_eq!(r.tick(w + grace_ms - MS, swap_at + early), None);
    sign(&resolved).expect("still kept one second before the grace ends");
    assert_eq!(r.retired_names().len(), 1);
    // after the grace it is destroyed; the served chain still signs
    assert_eq!(r.tick(w + grace_ms, swap_at + RETIRE_GRACE), None);
    assert!(r.retired_names().is_empty());
    assert!(
        sign(&resolved).is_err(),
        "the replaced MTK is gone after the grace"
    );
    sign(&id.leaf.get()).expect("the current MTK signs");
    handshake(&id.leaf, file_pin(&id)).unwrap();
}

/// The decision table at its boundaries (no I/O).
#[test]
fn why_renew_boundaries() {
    let issued = 1_800_000_000;
    let (nb, na) = window(issued);
    assert_eq!(nb, issued - SKEW_S);
    assert_eq!(na, issued + MGMT_LEAF_LIFETIME_S);
    let point = scheduled_renewal_s(nb, na, RENEW_FRACTION_PM);
    assert_eq!(why_renew(nb - 1, issued, false), Some(Why::BeforeNotBefore));
    assert_eq!(why_renew(nb, issued, false), None);
    assert_eq!(why_renew(point - 1, issued, false), None);
    assert_eq!(why_renew(point, issued, false), Some(Why::PastRenewal));
    assert_eq!(
        why_renew(na + YEAR_S, issued, false),
        Some(Why::PastRenewal)
    );
    assert_eq!(why_renew(issued, issued, true), Some(Why::ClockStep));
    // the window takes precedence over the step in the reason
    assert_eq!(why_renew(nb - 1, issued, true), Some(Why::BeforeNotBefore));
}
