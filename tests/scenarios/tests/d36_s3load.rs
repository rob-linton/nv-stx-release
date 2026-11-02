//! D36 T1 load driver against its null sink, in process, over TLS on loopback (`src/s3load/`; T1 pre-registration
//! §5 step 3a). These are the off-bed form of the in-session falsification: a flipped byte, a wrong ETag and a failed
//! read-back must each credit nothing, an intact round trip must credit everything, and a server the driver cannot
//! verify must never be talked to.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_scenarios::s3load::driver::{self, Config, Mode, Target};
use nv_stx_scenarios::s3load::sink::{self, Faults, Sink, Stats};
use nv_stx_scenarios::s3load::tls;
use nv_stx_scenarios::sigv4::Credentials;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// A CA and a `localhost` leaf it signed.
fn pki() -> (
    CertificateDer<'static>,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_der = ca_params.self_signed(&ca_key).unwrap().der().clone();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    (
        ca_der.clone(),
        vec![leaf.der().clone(), ca_der],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

struct Bed {
    rt: tokio::runtime::Runtime,
    target: Target,
    stats: Arc<Stats>,
}

const SIZE: u64 = 300 << 10; // not a multiple of the 1 MiB block or of 8: tail handling is exercised

fn bed(faults: Faults) -> Bed {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (ca, chain, key) = pki();
    let stats = Arc::new(Stats::default());
    let s = Arc::new(Sink {
        size: SIZE,
        faults,
        stats: stats.clone(),
        tls: tls::server(chain, key).unwrap(),
    });
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = l.local_addr().unwrap();
    rt.spawn(sink::serve(l, s));
    let target = Target {
        addr,
        host: "localhost".into(),
        tls: tls::client(vec![ca]).unwrap(),
        bucket: "d36".into(),
        region: "us-east-1".into(),
        creds: Credentials::new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
        health_path: "/health".into(),
    };
    // harness health: the sink answers before any counted operation (a run that cannot reach it is NO DATA)
    assert_eq!(
        rt.block_on(driver::probe(&target)),
        Ok(200),
        "harness: the sink is not up"
    );
    Bed { rt, target, stats }
}

fn cfg(mode: Mode, objects: u64, limit: Option<u64>, concurrency: usize) -> Config {
    Config {
        mode,
        size: SIZE,
        seed: 20261110,
        concurrency,
        objects,
        limit,
        warmup: Duration::ZERO,
        windows: 1,
        window: Duration::from_secs(1),
    }
}

#[test]
fn an_intact_round_trip_is_credited_in_full() {
    let b = bed(Faults::default());
    let pop =
        b.rt.block_on(driver::run(
            b.target.clone(),
            cfg(Mode::Populate, 8, None, 3),
        ))
        .unwrap();
    assert_eq!(
        (pop.total.credited_objects, pop.total.credited_bytes),
        (8, 8 * SIZE)
    );
    assert_eq!(
        (
            pop.readback_checked,
            pop.readback_failed,
            pop.product_failure
        ),
        (8, 0, false)
    );
    let get =
        b.rt.block_on(driver::run(
            b.target.clone(),
            cfg(Mode::Get, 8, Some(16), 4),
        ))
        .unwrap();
    assert_eq!(
        (get.total.credited_objects, get.total.refused_total()),
        (16, 0)
    );
    assert_eq!(get.total.credited_bytes, 16 * SIZE);
    assert!(get.windows[0].gb_per_s > 0.0);
    // the sink saw every request, and the probe after the run still answers (harness health, post)
    assert_eq!(b.stats.puts.load(Ordering::Relaxed), 8);
    assert_eq!(
        b.stats.gets.load(Ordering::Relaxed),
        8 + 16,
        "read-back GETs plus timed GETs"
    );
    assert_eq!(b.rt.block_on(driver::probe(&b.target)), Ok(200));
}

/// The probe path is configurable for the MinIO arm. PRESERVE: the sink answers 400 for an unknown path (so the CLI
/// reports NO DATA, not a pass). DENY: a path that could split the request line is refused before any connection.
#[test]
fn the_health_probe_path_is_configurable_and_cannot_inject() {
    let b = bed(Faults::default());
    let mut t = b.target.clone();
    t.health_path = "/minio/health/cluster".into();
    assert_eq!(b.rt.block_on(driver::probe(&t)), Ok(400));
    // an independent oracle for "refused before any connection": a listener nobody serves, whose backlog shows
    // whether a TCP connection was ever opened to it
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    t.addr = l.local_addr().unwrap();
    for bad in ["health", "/a b", "/x\r\nX-Evil: 1", "/é"] {
        t.health_path = bad.into();
        assert!(b.rt.block_on(driver::probe(&t)).is_err(), "{bad:?}");
    }
    assert!(
        matches!(l.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "a refused path opened a connection"
    );
    // positive control: a valid path does connect (the handshake then stalls, so bound it)
    t.health_path = "/health".into();
    let _ = b.rt.block_on(async {
        tokio::time::timeout(Duration::from_millis(300), driver::probe(&t)).await
    });
    assert!(l.accept().is_ok(), "the oracle must see a real connection");
}

#[test]
fn a_wrong_etag_is_never_credited() {
    let b = bed(Faults {
        bad_etag_put: Some(3),
        ..Faults::default()
    });
    let r =
        b.rt.block_on(driver::run(
            b.target.clone(),
            cfg(Mode::Put, 0, Some(10), 1),
        ))
        .unwrap();
    assert_eq!(r.total.credited_objects, 9);
    assert_eq!(r.total.refused.get("etag-mismatch"), Some(&1));
    assert_eq!(
        r.readback_checked, 9,
        "only acknowledged objects are read back"
    );
    assert!(!r.product_failure);
}

#[test]
fn a_flipped_byte_is_never_credited() {
    let b = bed(Faults {
        flip_get: Some(2 + 4),
        ..Faults::default()
    });
    // 4 read-back GETs during populate come first, so the 6th GET overall is the 2nd timed GET
    let pop =
        b.rt.block_on(driver::run(
            b.target.clone(),
            cfg(Mode::Populate, 4, None, 1),
        ))
        .unwrap();
    assert_eq!(pop.total.credited_objects, 4);
    let r =
        b.rt.block_on(driver::run(b.target.clone(), cfg(Mode::Get, 4, Some(5), 1)))
            .unwrap();
    assert_eq!(r.total.credited_objects, 4);
    assert_eq!(r.total.refused.get("digest-mismatch"), Some(&1));
}

#[test]
fn a_failed_read_back_withdraws_the_credit_and_flags_the_run() {
    let b = bed(Faults {
        flip_get: Some(1),
        ..Faults::default()
    });
    let r =
        b.rt.block_on(driver::run(b.target.clone(), cfg(Mode::Put, 0, Some(6), 1)))
            .unwrap();
    assert_eq!((r.readback_checked, r.readback_failed), (6, 1));
    assert!(
        r.product_failure,
        "a read-back mismatch is a product failure"
    );
    assert_eq!(r.total.credited_objects, 5);
    assert_eq!(r.total.refused.get("readback-digest-mismatch"), Some(&1));
    assert_eq!(
        r.windows[0].acked_bytes,
        6 * SIZE,
        "acknowledged, but one acknowledgement is not credited"
    );
}

#[test]
fn a_server_the_driver_cannot_verify_is_never_sent_a_request() {
    let b = bed(Faults::default());
    // DENY: a different CA; the TLS handshake fails, so no request is ever written
    let (other_ca, _, _) = pki();
    let mut t = b.target.clone();
    t.tls = tls::client(vec![other_ca]).unwrap();
    let r =
        b.rt.block_on(driver::run(t, cfg(Mode::Put, 0, Some(3), 1)))
            .unwrap();
    assert_eq!(r.total.credited_objects, 0);
    assert_eq!(r.total.refused.get("transport"), Some(&3));
    assert_eq!(
        b.stats.puts.load(Ordering::Relaxed),
        0,
        "nothing reached the sink"
    );
    // PRESERVE: the right CA works on the same sink
    let ok =
        b.rt.block_on(driver::run(b.target.clone(), cfg(Mode::Put, 0, Some(3), 1)))
            .unwrap();
    assert_eq!(ok.total.credited_objects, 3);
    // and an empty CA set is refused outright, never a "trust anything" client
    assert!(tls::client(Vec::new()).is_err());
}

#[test]
fn timed_windows_discard_the_warm_up_and_split_by_completion_time() {
    let b = bed(Faults::default());
    let mut c = cfg(Mode::Put, 0, None, 2);
    c.warmup = Duration::from_millis(150);
    c.windows = 2;
    c.window = Duration::from_millis(250);
    let r = b.rt.block_on(driver::run(b.target.clone(), c)).unwrap();
    assert_eq!(r.windows.len(), 2);
    assert!(r.warmup_ops > 0, "the warm-up is not counted");
    assert!(
        r.windows.iter().all(|w| w.tally.credited_objects > 0),
        "{:?}",
        r.windows
    );
    assert_eq!(r.total.refused_total(), 0);
    assert_eq!(r.readback_failed, 0);
}
