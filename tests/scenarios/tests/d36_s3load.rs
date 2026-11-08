//! D36 T1 load driver against its null sink, in process, over TLS on loopback (`src/s3load/`; T1 pre-registration
//! §5 step 3a). These are the off-bed form of the in-session falsification: a flipped byte, a wrong ETag and a failed
//! read-back must each credit nothing, an intact round trip must credit everything, and a server the driver cannot
//! verify must never be talked to.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_scenarios::s3load::data::{self, Content};
use nv_stx_scenarios::s3load::driver::{self, CANARY_SIZE, Config, HealthProbe, Mode, Target};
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
    bed_as(faults, Content::Random)
}

/// A bed whose sink serves `content` on GET.
fn bed_as(faults: Faults, content: Content) -> Bed {
    bed_sized(faults, content, SIZE)
}

/// A bed whose sink serves `content` at `size` bytes on GET.
fn bed_sized(faults: Faults, content: Content, size: u64) -> Bed {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (ca, chain, key) = pki();
    let stats = Arc::new(Stats::default());
    let s = Arc::new(Sink {
        size,
        faults,
        stats: stats.clone(),
        tls: tls::server(chain, key).unwrap(),
        content,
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
        health_probe: HealthProbe::Head,
        direct: None,
        stage_hook: None,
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
        content: Content::Random,
        populate_readback: true,
        range_tail: None,
    }
}

/// `--content compressible:<ratio>` (T2-delta). PRESERVE: a compressible driver against a compressible sink is
/// credited in full. DENY: the same driver against a sink serving random bytes credits nothing; every GET is a digest
/// mismatch, so a content mix-up can never pass. The DENY half is also the falsification: if `fill_as` ignored the
/// content, both sides would send random bytes and the "mismatched" sink would be credited. The page layout itself is
/// checked by a direct byte count in `data`'s unit tests.
#[test]
fn compressible_content_round_trips_and_a_mismatched_sink_is_refused() {
    let c: Content = "compressible:4".parse().unwrap();
    let mut pc = cfg(Mode::Populate, 6, None, 2);
    pc.content = c;
    let mut gc = cfg(Mode::Get, 6, Some(12), 3);
    gc.content = c;

    let b = bed_as(Faults::default(), c);
    let pop =
        b.rt.block_on(driver::run(b.target.clone(), pc.clone()))
            .unwrap();
    assert_eq!(
        (
            pop.total.credited_objects,
            pop.readback_checked,
            pop.readback_failed,
            pop.product_failure
        ),
        (6, 6, 0, false)
    );
    let get =
        b.rt.block_on(driver::run(b.target.clone(), gc.clone()))
            .unwrap();
    assert_eq!(
        (get.total.credited_objects, get.total.refused_total()),
        (12, 0)
    );
    assert_eq!(b.stats.bytes_in.load(Ordering::Relaxed), 6 * SIZE);
    // the content really differs on the wire: the digest the driver expects is not the random object's
    assert_ne!(
        data::sha256_as(c, 20261110, 0, SIZE),
        data::sha256(20261110, 0, SIZE)
    );

    // DENY: the sink serves random bytes; the PUT ETag is still the MD5 of what the driver sent, so populate's PUTs are
    // acknowledged, but every read-back is refused and the run is a product failure
    let r = bed(Faults::default());
    let pop = r.rt.block_on(driver::run(r.target.clone(), pc)).unwrap();
    assert_eq!(pop.total.credited_objects, 0, "{:?}", pop.total.refused);
    assert_eq!((pop.readback_checked, pop.readback_failed), (6, 6));
    assert!(pop.product_failure);
    assert_eq!(pop.total.refused.get("readback-digest-mismatch"), Some(&6));
    let get = r.rt.block_on(driver::run(r.target.clone(), gc)).unwrap();
    assert_eq!(get.total.credited_objects, 0);
    assert_eq!(get.total.refused.get("digest-mismatch"), Some(&12));
    // PRESERVE on the same random sink: the default content is unchanged
    let ok =
        r.rt.block_on(driver::run(r.target.clone(), cfg(Mode::Get, 6, Some(6), 1)))
            .unwrap();
    assert_eq!(ok.total.credited_objects, 6);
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

/// nv-stx-lb answers every request with a body with `Connection: close` and closes (its plan D2.5; the T1-37 dry run of
/// 6 November 2026 saw every canary GET after the canary PUT fail "connection closed", so every s3-load row was NO
/// DATA). The driver honours the header: the canary passes, and a PUT run against a sink that closes after each PUT
/// is credited in full with no transport refusal and a clean read-back. The same run against a keep-alive sink is
/// the base case (`an_intact_round_trip_is_credited_in_full`).
#[test]
fn a_server_that_closes_after_each_put_costs_no_refusal() {
    let b = bed_sized(
        Faults {
            close_after_put: true,
            ..Faults::default()
        },
        Content::Random,
        CANARY_SIZE,
    );
    let mut t = b.target.clone();
    t.health_probe = HealthProbe::Canary;
    assert_eq!(
        b.rt.block_on(driver::probe(&t)),
        Ok(200),
        "canary PUT then GET"
    );
    let mut c = cfg(Mode::Populate, 8, None, 2);
    c.size = CANARY_SIZE;
    let pop = b.rt.block_on(driver::run(t.clone(), c)).unwrap();
    assert_eq!(
        (pop.total.credited_objects, pop.total.refused_total()),
        (8, 0),
        "no transport refusal: {:?}",
        pop.total.refused
    );
    assert_eq!(
        (
            pop.readback_checked,
            pop.readback_failed,
            pop.product_failure
        ),
        (8, 0, false)
    );
    // the record shows the cost: one connect per PUT, since each response closed its connection
    assert_eq!(pop.connects, 8, "connects against a closing server");
    // and a keep-alive server is reused: at most one connect per worker (c2) for the same 8 PUTs
    let k = bed_sized(Faults::default(), Content::Random, CANARY_SIZE);
    let mut c = cfg(Mode::Populate, 8, None, 2);
    c.size = CANARY_SIZE;
    let keep = k.rt.block_on(driver::run(k.target.clone(), c)).unwrap();
    assert_eq!(keep.total.credited_objects, 8);
    assert!(
        (1..=2).contains(&keep.connects),
        "keep-alive connects {}",
        keep.connects
    );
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

/// `--health-probe canary`, for the nv-stx arm (`lb.s3` serves signed GetObject and PutObject only, no unauthenticated
/// route). PRESERVE: against a sink sized for the canary, the probe's signed PUT and GET are both credited (200), as
/// one PUT and one GET and no HEAD. DENY: a sink serving another size (a length mismatch), one flipping a GET byte and
/// one answering the PUT with a wrong ETag each fail the probe, so a server that does not return what was written is
/// never reported healthy. The HEAD form is unchanged on the same sink (PRESERVE).
#[test]
fn the_canary_probe_is_a_credited_signed_put_and_get() {
    let canary = |b: &Bed| {
        let mut t = b.target.clone();
        t.health_probe = HealthProbe::Canary;
        b.rt.block_on(driver::probe(&t))
    };
    let ok = bed_sized(Faults::default(), Content::Random, CANARY_SIZE);
    let probes = ok.stats.probes.load(Ordering::Relaxed); // the bed's own HEAD probe
    assert_eq!(canary(&ok), Ok(200));
    assert_eq!(
        (
            ok.stats.puts.load(Ordering::Relaxed),
            ok.stats.gets.load(Ordering::Relaxed),
            ok.stats.probes.load(Ordering::Relaxed) - probes
        ),
        (1, 1, 0),
        "one signed PUT, one signed GET, no HEAD"
    );
    assert_eq!(
        ok.rt.block_on(driver::probe(&ok.target)),
        Ok(200),
        "HEAD unchanged"
    );
    // serves twice the canary's size (under the GET's 64 KiB read bound, so the refusal is the length, not transport)
    let wrong_size = bed_sized(Faults::default(), Content::Random, 2 * CANARY_SIZE);
    let e = canary(&wrong_size).unwrap_err();
    assert!(e.contains("canary GET refused: LengthMismatch"), "{e}");
    let flipped = bed_sized(
        Faults {
            flip_get: Some(1),
            ..Faults::default()
        },
        Content::Random,
        CANARY_SIZE,
    );
    let e = canary(&flipped).unwrap_err();
    assert!(e.contains("canary GET refused: DigestMismatch"), "{e}");
    let bad_etag = bed_sized(
        Faults {
            bad_etag_put: Some(1),
            ..Faults::default()
        },
        Content::Random,
        CANARY_SIZE,
    );
    let e = canary(&bad_etag).unwrap_err();
    assert!(e.contains("canary PUT refused: EtagMismatch"), "{e}");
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
    // the transport refusals keep their texts, so a record can say why (here the handshake)
    assert_eq!(
        r.total.transport_errors.len(),
        3,
        "{:?}",
        r.total.transport_errors
    );
    assert!(
        r.total
            .transport_errors
            .iter()
            .all(|e| e.contains("TLS handshake")),
        "{:?}",
        r.total.transport_errors
    );
    assert_eq!(
        r.windows[0].tally.transport_errors,
        r.total.transport_errors
    );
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

/// A timed run on the real driver and sink. How ops split between the warm-up, the windows and the deadline depends on
/// how fast they complete, so the split's rules are proven with injected instants in `driver.rs`'s
/// `tally_discards_the_warm_up_and_splits_by_completion_time` (and its two siblings). This live run checks what
/// holds at any latency:
/// - the wall-clock bounds and contiguity, which are arithmetic on the run's one origin;
/// - no refusal and no failed read-back;
/// - conservation: every op the sink received was acknowledged, read back (300 KiB is below the read-back-all size)
///   and placed exactly once, in the warm-up, a window or late. The sink's own PUT count is the independent oracle: it
///   catches an op the driver lost before classifying it.
///
/// A stall moves ops between those three places and never fails the test (train-20261104T014043Z failed the old
/// `warmup_ops > 0` here: no op completed within the 150 ms warm-up). The one timing bound left is stated: at least
/// one op must have started, which fails only if neither worker is first polled within the 650 ms timed span.
#[test]
fn timed_windows_discard_the_warm_up_and_split_by_completion_time() {
    let b = bed(Faults::default());
    let mut c = cfg(Mode::Put, 0, None, 2);
    c.warmup = Duration::from_millis(150);
    c.windows = 2;
    c.window = Duration::from_millis(250);
    // the oracle for the window bounds is the wall clock read independently around the run
    #[allow(clippy::disallowed_methods)]
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64()
    };
    let before = now();
    let r = b.rt.block_on(driver::run(b.target.clone(), c)).unwrap();
    let after = now();
    assert_eq!(r.windows.len(), 2);
    // wall-clock bounds (for kit-cpu --from/--to and windows-bg): window 0 starts after the 150 ms warm-up, each lasts
    // one window, they are contiguous, and both lie inside the run as seen from outside
    let (w0, w1) = (&r.windows[0], &r.windows[1]);
    assert!(
        w0.t_start_unix >= before + 0.14 && w1.t_end_unix <= after + 0.01,
        "{w0:?} {w1:?} {before} {after}"
    );
    assert!((w0.t_end_unix - w0.t_start_unix - 0.25).abs() < 1e-6);
    assert!((w1.t_start_unix - w0.t_end_unix).abs() < 1e-6);
    assert_eq!(r.total.refused_total(), 0, "{r:?}");
    assert_eq!(r.readback_failed, 0, "{r:?}");
    let received = b.stats.puts.load(Ordering::Relaxed);
    assert!(received >= 1, "no op started within the timed span: {r:?}");
    assert_eq!(
        r.readback_checked, received,
        "every op the sink received was acknowledged and read back: {r:?}"
    );
    assert_eq!(
        r.warmup_ops + r.total.credited_objects + r.late_ops,
        received,
        "every op is placed exactly once (warm-up, a window, or late): {r:?}"
    );
    // the stall counter: an empty warm-up is exactly a first completion at or after the 150 ms warm-up, and the
    // recorded figure (in every summary line and in each message above) says how long it took
    let first = r.first_completion_ms.unwrap_or(f64::NAN);
    assert_eq!(
        r.warmup_ops == 0,
        first >= 150.0,
        "warm-up {} ops, first completion {first} ms",
        r.warmup_ops
    );
}

/// S6.9 `--range-tail`: each GET asks for the object's last bytes, gets a 206 of exactly those and is credited their
/// length; a flipped byte in a tail is never credited (DENY), and a tail on a PUT or longer than the object is a usage
/// error before any request.
#[test]
fn a_range_tail_get_is_checked_and_credited_by_its_own_length() {
    let b = bed(Faults::default());
    let mut c = cfg(Mode::Get, 4, Some(8), 2);
    c.range_tail = Some(4_096);
    let r =
        b.rt.block_on(driver::run(b.target.clone(), c.clone()))
            .unwrap();
    assert_eq!(r.total.credited_objects, 8, "{:?}", r.total);
    assert_eq!(r.total.credited_bytes, 8 * 4_096);
    let b = bed(Faults {
        flip_get: Some(3),
        ..Faults::default()
    });
    let r =
        b.rt.block_on(driver::run(b.target.clone(), c.clone()))
            .unwrap();
    assert_eq!(r.total.credited_objects, 7, "{:?}", r.total);
    assert_eq!(r.total.refused.get("digest-mismatch"), Some(&1));
    for (mode, tail) in [(Mode::Put, 4_096), (Mode::Get, SIZE + 1), (Mode::Get, 0)] {
        let mut bad = cfg(mode, 4, Some(8), 2);
        bad.range_tail = Some(tail);
        assert!(b.rt.block_on(driver::run(b.target.clone(), bad)).is_err());
    }
}

/// RDMA R4 ruling (c): `populate_readback: false` (`--no-populate-readback`) credits a population on its PUT answers
/// alone and sends no read-back GET; nothing is lost, because every later GET checks each object's SHA-256. PRESERVE:
/// 4 populated objects, 0 read back, and the GETs over them are credited. DENY: the same population with a byte that
/// the server flips on its 2nd GET is still refused there as a digest mismatch, so an unverified population can never
/// stand in for correct bytes.
#[test]
fn a_population_without_read_back_is_still_checked_by_every_get() {
    let b = bed(Faults {
        flip_get: Some(2),
        ..Faults::default()
    });
    let mut pc = cfg(Mode::Populate, 4, None, 2);
    pc.populate_readback = false;
    let pop = b.rt.block_on(driver::run(b.target.clone(), pc)).unwrap();
    assert_eq!(
        (
            pop.total.credited_objects,
            pop.readback_checked,
            pop.product_failure
        ),
        (4, 0, false)
    );
    assert_eq!(b.stats.gets.load(Ordering::Relaxed), 0, "no read-back GET");
    let r =
        b.rt.block_on(driver::run(b.target.clone(), cfg(Mode::Get, 4, Some(5), 1)))
            .unwrap();
    assert_eq!(r.total.credited_objects, 4);
    assert_eq!(r.total.refused.get("digest-mismatch"), Some(&1));
}
