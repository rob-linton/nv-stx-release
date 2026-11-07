//! RDMA R4: the load driver's cuObject client mode (`driver::Target::direct`) against a loopback stand-in for the
//! card's lb, on TLS, in-process. The stand-in "RDMA" is a shared in-memory region looked up by descriptor: a GET with
//! `x-amz-rdma-token` writes the object into the client's region and answers 200 with `x-amz-rdma-reply` and no body; a
//! PUT reads `x-amz-decoded-content-length` bytes out of it and answers with their MD5 ETag. A plain GET (the driver's
//! read-back) serves the generator's bytes. The control path only: the card run carries the real RDMA.
//!
//! - ALLOW: PUT and GET in cuObject mode credit every object, read-back included, with no wire body either way.
//! - DENY: a 200 without `x-amz-rdma-reply` is never credited, and bytes in the region that are not the object are a
//!   digest mismatch, never a credit.
//! - Both arms time the same work: a timed PUT's body is staged (generated and MD5'd) before the op's clock, in the
//!   cuObject region and on the connection arm alike (the XO's ruling of 7 November 2026 on the RDMA R4 split).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_scenarios::s3load::data::{self, Content};
use nv_stx_scenarios::s3load::driver::{self, Config, DirectRegion, HealthProbe, Mode, Target};
use nv_stx_scenarios::s3load::{http1, tls};
use nv_stx_scenarios::sigv4::Credentials;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufStream};

const SIZE: u64 = 300 << 10;
const SEED: u64 = 20261107;

type Mem = Arc<Mutex<Vec<u8>>>;

/// The stand-in's view of the clients' registered regions, by descriptor.
#[derive(Default)]
struct Fabric {
    regions: Mutex<HashMap<String, Mem>>,
    next: AtomicU64,
}

/// A client region in process memory, registered with the [`Fabric`] under a fresh 81-character descriptor.
struct MemRegion {
    desc: String,
    mem: Mem,
    slow: Duration,
}

impl DirectRegion for MemRegion {
    fn descriptor(&self) -> &str {
        &self.desc
    }
    fn read(&self, n: usize, f: &mut dyn FnMut(&[u8])) -> bool {
        let m = self.mem.lock().unwrap();
        m.get(..n).map(f).is_some()
    }
    fn write(&mut self, n: usize, f: &mut dyn FnMut(&mut [u8])) -> bool {
        std::thread::sleep(self.slow);
        let mut m = self.mem.lock().unwrap();
        m.get_mut(..n).map(f).is_some()
    }
}

#[derive(Clone, Copy, Default)]
struct Faults {
    /// Answer a direct GET 200 without `x-amz-rdma-reply`.
    no_reply: bool,
    /// Write one wrong byte into the region on a direct GET.
    flip: bool,
    /// Answer every direct GET after the first 200 with the reply but write nothing (a server that skipped the RDMA).
    skip_after_first: bool,
    /// How long each client write into a region takes (a stand-in for slow staging work).
    slow_write: Duration,
}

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

async fn respond<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    status: &str,
    headers: Vec<(String, String)>,
) -> std::io::Result<()> {
    http1::write_head(w, &format!("HTTP/1.1 {status}"), &headers).await
}

/// One connection of the stand-in lb.
async fn conn<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut c: BufStream<S>,
    fabric: &Fabric,
    faults: Faults,
    gets: &AtomicU64,
) -> std::io::Result<()> {
    use md5::Digest;
    let empty = || vec![("content-length".to_owned(), "0".to_owned())];
    while let Some(raw) = http1::read_head(&mut c).await? {
        let req = http1::parse_request(&raw)?;
        let key = req.target.splitn(3, '/').nth(2).unwrap_or_default();
        let token = http1::header(&req.headers, "x-amz-rdma-token");
        let region = token.and_then(|t| fabric.regions.lock().unwrap().get(t).cloned());
        let signed = |name: &str| {
            http1::header(&req.headers, "authorization")
                .is_some_and(|a| a.contains(&format!(";{name}")) || a.contains(&format!("={name}")))
        };
        match (req.method.as_str(), region) {
            ("HEAD", _) if req.target == "/health" => respond(&mut c, "200 OK", empty()).await?,
            // the client's region named by a signed token: the body lands there, none on the wire
            ("GET", Some(mem)) if signed("x-amz-rdma-token") => {
                let (seed, i) = data::parse_key(key).unwrap();
                let nth = gets.fetch_add(1, Ordering::Relaxed);
                if !(faults.skip_after_first && nth > 0) {
                    let mut m = mem.lock().unwrap();
                    data::fill_as(Content::Random, seed, i, 0, &mut m[..SIZE as usize]);
                    if faults.flip {
                        m[(SIZE / 2) as usize] ^= 0xff;
                    }
                }
                let mut h = empty();
                if !faults.no_reply {
                    h.push(("x-amz-rdma-reply".into(), SIZE.to_string()));
                }
                respond(&mut c, "200 OK", h).await?;
            }
            ("PUT", Some(mem))
                if signed("x-amz-rdma-token") && signed("x-amz-decoded-content-length") =>
            {
                let fr = http1::framing(&req.headers, false)?;
                let wire = http1::read_body(&mut c, fr, 1 << 20, |_| {}).await?;
                let n: usize = http1::header(&req.headers, "x-amz-decoded-content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let etag = {
                    let m = mem.lock().unwrap();
                    data::hex(&md5::Md5::digest(&m[..n]))
                };
                if wire != 0 || n == 0 {
                    respond(&mut c, "400 Bad Request", empty()).await?;
                } else {
                    let mut h = empty();
                    h.push(("etag".into(), format!("\"{etag}\"")));
                    h.push(("x-amz-rdma-reply".into(), "1".into()));
                    respond(&mut c, "200 OK", h).await?;
                }
            }
            // the connection arm's PUT: the body on the wire, answered with its MD5
            ("PUT", None) if token.is_none() => {
                let fr = http1::framing(&req.headers, false)?;
                let mut h = md5::Md5::new();
                http1::read_body(&mut c, fr, 1 << 30, |b| h.update(b)).await?;
                let mut hs = empty();
                hs.push(("etag".into(), format!("\"{}\"", data::hex(&h.finalize()))));
                respond(&mut c, "200 OK", hs).await?;
            }
            // the driver's read-back: a plain GET on the connection
            ("GET", None) if token.is_none() => {
                let (seed, i) = data::parse_key(key).unwrap();
                let mut buf = vec![0u8; SIZE as usize];
                data::fill_as(Content::Random, seed, i, 0, &mut buf);
                respond(
                    &mut c,
                    "200 OK",
                    vec![("content-length".into(), SIZE.to_string())],
                )
                .await?;
                c.write_all(&buf).await?;
            }
            _ => respond(&mut c, "403 Forbidden", empty()).await?,
        }
        c.flush().await?;
    }
    Ok(())
}

struct Bed {
    rt: tokio::runtime::Runtime,
    target: Target,
}

fn bed(faults: Faults) -> Bed {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (ca, chain, key) = pki();
    let server = tls::server(chain, key).unwrap();
    let fabric = Arc::new(Fabric::default());
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = l.local_addr().unwrap();
    let f = fabric.clone();
    let gets = Arc::new(AtomicU64::new(0));
    rt.spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let (server, f, gets) = (server.clone(), f.clone(), gets.clone());
            tokio::spawn(async move {
                if let Ok(t) = tokio_rustls::TlsAcceptor::from(server).accept(tcp).await {
                    let _ = conn(BufStream::new(t), &f, faults, &gets).await;
                }
            });
        }
    });
    let open = move |_w: usize, size: u64| -> Result<Box<dyn DirectRegion>, String> {
        let k = fabric.next.fetch_add(1, Ordering::Relaxed);
        // an 81-character P-5-shaped descriptor (the stand-in never parses it; the provider does on the card)
        let desc = format!(
            "{:016x}:{size:08x}:00000001:0000:{:06x}:1:{:032x}",
            0x1000 * (k + 1),
            k + 1,
            0u8
        );
        assert_eq!(desc.len(), 81);
        let mem: Mem = Arc::new(Mutex::new(vec![0u8; size as usize]));
        fabric
            .regions
            .lock()
            .unwrap()
            .insert(desc.clone(), mem.clone());
        Ok(Box::new(MemRegion {
            desc,
            mem,
            slow: faults.slow_write,
        }))
    };
    let target = Target {
        addr,
        host: "localhost".into(),
        tls: tls::client(vec![ca]).unwrap(),
        bucket: "d36".into(),
        region: "us-east-1".into(),
        creds: Credentials::new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
        health_path: "/health".into(),
        health_probe: HealthProbe::Head,
        direct: Some(Arc::new(open)),
        stage_hook: None,
    };
    assert_eq!(rt.block_on(driver::probe(&target)), Ok(200));
    Bed { rt, target }
}

fn cfg(mode: Mode, objects: u64, limit: Option<u64>, concurrency: usize) -> Config {
    Config {
        mode,
        size: SIZE,
        seed: SEED,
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

#[test]
fn allow_cuobject_put_and_get_credit_every_object_with_no_wire_body() {
    let b = bed(Faults::default());
    let put =
        b.rt.block_on(driver::run(
            b.target.clone(),
            cfg(Mode::Populate, 6, None, 2),
        ))
        .unwrap();
    assert_eq!(
        (
            put.total.credited_objects,
            put.readback_checked,
            put.readback_failed,
            put.product_failure
        ),
        (6, 6, 0, false),
        "{:?}",
        put.total
    );
    let get =
        b.rt.block_on(driver::run(
            b.target.clone(),
            cfg(Mode::Get, 6, Some(12), 3),
        ))
        .unwrap();
    assert_eq!(get.total.credited_objects, 12, "{:?}", get.total);
    assert!(get.total.refused.is_empty(), "{:?}", get.total.refused);
}

#[test]
fn deny_a_200_without_the_rdma_reply_or_with_wrong_region_bytes_is_never_credited() {
    for (faults, label) in [
        (
            Faults {
                no_reply: true,
                ..Faults::default()
            },
            "transport",
        ),
        (
            Faults {
                flip: true,
                ..Faults::default()
            },
            "digest-mismatch",
        ),
    ] {
        let b = bed(faults);
        let get =
            b.rt.block_on(driver::run(b.target.clone(), cfg(Mode::Get, 2, Some(4), 2)))
                .unwrap();
        assert_eq!(get.total.credited_objects, 0, "{label}: {:?}", get.total);
        assert_eq!(
            get.total.refused.get(label),
            Some(&4),
            "{:?}",
            get.total.refused
        );
    }
}

/// DENY (review HIGH): one worker GETs the same key again and again; the first GET is written, every later one is
/// answered 200 with the reply but nothing written. The bytes the first left in the region must never pass for a later
/// GET's body: only the first is credited.
#[test]
fn deny_bytes_an_earlier_get_left_in_the_region_never_pass_for_a_later_one() {
    let b = bed(Faults {
        skip_after_first: true,
        ..Faults::default()
    });
    let get =
        b.rt.block_on(driver::run(b.target.clone(), cfg(Mode::Get, 1, Some(3), 1)))
            .unwrap();
    assert_eq!(get.total.credited_objects, 1, "{:?}", get.total);
    assert_eq!(
        get.total.refused.get("digest-mismatch"),
        Some(&2),
        "{:?}",
        get.total.refused
    );
}

/// Before the ruling, the cuObject arm generated and MD5'd its body into the region inside the timed op while the
/// connection arm streamed it with the send, so the cuObject PUT carried about 1.9 ms per MiB of client work
/// (measured on the card, window 04). Each arm here stands in `SLOW` of staging work per body: the region's own write
/// (cuObject arm) and the stage hook (both arms). Every object is still credited and read back, so the staging ran,
/// and every op answers in under a third of `SLOW`, so it ran before the clock, in both arms.
#[test]
fn both_arms_stage_a_timed_put_body_before_the_clock() {
    const SLOW: Duration = Duration::from_millis(300);
    for direct in [true, false] {
        let mut b = bed(Faults {
            slow_write: SLOW,
            ..Faults::default()
        });
        if !direct {
            b.target.direct = None;
        }
        let staged = Arc::new(AtomicU64::new(0));
        let s = staged.clone();
        b.target.stage_hook = Some(Arc::new(move || {
            s.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(SLOW);
        }));
        let r =
            b.rt.block_on(driver::run(b.target.clone(), cfg(Mode::Put, 4, Some(4), 1)))
                .unwrap();
        assert_eq!(
            (
                r.total.credited_objects,
                r.readback_checked,
                r.readback_failed,
                staged.load(Ordering::Relaxed)
            ),
            (4, 4, 0, 4),
            "direct {direct}: {:?}",
            r.total
        );
        let p99 = r.windows[0].p99_ms;
        assert!(
            p99 < SLOW.as_secs_f64() * 1e3 / 3.0,
            "direct {direct}: a timed PUT took {p99} ms, so staging work was inside its clock"
        );
    }
}

/// The XO's M2 ruling on #1145: staging off the clock is not enough if it holds a runtime thread, because then one
/// worker's staging stalls another worker's timed op (and the stand-in lb on the same runtime). With 8 workers on the
/// bed's 4 runtime threads and `SLOW` of blocking staging work per body, every timed PUT still answers in under a
/// third of `SLOW`, in both arms: the staging runs on the blocking pool, never on a runtime thread.
#[test]
fn staging_never_holds_a_runtime_thread_at_concurrency_above_the_thread_count() {
    const SLOW: Duration = Duration::from_millis(300);
    const WORKERS: usize = 8; // the bed's runtime has 4 worker threads
    for direct in [true, false] {
        let mut b = bed(Faults::default());
        if !direct {
            b.target.direct = None;
        }
        b.target.stage_hook = Some(Arc::new(|| std::thread::sleep(SLOW)));
        let r =
            b.rt.block_on(driver::run(
                b.target.clone(),
                cfg(Mode::Put, 16, Some(16), WORKERS),
            ))
            .unwrap();
        assert_eq!(
            (r.total.credited_objects, r.readback_failed),
            (16, 0),
            "direct {direct}: {:?}",
            r.total
        );
        let p99 = r.windows[0].p99_ms;
        assert!(
            p99 < SLOW.as_secs_f64() * 1e3 / 3.0,
            "direct {direct}: a timed PUT took {p99} ms at {WORKERS} workers on 4 threads: staging held a runtime thread"
        );
    }
}
