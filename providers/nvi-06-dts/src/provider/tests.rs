//! S4.28 slice 1, the adapter half: the environment (each refusal is exit 78 naming its variable), every `DISPATCH`
//! refused (the descriptor lists no operation), and one end to end: a fake DTS export on an in-test `TcpListener`, the
//! adapter's session on a temporary Unix socket, and a real host (`HostSession`, the agent's end) that admits exactly
//! `nv-stx.telemetry.v1` and receives the adapter's `integration_status` reports: observations, the measured cadence and
//! a counted reset; then, the export gone, a report `unavailable` with its reason, never zeros.

use super::*;

use std::collections::HashMap;
use std::io::{BufRead as _, Write as _};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, Incoming, ProviderExpectation, ReconcileRef, Timeouts,
};
use nv_stx_platform::status::Observation;

const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| m.get(k).cloned()
}

fn base() -> Vec<(&'static str, &'static str)> {
    vec![(ENV_RELEASE_DIGEST, DIGEST_HEX), (ENV_HOST_UID, "1001")]
}

fn cfg_err(pairs: &[(&str, &str)]) -> EnvError {
    ProviderConfig::from_env(env(pairs)).expect_err("must be refused")
}

#[test]
fn the_family_and_its_words_are_pinned() {
    assert_eq!(FAMILY, ("nv-stx.telemetry.v1", 1, 0));
    assert_eq!(INTEGRATION, "nvi-06-dts");
    assert_eq!(METHOD_INTEGRATION_STATUS, 3);
    assert_eq!(FD_NAME, "nvpv");
    assert_eq!(NO_OPERATION_STATUS, "ERR_UNSUPPORTED");
    assert_eq!(EX_CONFIG, 78);
}

#[test]
fn the_environment_gives_the_defaults_and_the_bounds_hold() {
    let cfg = ProviderConfig::from_env(env(&base())).unwrap();
    assert_eq!(cfg.host_uid, 1001);
    assert_eq!(cfg.interval, Duration::from_secs(10));
    assert_eq!(cfg.families, Families::Declared);
    assert_eq!(
        cfg.hello().families,
        [("nv-stx.telemetry.v1".to_owned(), 1, 0)]
    );
    let mut p = base();
    p.push((ENV_INTERVAL_S, "1"));
    p.push((ENV_FAMILIES, "a_total,b"));
    let cfg = ProviderConfig::from_env(env(&p)).unwrap();
    assert_eq!(cfg.interval, Duration::from_secs(1));
    assert_eq!(
        cfg.families,
        Families::Only(vec!["a_total".to_owned(), "b".to_owned()])
    );
    for bad in ["0", "301", "-1", "", "10s", " 10"] {
        let mut p = base();
        p.push((ENV_INTERVAL_S, bad));
        let e = cfg_err(&p);
        assert_eq!((e.variable, e.exit_code()), (ENV_INTERVAL_S, 78), "{bad:?}");
    }
    let many = (0..65)
        .map(|i| format!("f{i}"))
        .collect::<Vec<_>>()
        .join(",");
    for bad in ["", "a,,b", "a,a", "1abc", "a b", many.as_str()] {
        let mut p = base();
        p.push((ENV_FAMILIES, bad));
        assert_eq!(cfg_err(&p).variable, ENV_FAMILIES, "{bad:?}");
    }
    assert_eq!(cfg_err(&[(ENV_HOST_UID, "1")]).variable, ENV_RELEASE_DIGEST);
    assert_eq!(
        cfg_err(&[(ENV_RELEASE_DIGEST, DIGEST_HEX), (ENV_HOST_UID, "x")]).variable,
        ENV_HOST_UID
    );
}

/// DENY (INV-NVP-35): every DISPATCH, whatever its family, method or body, is refused; nothing is dispatched.
#[test]
fn deny_every_dispatch_is_refused() {
    for (family, method) in [(0, 0), (0, 1), (0, 2), (0, 3), (1, 1), (0, u16::MAX)] {
        assert_eq!(
            handle(family, method, b"{\"op\":\"restart\"}"),
            Err("ERR_UNSUPPORTED")
        );
    }
}

static SEQ: AtomicU32 = AtomicU32::new(0);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvi06-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn own_uid() -> u32 {
    let d = tmp("uid");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let _ = std::fs::remove_dir_all(&d);
    uid
}

/// A fake DTS export: answers each connection with the next body of `bodies` (the last one repeats), until `stop`.
fn fake_export(bodies: Vec<String>, stop: Arc<AtomicBool>) -> (u16, std::thread::JoinHandle<u32>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let mut served = 0u32;
        while !stop.load(Ordering::SeqCst) {
            let s = match l.accept() {
                Ok((s, _)) => s,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
            };
            s.set_nonblocking(false).unwrap();
            let mut r = std::io::BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            r.read_line(&mut first).unwrap();
            assert_eq!(
                first, "GET /metrics HTTP/1.0\r\n",
                "the adapter only ever GETs /metrics"
            );
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            let i = (served as usize).min(bodies.len() - 1);
            let body = &bodies[i];
            let mut s = s;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            served += 1;
        }
        served
    });
    (port, h)
}

fn metrics(rx: u64) -> String {
    format!("# TYPE fixture_rx_total counter\nfixture_rx_total{{port=\"p0\"}} {rx}\n")
}

/// ALLOW end to end: the host admits the adapter's HELLO (exactly `nv-stx.telemetry.v1`, the admitted digest, the
/// agent's account), receives one `integration_status` per read on that one host method, and answers it; the reports
/// carry the observed family, the measured cadence and a counted reset (rx went 100 -> 150 -> 7). DENY halves: a
/// DISPATCH on the live session is refused; with the export gone the next report is `unavailable` with its reason.
#[test]
fn reports_reach_the_host_through_integration_status() {
    let uid = own_uid();
    let mut cfg = ProviderConfig::from_env(env(&base())).unwrap();
    cfg.host_uid = uid;
    cfg.families = Families::Only(vec!["fixture_rx_total".to_owned()]);
    let dir = tmp("e2e");
    let path = dir.join("nvpv.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let requester = Requester::new();
    let serve_stop = Arc::new(AtomicBool::new(false));
    let serve = {
        let (cfg, requester, stop) = (cfg.clone(), requester.clone(), Arc::clone(&serve_stop));
        std::thread::spawn(move || serve_listener(&listener, &cfg, &stop, &requester))
    };
    let expect = ProviderExpectation {
        admitted_digest: cfg.release_digest,
        families: vec![FamilyRef {
            id: "nv-stx.telemetry.v1".to_owned(),
            major: 1,
        }],
        peer_uid: Some(uid),
    };
    let mut host = HostSession::handshake_exclusive_dialled(
        HostSession::dial(&path).unwrap(),
        &expect,
        Timeouts::default(),
    )
    .expect("the HELLO lists exactly nv-stx.telemetry.v1");
    let family = host.family_index("nv-stx.telemetry.v1", 1).unwrap();
    // DENY: a DISPATCH on the live session is refused, and the session stays usable
    let ids = DispatchIds::new(ReconcileRef::Operation { operation_id: 9 }, [0; 32]).unwrap();
    let reply = host
        .dispatch(family, 1, b"{}", Duration::from_secs(5), &ids)
        .unwrap();
    assert_eq!(reply.status, "ERR_UNSUPPORTED");

    let export_stop = Arc::new(AtomicBool::new(false));
    let (port, export) = fake_export(
        vec![metrics(100), metrics(150), metrics(7)],
        Arc::clone(&export_stop),
    );
    let client = crate::client::DtsClient::new(
        "GET",
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        "/metrics",
    )
    .unwrap();
    let mut observer = Observer::new(INTEGRATION, Duration::from_millis(50), cfg.families.clone());
    let mut reports = Vec::new();
    for round in 0..4 {
        if round == 3 {
            // the export goes away before the fourth read
            export_stop.store(true, Ordering::SeqCst);
            assert_eq!(export.join().unwrap(), 3);
        }
        let reader = {
            let (client, requester) = (client.clone(), requester.clone());
            let mut o = observer.clone();
            std::thread::spawn(move || {
                let out = read_once(&client, &mut o, &requester);
                (o, out)
            })
        };
        let req = loop {
            match host
                .next_request(
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    &[(family, METHOD_INTEGRATION_STATUS)],
                )
                .unwrap()
            {
                Incoming::Request(r) => break r,
                other => panic!("round {round}: {other:?}"),
            }
        };
        assert_eq!(req.method, METHOD_INTEGRATION_STATUS);
        reports.push(ObservationReport::decode(&req.body).unwrap());
        host.respond(req, Ok(Vec::new())).unwrap();
        let (o, out) = reader.join().unwrap();
        observer = o;
        assert_eq!(out, ReportOutcome::Delivered, "round {round}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let r2 = &reports[2];
    assert_eq!(r2.integration, "nvi-06-dts");
    assert_eq!((r2.reads_ok, r2.reads_failed, r2.counter_resets), (3, 0, 1));
    assert!(r2.measured_cadence_ms.is_some());
    let Observation::Observed { families, missing } = &r2.latest else {
        panic!("observed: {r2:?}");
    };
    assert!(missing.is_empty());
    assert_eq!(families.len(), 1);
    assert_eq!(
        (
            families[0].name.as_str(),
            families[0].series,
            families[0].resets
        ),
        ("fixture_rx_total", 1, 1)
    );
    // the export gone: unavailable with its reason, the counts kept, never zeros
    let r3 = &reports[3];
    assert_eq!((r3.reads_ok, r3.reads_failed, r3.counter_resets), (3, 1, 1));
    assert!(
        matches!(&r3.latest, Observation::Unavailable { reason } if reason.starts_with("connect:")),
        "{r3:?}"
    );
    host.shutdown(Duration::from_secs(5)).unwrap();
    serve_stop.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&path);
    assert_eq!(serve.join().unwrap(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// With no session a report is not delivered and nothing is queued; the read itself still happens.
#[test]
fn without_a_session_a_report_is_dropped() {
    let client = crate::client::DtsClient::new(
        "GET",
        std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
        {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            l.local_addr().unwrap().port()
        },
        "/metrics",
    )
    .unwrap();
    let mut o = Observer::new(INTEGRATION, Duration::from_secs(10), Families::Declared);
    let out = read_once(&client, &mut o, &Requester::new());
    assert!(
        matches!(out, ReportOutcome::NotDelivered(ref w) if w.contains("NoSession")),
        "{out:?}"
    );
    let r = o.report(Instant::now()).unwrap();
    assert_eq!(r.reads_failed, 1);
}
