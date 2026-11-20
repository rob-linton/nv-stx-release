//! OQ-D0-17 (B) slice 1: the meta-health reader. The parsers read bodies in PD v8.5's own shape (extra members
//! included) and refuse every other shape; the HTTP path is driven end to end against a plaintext loopback stand-in
//! for PD (the mutual-TLS path runs against the real PD in `tests/tikv_authority.rs`); every failure is an error.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::TcpListener;

use super::*;

const HEALTH_1: &str = r#"[{"name":"pd-m0","member_id":13464758127386427262,"client_urls":["https://127.0.0.1:2379"],"health":true}]"#;
const STORES_1: &str = r#"{"count":1,"stores":[{"store":{"id":1,"address":"127.0.0.1:20160","version":"8.5.8","peer_address":"127.0.0.1:20160","status_address":"","state_name":"Up"},"status":{"capacity":"1TiB","leader_count":5,"region_count":5}}]}"#;
const REPLICATE_1: &str = r#"{"max-replicas":1,"location-labels":"","strictly-match-label":"false","enable-placement-rules":"true","isolation-level":""}"#;
const NO_REGIONS: &str = r#"{"count":0,"regions":[]}"#;

fn route_1(path: &str) -> &'static str {
    match path {
        HEALTH => HEALTH_1,
        STORES => STORES_1,
        REPLICATE => REPLICATE_1,
        DOWN_PEER | MISS_PEER => NO_REGIONS,
        other => panic!("unexpected route {other}"),
    }
}

#[test]
fn parsers_read_pds_own_shapes() {
    assert_eq!(
        parse_health(HEALTH_1).unwrap(),
        [PdMember {
            name: "pd-m0".into(),
            client_urls: vec!["https://127.0.0.1:2379".into()],
            healthy: true
        }]
    );
    assert_eq!(
        parse_stores(STORES_1).unwrap(),
        [TikvStore {
            id: 1,
            address: "127.0.0.1:20160".into(),
            up: true
        }]
    );
    assert!(!parse_stores(&STORES_1.replace("\"Up\"", "\"Offline\"")).unwrap()[0].up);
    assert_eq!(parse_max_replicas(REPLICATE_1).unwrap(), 1);
    assert_eq!(parse_region_count(NO_REGIONS).unwrap(), 0);
    assert_eq!(
        parse_region_count(r#"{"count":2,"regions":[{"id":4},{"id":8}]}"#).unwrap(),
        2
    );
    // PD writes a null list when it has no store
    assert_eq!(parse_stores(r#"{"count":0,"stores":null}"#).unwrap(), []);
    let v = read_view(|p| Ok(route_1(p).to_owned())).unwrap();
    assert_eq!((v.members.len(), v.stores.len(), v.max_replicas), (1, 1, 1));
}

/// DENY: every other shape is refused, a route without an answer is no view (naming the route), and a view out of
/// the broker's bounds (no member, here) is no view: never a made-up healthy value.
#[test]
fn parsers_refuse_other_shapes_and_a_missing_route_is_no_view() {
    for bad in [
        "",
        "{}",
        "<html>",
        r#"[{"name":"pd-m0","client_urls":["u"]}]"#,
        r#"[{"name":1,"client_urls":["u"],"health":true}]"#,
        r#"[{"name":"pd-m0","client_urls":["u"],"health":"true"}]"#,
        r#"[{"name":"pd-m0","health":true}]"#,
    ] {
        assert!(parse_health(bad).is_err(), "{bad}");
    }
    for bad in [
        "[]",
        "{}",
        r#"{"stores":[{"store":{"id":1,"state_name":"Up"}}]}"#,
        r#"{"stores":[{"store":{"id":"1","address":"a:1","state_name":"Up"}}]}"#,
        r#"{"stores":[{"store":{"id":1,"address":"a:1"}}]}"#,
        r#"{"stores":[{"status":{}}]}"#,
    ] {
        assert!(parse_stores(bad).is_err(), "{bad}");
    }
    assert!(parse_max_replicas(r#"{"max-replicas":0}"#).is_err());
    assert!(parse_max_replicas(r#"{"max_replicas":3}"#).is_err());
    assert!(parse_max_replicas(r#"{"max-replicas":"3"}"#).is_err());
    assert!(parse_region_count(r#"{"regions":[]}"#).is_err());
    assert!(parse_region_count(r#"{"count":-1}"#).is_err());
    for missing in [HEALTH, STORES, REPLICATE, DOWN_PEER, MISS_PEER] {
        let r = read_view(|p| {
            if p == missing {
                return Err("status 503".into());
            }
            Ok(route_1(p).to_owned())
        });
        assert!(r.unwrap_err().contains(missing));
    }
    let r = read_view(|p| Ok(if p == HEALTH { "[]" } else { route_1(p) }.to_owned()));
    assert!(r.unwrap_err().contains("out of bounds"));
}

#[test]
fn answers_are_framed_and_only_a_whole_200_is_a_body() {
    assert_eq!(
        parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n[1]").unwrap(),
        "[1]"
    );
    assert_eq!(
        parse_response(b"HTTP/1.0 200 OK\r\nX: y\r\n\r\n{}").unwrap(),
        "{}"
    );
    for bad in [
        &b"HTTP/1.1 503 Service Unavailable\r\n\r\n{}"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n[1]",
        b"HTTP/1.1 200 OK\r\n",
        b"SSH-2.0 200\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\n\r\n\xff\xfe",
    ] {
        assert!(parse_response(bad).is_err(), "{bad:?}");
    }
}

/// A plaintext stand-in for PD on loopback: answers each connection's one request from `answer`, then closes.
fn stand_in(answer: fn(&str) -> Option<String>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let mut req = Vec::new();
            let mut b = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&b[..n]),
                }
            }
            let line = String::from_utf8_lossy(&req)
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            assert!(line.starts_with("GET "), "only GET is sent: {line}");
            let _ = match answer(&path) {
                Some(body) => write!(
                    s,
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
                None => write!(s, "HTTP/1.0 503 Service Unavailable\r\n\r\n"),
            };
        }
    });
    addr
}

fn plain(endpoints: Vec<String>) -> MetaHealthReader {
    MetaHealthReader::new(endpoints, MetaLink::LoopbackPlaintext)
}

fn soon() -> Instant {
    Instant::now() + READ_BUDGET
}

/// ALLOW: the whole HTTP path against a loopback stand-in; the first endpoint that answers gives the view.
#[test]
fn a_loopback_pd_gives_its_view() {
    let ok = stand_in(|p| Some(route_1(p).to_owned()));
    let v = plain(vec![ok.clone()]).read(soon()).unwrap();
    assert_eq!(v.members[0].name, "pd-m0");
    assert!(v.stores[0].up);
    // an endpoint with nothing listening first, then the live one
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    assert_eq!(plain(vec![dead, ok]).read(soon()).unwrap(), v);
}

/// DENY: nothing listening, a PD that answers 503 on one route, a plaintext link to a non-loopback PD, unreadable
/// credential files, and a PD that never answers: each is an error code, never a view.
#[test]
fn every_failure_is_an_error_never_a_view() {
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let e = plain(vec![dead]).read(soon()).unwrap_err();
    assert_eq!(e.code(), md::MD_QUORUM_UNAVAILABLE);
    let half = stand_in(|p| (p != MISS_PEER).then(|| route_1(p).to_owned()));
    assert_eq!(
        plain(vec![half]).read(soon()).unwrap_err().code(),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(
        plain(vec!["10.0.0.5:2379".into()])
            .read(soon())
            .unwrap_err()
            .code(),
        err::ERR_UNSUPPORTED
    );
    let missing = MetaTls {
        ca: crate::client::MetaCaBundle::from_meta_plane_pem("/nonexistent/meta-ca.pem".into()),
        cert: "/nonexistent/meta.crt".into(),
        key: "/nonexistent/meta.key".into(),
    };
    let e = MetaHealthReader::new(vec!["127.0.0.1:1".into()], MetaLink::Mtls(missing))
        .read(soon())
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL);
    // accepts, reads, never answers: the read ends at its deadline
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap().to_string();
    let t0 = Instant::now();
    let e = plain(vec![addr])
        .read(Instant::now() + Duration::from_millis(200))
        .unwrap_err();
    assert_eq!(e.code(), md::MD_DEADLINE);
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    drop(silent);
}
