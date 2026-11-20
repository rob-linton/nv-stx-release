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
const STORES_1: &str = r#"{"count":1,"stores":[{"store":{"id":1,"address":"127.0.0.1:20160","version":"8.5.8","peer_address":"127.0.0.1:20160","status_address":"","state_name":"Up"},"status":{"capacity":"1TiB","leader_count":5,"region_count":5,"start_ts":"2026-11-20T09:42:58Z","last_heartbeat_ts":"2026-11-20T09:43:18.582143449Z","uptime":"20.582143449s"}}]}"#;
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

/// A store row in PD's shape with state `Up` and the given status times (`None`: the field is absent).
fn up_store(start: Option<&str>, heartbeat: Option<&str>) -> bool {
    let mut status = serde_json::json!({"leader_count": 5});
    if let Some(s) = start {
        status["start_ts"] = s.into();
    }
    if let Some(h) = heartbeat {
        status["last_heartbeat_ts"] = h.into();
    }
    let body = serde_json::json!({"count": 1, "stores": [{
        "store": {"id": 1, "address": "127.0.0.1:20160", "state_name": "Up"},
        "status": status,
    }]});
    parse_stores(&body.to_string()).unwrap()[0].up
}

/// DENY (OQ-D0-17 (B) slice 3, the XO's ruling (a) of 20 November 2026): a store PD shows `Up` whose last heartbeat is
/// not after its start (restarted, not heard from since: oqd017b run 8's PD times) is not up, so a roll's readiness
/// waits for it and the quorum gate counts it as not Up; times missing or not RFC 3339 are not up (fail closed).
#[test]
fn a_store_with_no_heartbeat_since_its_start_is_not_up() {
    assert!(!up_store(
        Some("2026-11-20T09:43:11Z"),
        Some("2026-11-20T09:43:10.426712186Z")
    ));
    // the same second is not after it (start_ts has no fraction: the old process's last heartbeat can share it)
    assert!(!up_store(
        Some("2026-11-20T09:43:11Z"),
        Some("2026-11-20T09:43:11.900000000Z")
    ));
    // an offset is honoured: 17:43:10+08:00 is 09:43:10Z, before the start
    assert!(!up_store(
        Some("2026-11-20T09:43:11Z"),
        Some("2026-11-20T17:43:10.5+08:00")
    ));
    assert!(!up_store(None, Some("2026-11-20T09:43:21.363954706Z")));
    assert!(!up_store(Some("2026-11-20T09:43:11Z"), None));
    for bad in [
        "",
        "2026-11-20 09:43:21Z",
        "2026-11-20T09:43:21",
        "2026-13-20T09:43:21Z",
        "2026-11-20T09:43:21.Z",
        "2026-11-20T09:43:21+0800",
        "1795165401",
    ] {
        assert!(!up_store(Some("2026-11-20T09:43:11Z"), Some(bad)), "{bad}");
        assert!(!up_store(Some(bad), Some("2026-11-20T09:43:21Z")), "{bad}");
    }
    // a state other than Up stays not up whatever the heartbeat
    assert!(!parse_stores(&STORES_1.replace("\"Up\"", "\"Disconnected\"")).unwrap()[0].up);
}

/// ALLOW: a store heartbeating since its start is up (run 8's first heartbeat after the restart, an offset form, and
/// a long-running store), and the times convert exactly.
#[test]
fn a_store_heartbeating_since_its_start_is_up() {
    assert!(up_store(
        Some("2026-11-20T09:43:11Z"),
        Some("2026-11-20T09:43:21.363954706Z")
    ));
    assert!(up_store(
        Some("2026-11-20T09:43:11Z"),
        Some("2026-11-20T17:43:12+08:00")
    ));
    assert!(up_store(
        Some("2026-11-20T01:00:00-05:00"),
        Some("2026-11-20T06:00:01Z")
    ));
    assert!(up_store(
        Some("2024-02-29T23:59:59Z"),
        Some("2026-11-20T09:43:18.582143449Z")
    ));
    assert_eq!(rfc3339_secs("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(rfc3339_secs("2000-03-01T00:00:00Z"), Some(951_868_800));
    assert_eq!(rfc3339_secs("2026-11-20T09:43:11Z"), Some(1_795_167_791));
    assert_eq!(
        rfc3339_secs("2026-11-20T17:43:11.123+08:00"),
        Some(1_795_167_791)
    );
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

/// A stand-in PD for the roll (OQ-D0-17 (B) slice 3): its leader, the evict-leader scheduler's stores and store 7's
/// leader count, mutated by the calls the roll sends; every call is recorded.
struct FakePd {
    leader: String,
    healthy: Vec<(&'static str, bool)>,
    evict: std::collections::BTreeSet<u64>,
    leaders: u64,
    calls: Vec<String>,
}

impl FakePd {
    fn new() -> Self {
        Self {
            leader: "pd-1".into(),
            healthy: vec![("pd-1", true), ("pd-2", false), ("pd-3", true)],
            evict: std::collections::BTreeSet::new(),
            leaders: 4,
            calls: Vec::new(),
        }
    }

    fn call(&mut self, method: &str, path: &str, body: Option<&str>) -> Result<String, String> {
        self.calls.push(format!("{method} {path}"));
        let members: Vec<String> = self
            .healthy
            .iter()
            .map(|(n, h)| {
                format!(r#"{{"name":"{n}","client_urls":["http://127.0.0.1:1"],"health":{h}}}"#)
            })
            .collect();
        match (method, path) {
            ("GET", LEADER) => Ok(format!(r#"{{"name":"{}","member_id":1}}"#, self.leader)),
            ("GET", HEALTH) => Ok(format!("[{}]", members.join(","))),
            ("GET", SCHEDULERS) => Ok(if self.evict.is_empty() {
                r#"["balance-leader-scheduler"]"#.into()
            } else {
                r#"["balance-leader-scheduler","evict-leader-scheduler"]"#.into()
            }),
            ("GET", EVICT_LIST) if !self.evict.is_empty() => {
                let ids: Vec<String> = self.evict.iter().map(|i| format!(r#""{i}":[]"#)).collect();
                Ok(format!(
                    r#"{{"store-id-ranges":{{{}}},"batch":3}}"#,
                    ids.join(",")
                ))
            }
            ("GET", p) if p == format!("{STORE}/7") => Ok(format!(
                r#"{{"store":{{"id":7,"state_name":"Up"}},"status":{{"leader_count":{},"start_ts":"2026-11-20T10:00:00Z"}}}}"#,
                self.leaders
            )),
            ("POST", SCHEDULERS) => {
                let v: Value = serde_json::from_str(body.unwrap_or_default()).unwrap();
                assert_eq!(v["name"], "evict-leader-scheduler");
                self.evict.insert(v["store_id"].as_u64().unwrap());
                self.leaders = 0;
                Ok("The scheduler is created.".into())
            }
            ("DELETE", p) if p == format!("{SCHEDULERS}/evict-leader-scheduler-7") => {
                self.evict.remove(&7);
                Ok("The scheduler is removed.".into())
            }
            ("POST", p) if p.starts_with("/pd/api/v1/leader/transfer/") => {
                self.leader = p.rsplit('/').next().unwrap().to_owned();
                Ok("The transfer command is submitted.".into())
            }
            _ => Err("status 404".into()),
        }
    }
}

/// A stand-in cluster roll lease: its holder, or none; every call is recorded.
#[derive(Default)]
struct FakeLease {
    holder: std::sync::Mutex<Option<[u8; 16]>>,
    calls: std::sync::Mutex<Vec<&'static str>>,
}

impl crate::meta_roll_lease::RollLease for FakeLease {
    fn hold(&self, holder: &[u8; 16], member: &str, _: Instant) -> Result<bool, String> {
        assert!(
            member.starts_with("store:") || member.starts_with("pd:"),
            "{member}"
        );
        self.calls.lock().unwrap().push("hold");
        let mut h = self.holder.lock().unwrap();
        match *h {
            Some(other) if other != *holder => Ok(false),
            _ => {
                *h = Some(*holder);
                Ok(true)
            }
        }
    }

    fn release(&self, holder: &[u8; 16], _: Instant) -> Result<(), String> {
        self.calls.lock().unwrap().push("release");
        let mut h = self.holder.lock().unwrap();
        if *h == Some(*holder) {
            *h = None;
        }
        Ok(())
    }
}

const ME: [u8; 16] = [0x4D; 16];
const OTHER: [u8; 16] = [0x4F; 16];

fn roll_as(
    pd: &mut FakePd,
    lease: &FakeLease,
    holder: [u8; 16],
    action: RollAction,
    member: RollMember,
) -> Result<RollState, String> {
    let req = MetaRollRequest {
        trace: None,
        action,
        member,
        holder,
    };
    run_roll(
        |m, p, b| pd.call(m, p, b),
        Some(lease),
        Instant::now() + READ_BUDGET,
        &req,
    )
}

fn roll(pd: &mut FakePd, action: RollAction, member: RollMember) -> Result<RollState, String> {
    roll_as(pd, &FakeLease::default(), ME, action, member)
}

/// Pilot review HIGH-2: a hold takes the lease and counts the other rolls' evidence (other stores under the evict-leader
/// scheduler, another holder's lease); the resume removes this roll's scheduler and releases only its own lease. DENY:
/// another holder's live lease is not taken, counts as one other roll, and survives this roll's resume. ALLOW: free
/// again, this roll takes it.
#[test]
fn a_hold_takes_the_lease_and_counts_the_other_rolls_evidence() {
    let mut pd = FakePd::new();
    let lease = FakeLease::default();
    // ALLOW: no other roll anywhere
    let s = roll_as(&mut pd, &lease, ME, RollAction::Hold, RollMember::Store(7)).unwrap();
    assert_eq!((s.lease_held, s.other_rolls), (true, 0));
    // this roll's own scheduler is not another roll; another store's is
    roll_as(&mut pd, &lease, ME, RollAction::Drain, RollMember::Store(7)).unwrap();
    pd.evict.insert(9);
    let s = roll_as(&mut pd, &lease, ME, RollAction::Hold, RollMember::Store(7)).unwrap();
    assert_eq!((s.lease_held, s.other_rolls), (true, 1));
    // every evict-leader store is another roll for a PD member
    let s = roll_as(
        &mut pd,
        &lease,
        ME,
        RollAction::Hold,
        RollMember::Pd("pd-3".into()),
    )
    .unwrap();
    assert_eq!(s.other_rolls, 2);
    // the resume removes store 7 only and releases this roll's lease
    let s = roll_as(
        &mut pd,
        &lease,
        ME,
        RollAction::Resume,
        RollMember::Store(7),
    )
    .unwrap();
    assert!(!s.evicting && !s.lease_held && s.other_rolls == 0);
    assert_eq!(pd.evict.iter().copied().collect::<Vec<_>>(), [9]);
    assert_eq!(*lease.holder.lock().unwrap(), None);
    // DENY: another roll holds the lease
    pd.evict.clear();
    *lease.holder.lock().unwrap() = Some(OTHER);
    let s = roll_as(&mut pd, &lease, ME, RollAction::Hold, RollMember::Store(7)).unwrap();
    assert_eq!((s.lease_held, s.other_rolls), (false, 1));
    roll_as(
        &mut pd,
        &lease,
        ME,
        RollAction::Resume,
        RollMember::Store(7),
    )
    .unwrap();
    assert_eq!(
        *lease.holder.lock().unwrap(),
        Some(OTHER),
        "never another holder's lease"
    );
    // reads and drains never touch the lease and answer no evidence
    lease.calls.lock().unwrap().clear();
    let s = roll_as(&mut pd, &lease, ME, RollAction::Read, RollMember::Store(7)).unwrap();
    assert_eq!((s.lease_held, s.other_rolls), (false, 0));
    assert!(lease.calls.lock().unwrap().is_empty());
    // a hold with no lease wired fails closed
    let req = MetaRollRequest {
        trace: None,
        action: RollAction::Hold,
        member: RollMember::Store(7),
        holder: ME,
    };
    let e = run_roll(
        |m, p, b| pd.call(m, p, b),
        None,
        Instant::now() + READ_BUDGET,
        &req,
    )
    .unwrap_err();
    assert!(e.contains("no cluster roll lease"), "{e}");
    // an evict-leader key that is not a store ID is refused
    assert!(parse_evict_stores(r#"{"store-id-ranges":{"x":[]}}"#).is_err());
    let mut ids = parse_evict_stores(r#"{"store-id-ranges":{"3":[],"11":[]}}"#).unwrap();
    ids.sort_unstable();
    assert_eq!(ids, [3, 11]);
}

#[test]
fn a_store_drain_and_resume_are_idempotent() {
    let mut pd = FakePd::new();
    let s = roll(&mut pd, RollAction::Read, RollMember::Store(7)).unwrap();
    assert_eq!(
        (s.evicting, s.leader_count, s.pd_leader.as_str()),
        (false, 4, "pd-1")
    );
    assert!(
        pd.calls.iter().all(|c| c.starts_with("GET ")),
        "{:?}",
        pd.calls
    );
    let s = roll(&mut pd, RollAction::Drain, RollMember::Store(7)).unwrap();
    assert_eq!((s.evicting, s.leader_count), (true, 0));
    // a replayed drain adds nothing
    pd.calls.clear();
    let s = roll(&mut pd, RollAction::Drain, RollMember::Store(7)).unwrap();
    assert!(s.evicting);
    assert!(
        !pd.calls.iter().any(|c| c.starts_with("POST")),
        "{:?}",
        pd.calls
    );
    let s = roll(&mut pd, RollAction::Resume, RollMember::Store(7)).unwrap();
    assert!(!s.evicting);
    // a replayed resume removes nothing
    pd.calls.clear();
    let s = roll(&mut pd, RollAction::Resume, RollMember::Store(7)).unwrap();
    assert!(!s.evicting);
    assert!(
        !pd.calls.iter().any(|c| c.starts_with("DELETE")),
        "{:?}",
        pd.calls
    );
}

#[test]
fn a_pd_drain_moves_the_leadership_only_off_the_member() {
    let mut pd = FakePd::new();
    // not the leader: nothing is written
    let s = roll(&mut pd, RollAction::Drain, RollMember::Pd("pd-3".into())).unwrap();
    assert_eq!(s.pd_leader, "pd-1");
    assert!(
        !pd.calls.iter().any(|c| c.starts_with("POST")),
        "{:?}",
        pd.calls
    );
    // the leader: to the first healthy other member by name (pd-2 is unhealthy)
    let s = roll(&mut pd, RollAction::Drain, RollMember::Pd("pd-1".into())).unwrap();
    assert_eq!(
        (s.pd_leader.as_str(), s.evicting, s.leader_count),
        ("pd-3", false, 0)
    );
    // DENY: no other healthy member is refused, never a transfer to an unhealthy one
    let mut pd = FakePd::new();
    pd.healthy = vec![("pd-1", true), ("pd-2", false), ("pd-3", false)];
    let e = roll(&mut pd, RollAction::Drain, RollMember::Pd("pd-1".into())).unwrap_err();
    assert!(e.contains("no other healthy PD member"), "{e}");
    assert_eq!(pd.leader, "pd-1");
}

#[test]
fn a_roll_fails_closed_on_any_unreadable_answer() {
    // an unknown store is no state
    let mut pd = FakePd::new();
    assert!(roll(&mut pd, RollAction::Read, RollMember::Store(8)).is_err());
    // another store's row, or a status with no leader_count or no start mark, is refused
    let ts = r#""start_ts":"2026-11-20T10:00:00Z""#;
    assert!(
        parse_store_status(
            &format!(r#"{{"store":{{"id":9}},"status":{{"leader_count":0,{ts}}}}}"#),
            7
        )
        .is_err()
    );
    assert!(
        parse_store_status(&format!(r#"{{"store":{{"id":7}},"status":{{{ts}}}}}"#), 7).is_err()
    );
    assert!(parse_store_status(r#"{"store":{"id":7},"status":{"leader_count":0}}"#, 7).is_err());
    assert!(
        parse_store_status(
            r#"{"store":{"id":7},"status":{"leader_count":0,"start_ts":""}}"#,
            7
        )
        .is_err()
    );
    assert_eq!(
        parse_store_status(
            &format!(r#"{{"store":{{"id":7}},"status":{{"leader_count":0,{ts}}}}}"#),
            7
        ),
        Ok((0, "2026-11-20T10:00:00Z".to_owned()))
    );
    assert!(parse_has_evict_leader(r#"{"a":1}"#).is_err());
    assert!(parse_has_evict_leader("[1]").is_err());
    assert!(parse_evict_lists(r#"{"batch":3}"#, 7).is_err());
    assert!(parse_leader(r#"{"member_id":1}"#).is_err());
    // a write PD refuses is the roll's error
    let e = run_roll(
        |m, _p, _b| {
            if m == "GET" {
                Ok(r#"["balance-leader-scheduler"]"#.to_owned())
            } else {
                Err("status 500".to_owned())
            }
        },
        None,
        Instant::now() + READ_BUDGET,
        &MetaRollRequest {
            trace: None,
            action: RollAction::Drain,
            member: RollMember::Store(7),
            holder: ME,
        },
    )
    .unwrap_err();
    assert!(e.starts_with("POST /pd/api/v1/schedulers"), "{e}");
}
