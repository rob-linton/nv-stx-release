//! S1.6 task 5 group 1 through the real handler (`session::respond`): `GET /v1/system/nodes/{node_id}/reservations`,
//! `GET /v1/system/logs` and `GET /v1/events` (SEAM-17 owner rulings G1-R1..R9). Every DENY is paired with an ALLOW on
//! the same host: no session is 401; the claim's restricted session and a full `node.read-only` session are 403.

use std::time::{Duration, Instant};

use nv_stx_mgmt_api::events::{SseEvent, SseParser, events_request};
use nv_stx_mgmt_api::health::get_request;

use super::*;
use crate::mgmt::events::StreamTiming;
use crate::mgmt::session_audit::SessionEvent;

/// The hosts and sessions of one gated route: `first` holds the claim's restricted session; `h` is the same journal
/// after a restart that folded a `node.read-only` account, with the administrator's and the reader's full sessions.
/// Shared with group 2 (`g2.rs`).
pub(super) struct Gated {
    pub(super) first: Arc<ClaimHost>,
    pub(super) restricted: String,
    pub(super) h: Arc<ClaimHost>,
    pub(super) admin: String,
    pub(super) reader: String,
}

pub(super) fn gated(j: &Arc<Mutex<dyn Journal>>, open: &dyn Fn() -> Arc<ClaimHost>) -> Gated {
    let first = open();
    let restricted = claim(&first, "admin");
    seed_account(j, "reader", &["node.read-only"], 0x61);
    let h = open();
    let admin = login(&h, "admin");
    let reader = login(&h, "reader");
    Gated {
        first,
        restricted,
        h,
        admin,
        reader,
    }
}

pub(super) fn ctl(target: &str, t: Option<&str>) -> Vec<u8> {
    get_request(target, "node:7443", t, "nv-stxctl/test")
        .unwrap()
        .into_bytes()
}

/// The three DENY halves every route of the group shares: no session 401, the restricted claim session and a
/// `node.read-only` session 403 `AUZ_DENIED`, none with a body word `leak` of the route's view.
pub(super) fn assert_denied(g: &Gated, target: &str, leak: &str) {
    let (status, _, body) = ask(&g.h, &ctl(target, None));
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned()),
        "{target}"
    );
    for (h, t, who) in [
        (&g.first, &g.restricted, "the restricted session"),
        (&g.h, &g.reader, "node.read-only"),
    ] {
        let (status, _, body) = ask(h, &ctl(target, Some(t)));
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{target}: {who}: {body}"
        );
        assert!(!body.contains(leak), "{who}: {body}");
    }
}

fn facts() -> nv_stx_package::PlatformFacts {
    nv_stx_package::PlatformFacts {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: Vec::new(),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: std::collections::BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    }
}

/// A host for node `n` over `j`, with node.toml's `[resources]` declaring a staging budget of `staging` bytes and, when
/// `packages`, a packages store enforcing it.
fn reservations_host(
    d: &Path,
    j: &Arc<Mutex<dyn Journal>>,
    n: u8,
    staging: u64,
    packages: bool,
) -> Arc<ClaimHost> {
    let store = packages.then(|| {
        let dir = d.join("packages");
        std::fs::create_dir_all(&dir).unwrap();
        Arc::new(
            super::super::super::package::PackageHost::open_with_budget(
                &dir,
                d.join("no-trust-policy.json"),
                facts(),
                1_762_400_000_000,
                Arc::clone(j),
                std::num::NonZeroU64::new(staging).unwrap(),
            )
            .unwrap(),
        )
    });
    Arc::new(
        ClaimHost::open(Arc::clone(j), node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_resource_policy(Some(resources("empty-core", 2, 1 << 30, staging)))
            .with_packages(store),
    )
}

/// A one-session reservation of `size` bytes as `bearer` under key number `key`.
fn reserve_request(bearer: &str, key: u32, size: u64) -> Vec<u8> {
    let body = format!(
        r#"{{"artifact_kind":"plugin","release":{{"package_id":"p","release_id":"r","version":"1.0.0"}},"expected_digest":"sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881","total_size":{size}}}"#
    );
    format!(
        "POST {UPLOADS_PATH} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {bearer}\r\n\
         idempotency-key: ik_resv{key:020}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// `GET /v1/system/nodes/{node_id}/reservations` (G1-R1, G1-R2). DENY: 401, 403 for the restricted and the read-only
/// session; another node's ID, `nd_` and `x` are the concealed 404, body-equal to an unknown route's. ALLOW: node.admin
/// gets exactly the view; `budget_bytes` is the value resource-policy reports under `enforced.staging_budget_bytes`.
/// `reserved_bytes` follows real reserves, and it is the sum the reserve check enforces: with 12 of 64 bytes reserved,
/// 53 more are refused `ERR_RESERVE_EXHAUSTED` and 52 are accepted, after which the view says 64; an aborted session
/// gives its bytes back. No upload ID or principal is in the body. Without a packages store: 403 first, then 503.
#[test]
fn the_node_reservations_are_self_only_and_report_the_reserve_checks_sum() {
    use nv_stx_mgmt_api::reservations::reservations_path;
    use nv_stx_mgmt_api::resource_policy::resource_policy_path;
    let (d, d2) = (tmp("g1-resv"), tmp("g1-resv-none"));
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0.join("journal"), *node(60).as_bytes()).unwrap(),
    ));
    let g = gated(&j, &|| reservations_host(&d.0, &j, 60, 64, true));
    let own = node(60).to_text();
    let path = reservations_path(&own);
    assert_denied(&g, &path, "staging");
    let (_, _, unknown) = ask(&g.h, &ctl("/v1/system/no-such-route", Some(&g.admin)));
    for other in [node(61).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&g.admin, &g.reader] {
            let (status, _, body) = ask(&g.h, &ctl(&reservations_path(&other), Some(t)));
            assert_eq!(status, 404, "{other}: {body}");
            assert_eq!(without_request_id(&body), without_request_id(&unknown));
        }
    }
    let view = || {
        let (status, head, body) = ask(&g.h, &ctl(&path, Some(&g.admin)));
        assert_eq!(status, 200, "{body}");
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(!body.contains("pu_") && !body.contains("pr_"), "{body}");
        json(&body)
    };
    let staging = |reserved: &str, sessions: u32| {
        serde_json::json!({
            "node_id": own,
            "authority_scope": "node",
            "staging": {"budget_bytes": "64", "reserved_bytes": reserved, "sessions": sessions}
        })
    };
    assert_eq!(view(), staging("0", 0));
    // the budget is the one resource-policy reports as enforced
    let (status, _, rp) = ask(&g.h, &ctl(&resource_policy_path(&own), Some(&g.admin)));
    assert_eq!(status, 200, "{rp}");
    assert_eq!(
        json(&rp)["enforced"]["staging_budget_bytes"],
        view()["staging"]["budget_bytes"]
    );

    let reserve = |key: u32, size: u64| ask(&g.h, &reserve_request(&g.admin, key, size));
    let (status, _, b) = reserve(1, 5);
    assert_eq!(status, 201, "{b}");
    let first = json(&b)["upload_id"].as_str().unwrap().to_owned();
    assert_eq!(view(), staging("5", 1));
    assert_eq!(reserve(2, 7).0, 201);
    assert_eq!(view(), staging("12", 2));
    // the reserve check enforces exactly this sum: 12 + 53 > 64 is refused, 12 + 52 fits
    let (status, _, b) = reserve(3, 53);
    assert_eq!(
        (status, detail(&b)),
        (503, "ERR_RESERVE_EXHAUSTED".to_owned()),
        "{b}"
    );
    assert_eq!(view(), staging("12", 2));
    assert_eq!(reserve(4, 52).0, 201);
    assert_eq!(view(), staging("64", 3));
    assert!(!view().to_string().contains(&first));
    // an aborted session gives its bytes back
    let delete = format!(
        "DELETE {UPLOADS_PATH}/{first} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {}\r\n\
         idempotency-key: ik_resvdel000000000000001\r\ncontent-length: 0\r\n\r\n",
        g.admin
    );
    let (status, _, b) = ask(&g.h, delete.as_bytes());
    assert!((200..300).contains(&status), "{b}");
    assert_eq!(view(), staging("59", 2));

    // no packages store: the guards first, then 503, never zeros
    let j2: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d2.0.join("journal"), *node(62).as_bytes()).unwrap(),
    ));
    let bare = reservations_host(&d2.0, &j2, 62, 64, false);
    let restricted = claim(&bare, "admin");
    let token = login(&bare, "admin");
    let bare_path = reservations_path(&node(62).to_text());
    let (status, _, body) = ask(&bare, &ctl(&bare_path, Some(&restricted)));
    assert_eq!((status, detail(&body)), (403, "AUZ_DENIED".to_owned()));
    let (status, _, body) = ask(&bare, &ctl(&bare_path, Some(&token)));
    assert_eq!(
        (status, detail(&body)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{body}"
    );
    assert!(!body.contains("staging"), "{body}");
}

/// A host for node `n` over `j` serving `log_dir`.
fn logs_host(j: &Arc<Mutex<dyn Journal>>, n: u8, log_dir: Option<PathBuf>) -> Arc<ClaimHost> {
    Arc::new(
        ClaimHost::open(Arc::clone(j), node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_log_dir(log_dir),
    )
}

fn logs_get(h: &Arc<ClaimHost>, query: &str, t: &str) -> (u16, String, String) {
    ask(
        h,
        &ctl(
            &format!("{}{query}", nv_stx_mgmt_api::logs::LOGS_PATH),
            Some(t),
        ),
    )
}

/// The records of the files `dir` holds, oldest first, as stored (lines the encoder wrote, without their newline).
pub(super) fn stored_records(dir: &Path) -> Vec<String> {
    use crate::log_sink::LOG_FILE;
    let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
    let text = read(dir.join(format!("{LOG_FILE}.1"))) + &read(dir.join(LOG_FILE));
    text.lines()
        .filter(|l| l.starts_with(r#"{"schema":"nvstx.log.v1""#))
        .map(str::to_owned)
        .collect()
}

/// `GET /v1/system/logs` (G1-R3..R5) over records the agent's real sink wrote, rotated once by hand, with one line no
/// encoder wrote in the rotated file. DENY: 401, 403 (restricted, read-only; before any query check). ALLOW: node.admin
/// gets the rotated file's records, then the current one's, each byte-equal to the stored line, `skipped` 1, and the
/// credential the event named never appears; `page_size=1` walks the same records; `min_level=warn` keeps WARN and
/// ERROR. Bad query words are 422; a garbage cursor, one bound to another filter and one into a file rotated away are
/// the identical 400, while a cursor into the file the rotation renamed still reads on. No or a missing directory: 503.
#[test]
fn the_system_logs_serve_the_stored_records_and_refuse_a_rotated_away_cursor() {
    use crate::log_sink::{LOG_FILE, LOG_FILE_CAP, LOG_SUBDIR, LogSink, LogSubscriber};
    static FIRST: LogSink = LogSink::new(LOG_FILE_CAP);
    static SECOND: LogSink = LogSink::new(LOG_FILE_CAP);
    static THIRD: LogSink = LogSink::new(LOG_FILE_CAP);
    let d = tmp("g1-logs");
    let root = d.0.join("state");
    let dir = root.join(LOG_SUBDIR);
    let rotate = || {
        std::fs::rename(dir.join(LOG_FILE), dir.join(format!("{LOG_FILE}.1"))).unwrap();
    };
    FIRST.attach(&root).unwrap();
    tracing::subscriber::with_default(LogSubscriber::new(&FIRST), || {
        tracing::info!(f.password = "hunter2-canary", "g1 first info");
        tracing::warn!("g1 first warn");
    });
    rotate();
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(format!("{LOG_FILE}.1")))
            .unwrap();
        f.write_all(b"not a log record\n").unwrap();
    }
    SECOND.attach(&root).unwrap();
    tracing::subscriber::with_default(LogSubscriber::new(&SECOND), || {
        tracing::error!("g1 second error");
        tracing::info!("g1 second info");
    });
    let stored = stored_records(&dir);
    assert_eq!(stored.len(), 4, "{stored:?}");

    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0.join("journal"), *node(63).as_bytes()).unwrap(),
    ));
    let g = gated(&j, &|| logs_host(&j, 63, Some(dir.clone())));
    assert_denied(&g, nv_stx_mgmt_api::logs::LOGS_PATH, "items");
    for q in ["?page_size=0", "?cursor=zz", "?kind=x"] {
        let (status, _, body) = ask(
            &g.first,
            &ctl(&format!("/v1/system/logs{q}"), Some(&g.restricted)),
        );
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{q}"
        );
    }

    // ALLOW: every record as stored, the rotated file first; the line no encoder wrote is counted, never served
    let (status, head, body) = logs_get(&g.h, "", &g.admin);
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert_eq!(
        body,
        format!(
            r#"{{"node_id":"{}","authority_scope":"node","items":[{}],"next_cursor":null,"skipped":1}}"#,
            node(63).to_text(),
            stored.join(",")
        )
    );
    assert!(
        body.contains("g1 first info") && !body.contains("hunter2-canary"),
        "{body}"
    );
    assert!(!body.contains("not a log record"), "{body}");
    // page_size=1 walks the same records, the last page without a cursor
    let (mut walked, mut skipped, mut cursor) = (Vec::new(), 0, None::<String>);
    loop {
        let q = cursor.as_ref().map_or_else(
            || "?page_size=1".to_owned(),
            |c| format!("?page_size=1&cursor={c}"),
        );
        let (status, _, body) = logs_get(&g.h, &q, &g.admin);
        assert_eq!(status, 200, "{body}");
        let v = json(&body);
        walked.extend(v["items"].as_array().unwrap().iter().cloned());
        skipped += v["skipped"].as_u64().unwrap();
        match v["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    let as_values: Vec<serde_json::Value> = stored.iter().map(|s| json(s)).collect();
    assert_eq!((walked, skipped), (as_values.clone(), 1));
    // min_level=warn: WARN and ERROR only
    let (status, _, body) = logs_get(&g.h, "?min_level=warn", &g.admin);
    assert_eq!(status, 200, "{body}");
    let sevs: Vec<String> = json(&body)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["sev"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(sevs, ["WARN", "ERROR"]);

    // DENY: bad query words are 422, never clamped
    for q in [
        "?page_size=0",
        "?page_size=501",
        "?min_level=debug",
        "?min_level=",
        "?kind=x",
        "?min_level=warn&min_level=info",
    ] {
        let (status, _, body) = logs_get(&g.h, q, &g.admin);
        assert_eq!(
            (status, detail(&body)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{q}: {body}"
        );
    }
    // the cursors: one into the rotated file (after its first record) and one into the current file (after ERROR)
    let next = |q: &str| {
        let (status, _, body) = logs_get(&g.h, q, &g.admin);
        assert_eq!(status, 200, "{body}");
        json(&body)["next_cursor"].as_str().unwrap().to_owned()
    };
    let into_rotated = next("?page_size=1");
    let into_current = next("?page_size=3");
    let warn_cursor = next("?page_size=1&min_level=warn");
    let refusal = |q: &str| {
        let (status, _, body) = logs_get(&g.h, q, &g.admin);
        assert_eq!(
            (status, detail(&body)),
            (400, "MGT_INVALID_CURSOR".to_owned()),
            "{q}: {body}"
        );
        without_request_id(&body)
    };
    let garbage = refusal("?cursor=zz");
    assert_eq!(
        refusal(&format!("?cursor={warn_cursor}")),
        garbage,
        "another filter"
    );
    // the sink rotates again: the old rotated file is gone, the current one is renamed
    rotate();
    THIRD.attach(&root).unwrap();
    tracing::subscriber::with_default(LogSubscriber::new(&THIRD), || {
        tracing::info!("g1 third info");
    });
    assert_eq!(
        refusal(&format!("?cursor={into_rotated}")),
        garbage,
        "a position rotated away is the same refusal, never a silent skip"
    );
    // PRESERVE: a cursor into the renamed file reads on
    let (status, _, body) = logs_get(
        &g.h,
        &format!("?page_size=1&cursor={into_current}"),
        &g.admin,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(json(&body)["items"][0], as_values[3]);

    // no log directory attached, or one that cannot be read: 503, never an empty list
    for dir in [None, Some(d.0.join("missing"))] {
        let h = logs_host(&j, 63, dir);
        let token = login(&h, "admin");
        let (status, _, body) = logs_get(&h, "", &token);
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
            "{body}"
        );
        assert!(!body.contains("items"), "{body}");
    }
}

/// A host for node `n` over `s` with event streams on `timing`.
fn events_host(s: &Arc<Mutex<Store>>, n: u8, timing: StreamTiming) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> = s.clone();
    Arc::new(
        ClaimHost::open(j, node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_event_timing(timing),
    )
}

fn timing(poll_ms: u64, heartbeat_ms: u64, max_ms: u64) -> StreamTiming {
    StreamTiming {
        poll: Duration::from_millis(poll_ms),
        heartbeat: Duration::from_millis(heartbeat_ms),
        max: Duration::from_millis(max_ms),
    }
}

fn events_req(t: Option<&str>, last: Option<&str>) -> Vec<u8> {
    events_request("node:7443", t, "nv-stxctl/test", last)
        .unwrap()
        .into_bytes()
}

fn events_of(body: &str) -> Vec<SseEvent> {
    SseParser::default().push(body.as_bytes())
}

/// The audit list's items by position (the projection the stream must equal).
fn audit_items(h: &Arc<ClaimHost>, t: &str) -> Vec<(u64, serde_json::Value)> {
    let (status, _, body) = audit_get(h, "?page_size=500", Some(t));
    assert_eq!(status, 200, "{body}");
    json(&body)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["position"].as_str().unwrap().parse().unwrap(), i.clone()))
        .collect()
}

/// The audit events of a stream as (position, item).
fn audit_events(events: &[SseEvent]) -> Vec<(u64, serde_json::Value)> {
    events
        .iter()
        .filter(|e| e.event == "audit")
        .map(|e| (e.id.as_ref().unwrap().parse().unwrap(), json(&e.data)))
        .collect()
}

/// `GET /v1/events` (G1-R6, G1-R7). DENY: 401, 403 (restricted, read-only). ALLOW: without `Last-Event-ID` the stream
/// starts from now: a record already in the journal is not sent, one appended while the stream is open is, with `id`
/// its position, `event: audit` and `data` equal to the item `GET /v1/system/audit` serves for it; an idle stream gets
/// `: hb` comments; it closes on its own. With `Last-Event-ID` = a held position, exactly the records after it, no reset.
#[test]
fn the_event_stream_starts_from_now_and_resumes_after_last_event_id() {
    let d = tmp("g1-events");
    let s = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(64).as_bytes()).unwrap(),
    ));
    let jd: Arc<Mutex<dyn Journal>> = s.clone();
    let g = gated(&jd, &|| events_host(&s, 64, timing(20, 100, 900)));
    assert_denied(&g, nv_stx_mgmt_api::events::EVENTS_PATH, "event:");
    let before = inject_session_event(&s, 64, 0xb1, SessionEvent::Created);
    let later = {
        let s = Arc::clone(&s);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            inject_session_event(&s, 64, 0xb2, SessionEvent::Revoked)
        })
    };
    let (status, head, body) = ask(&g.h, &events_req(Some(&g.admin), None));
    let appended = later.join().unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: text/event-stream"), "{head}");
    assert!(!head.contains("content-length"), "{head}");
    assert!(
        body.contains(": hb\n\n"),
        "an idle stream gets heartbeats: {body}"
    );
    let events = events_of(&body);
    assert!(
        events.iter().all(|e| e.event == "audit"),
        "no reset: {body}"
    );
    let listed = audit_items(&g.h, &g.admin);
    let item = |p: u64| listed.iter().find(|(q, _)| *q == p).unwrap().1.clone();
    assert_eq!(
        audit_events(&events),
        vec![(appended, item(appended))],
        "from now: only the record appended while open, in the audit list's projection"
    );
    // resume after `before`: every record after it, in order, nothing before
    let (status, _, body) = ask(&g.h, &events_req(Some(&g.admin), Some(&before.to_string())));
    assert_eq!(status, 200, "{body}");
    let events = events_of(&body);
    assert!(
        events.iter().all(|e| e.event == "audit"),
        "no reset: {body}"
    );
    let after: Vec<(u64, serde_json::Value)> = audit_items(&g.h, &g.admin)
        .into_iter()
        .filter(|(p, _)| *p > before)
        .collect();
    assert!(after.iter().any(|(p, _)| *p == appended));
    assert_eq!(audit_events(&events), after);
}

/// G1-R7: a `Last-Event-ID` that is malformed, two headers, or a position the journal does not hold as an audit record
/// (zero, a leading zero, a non-audit frame, one past the journal) gets exactly one `reset` event with data `{}` first,
/// then every audit record from the oldest retained one.
#[test]
fn an_unheld_or_malformed_last_event_id_resets_then_replays_from_the_oldest() {
    let d = tmp("g1-reset");
    let s = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(65).as_bytes()).unwrap(),
    ));
    let h = events_host(&s, 65, timing(20, 1000, 250));
    claim(&h, "admin");
    let admin = login(&h, "admin");
    inject_session_event(&s, 65, 0xc1, SessionEvent::Created);
    let non_audit = s
        .lock()
        .unwrap()
        .frames()
        .iter()
        .find(|f| f.record_type != crate::journal::store::AUDIT_RECORD)
        .map(|f| f.seq)
        .unwrap();
    let all = audit_items(&h, &admin);
    assert!(!all.is_empty());
    let past = all.last().unwrap().0 + 1000;
    let mut cases: Vec<Vec<u8>> = ["abc", "0", "07", &non_audit.to_string(), &past.to_string()]
        .iter()
        .map(|l| events_req(Some(&admin), Some(l)))
        .collect();
    let first = all[0].0.to_string();
    let two = String::from_utf8(events_req(Some(&admin), Some(&first)))
        .unwrap()
        .replacen(
            &format!("Last-Event-ID: {first}\r\n"),
            &format!("Last-Event-ID: {first}\r\nLast-Event-ID: {first}\r\n"),
            1,
        );
    cases.push(two.into_bytes());
    for req in cases {
        let (status, _, body) = ask(&h, &req);
        assert_eq!(status, 200, "{body}");
        let events = events_of(&body);
        assert_eq!(
            events.first(),
            Some(&SseEvent {
                id: None,
                event: "reset".to_owned(),
                data: "{}".to_owned()
            }),
            "{body}"
        );
        assert_eq!(events.iter().filter(|e| e.event == "reset").count(), 1);
        assert_eq!(audit_events(&events[1..]), all, "from the oldest: {body}");
    }
}

/// G1-R8: authorization is re-evaluated before every write. The session's logout (another connection) comes between
/// two appended records: the stream sends the first, then ends before the second (and before the logout's own audit
/// record), long before its 5 s bound. PRESERVE: a second administrator session streaming over the same window sees
/// both records.
#[test]
fn a_revoked_session_ends_the_stream_before_the_next_event() {
    let d = tmp("g1-revoke");
    let s = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(66).as_bytes()).unwrap(),
    ));
    let h = events_host(&s, 66, timing(20, 10_000, 5_000));
    claim(&h, "admin");
    let doomed = login(&h, "admin");
    let kept = login(&h, "admin");
    let script = {
        let (s, h, doomed) = (Arc::clone(&s), Arc::clone(&h), doomed.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let e1 = inject_session_event(&s, 66, 0xd1, SessionEvent::Created);
            std::thread::sleep(Duration::from_millis(400));
            let (status, _, body) = ask(
                &h,
                &with_auth(
                    "DELETE",
                    CURRENT_SESSION_PATH,
                    Some(&format!("Bearer {doomed}")),
                ),
            );
            assert_eq!(status, 204, "{body}");
            std::thread::sleep(Duration::from_millis(400));
            let e2 = inject_session_event(&s, 66, 0xd2, SessionEvent::Created);
            (e1, e2)
        })
    };
    let witness = {
        let (h, kept) = (Arc::clone(&h), kept.clone());
        std::thread::spawn(move || {
            let (status, _, body) = ask(&h, &events_req(Some(&kept), None));
            assert_eq!(status, 200, "{body}");
            body
        })
    };
    let started = Instant::now();
    let (status, _, body) = ask(&h, &events_req(Some(&doomed), None));
    let elapsed = started.elapsed();
    let (e1, e2) = script.join().unwrap();
    assert_eq!(status, 200, "{body}");
    let ids: Vec<u64> = audit_events(&events_of(&body))
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(ids, [e1], "nothing after the revocation: {body}");
    assert!(
        elapsed < Duration::from_millis(3_500),
        "ended at the next write, not at the bound: {elapsed:?}"
    );
    let seen: Vec<u64> = audit_events(&events_of(&witness.join().unwrap()))
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert!(seen.contains(&e1) && seen.contains(&e2), "{seen:?}");
}

/// G1-R8: at most four streams per agent; the fifth is refused `ERR_RESERVE_EXHAUSTED` (503) and holds no place.
/// PRESERVE: once the four end, a stream opens again.
#[test]
fn the_fifth_concurrent_event_stream_is_refused() {
    let d = tmp("g1-cap");
    let s = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(67).as_bytes()).unwrap(),
    ));
    let h = events_host(&s, 67, timing(20, 50, 3_000));
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let req = events_req(Some(&admin), None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut clients = Vec::new();
        for _ in 0..4 {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let h2 = Arc::clone(&h);
            tokio::spawn(async move {
                respond(&mut server, SOURCE.to_vec(), &h2, Authority::Node).await;
            });
            client.write_all(&req).await.unwrap();
            clients.push(client);
        }
        let wait_for = |n: usize| {
            let h = Arc::clone(&h);
            async move {
                for _ in 0..300 {
                    if h.event_streams.active() == n {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!(
                    "{n} streams never became active: {}",
                    h.event_streams.active()
                );
            }
        };
        wait_for(4).await;
        let h5 = Arc::clone(&h);
        let (status, _, body) = exchange(&req, move |mut s| async move {
            respond(&mut s, SOURCE.to_vec(), &h5, Authority::Node).await;
        })
        .await;
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_RESERVE_EXHAUSTED".to_owned()),
            "{body}"
        );
        assert_eq!(h.event_streams.active(), 4, "the refusal holds no place");
        // the four clients go away: each stream ends at its next write
        drop(clients);
        wait_for(0).await;
        let h6 = Arc::clone(&h);
        let (status, head, _) = exchange(&req, move |mut s| async move {
            respond(&mut s, SOURCE.to_vec(), &h6, Authority::Node).await;
        })
        .await;
        assert_eq!(status, 200);
        assert!(head.contains("text/event-stream"), "{head}");
    });
}

/// A connection whose close never completes: a TLS `close_notify` into a peer that stopped reading.
struct StuckClose(tokio::io::DuplexStream);

impl tokio::io::AsyncRead for StuckClose {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for StuckClose {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// Review HIGH (SEAM-12 INV-NET-18): after an event stream ends, a close that never completes still returns the
/// connection (and its listener slot) within the request deadline. ALLOW: the stream itself ran and closed on its own.
#[test]
fn an_event_stream_whose_close_never_completes_still_releases_the_connection() {
    let d = tmp("g1-close");
    let s = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(68).as_bytes()).unwrap(),
    ));
    let h = events_host(&s, 68, timing(20, 50, 300));
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let req = events_req(Some(&admin), None);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let h2 = Arc::clone(&h);
        let served = tokio::spawn(async move {
            let mut server = StuckClose(server);
            respond(&mut server, SOURCE.to_vec(), &h2, Authority::Node).await;
        });
        client.write_all(&req).await.unwrap();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            let _ = client.read_to_end(&mut got).await;
            got
        });
        let started = Instant::now();
        let bound = crate::mgmt::listener::HEAD_TIMEOUT + Duration::from_secs(5);
        assert!(
            tokio::time::timeout(bound, served).await.is_ok(),
            "respond still held the connection {:?} after the stream ended",
            started.elapsed()
        );
        assert_eq!(h.event_streams.active(), 0);
        let got = String::from_utf8(reader.await.unwrap()).unwrap();
        assert!(got.contains("text/event-stream"), "{got}");
    });
}
