//! WP-D1-01 C1a, end to end over loopback TLS: the console's sign-in audit on its C1 stream (SEAM-18 path C1; nv-stx3's
//! rulings Q1-Q2, 8 November 2026).
//!
//! - ALLOW: a sign-in is one `mgt.session.created` record, written before the 201: the administrator and its session,
//!   target the console session, action 8.
//! - DENY: a wrong password and an unknown name are each one `mgt.session.login_failed` record per source window
//!   (anonymous, target the console, `AUZ_LOGIN_FAILED`, `MgtLoginRefused` with origin `http_console`), the same
//!   record either way, and they take the same time; past the throttle a refused sign-in is one
//!   `mgt.session.login_throttled` record; refusals inside a window fold into it.
//! - IDs only: no password, login name, access or refresh token in any C1 event, and no password or token anywhere in
//!   the journal (read as bytes after the server stops). The console sets no cookie.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_telemetry::audit::proto::{MgtOrigin, audit_details::Details};
use nv_stx_types::id::CredentialId;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::enroll::contains;
use super::{PASSWORD, ask, client, code, login};
use crate::store::JOURNAL_FILE;
use crate::store::tests::{C1View, c1_view, scratch};
use crate::{TLS_CERT_FILE, init, prepare};

/// One request from loopback address `from` (127.0.0.0/8 is all loopback): the status and the body.
pub(super) async fn ask_from(
    c: &tokio_rustls::TlsConnector,
    from: [u8; 4],
    addr: SocketAddr,
    req: String,
) -> (u16, String) {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind(SocketAddr::from((from, 0))).unwrap();
    let tcp = sock.connect(addr).await.unwrap();
    let mut tls = c
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    let text = String::from_utf8(out).unwrap();
    let status = text[9..12].parse().unwrap();
    (status, text.split_once("\r\n\r\n").unwrap().1.to_owned())
}

/// The C1 events of `kind`, waiting up to 5 s for `n` of them (refusals are written beside the answer).
async fn wait_for(console: &crate::api::Console, kind: &str, n: usize) -> Vec<C1View> {
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let v: Vec<C1View> = console
            .store()
            .read(c1_view)
            .unwrap()
            .into_iter()
            .filter(|x| x.kind == kind)
            .collect();
        if v.len() >= n || Instant::now() > until {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The refused-login details of `v`: (origin, source key, suppressed).
fn refused(v: &C1View) -> (i32, Vec<u8>, u32) {
    let m = match v.event.details.clone().and_then(|d| d.details) {
        Some(Details::MgtSessionLoginFailed(m) | Details::MgtSessionLoginThrottled(m)) => m,
        other => panic!("{other:?}"),
    };
    (m.common.unwrap().origin, m.source_key, m.suppressed)
}

#[test]
fn sign_in_is_audited_on_c1_once_with_ids_only() {
    let d = scratch("signin");
    let (_, principal) =
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let tokens = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let c = client(&cert, &[&rustls::version::TLS13]);

        // ALLOW: the sign-in's record is in the store when the 201 arrives
        let (st, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let sid = v["session"]["session_id"].as_str().unwrap().to_owned();
        let tokens = [
            v["access_token"].as_str().unwrap().to_owned(),
            v["refresh_token"].as_str().unwrap().to_owned(),
        ];
        let all = held.store().read(c1_view).unwrap();
        assert_eq!(all.len(), 1, "{all:?}");
        let created = &all[0];
        assert_eq!(
            (created.index, created.kind, created.action),
            (1, "mgt.session.created", 8)
        );
        assert_eq!(
            created.principal.as_deref(),
            Some(principal.to_text().as_str())
        );
        assert_eq!(created.session.as_deref(), Some(sid.as_str()));
        assert_eq!(created.resource_kind, "console_session");
        assert_eq!(
            created.resource_id,
            CredentialId::parse_text(&sid).unwrap().as_bytes().to_vec()
        );
        assert_eq!(
            (created.node.as_deref(), created.denied.as_deref()),
            (None, None)
        );

        // DENY: a wrong password from .2 and an unknown name from .3, three times each, one answer, one time
        let mut took = [Duration::MAX; 2];
        for _ in 0..3 {
            for (i, (from, user, pw)) in [
                ([127, 0, 0, 2], "root-admin", "not the password at all"),
                ([127, 0, 0, 3], "nobody-here", PASSWORD),
            ]
            .into_iter()
            .enumerate()
            {
                let t = Instant::now();
                let (st, body) = ask_from(&c, from, addr, login(user, pw)).await;
                took[i] = took[i].min(t.elapsed());
                assert_eq!(
                    (st, code(&body).as_str()),
                    (401, "AUZ_LOGIN_FAILED"),
                    "{user}"
                );
            }
        }
        let (fast, slow) = (took[0].min(took[1]), took[0].max(took[1]));
        assert!(
            slow < fast * 3,
            "an unknown name and a wrong password differ in time: {took:?}"
        );
        // one record per source window (the other two folded), the same record but for the source
        let failed = wait_for(&held, "mgt.session.login_failed", 2).await;
        assert_eq!(failed.len(), 2, "{failed:?}");
        for (f, from) in failed.iter().zip([[127u8, 0, 0, 2], [127, 0, 0, 3]]) {
            assert_eq!((f.action, f.principal.as_deref()), (8, None));
            assert_eq!(f.denied.as_deref(), Some("AUZ_LOGIN_FAILED"));
            assert_eq!(
                (
                    f.resource_kind.as_str(),
                    f.resource_id.as_slice(),
                    f.node.as_deref()
                ),
                ("", &[][..], None)
            );
            assert_eq!(
                refused(f),
                (
                    MgtOrigin::HttpConsole as i32,
                    [&[4u8][..], &from].concat(),
                    0
                )
            );
        }
        let strip = |v: &C1View| {
            let mut e = v.event.clone();
            e.event_id.clear();
            e.occurred_unix_ns = 0;
            e.details = None;
            e
        };
        assert_eq!(strip(&failed[0]), strip(&failed[1]));

        // DENY: past the throttle (5 failures of one pair) a refusal is throttled, one record however many
        let mut throttled = 0;
        for _ in 0..8 {
            let (st, body) = ask_from(
                &c,
                [127, 0, 0, 2],
                addr,
                login("root-admin", "still not it"),
            )
            .await;
            if code(&body) == "AUZ_RATE_LIMITED" {
                assert_eq!(st, 429, "{body}");
                throttled += 1;
            }
        }
        assert!(throttled >= 2, "the throttle engaged: {throttled}");
        let t = wait_for(&held, "mgt.session.login_throttled", 1).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let t2 = wait_for(&held, "mgt.session.login_throttled", 1).await;
        assert_eq!((t.len(), t2.len()), (1, 1), "{t2:?}");
        assert_eq!(t[0].denied.as_deref(), Some("AUZ_RATE_LIMITED"));
        assert_eq!(refused(&t[0]).1, vec![4, 127, 0, 0, 2]);
        // still one failed record per source: the window folded the rest
        assert_eq!(
            wait_for(&held, "mgt.session.login_failed", 3).await.len(),
            2
        );

        // every record once, chained from 1; IDs only in the events
        let all = held.store().read(c1_view).unwrap();
        assert!(
            all.iter().enumerate().all(|(i, a)| a.index == i as u64 + 1),
            "{all:?}"
        );
        // one fresh, non-zero AuditEventId per record (the one mint site, api::audit::draw_event_id)
        let mut ids: Vec<Vec<u8>> = all.iter().map(|a| a.event.event_id.clone()).collect();
        assert!(
            ids.iter()
                .all(|i| i.len() == 16 && i.iter().any(|b| *b != 0)),
            "{ids:?}"
        );
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), all.len(), "an event ID was minted twice");
        let events = held
            .store()
            .read(|e| {
                e.c1.iter()
                    .flat_map(|r| r.event.clone())
                    .collect::<Vec<u8>>()
            })
            .unwrap();
        for s in [
            PASSWORD,
            "not the password at all",
            "still not it",
            "root-admin",
            "nobody-here",
            &tokens[0],
            &tokens[1],
        ] {
            assert!(!contains(&events, s.as_bytes()), "{s} in a C1 event");
        }
        server.abort();
        tokens
    });
    // the journal, read as bytes after the server stops: no password and no token
    let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    for s in [
        PASSWORD,
        "not the password at all",
        "still not it",
        &tokens[0],
        &tokens[1],
    ] {
        assert!(!contains(&journal, s.as_bytes()), "{s} in the journal");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// The XO's cap (#1254 review M1): an unauthenticated caller rotating through sources cannot grow the store without
/// bound. DENY: N sources over the cap write at most `FOLD_KEYS + 1` refused sign-in records per kind per window (the
/// rest fold into one overflow record, which carries their count into the next window); past the global ceiling only
/// the overflow record per kind per window is written, still with its count, and one durable
/// `tel.audit.refusal_ceiling_reached` marker, exactly once across a reopen. ALLOW: refused sign-ins still answer 401, and a legitimate
/// sign-in still succeeds and writes `mgt.session.created`.
#[test]
fn rotating_sources_leave_the_store_bounded_and_a_sign_in_still_works() {
    use std::sync::atomic::Ordering;

    use crate::api::audit::{FOLD_KEYS, LoginRefusal};

    let d = scratch("signin-cap");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let total = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let c = client(&cert, &[&rustls::version::TLS13]);
        let count = |kind: &str| {
            held.store()
                .read(c1_view)
                .unwrap()
                .into_iter()
                .filter(|x| x.kind == kind)
                .count()
        };
        let cap = FOLD_KEYS + 1;
        // the refusal path the route takes, from `n` sources of block `b` (each a fresh /32)
        let rotate = |b: u8, n: u16, r: LoginRefusal| {
            for i in 0..n {
                let [hi, lo] = i.to_be_bytes();
                held.login_refused(r, &[4, 10, b, hi, lo]);
            }
        };

        // DENY: 500 sources in one window: 32 records of their own and one overflow record, per kind
        rotate(1, 500, LoginRefusal::Failed);
        rotate(2, 100, LoginRefusal::Throttled);
        assert_eq!(count("mgt.session.login_failed"), cap);
        assert_eq!(count("mgt.session.login_throttled"), cap);
        // the next window: at most another `cap`, the overflow record carrying the 467 folded refusals
        held.skew_ms.store(61_000, Ordering::SeqCst);
        rotate(3, 500, LoginRefusal::Failed);
        assert_eq!(count("mgt.session.login_failed"), 2 * cap);
        let failed: Vec<_> = held
            .store()
            .read(c1_view)
            .unwrap()
            .into_iter()
            .filter(|x| x.kind == "mgt.session.login_failed")
            .collect();
        assert!(
            failed.iter().any(|x| refused(x).2 == 500 - 33),
            "the overflow count is carried: {:?}",
            failed.iter().map(|x| refused(x).2).collect::<Vec<_>>()
        );
        // the global ceiling (the XO's ruling on #1259): past it no per-source records, but each kind's one overflow
        // record per window still comes with its folded count, and one durable marker says the ceiling tripped
        let total = held.store().read(|e| e.refused_sign_ins).unwrap();
        assert_eq!(total, 3 * cap as u64);
        held.refusal_ceiling.store(total, Ordering::SeqCst);
        let markers = || count("tel.audit.refusal_ceiling_reached");
        let last = |kind: &str| {
            let v: Vec<_> = held
                .store()
                .read(c1_view)
                .unwrap()
                .into_iter()
                .filter(|x| x.kind == kind)
                .collect();
            refused(v.last().unwrap()).2
        };
        // window 3 (+122 s): each kind's overflow record carries the window-2 count (467 failed, 67 throttled)
        held.skew_ms.store(122_000, Ordering::SeqCst);
        rotate(6, 200, LoginRefusal::Failed);
        rotate(6, 200, LoginRefusal::Throttled);
        assert_eq!(held.store().read(|e| e.refused_sign_ins).unwrap(), total + 2);
        assert_eq!((last("mgt.session.login_failed"), last("mgt.session.login_throttled")), (467, 67));
        assert_eq!(markers(), 1);
        let marker = held
            .store()
            .read(c1_view)
            .unwrap()
            .into_iter()
            .find(|x| x.kind == "tel.audit.refusal_ceiling_reached")
            .unwrap();
        assert_eq!((marker.action, marker.principal.as_deref(), marker.denied.as_deref()), (8, None, None));
        assert!(matches!(
            marker.event.details.as_ref().and_then(|d| d.details.as_ref()),
            Some(nv_stx_telemetry::audit::proto::audit_details::Details::TelAuditRefusalCeilingReached(c))
                if c.ceiling == total
        ));
        // window 4: one overflow record per kind, carrying window 3's 199 folded refusals; no second marker
        held.skew_ms.store(183_000, Ordering::SeqCst);
        rotate(7, 200, LoginRefusal::Failed);
        rotate(7, 200, LoginRefusal::Throttled);
        assert_eq!(held.store().read(|e| e.refused_sign_ins).unwrap(), total + 4);
        assert_eq!((last("mgt.session.login_failed"), last("mgt.session.login_throttled")), (199, 199));
        assert_eq!(markers(), 1);

        // ALLOW: a refused sign-in still answers as before, and the administrator still signs in, recorded
        let (st, body) = ask(&c, addr, login("root-admin", "not it")).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_LOGIN_FAILED"),
            "{body}"
        );
        let (st, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        assert_eq!(count("mgt.session.created"), 1);
        server.abort();
        total
    });
    // a reopen (a crash or restart past the marker): the measure and the marker are rebuilt from C1, the overflow
    // records keep coming and no second marker is written
    let (again, _) = prepare(
        &d,
        "127.0.0.1:9".parse().unwrap(),
        None,
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    assert_eq!(
        again
            .store()
            .read(|e| (e.refused_sign_ins, e.refusal_ceiling_reached))
            .unwrap(),
        (total + 4, true)
    );
    again
        .refusal_ceiling
        .store(total, std::sync::atomic::Ordering::SeqCst);
    for i in 0..50u8 {
        again.login_refused(crate::api::audit::LoginRefusal::Failed, &[4, 10, 9, 0, i]);
    }
    let after = again.store().read(c1_view).unwrap();
    assert_eq!(
        after
            .iter()
            .filter(|x| x.kind == "tel.audit.refusal_ceiling_reached")
            .count(),
        1
    );
    assert_eq!(
        again.store().read(|e| e.refused_sign_ins).unwrap(),
        total + 5,
        "one overflow record"
    );
    drop(again);
    let _ = std::fs::remove_dir_all(&d);
}

/// One request from throttle source `source`, answered by `respond_from` over an in-memory stream under the connection
/// deadline `deadline`: the status, the response head, and the body, a problem document's per-request `request_id`
/// removed (so every other byte is compared).
async fn answer_by(
    console: &std::sync::Arc<crate::api::Console>,
    source: &[u8],
    deadline: Instant,
    req: String,
) -> (u16, String, serde_json::Value) {
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    client.write_all(req.as_bytes()).await.unwrap();
    crate::api::respond_from(&mut server, source.to_vec(), console, deadline).await;
    drop(server);
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    let status = text[9..12].parse().unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
    if status >= 400
        && let Some(o) = body.as_object_mut()
    {
        assert!(o.remove("request_id").is_some(), "{text}");
    }
    (status, head.to_owned(), body)
}

/// CT-AUZ-04 deadline follow-up, at the console's sign-in route (nv-stx7 items 2 and 4; XO). DENY: a sign-in whose
/// permit deadline (`PERMIT_DEADLINE_MARGIN` before the connection's own deadline) has passed is answered, not dropped:
/// the one 503 `AUZ_DEPENDENCY_UNAVAILABLE` problem (retry `backoff`), the same status, head and body but for its
/// `request_id` for the right password, a wrong one, an unknown name, two names that cannot exist and a name in
/// throttle backoff, with no hash computed and no sign-in refusal recorded on C1 (from a fresh source, where any
/// refusal would open a window and write a record). The deadline is the server's argument only: client headers naming
/// a deadline or a timeout change nothing. ALLOW: with the deadline a connection gets in production (accept +
/// `REQUEST_DEADLINE`) the route answers its verify results, 201 and 401 `AUZ_LOGIN_FAILED`, and the throttle saw none
/// of the refusals: from the fresh source the 5th wrong password is still a 401 and only the 6th a 429.
#[test]
fn a_sign_in_past_its_permit_deadline_is_one_503_for_every_name_and_password() {
    const LOCKED: &[u8] = b"src-locked";
    const FRESH: &[u8] = b"src-fresh";
    let d = scratch("signin-deadline");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (console, _cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let ok = || Instant::now() + crate::api::REQUEST_DEADLINE;
        // 5 failures from LOCKED put "locked-out" in backoff (its pair window)
        for _ in 0..5 {
            let (st, _, body) = answer_by(
                &console,
                LOCKED,
                ok(),
                login("locked-out", "not the password"),
            )
            .await;
            assert_eq!(
                (st, body["detail_code"].as_str()),
                (401, Some("AUZ_LOGIN_FAILED"))
            );
        }
        let (st, _, _) = answer_by(&console, LOCKED, ok(), login("locked-out", PASSWORD)).await;
        assert_eq!(st, 429);
        let c1 = |kind: &str| {
            console
                .store()
                .read(c1_view)
                .unwrap()
                .into_iter()
                .filter(|x| x.kind == kind)
                .count()
        };
        // refusals are written beside their answer: let LOCKED's two records land before counting
        let _ = wait_for(&console, "mgt.session.login_failed", 1).await;
        let _ = wait_for(&console, "mgt.session.login_throttled", 1).await;
        let recorded = (
            c1("mgt.session.login_failed"),
            c1("mgt.session.login_throttled"),
        );
        let computed = console.hash_computed();
        // the connection's deadline is the margin away: its permit deadline is now, passed by the time it is read
        let late = Instant::now() + nv_stx_auth::local::PERMIT_DEADLINE_MARGIN;
        let header = |req: String| {
            req.replacen(
                "host: localhost\r\n",
                "host: localhost\r\nx-nv-stx-deadline-ms: 600000\r\nrequest-timeout: 600\r\n",
                1,
            )
        };
        let cases = [
            (FRESH, login("root-admin", PASSWORD)),
            (FRESH, login("root-admin", "not the password")),
            (FRESH, login("nobody-here", PASSWORD)),
            (FRESH, login("not a valid name!", PASSWORD)),
            (FRESH, login("", PASSWORD)),
            (FRESH, header(login("root-admin", PASSWORD))),
            (LOCKED, login("locked-out", PASSWORD)),
        ];
        let mut answers = Vec::new();
        for (source, req) in cases {
            answers.push(answer_by(&console, source, late, req).await);
        }
        let (st, _, first) = &answers[0];
        assert_eq!(*st, 503, "{first}");
        assert_eq!(first["detail_code"], "AUZ_DEPENDENCY_UNAVAILABLE");
        assert_eq!(first["retry"]["class"], "backoff", "{first}");
        for (i, a) in answers.iter().enumerate() {
            assert_eq!(a, &answers[0], "case {i}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(console.hash_computed(), computed, "a refusal computed");
        assert_eq!(
            (
                c1("mgt.session.login_failed"),
                c1("mgt.session.login_throttled")
            ),
            recorded,
            "a refusal was recorded as a sign-in refusal"
        );
        // ALLOW: within the deadline the route answers its verify results (the 201 from a third source, so its success
        // resets no window of FRESH's)
        let (st, _, body) =
            answer_by(&console, b"src-other", ok(), login("root-admin", PASSWORD)).await;
        assert_eq!(st, 201, "{body}");
        // the throttle saw none of FRESH's refusals: 5 wrong passwords still verify, the 6th attempt backs off
        for i in 1..=5 {
            let (st, _, body) = answer_by(
                &console,
                FRESH,
                ok(),
                login("root-admin", "not the password"),
            )
            .await;
            assert_eq!(
                (st, body["detail_code"].as_str()),
                (401, Some("AUZ_LOGIN_FAILED")),
                "failure {i}"
            );
        }
        let (st, _, body) = answer_by(&console, FRESH, ok(), login("root-admin", PASSWORD)).await;
        assert_eq!(
            (st, body["detail_code"].as_str()),
            (429, Some("AUZ_RATE_LIMITED"))
        );
    });
    let _ = std::fs::remove_dir_all(&d);
}
