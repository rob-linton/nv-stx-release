//! `GET /v1/system/audit?request_id=rq_…` (SEAM-23 §11 `S/audit`, its `request_id` subset; `console:audit.read`, a
//! read) end to end over loopback TLS: a client holding `reconcile: {kind: request, id}` closes the loop itself.
//!
//! - RECONCILE: an administrator role change whose `fdatasync` fails answers 500 `ERR_OUTCOME_UNKNOWN` with
//!   `reconcile.id`; before the restart the lookup of that ID is 503 `AUZ_DEPENDENCY_UNAVAILABLE` (the outcome is still
//!   unknown, so `found: false` would be a guess). A restart in the same boot is refused by the store's poison marker
//!   (the page cache could replay a batch the disk lacks): the console stays up, a sign-in is 503 and the lookup never
//!   answers. After a reboot (another boot ID) the lookup answers 200 `found: true` with exactly one
//!   `con.admin.role_changed` record, at the record's own C1 index and event time, and the marker is gone. A request
//!   ID never used answers 200 `found: false`, never a 404.
//! - ALLOW: a `console.read-only` administrator gets the same 200.
//! - DENY: an administrator under `must_change` (a restricted session) and one with an unknown role code (no preset)
//!   get 403 `AUZ_DENIED`, with no record data in the body.
//! - MALFORMED: no query, an empty, non-canonical or other kind's ID, a repeated `request_id` and any other parameter
//!   are 400 `ERR_MALFORMED_MESSAGE`.
//! - NO SECRETS: the 200 body's key sets are exactly `{request_id, found, records}` and `{kind, time_ms, index}`; it
//!   holds no `details` and no principal ID, login or password, as text or hex.
//! - NO AUDIT: no lookup, allowed or refused, writes a C1 record.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::{PrincipalId, RequestId};

use super::enroll::{get, post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::Console;
use crate::api::admins::ADMINISTRATORS_PATH;
use crate::store::ConsoleRole;
use crate::store::set_boot_id_for_test;
use crate::store::tests::{BOOT_A, BOOT_B, c1_view, scratch};
use crate::{TLS_CERT_FILE, init, prepare};

const AUDIT: &str = "/v1/system/audit";
const B_PASSWORD: &str = "a different long passphrase";
const C_PASSWORD: &str = "a third long enough passphrase";

fn patch(path: &str, auth: &str, body: &serde_json::Value) -> String {
    let body = body.to_string();
    format!(
        "PATCH {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn by_request(rq: &str) -> String {
    format!("{AUDIT}?request_id={rq}")
}

/// The clock the console stamps a C1 record's event time with, Unix milliseconds.
fn now_ms() -> u64 {
    crate::now_unix().1
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A served console on `d`: (address, the console, the server task, a TLS client for it).
async fn serve(
    d: &std::path::Path,
) -> (
    SocketAddr,
    Arc<Console>,
    tokio::task::JoinHandle<()>,
    tokio_rustls::TlsConnector,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (console, cfg) = prepare(d, addr, None, PasswordPolicy::FLOOR).unwrap();
    let held = Arc::clone(&console);
    let server = tokio::spawn(crate::api::serve(
        listener,
        tokio_rustls::TlsAcceptor::from(cfg),
        console,
    ));
    let cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
    (
        addr,
        held,
        server,
        client(&cert, &[&rustls::version::TLS13]),
    )
}

/// The access token and principal ID (text) of a sign-in that must succeed.
async fn sign_in(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    user: &str,
    pw: &str,
) -> (String, String) {
    let (st, body) = ask(c, addr, login(user, pw)).await.unwrap();
    assert_eq!(st, 201, "{user}: {body}");
    let v = val(&body);
    (
        v["access_token"].as_str().unwrap().to_owned(),
        v["session"]["principal"]["principal_id"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
}

/// Exactly these keys.
fn keys(v: &serde_json::Value) -> BTreeSet<&str> {
    v.as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn an_unknown_role_change_reconciles_through_the_request_id_lookup() {
    let d = scratch("audit-lookup");
    set_boot_id_for_test(&d, BOOT_A);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let started = now_ms();

    // the role change whose fdatasync fails
    let phase1 = rt.block_on(async {
        let (addr, held, server, c) = serve(&d).await;
        let ask = |req: String| ask(&c, addr, req);
        let (a_token, a_id) = sign_in(&c, addr, "root-admin", PASSWORD).await;
        let (st, body) = ask(post(
            ADMINISTRATORS_PATH,
            Some(&a_token),
            &serde_json::json!({"login": "b-reader", "password": B_PASSWORD, "role": "console.read-only"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let b_id = val(&body)["principal_id"].as_str().unwrap().to_owned();
        held.store()
            .set_must_change(PrincipalId::parse_text(&b_id).unwrap(), false)
            .unwrap();
        // promoted (a settled change), then demoted with the fault: the faulted record is the one to find
        let item = format!("{ADMINISTRATORS_PATH}/{b_id}");
        let (st, body) = ask(patch(
            &item,
            &a_token,
            &serde_json::json!({"role": "console.admin"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        held.store().fail_syncs();
        let (st, body) = ask(patch(
            &item,
            &a_token,
            &serde_json::json!({"role": "console.read-only"}),
        ))
        .await
        .unwrap();
        let v = val(&body);
        assert_eq!(
            (st, code(&body).as_str()),
            (500, "ERR_OUTCOME_UNKNOWN"),
            "{body}"
        );
        assert_eq!(v["reconcile"]["kind"], "request", "{body}");
        let rq = v["reconcile"]["id"].as_str().unwrap().to_owned();
        assert!(RequestId::parse_text(&rq).is_ok(), "{body}");
        // before the replay decides, absence is not knowable: 503, never `found: false`
        let (st, body) = ask(get(&by_request(&rq), Some(&a_token))).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
            "{body}"
        );
        assert!(!body.contains("records"), "{body}");
        server.abort();
        let _ = server.await;
        (a_token, a_id, b_id, rq)
    });
    let (old_token, a_id, b_id, rq) = phase1;

    // POISON (a): a restart in the same boot, whose page cache may hold the batch the disk lacks, serves nothing from
    // the store: the console stays up, a sign-in is 503 (never a session), the lookup never answers `found: true`
    assert!(d.join(crate::store::POISON_FILE).exists());
    rt.block_on(async {
        let (addr, held, server, c) = serve(&d).await;
        assert!(held.store().refused());
        assert!(held.store().read_settled(|e| e.c1.len()).is_err());
        let (st, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (503, "AUZ_DEPENDENCY_UNAVAILABLE"),
            "{body}"
        );
        assert!(!body.contains("access_token"), "{body}");
        let (st, body) = ask(&c, addr, get(&by_request(&rq), Some(&old_token)))
            .await
            .unwrap();
        assert_ne!(st, 200, "{body}");
        assert!(!body.contains("found"), "{body}");
        server.abort();
        let _ = server.await;
    });
    assert!(d.join(crate::store::POISON_FILE).exists());

    // restart in the next boot: the store replays from the disk and removes the marker; sign in again
    set_boot_id_for_test(&d, BOOT_B);
    rt.block_on(async {
        let (addr, held, server, c) = serve(&d).await;
        assert!(!held.store().refused());
        assert!(!d.join(crate::store::POISON_FILE).exists());
        let ask = |req: String| ask(&c, addr, req);
        let c1_len = || held.store().read(|e| e.c1.len()).unwrap();
        let (a_token, _) = sign_in(&c, addr, "root-admin", PASSWORD).await;
        // the read-only administrator (the faulted demotion is durable after all)
        assert_eq!(
            held.store()
                .admin_role(PrincipalId::parse_text(&b_id).unwrap())
                .unwrap(),
            Some(ConsoleRole::ReadOnly)
        );
        let (b_token, _) = sign_in(&c, addr, "b-reader", B_PASSWORD).await;
        // C: an administrator still under must_change (a restricted session)
        let (st, body) = ask(post(
            ADMINISTRATORS_PATH,
            Some(&a_token),
            &serde_json::json!({"login": "c-admin", "password": C_PASSWORD, "role": "console.admin"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let c_id = val(&body)["principal_id"].as_str().unwrap().to_owned();
        let (c_token, _) = sign_in(&c, addr, "c-admin", C_PASSWORD).await;
        // the faulted record, as the store holds it (independently of the route)
        let (index, kind, occurred_ns) = {
            let view = held.store().read(c1_view).unwrap();
            let hits: Vec<_> = view
                .iter()
                .filter(|r| {
                    RequestId::from_bytes(<[u8; 16]>::try_from(&r.event.request_id[..]).unwrap_or([0; 16]))
                        .is_ok_and(|x| x.to_text() == rq)
                })
                .collect();
            assert_eq!(hits.len(), 1, "{hits:?}");
            (hits[0].index, hits[0].kind, hits[0].event.occurred_unix_ns)
        };
        assert_eq!(kind, "con.admin.role_changed");
        let before = c1_len();

        // RECONCILE + ALLOW: console.admin and console.read-only both find the one record
        for token in [&a_token, &b_token] {
            let (st, body) = ask(get(&by_request(&rq), Some(token))).await.unwrap();
            assert_eq!(st, 200, "{body}");
            let v = val(&body);
            // NO SECRETS: the exact key sets, and no details, principal, login or password anywhere
            assert_eq!(keys(&v), BTreeSet::from(["found", "records", "request_id"]));
            assert_eq!(v["request_id"], rq.as_str());
            assert_eq!(v["found"], true);
            let records = v["records"].as_array().unwrap();
            assert_eq!(records.len(), 1, "{body}");
            assert_eq!(
                keys(&records[0]),
                BTreeSet::from(["index", "kind", "time_ms"])
            );
            assert_eq!(records[0]["kind"], "con.admin.role_changed");
            assert_eq!(records[0]["index"], index);
            let time_ms = records[0]["time_ms"].as_u64().unwrap();
            assert_eq!(i64::try_from(time_ms).unwrap(), occurred_ns / 1_000_000);
            assert!(
                (started..=now_ms()).contains(&time_ms),
                "{time_ms} outside the test's run"
            );
            assert!(!body.contains("details"), "{body}");
            for id in [&a_id, &b_id, &c_id] {
                let p = PrincipalId::parse_text(id).unwrap();
                assert!(!body.contains(id.as_str()), "{body}");
                assert!(!body.contains(&hex(p.as_bytes())), "{body}");
            }
            for secret in ["root-admin", "b-reader", PASSWORD, B_PASSWORD] {
                assert!(!body.contains(secret), "{body}");
            }
        }
        // a request ID never used: 200 and `found: false`, never a 404
        let unused = RequestId::generate(&mut crate::api::entropy())
            .unwrap()
            .to_text();
        let (st, body) = ask(get(&by_request(&unused), Some(&a_token))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            val(&body),
            serde_json::json!({"request_id": unused, "found": false, "records": []})
        );

        // DENY: a restricted session (must_change), then an unknown role code: 403 AUZ_DENIED, no record data
        let deny = |st: u16, body: &str| {
            assert_eq!((st, code(body).as_str()), (403, "AUZ_DENIED"), "{body}");
            for leak in ["records", "found", "con.admin", "time_ms"] {
                assert!(!body.contains(leak), "{body}");
            }
        };
        let (st, body) = ask(get(&by_request(&rq), Some(&c_token))).await.unwrap();
        deny(st, &body);
        let c_principal = PrincipalId::parse_text(&c_id).unwrap();
        held.store().set_must_change(c_principal, false).unwrap();
        held.store()
            .set_role(c_principal, ConsoleRole::Unknown(9))
            .unwrap();
        let (st, body) = ask(get(&by_request(&rq), Some(&c_token))).await.unwrap();
        deny(st, &body);
        // ... and the same session once it holds a preset is admitted (the refusal was the role's)
        held.store()
            .set_role(c_principal, ConsoleRole::ReadOnly)
            .unwrap();
        let (st, body) = ask(get(&by_request(&rq), Some(&c_token))).await.unwrap();
        assert_eq!((st, val(&body)["found"].clone()), (200, serde_json::json!(true)), "{body}");

        // MALFORMED: 400 ERR_MALFORMED_MESSAGE
        let other_kind = PrincipalId::parse_text(&a_id).unwrap().to_text();
        for target in [
            AUDIT.to_owned(),
            format!("{AUDIT}?"),
            format!("{AUDIT}?request_id="),
            format!("{AUDIT}?request_id=rq_x"),
            format!("{AUDIT}?request_id={rq}x"),
            format!("{AUDIT}?request_id={}", rq.to_uppercase()),
            format!("{AUDIT}?request_id={other_kind}"),
            format!("{AUDIT}?request_id={rq}&request_id={rq}"),
            format!("{AUDIT}?request_id={rq}&page_size=1"),
            format!("{AUDIT}?kind=con.admin.role_changed"),
            format!("{AUDIT}?request_id"),
        ] {
            let (st, body) = ask(get(&target, Some(&a_token))).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{target}: {body}"
            );
        }

        // NO AUDIT: none of the lookups above wrote a C1 record
        assert_eq!(c1_len(), before);
        server.abort();
        let _ = server.await;
    });
    let _ = std::fs::remove_dir_all(&d);
}
