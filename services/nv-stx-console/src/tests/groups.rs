//! WP-D3-29 task 5, end to end over loopback TLS: `/v1/system/device-groups` (nv-stx3's SEAM-23 rulings D329g-R1..R8,
//! 8 November 2026).
//!
//! - AUTHZ: DENY a read-only administrator's create, rename and delete (`AUZ_DENIED`, 403, nothing written); ALLOW its
//!   list and get, and `console.admin`'s create, rename and delete.
//! - REVISION: a missing `If-Match` is 428 and a stale one 412, each with nothing written.
//! - NAMES: a duplicate is 409 `CON_LOGIN_TAKEN`, a bad name `ERR_MALFORMED_MESSAGE`; the 256th group is created and
//!   the 257th is `ERR_LIMIT_EXCEEDED`.
//! - MEMBERS: derived from the devices' `groups`; a device PATCH naming an unknown group is refused with nothing written.
//! - DELETE: refused while a device names the group (`CON_TARGET_INELIGIBLE`, 409, nothing written); allowed once the
//!   device's PATCH removes it.
//! - DURABILITY: a reopened store has the same groups, and a deleted one stays gone.
//! - AUDIT: one C1 `con.device_group.changed` (action 29) per accepted write, none for a refusal: the administrator
//!   (in its session) as the actor, the group as the target and the change in `ConDeviceGroupChanged`.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{DeviceGroupId, NodeId, PrincipalId};

use super::dev::device;
use super::enroll::{get, post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::groups::{AUDIT_DEVICE_GROUP_CHANGED, DEVICE_GROUPS_PATH, MAX_DEVICE_GROUPS};
use crate::store::groups::DeviceGroup;
use crate::store::tests::{c1_view, scratch};
use crate::store::{ConsoleStore, JOURNAL_FILE, Rec, TxnError};
use crate::{TLS_CERT_FILE, init, prepare};

const DEVICES: &str = "/v1/system/registered-devices";
const R_PASSWORD: &str = "a different long passphrase";

/// A request with an optional `If-Match` and a JSON body (`None`: no body).
fn req(
    method: &str,
    path: &str,
    auth: &str,
    if_match: Option<&str>,
    body: Option<&serde_json::Value>,
) -> String {
    let body = body.map_or_else(String::new, ToString::to_string);
    let if_match = if_match.map_or_else(String::new, |m| format!("if-match: {m}\r\n"));
    format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\n{if_match}\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn named(n: &str) -> serde_json::Value {
    serde_json::json!({ "name": n })
}

fn seed_devices(d: &std::path::Path, nodes: &[&str]) {
    let s = ConsoleStore::open(d).unwrap();
    let seeded: Result<(), TxnError<()>> = s.transact(|_| {
        Ok((
            nodes
                .iter()
                .map(|n| Rec::Device(device(n, &["observe"])))
                .collect(),
            (),
        ))
    });
    assert!(seeded.is_ok());
}

#[test]
#[allow(clippy::too_many_lines)]
fn device_groups_are_admin_written_read_only_read_and_never_deleted_under_a_device() {
    let d = scratch("groups");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let a = NodeId::from_bytes([0x51; 16]).unwrap().to_text();
    seed_devices(&d, &[&a]);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (gp, prod) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |r: String| ask(&c, addr, r);
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        // each C1 record of a group write: (kind, change code, group, action, actor, actor's session present)
        let audits = || {
            let kind = nv_stx_telemetry::audit::kinds::lookup(AUDIT_DEVICE_GROUP_CHANGED)
                .unwrap()
                .name;
            assert_eq!(kind, "con.device_group.changed");
            held.store()
                .read(c1_view)
                .unwrap()
                .into_iter()
                .filter(|a| a.kind == kind)
                .map(|a| {
                    // the group is the target, in the system scope, never a node's
                    assert_eq!((a.resource_kind.as_str(), a.node.as_deref()), ("console_device_group", None), "{a:?}");
                    let change = match a.event.details.as_ref().and_then(|d| d.details.as_ref()) {
                        Some(Details::ConDeviceGroupChanged(x)) => x.change,
                        other => panic!("details {other:?}"),
                    };
                    let group = DeviceGroupId::from_bytes(<[u8; 16]>::try_from(&a.resource_id[..]).unwrap())
                        .unwrap()
                        .to_text();
                    (a.kind, change, group, a.action, a.principal, a.session.is_some())
                })
                .collect::<Vec<_>>()
        };
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let admin_id = val(&body)["session"]["principal"]["principal_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(PrincipalId::parse_text(&admin_id).is_ok(), "{body}");
        let item = |gp: &str| format!("{DEVICE_GROUPS_PATH}/{gp}");

        // a read-only administrator who can act (its must_change cleared, so only its role refuses it)
        let (st, body) = ask(post(
            "/v1/system/console-administrators",
            Some(&admin),
            &serde_json::json!({"login": "r-reader", "password": R_PASSWORD, "role": "console.read-only"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let r_id = PrincipalId::parse_text(val(&body)["principal_id"].as_str().unwrap()).unwrap();
        held.store().set_must_change(r_id, false).unwrap();
        let (_, body) = ask(login("r-reader", R_PASSWORD)).await.unwrap();
        let reader = val(&body)["access_token"].as_str().unwrap().to_owned();

        // ALLOW: console.admin creates "lab"
        let (st, body) = ask(req("POST", DEVICE_GROUPS_PATH, &admin, None, Some(&named("lab"))))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        let gp = v["device_group_id"].as_str().unwrap().to_owned();
        assert!(DeviceGroupId::parse_text(&gp).is_ok(), "{body}");
        assert_eq!(
            (v["name"].clone(), v["revision"].clone(), v["etag"].clone(), v["members"].clone()),
            (
                serde_json::json!("lab"),
                serde_json::json!(1),
                serde_json::json!("\"r1\""),
                serde_json::json!([])
            ),
            "{body}"
        );

        // DENY: the read-only administrator's create, rename and delete; nothing is written
        let before = journal();
        for r in [
            req("POST", DEVICE_GROUPS_PATH, &reader, None, Some(&named("ro"))),
            req("PATCH", &item(&gp), &reader, Some("\"r1\""), Some(&named("ro"))),
            req("DELETE", &item(&gp), &reader, Some("\"r1\""), None),
        ] {
            let (st, body) = ask(r).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        }
        assert_eq!(journal(), before, "a refused write wrote");
        // ALLOW: its list and get
        let (st, body) = ask(get(DEVICE_GROUPS_PATH, Some(&reader))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["items"][0]["device_group_id"], gp.as_str());
        let (st, body) = ask(get(&item(&gp), Some(&reader))).await.unwrap();
        assert_eq!((st, val(&body)["name"].clone()), (200, serde_json::json!("lab")));

        // DENY: a missing If-Match (428) and a stale one (412), on rename and delete; nothing is written
        let before = journal();
        for (m, want) in [
            (None, (428, "ERR_PRECONDITION_REQUIRED")),
            (Some("\"r2\""), (412, "ERR_REVISION_CONFLICT")),
            (Some("r1"), (412, "ERR_REVISION_CONFLICT")),
        ] {
            for r in [
                req("PATCH", &item(&gp), &admin, m, Some(&named("lab2"))),
                req("DELETE", &item(&gp), &admin, m, None),
            ] {
                let (st, body) = ask(r).await.unwrap();
                assert_eq!((st, code(&body).as_str()), want, "{m:?}: {body}");
            }
        }
        assert_eq!(journal(), before, "a refused write wrote");
        // DENY: a duplicate name (create and rename) and bad names
        let (st, body) = ask(req("POST", DEVICE_GROUPS_PATH, &admin, None, Some(&named("prod"))))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let prod = val(&body)["device_group_id"].as_str().unwrap().to_owned();
        let after_prod = journal();
        let (st, body) = ask(req("POST", DEVICE_GROUPS_PATH, &admin, None, Some(&named("lab"))))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (409, "CON_LOGIN_TAKEN"), "{body}");
        let (st, body) = ask(req("PATCH", &item(&prod), &admin, Some("\"r1\""), Some(&named("lab"))))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (409, "CON_LOGIN_TAKEN"), "{body}");
        let long = "a".repeat(64);
        for bad in ["", "Lab", "-lab", ".x", "a b", "lab/x", long.as_str()] {
            let (st, body) = ask(req("POST", DEVICE_GROUPS_PATH, &admin, None, Some(&named(bad))))
                .await
                .unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{bad:?}: {body}"
            );
        }
        assert_eq!(journal(), after_prod, "a refused write wrote");

        // ALLOW: rename lab to lab-1 at r1 answers r2
        let (st, body) = ask(req("PATCH", &item(&gp), &admin, Some("\"r1\""), Some(&named("lab-1"))))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            (val(&body)["name"].clone(), val(&body)["etag"].clone()),
            (serde_json::json!("lab-1"), serde_json::json!("\"r2\""))
        );
        // the list is sorted by name
        let (_, body) = ask(get(DEVICE_GROUPS_PATH, Some(&admin))).await.unwrap();
        let names: Vec<_> = val(&body)["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(names, ["lab-1", "prod"]);

        // MEMBERS: a device PATCH naming an unknown group is refused and writes nothing
        let device = format!("{DEVICES}/{a}");
        let unknown = DeviceGroupId::from_bytes([0x52; 16]).unwrap().to_text();
        let before = journal();
        let (st, body) = ask(req(
            "PATCH",
            &device,
            &admin,
            Some("\"r1\""),
            Some(&serde_json::json!({"groups": [gp, unknown]})),
        ))
        .await
        .unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");
        assert_eq!(journal(), before);
        // ... naming lab-1 makes the device its member
        let (st, body) = ask(req(
            "PATCH",
            &device,
            &admin,
            Some("\"r1\""),
            Some(&serde_json::json!({"groups": [gp]})),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (_, body) = ask(get(&item(&gp), Some(&reader))).await.unwrap();
        assert_eq!(val(&body)["members"], serde_json::json!([a]), "{body}");

        // DENY: a group a device names is not deleted; nothing is written
        let before = journal();
        let (st, body) = ask(req("DELETE", &item(&gp), &admin, Some("\"r2\""), None))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (409, "CON_TARGET_INELIGIBLE"), "{body}");
        assert_eq!(journal(), before);
        // ALLOW: once the device's PATCH removes it, the delete passes and the group is gone
        let (st, body) = ask(req(
            "PATCH",
            &device,
            &admin,
            Some("\"r2\""),
            Some(&serde_json::json!({"groups": []})),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = ask(req("DELETE", &item(&gp), &admin, Some("\"r2\""), None))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["deleted"], true, "{body}");
        let (st, _) = ask(get(&item(&gp), Some(&admin))).await.unwrap();
        assert_eq!(st, 404);
        // a deleted group is unknown to a device PATCH too
        let (st, body) = ask(req(
            "PATCH",
            &device,
            &admin,
            Some("\"r3\""),
            Some(&serde_json::json!({"groups": [gp]})),
        ))
        .await
        .unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");

        // AUDIT: create lab, create prod, rename, delete; none for the refusals
        // (change codes: 1 created, 2 renamed, 3 deleted; every one by root-admin in its session)
        let by = || Some(admin_id.clone());
        let kind = "con.device_group.changed";
        assert_eq!(
            audits(),
            vec![
                (kind, 1, gp.clone(), 29, by(), true),
                (kind, 1, prod.clone(), 29, by(), true),
                (kind, 2, gp.clone(), 29, by(), true),
                (kind, 3, gp.clone(), 29, by(), true),
            ]
        );
        server.abort();
        (gp, prod)
    });
    // DURABILITY: the reopened store has prod live and the deleted group still gone
    drop(rt);
    let s = ConsoleStore::open(&d).unwrap();
    let (live, deleted) = s
        .read(|e| {
            (
                e.live_device_groups()
                    .map(|g| (g.id.clone(), g.name.clone()))
                    .collect::<Vec<_>>(),
                e.device_group(&gp).is_none(),
            )
        })
        .unwrap();
    assert_eq!(live, vec![(prod, "prod".to_owned())]);
    assert!(deleted, "a deleted group came back");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_256th_group_is_created_and_the_257th_is_over_the_limit() {
    let d = scratch("groups-limit");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    {
        let s = ConsoleStore::open(&d).unwrap();
        // 255 live groups and one tombstone, which does not count
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                (0..MAX_DEVICE_GROUPS)
                    .map(|i| {
                        let mut b = [0x60; 16];
                        b[15] = u8::try_from(i % 256).unwrap();
                        b[14] = 0x61;
                        Rec::Group(DeviceGroup {
                            id: DeviceGroupId::from_bytes(b).unwrap().to_text(),
                            name: format!("g{i}"),
                            revision: 1,
                            created_unix_ms: 0,
                            deleted: i == 0,
                        })
                    })
                    .collect(),
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |r: String| ask(&c, addr, r);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        // ALLOW: the 256th live group; the tombstoned g0's name is free again
        let (st, body) = ask(req(
            "POST",
            DEVICE_GROUPS_PATH,
            &admin,
            None,
            Some(&named("g0")),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        // DENY: the 257th
        let before = std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let (st, body) = ask(req(
            "POST",
            DEVICE_GROUPS_PATH,
            &admin,
            None,
            Some(&named("one-more")),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_LIMIT_EXCEEDED"),
            "{body}"
        );
        assert_eq!(std::fs::read(d.join(JOURNAL_FILE)).unwrap().len(), before);
        let (_, body) = ask(get(DEVICE_GROUPS_PATH, Some(&admin))).await.unwrap();
        assert_eq!(
            val(&body)["items"].as_array().unwrap().len(),
            MAX_DEVICE_GROUPS
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
