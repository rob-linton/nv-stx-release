//! WP-D1-01 T5a, end to end over loopback TLS: `PATCH /v1/system/registered-devices/{device_id}` (labels and groups,
//! SEAM-23 §3.15.1 and §11) and the registry list's `label` and `group` filters.
//!
//! - DENY, each leaving the record unchanged (read back at revision 1 with no labels or groups):
//!   - no credential or a node's token is 401; a session under `must_change` is 403 `AUZ_DENIED`;
//!   - no `If-Match` is 428 `ERR_PRECONDITION_REQUIRED`; another revision, an unquoted one or two headers are 412
//!     `ERR_REVISION_CONFLICT`;
//!   - 33 labels, a malformed label key or value, a group that is not a `gp_` ID, an unknown `delegated_actions`
//!     group or an empty patch is `ERR_MALFORMED_MESSAGE`; an unknown device is the concealed 404.
//! - ALLOW: a PATCH at `"r1"` answers revision 2 with the labels and groups; the old revision is then stale; the list
//!   filtered by a label, a group or both returns exactly the patched device; the change survives a store reopen.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::{DeviceGroupId, NodeId, PrincipalId};

use super::dev::device;
use super::enroll::{get, val};
use super::{PASSWORD, ask, client, code, login, node_token};
use crate::store::tests::scratch;
use crate::store::{ConsoleStore, Rec, TxnError};
use crate::{TLS_CERT_FILE, init, prepare};

const DEVICES: &str = "/v1/system/registered-devices";

fn patch(path: &str, auth: Option<&str>, if_match: &[&str], body: &serde_json::Value) -> String {
    let body = body.to_string();
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    let if_match: String = if_match
        .iter()
        .map(|m| format!("if-match: {m}\r\n"))
        .collect();
    format!(
        "PATCH {path} HTTP/1.1\r\nhost: localhost\r\n{auth}{if_match}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The node IDs of a list body's items.
fn nodes(body: &str) -> Vec<String> {
    val(body)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["node_id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_patch_needs_the_current_revision_and_an_admin_and_the_list_filters_by_its_labels_and_groups() {
    let d = scratch("registry");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let a = NodeId::from_bytes([0x41; 16]).unwrap().to_text();
    let b = NodeId::from_bytes([0x42; 16]).unwrap().to_text();
    let lab = DeviceGroupId::from_bytes([0x43; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&a, &["observe"])),
                    Rec::Device(device(&b, &["observe"])),
                    // WP-D3-29 R5: a device may name only a group the console holds
                    Rec::Group(crate::store::groups::DeviceGroup {
                        id: lab.clone(),
                        name: "lab".to_owned(),
                        revision: 1,
                        created_unix_ms: 0,
                        deleted: false,
                    }),
                ],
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
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let admin_id = PrincipalId::parse_text(
            val(&body)["session"]["principal"]["principal_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let node = node_token();
        let item = format!("{DEVICES}/{a}");
        let good = serde_json::json!({"labels": {"rack": "r12", "env": "lab"}, "groups": [lab]});
        let unchanged = || async {
            let (st, body) = ask(get(&item, Some(&admin))).await.unwrap();
            assert_eq!(st, 200, "{body}");
            let v = val(&body);
            assert_eq!(
                (
                    v["revision"].clone(),
                    v["labels"].clone(),
                    v["groups"].clone()
                ),
                (
                    serde_json::json!(1),
                    serde_json::json!({}),
                    serde_json::json!([])
                ),
                "{body}"
            );
        };
        unchanged().await;

        // DENY: no credential or a node's token
        for t in [None, Some(node.as_str())] {
            let (st, body) = ask(patch(&item, t, &["\"r1\""], &good)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (401, "AUZ_TOKEN_INVALID"),
                "{body}"
            );
        }
        // DENY: a missing, stale, unquoted or repeated If-Match
        let (st, body) = ask(patch(&item, Some(&admin), &[], &good)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (428, "ERR_PRECONDITION_REQUIRED"),
            "{body}"
        );
        for m in [&["\"r2\""][..], &["r1"], &["\"r1\"", "\"r1\""]] {
            let (st, body) = ask(patch(&item, Some(&admin), m, &good)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (412, "ERR_REVISION_CONFLICT"),
                "{m:?}: {body}"
            );
        }
        // DENY: over 32 labels, a malformed key or value, a group that is no gp_ ID, an unknown delegated_actions group, an empty patch
        let many: BTreeMap<String, String> =
            (0..33).map(|i| (format!("k{i}"), "v".to_owned())).collect();
        for bad in [
            serde_json::json!({"labels": many}),
            serde_json::json!({"labels": {"Rack": "r12"}}),
            serde_json::json!({"labels": {"rack": "r 12"}}),
            serde_json::json!({"groups": ["engineering"]}),
            serde_json::json!({"groups": [a.clone()]}),
            serde_json::json!({"delegated_actions": ["bogus"]}),
            serde_json::json!({}),
        ] {
            let (st, body) = ask(patch(&item, Some(&admin), &["\"r1\""], &bad))
                .await
                .unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{bad}: {body}"
            );
        }
        // DENY: a session under must_change
        held.store().set_must_change(admin_id, true).unwrap();
        let (st, body) = ask(patch(&item, Some(&admin), &["\"r1\""], &good))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        held.store().set_must_change(admin_id, false).unwrap();
        // DENY: an unknown device
        let unknown = format!(
            "{DEVICES}/{}",
            NodeId::from_bytes([0x44; 16]).unwrap().to_text()
        );
        let (st, _) = ask(patch(&unknown, Some(&admin), &["\"r1\""], &good))
            .await
            .unwrap();
        assert_eq!(st, 404);
        unchanged().await;

        // ALLOW: the PATCH at r1 answers r2; r1 is then stale
        let (st, body) = ask(patch(&item, Some(&admin), &["\"r1\""], &good))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!(v["revision"], 2, "{body}");
        assert_eq!(
            v["labels"],
            serde_json::json!({"env": "lab", "rack": "r12"}),
            "{body}"
        );
        assert_eq!(v["groups"], serde_json::json!([lab]), "{body}");
        let (st, body) = ask(patch(
            &item,
            Some(&admin),
            &["\"r1\""],
            &serde_json::json!({"labels": {}}),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (412, "ERR_REVISION_CONFLICT"),
            "{body}"
        );

        // ALLOW: the filtered list returns exactly the patched device
        for q in [
            "?label=rack:r12".to_owned(),
            format!("?group={lab}"),
            format!("?label=rack:r12&label=env:lab&group={lab}"),
        ] {
            let (st, body) = ask(get(&format!("{DEVICES}{q}"), Some(&admin)))
                .await
                .unwrap();
            assert_eq!((st, nodes(&body)), (200, vec![a.clone()]), "{q}: {body}");
        }
        let (_, body) = ask(get(
            &format!("{DEVICES}?label=rack:r12&label=env:prod"),
            Some(&admin),
        ))
        .await
        .unwrap();
        assert!(nodes(&body).is_empty(), "{body}");
        let (_, body) = ask(get(DEVICES, Some(&admin))).await.unwrap();
        assert_eq!(nodes(&body).len(), 2, "{body}");
        for q in ["?bogus=1", "?label=nocolon", "?group=engineering"] {
            let (st, body) = ask(get(&format!("{DEVICES}{q}"), Some(&admin)))
                .await
                .unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{q}: {body}"
            );
        }
        server.abort();
    });
    // the change is durable: a reopened store has it (the runtime, and with it the serving console, is gone)
    drop(rt);
    let s = ConsoleStore::open(&d).unwrap();
    let (labels, groups, revision) = s
        .read(|e| {
            e.device(&a)
                .map(|x| (x.labels.clone(), x.groups.clone(), x.revision()))
        })
        .unwrap()
        .unwrap();
    assert_eq!(labels.get("rack").map(String::as_str), Some("r12"));
    assert_eq!((groups, revision), (vec![lab], 2));
    let _ = std::fs::remove_dir_all(&d);
}
