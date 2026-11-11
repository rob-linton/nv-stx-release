//! WP-D3-29 task 2 slice 1, end to end over loopback TLS: `/v1/system/package-sources` (nv-stx3's SEAM-23 rulings
//! D329s-R1..R9, 8 November 2026).
//!
//! - AUTHZ: DENY a read-only administrator on every route and a `must_change` administrator's writes (`AUZ_DENIED`,
//!   403, nothing written); ALLOW `console.admin` on every route.
//! - WRITE-ONLY: a create with `credential_ref` answers `credential_set: true` and no `credential_ref` member; neither
//!   the list, the get, the audit records nor the journal's audit family carries the name.
//! - CREDENTIAL FILE: DENY absent, a symlink, mode 0640, a directory, `../x`, `/etc/passwd`, a symlinked
//!   `sources/credentials` and a symlinked `sources` (each holding a valid 0600 file), nothing written; ALLOW a 0600
//!   regular file, at create and at PATCH.
//! - URL RULES: DENY `http://`, userinfo, a host outside `allowed_hosts`, a query, an IP literal in `allowed_hosts`,
//!   an unknown member and a `tls_trust` other than `system`; ALLOW a valid `https://` URL with the defaults filled.
//! - REVISION: a missing `If-Match` is 428 and a stale one 412, nothing written.
//! - LIMITS: the 32nd source is created and the 33rd is `ERR_LIMIT_EXCEEDED`.
//! - DURABILITY: a reopened store has the same sources and a deleted one stays gone; a damaged `0xC012` record fails
//!   the open.
//! - AUDIT (nv-stx3's SEAM-18 owner ruling, 9 November 2026): one C1 `con.source.changed` (0x000B0013, action 34) per
//!   accepted write, none for a refusal and no legacy `0xC00C` record: the administrator (in its session) as the
//!   actor, the source as the target (system scope, `package_source`) and in `ConSourceChanged` with the change
//!   (1 created, 2 updated, 3 deleted); no C1 byte carries the credential reference, the URL or a host.
//! - FAILED BATCH: DENY a create whose batch write fails (never a success): neither the source nor its C1 record
//!   is in the state, the journal or a reopened store; ALLOW a create after the reopen, with both.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_journal::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{PackageSourceId, PrincipalId};

use super::enroll::{get, post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::sources::{
    AUDIT_SOURCE_CHANGED, AUDIT_SOURCE_CHANGED_ACTION, CREDENTIALS_DIR, MAX_PACKAGE_SOURCES,
    PACKAGE_SOURCES_PATH, SOURCES_DIR,
};
use crate::store::sources::{PackageSource, SourceKind};
use crate::store::tests::{BOOT_A, BOOT_B, c1_view, scratch};
use crate::store::{
    ConsoleStore, ConsoleStoreError, JOURNAL_FILE, REC_AUDIT, REC_PACKAGE_SOURCE, Rec, TxnError,
    set_boot_id_for_test,
};
use crate::{TLS_CERT_FILE, init, prepare};

const R_PASSWORD: &str = "a different long passphrase";
/// The credential file's name; it must appear in no answer, audit record or log.
const CRED: &str = "registry-cred.v1";
/// Stand-in bytes for the operator's secret (never printed).
const CRED_BYTES: &[u8] = b"stand-in-not-a-secret";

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

fn doc() -> serde_json::Value {
    serde_json::json!({
        "kind": "oci_registry",
        "base_url": "https://reg.example.com/v2",
        "allowed_hosts": ["reg.example.com", "cdn.example.com"],
    })
}

fn with(mut d: serde_json::Value, k: &str, v: serde_json::Value) -> serde_json::Value {
    d[k] = v;
    d
}

/// `<state>/sources/credentials/<name>` at `mode`.
fn place(state: &Path, name: &str, mode: u32) {
    let dir = state.join(SOURCES_DIR).join(CREDENTIALS_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    // every directory on the walk is the console's and 0700, whatever the umask (slice 1b)
    for d in [state.to_path_buf(), state.join(SOURCES_DIR), dir.clone()] {
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let f = dir.join(name);
    std::fs::write(&f, CRED_BYTES).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn cred(name: &str) -> serde_json::Value {
    serde_json::json!({ "file": name })
}

/// One C1 `con.source.changed` record: (change code, source `po`, action, actor, actor's session present).
type SourceAudit = (u32, String, u32, Option<String>, bool);

/// Each C1 `con.source.changed` record in `s`, in chain order, after checking that it succeeded, that its target is
/// the source in the system scope and that its details name that same source. Also checks that no legacy `0xC00C`
/// record of the name exists (a legacy audit record is no longer written).
fn source_audits(s: &ConsoleStore) -> Vec<SourceAudit> {
    let kind = nv_stx_telemetry::audit::kinds::lookup(AUDIT_SOURCE_CHANGED)
        .unwrap()
        .name;
    assert_eq!(kind, "con.source.changed");
    assert_eq!(AUDIT_SOURCE_CHANGED, 0x000B_0013);
    let legacy = s
        .read(|e| e.audit.iter().filter(|r| r.kind == kind).count())
        .unwrap();
    assert_eq!(legacy, 0, "a legacy audit record of {kind} was written");
    s.read(c1_view)
        .unwrap()
        .into_iter()
        .filter(|a| a.kind == kind)
        .map(|a| {
            assert_eq!(
                (
                    a.resource_kind.as_str(),
                    a.node.as_deref(),
                    a.denied.as_deref()
                ),
                ("package_source", None, None),
                "{a:?}"
            );
            let (sid, change) = match a.event.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::ConSourceChanged(x)) => (x.source_id.clone(), x.change),
                other => panic!("details {other:?}"),
            };
            assert_eq!(
                sid, a.resource_id,
                "the details name another source than the target"
            );
            let po = PackageSourceId::from_bytes(<[u8; 16]>::try_from(&sid[..]).unwrap())
                .unwrap()
                .to_text();
            (change, po, a.action, a.principal, a.session.is_some())
        })
        .collect()
}

/// Every C1 event of `s`, its encoded bytes concatenated.
fn c1_bytes(s: &ConsoleStore) -> Vec<u8> {
    s.read(|e| e.c1.iter().flat_map(|r| r.event.clone()).collect())
        .unwrap()
}

/// A console on `d` behind loopback TLS, and the token of `root-admin`.
macro_rules! serve {
    ($d:expr, $console:ident, $ask:ident, $admin:ident, $server:ident, $c:ident, $addr:ident) => {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let $addr: SocketAddr = listener.local_addr().unwrap();
        let ($console, cfg) = prepare($d, $addr, None, PasswordPolicy::FLOOR).unwrap();
        let $server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            std::sync::Arc::clone(&$console),
        ));
        let $c = client(
            &std::fs::read($d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let $ask = |r: String| ask(&$c, $addr, r);
        let (_, body) = $ask(login("root-admin", PASSWORD)).await.unwrap();
        let $admin = val(&body)["access_token"].as_str().unwrap().to_owned();
    };
}

#[test]
#[allow(clippy::too_many_lines)]
fn package_sources_are_admin_only_write_only_and_durable() {
    let d = scratch("sources");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    place(&d, CRED, 0o600);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (po, kept) = rt.block_on(async {
        serve!(&d, console, ask, admin, server, c, addr);
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap();
        let audits = || source_audits(console.store());
        let item = |po: &str| format!("{PACKAGE_SOURCES_PATH}/{po}");
        // root-admin's principal: the actor every accepted write must name
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin_id = val(&body)["session"]["principal"]["principal_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(PrincipalId::parse_text(&admin_id).is_ok(), "{body}");

        // a read-only administrator who can act (must_change cleared, so only its role refuses it)
        let (st, body) = ask(post(
            "/v1/system/console-administrators",
            Some(&admin),
            &serde_json::json!({"login": "r-reader", "password": R_PASSWORD, "role": "console.read-only"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let r_id = PrincipalId::parse_text(val(&body)["principal_id"].as_str().unwrap()).unwrap();
        console.store().set_must_change(r_id, false).unwrap();
        let (_, body) = ask(login("r-reader", R_PASSWORD)).await.unwrap();
        let reader = val(&body)["access_token"].as_str().unwrap().to_owned();

        // ALLOW: console.admin creates a source with a credential reference; the defaults are filled
        let (st, body) = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&with(doc(), "credential_ref", cred(CRED))),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        let po = v["id"].as_str().unwrap().to_owned();
        assert!(PackageSourceId::parse_text(&po).is_ok(), "{body}");
        assert_eq!(
            (
                v["kind"].clone(),
                v["max_redirects"].clone(),
                v["max_artifact_bytes"].clone(),
                v["max_concurrent_downloads"].clone(),
                v["tls_trust"].clone(),
                v["credential_set"].clone(),
                v["revision"].clone(),
                v["etag"].clone(),
            ),
            (
                serde_json::json!("oci_registry"),
                serde_json::json!(3),
                serde_json::json!(2_147_483_648_u64),
                serde_json::json!(4),
                serde_json::json!("system"),
                serde_json::json!(true),
                serde_json::json!(1),
                serde_json::json!("\"r1\""),
            ),
            "{body}"
        );
        // WRITE-ONLY: no credential_ref member, and the name is nowhere in the answer, the list or the get
        assert!(v.get("credential_ref").is_none(), "{body}");
        assert!(!body.contains(CRED), "the create answer names the credential");
        let (st, list) = ask(get(PACKAGE_SOURCES_PATH, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{list}");
        assert_eq!(val(&list)["items"][0]["credential_set"], true, "{list}");
        assert!(!list.contains(CRED) && !list.contains("credential_ref"), "{list}");
        let (st, one) = ask(get(&item(&po), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&one)["id"].clone()), (200, serde_json::json!(po)));
        assert!(!one.contains(CRED) && !one.contains("credential_ref"), "{one}");

        // DENY: the read-only administrator on every route; nothing is written
        let before = journal().len();
        for r in [
            req("POST", PACKAGE_SOURCES_PATH, &reader, None, Some(&doc())),
            req("GET", PACKAGE_SOURCES_PATH, &reader, None, None),
            req("GET", &item(&po), &reader, None, None),
            req("PATCH", &item(&po), &reader, Some("\"r1\""), Some(&serde_json::json!({"max_redirects": 1}))),
            req("DELETE", &item(&po), &reader, Some("\"r1\""), None),
        ] {
            let (st, body) = ask(r).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        }
        assert_eq!(journal().len(), before, "a refused request wrote");

        // DENY: a console.admin under must_change cannot create, patch or delete; nothing is written
        let (st, body) = ask(post(
            "/v1/system/console-administrators",
            Some(&admin),
            &serde_json::json!({"login": "m-admin", "password": R_PASSWORD, "role": "console.admin"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let m_id = PrincipalId::parse_text(val(&body)["principal_id"].as_str().unwrap()).unwrap();
        console.store().set_must_change(m_id, false).unwrap();
        let (_, body) = ask(login("m-admin", R_PASSWORD)).await.unwrap();
        let m_admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        console.store().set_must_change(m_id, true).unwrap();
        let before = journal().len();
        for r in [
            req("POST", PACKAGE_SOURCES_PATH, &m_admin, None, Some(&doc())),
            req("PATCH", &item(&po), &m_admin, Some("\"r1\""), Some(&serde_json::json!({"max_redirects": 1}))),
            req("DELETE", &item(&po), &m_admin, Some("\"r1\""), None),
        ] {
            let (st, body) = ask(r).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        }
        assert_eq!(journal().len(), before, "a refused request wrote");

        // DENY: the URL and document rules; nothing is written
        let before = journal().len();
        for bad in [
            with(doc(), "base_url", serde_json::json!("http://reg.example.com/v2")),
            with(doc(), "base_url", serde_json::json!("https://u:p@reg.example.com/")),
            with(doc(), "base_url", serde_json::json!("https://other.example.com/")),
            with(doc(), "base_url", serde_json::json!("https://reg.example.com/v2?tag=latest")),
            with(doc(), "allowed_hosts", serde_json::json!(["reg.example.com", "10.0.0.1"])),
            // slice 1b (#1423 review MED-1): every numeric IPv4 form a URL parser or inet_aton reads
            with(doc(), "allowed_hosts", serde_json::json!(["reg.example.com", "0x7f000001"])),
            with(doc(), "allowed_hosts", serde_json::json!(["reg.example.com", "a.0x1"])),
            with(doc(), "allowed_hosts", serde_json::json!(["reg.example.com", "0x"])),
            with(doc(), "allowed_hosts", serde_json::json!(["reg.example.com", "10.0.0.0xa"])),
            with(doc(), "allowed_hosts", serde_json::json!(["reg.example.com", "0177.0.0.1"])),
            with(doc(), "allowed_hosts", serde_json::json!(["reg.example.com", "2130706433"])),
            with(doc(), "allowed_hosts", serde_json::json!(["reg.example.com", "127.1"])),
            serde_json::json!({
                "kind": "oci_registry",
                "base_url": "https://0x7f000001/v2",
                "allowed_hosts": ["0x7f000001"],
            }),
            with(doc(), "allowed_hosts", serde_json::json!(["*.example.com", "reg.example.com"])),
            with(doc(), "allowed_hosts", serde_json::json!([])),
            with(doc(), "max_redirects", serde_json::json!(6)),
            with(doc(), "max_concurrent_downloads", serde_json::json!(0)),
            with(doc(), "max_artifact_bytes", serde_json::json!(2_147_483_649_u64)),
            with(doc(), "bandwidth_limit_bytes_per_s", serde_json::json!(0)),
            with(doc(), "tls_trust", serde_json::json!("ca-file")),
            with(doc(), "kind", serde_json::json!("ftp")),
            with(doc(), "password", serde_json::json!("x")),
            with(doc(), "id", serde_json::json!(po)),
        ] {
            let (st, body) = ask(req("POST", PACKAGE_SOURCES_PATH, &admin, None, Some(&bad))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{bad}: {body}");
        }
        assert_eq!(journal().len(), before, "a refused create wrote");
        // ALLOW: a plain https:// URL with a port, no credential, the limits at their bounds
        let (st, body) = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&serde_json::json!({
                "kind": "https_directory",
                "base_url": "https://cdn.example.com:8443/releases",
                "allowed_hosts": ["cdn.example.com"],
                "max_redirects": 0,
                "max_artifact_bytes": 1,
                "max_concurrent_downloads": 1,
                "bandwidth_limit_bytes_per_s": 1,
                "tls_trust": "system",
            })),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        assert_eq!(val(&body)["credential_set"], false, "{body}");
        let kept = val(&body)["id"].as_str().unwrap().to_owned();

        // DENY: a missing If-Match (428) and a stale one (412), on PATCH and DELETE; nothing is written
        let before = journal().len();
        for (m, want) in [
            (None, (428, "ERR_PRECONDITION_REQUIRED")),
            (Some("\"r2\""), (412, "ERR_REVISION_CONFLICT")),
            (Some("r1"), (412, "ERR_REVISION_CONFLICT")),
        ] {
            for r in [
                req("PATCH", &item(&po), &admin, m, Some(&serde_json::json!({"max_redirects": 1}))),
                req("DELETE", &item(&po), &admin, m, None),
            ] {
                let (st, body) = ask(r).await.unwrap();
                assert_eq!((st, code(&body).as_str()), want, "{m:?}: {body}");
            }
        }
        // DENY: a PATCH whose merged result breaks a rule, or that nulls a required member
        for bad in [
            serde_json::json!({"base_url": "https://other.example.com/"}),
            serde_json::json!({"allowed_hosts": ["cdn.example.com"]}),
            serde_json::json!({"kind": null}),
            serde_json::json!({"credential_ref": {"file": "../x"}}),
            serde_json::json!({"secret": "x"}),
        ] {
            let (st, body) = ask(req("PATCH", &item(&po), &admin, Some("\"r1\""), Some(&bad))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{bad}: {body}");
        }
        assert_eq!(journal().len(), before, "a refused write wrote");

        // ALLOW: a PATCH merges (r1 -> r2) and keeps the reference; a null then clears it (r2 -> r3)
        let (st, body) = ask(req(
            "PATCH",
            &item(&po),
            &admin,
            Some("\"r1\""),
            Some(&serde_json::json!({"max_redirects": 5, "allowed_hosts": ["reg.example.com"]})),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!(
            (v["max_redirects"].clone(), v["allowed_hosts"].clone(), v["credential_set"].clone(), v["etag"].clone()),
            (serde_json::json!(5), serde_json::json!(["reg.example.com"]), serde_json::json!(true), serde_json::json!("\"r2\"")),
            "{body}"
        );
        let (st, body) = ask(req("PATCH", &item(&po), &admin, Some("\"r2\""), Some(&serde_json::json!({"credential_ref": null}))))
            .await
            .unwrap();
        assert_eq!((st, val(&body)["credential_set"].clone()), (200, serde_json::json!(false)), "{body}");

        // ALLOW: delete at r3; the source is gone
        let (st, body) = ask(req("DELETE", &item(&po), &admin, Some("\"r3\""), None)).await.unwrap();
        assert_eq!((st, val(&body)["deleted"].clone()), (200, serde_json::json!(true)), "{body}");
        let (st, _) = ask(get(&item(&po), Some(&admin))).await.unwrap();
        assert_eq!(st, 404);
        let (_, list) = ask(get(PACKAGE_SOURCES_PATH, Some(&admin))).await.unwrap();
        assert_eq!(val(&list)["items"].as_array().unwrap().len(), 1, "{list}");
        assert_eq!(val(&list)["items"][0]["id"], kept.as_str(), "{list}");

        // AUDIT: one C1 con.source.changed (action 34) per accepted write, none for a refusal, the administrator in its
        // session as the actor; the change codes are 1 created, 2 updated, 3 deleted
        assert_eq!(AUDIT_SOURCE_CHANGED_ACTION, 34);
        let me = Some(admin_id.clone());
        assert_eq!(
            audits(),
            vec![
                (1, po.clone(), 34, me.clone(), true),
                (1, kept.clone(), 34, me.clone(), true),
                (2, po.clone(), 34, me.clone(), true),
                (2, po.clone(), 34, me.clone(), true),
                (3, po.clone(), 34, me, true),
            ]
        );
        // nothing secret or identifying beyond the IDs: no C1 byte carries the reference, the URL or a host
        let c1 = c1_bytes(console.store());
        for needle in [
            CRED.as_bytes(),
            b"https://".as_slice(),
            b"reg.example.com".as_slice(),
            b"cdn.example.com".as_slice(),
        ] {
            assert!(!contains(&c1, needle), "a C1 record carries {:?}", String::from_utf8_lossy(needle));
        }
        assert!(!contains(&journal(), CRED_BYTES), "the secret's bytes reached the journal");
        server.abort();
        (po, kept)
    });
    // DURABILITY: the reopened store has the kept source live and the deleted one still gone
    drop(rt);
    let s = ConsoleStore::open(&d).unwrap();
    let (live, gone) = s
        .read(|e| {
            (
                e.live_package_sources()
                    .map(|x| x.id.clone())
                    .collect::<Vec<_>>(),
                e.package_source(&po).is_none(),
            )
        })
        .unwrap();
    assert_eq!(live, vec![kept]);
    assert!(gone, "a deleted source came back");
    let _ = std::fs::remove_dir_all(&d);
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
#[allow(clippy::too_many_lines)]
fn only_a_0600_regular_file_owned_by_the_console_beneath_the_state_dir_is_a_credential() {
    let d = scratch("sources-cred");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let creds = d.join(SOURCES_DIR).join(CREDENTIALS_DIR);
    place(&d, "good", 0o600);
    place(&d, "group-read", 0o640);
    std::os::unix::fs::symlink(creds.join("good"), creds.join("linked")).unwrap();
    std::fs::create_dir(creds.join("a-dir")).unwrap();
    // 0600 like a good file, so only the type check refuses it
    std::fs::set_permissions(creds.join("a-dir"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        serve!(&d, console, ask, admin, server, c, addr);
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let create = |name: &str| {
            req(
                "POST",
                PACKAGE_SOURCES_PATH,
                &admin,
                None,
                Some(&with(doc(), "credential_ref", cred(name))),
            )
        };
        // DENY: absent, a symlink, 0640, a directory, a path escape and an absolute path; nothing is written
        let before = journal();
        for name in [
            "absent",
            "linked",
            "group-read",
            "a-dir",
            "../x",
            "/etc/passwd",
        ] {
            let (st, body) = ask(create(name)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{name}: {body}"
            );
            assert!(!body.contains(name), "{name}: the refusal echoes the name");
        }
        // DENY: an unknown member in the reference
        let (st, body) = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&with(
                doc(),
                "credential_ref",
                serde_json::json!({"file": "good", "value": "x"}),
            )),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_MALFORMED_MESSAGE"),
            "{body}"
        );
        assert_eq!(journal(), before, "a refused create wrote");

        // ALLOW: the 0600 regular file, at create and at PATCH
        let (st, body) = ask(create("good")).await.unwrap();
        assert_eq!(
            (st, val(&body)["credential_set"].clone()),
            (201, serde_json::json!(true)),
            "{body}"
        );
        let (st, body) = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&doc()),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let po = val(&body)["id"].as_str().unwrap().to_owned();
        let item = format!("{PACKAGE_SOURCES_PATH}/{po}");
        // DENY at PATCH: the 0640 file; nothing is written
        let before = journal();
        let (st, body) = ask(req(
            "PATCH",
            &item,
            &admin,
            Some("\"r1\""),
            Some(&serde_json::json!({"credential_ref": cred("group-read")})),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_MALFORMED_MESSAGE"),
            "{body}"
        );
        assert_eq!(journal(), before);
        let (st, body) = ask(req(
            "PATCH",
            &item,
            &admin,
            Some("\"r1\""),
            Some(&serde_json::json!({"credential_ref": cred("good")})),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, val(&body)["credential_set"].clone()),
            (200, serde_json::json!(true)),
            "{body}"
        );

        // DENY: a symlinked sources/credentials, then a symlinked sources, each to a directory holding a valid 0600
        // file; ALLOW again once the real directories are back
        let elsewhere = d.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join(CREDENTIALS_DIR)).unwrap();
        for dir in [elsewhere.clone(), elsewhere.join(CREDENTIALS_DIR)] {
            std::fs::write(dir.join("good"), CRED_BYTES).unwrap();
            std::fs::set_permissions(dir.join("good"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let sources = d.join(SOURCES_DIR);
        let real = d.join("real-credentials");
        std::fs::rename(&creds, &real).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &creds).unwrap();
        let before = journal();
        let (st, body) = ask(create("good")).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_MALFORMED_MESSAGE"),
            "symlinked credentials: {body}"
        );
        std::fs::remove_file(&creds).unwrap();
        std::fs::rename(&real, &creds).unwrap();
        let real_sources = d.join("real-sources");
        std::fs::rename(&sources, &real_sources).unwrap();
        std::os::unix::fs::symlink(&real_sources, &sources).unwrap();
        let (st, body) = ask(create("good")).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_MALFORMED_MESSAGE"),
            "symlinked sources: {body}"
        );
        assert_eq!(journal(), before, "a refused create wrote");
        std::fs::remove_file(&sources).unwrap();
        std::fs::rename(&real_sources, &sources).unwrap();
        let (st, body) = ask(create("good")).await.unwrap();
        assert_eq!(st, 201, "{body}");
        // AUDIT: one C1 con.source.changed per accepted write (create, create, PATCH, create), none for a refusal
        let changes: Vec<u32> = source_audits(console.store())
            .into_iter()
            .map(|a| a.0)
            .collect();
        assert_eq!(changes, vec![1, 1, 2, 1]);
        assert!(
            !contains(&c1_bytes(console.store()), b"good"),
            "a C1 record names the credential reference"
        );
        drop(console);
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// FAILED BATCH (SEAM-17 INV-MGT-07, SEAM-18 INV-TEL-02): the source and its C1 record are one batch, so a create whose
/// batch write fails leaves neither, in the state, the journal or a reopened store (DENY); a create after the reopen
/// writes both (ALLOW).
#[test]
fn a_failed_batch_writes_neither_the_source_nor_its_audit() {
    let d = scratch("sources-failed-batch");
    set_boot_id_for_test(&d, BOOT_A);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        serve!(&d, console, ask, admin, server, c, addr);
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap();
        let state = || {
            console
                .store()
                .read(|e| (e.live_package_sources().count(), e.c1.len()))
                .unwrap()
        };
        let (bytes, before) = (journal(), state());
        assert_eq!(before.0, 0);
        // DENY: the batch's write fails as a disk would
        console.store().fail_writes(&d.join(JOURNAL_FILE));
        let answer = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&doc()),
        ))
        .await;
        // Never a success. Product finding (reported, not worked around here): the console renders
        // ERR_OUTCOME_UNKNOWN with no `reconcile`, which SEAM-20 Problem::check refuses (INV-ERR-13,
        // UnknownEffectWithoutReconcile), so today the connection closes with no answer. A rendered answer must
        // be that 5xx problem.
        if let Some((st, body)) = &answer {
            assert_eq!(code(body), "ERR_OUTCOME_UNKNOWN", "{body}");
            assert!((500..600).contains(st), "{st}: {body}");
            assert!(
                !body.contains("\"id\""),
                "a failed create answered a source: {body}"
            );
        }
        // the console still answers, with no source
        let (st, list) = ask(get(PACKAGE_SOURCES_PATH, Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&list)["items"].as_array().unwrap().len()),
            (200, 0),
            "{list}"
        );
        assert_eq!(journal(), bytes, "the failed batch wrote");
        assert_eq!(state(), before, "the failed batch reached the state");
        assert!(source_audits(console.store()).is_empty());
        server.abort();
    });
    drop(rt);
    // DENY: the failed batch poisoned the store for this boot, so a same-boot reopen is refused (nothing replayed)
    assert!(ConsoleStore::open(&d).unwrap().refused());
    // DENY: the reopened store (after a reboot: another boot ID replays the disk) has neither
    set_boot_id_for_test(&d, BOOT_B);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.read(|e| e.live_package_sources().count()).unwrap(), 0);
    assert!(source_audits(&s).is_empty());
    drop(s);
    // ALLOW: after the reopen a create writes the source and its C1 record
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        serve!(&d, console, ask, admin, server, c, addr);
        let (st, body) = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&doc()),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let po = val(&body)["id"].as_str().unwrap().to_owned();
        let audits = source_audits(console.store());
        assert_eq!(audits.len(), 1, "{audits:?}");
        assert_eq!(
            (audits[0].0, audits[0].1.as_str(), audits[0].2, audits[0].4),
            (1, po.as_str(), 34, true)
        );
        assert_eq!(
            console
                .store()
                .read(|e| e.live_package_sources().count())
                .unwrap(),
            1
        );
        server.abort();
    });
    drop(rt);
    // The on-disk oracle: the create's last batch is exactly the 0xC012 source frame (BATCH_START) and its 0xC00C v2
    // C1 frame (BATCH_END), consecutive, so neither is ever applied without the other
    let mut bytes = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    let mut frames = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let Decoded::Ok(f, len) = frame::decode(&bytes[at..]) else {
            panic!("an intact journal decodes");
        };
        frames.push((at, f.record_type, f.payload_version, f.flags, f.seq));
        at += len;
    }
    let [.., source, c1] = frames.as_slice() else {
        panic!("too few frames: {frames:?}");
    };
    assert_eq!(
        (source.1, source.3 & (FLAG_BATCH_START | FLAG_BATCH_END)),
        (REC_PACKAGE_SOURCE, FLAG_BATCH_START),
        "{frames:?}"
    );
    assert_eq!(
        (c1.1, c1.2, c1.3 & (FLAG_BATCH_START | FLAG_BATCH_END), c1.4),
        (REC_AUDIT, 2, FLAG_BATCH_END, source.4 + 1),
        "{frames:?}"
    );
    // DENY (torn batch): a crash after the source's frame and before its C1 frame; the reopened store never applies
    // the source alone, it refuses to open (the store's fail-closed replay rule)
    bytes.truncate(c1.0);
    std::fs::write(d.join(JOURNAL_FILE), &bytes).unwrap();
    assert!(
        matches!(
            ConsoleStore::open(&d),
            Err(ConsoleStoreError::Damaged("torn batch"))
        ),
        "a torn source batch was opened"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Slice 1b (#1423 review LOW-1): every directory on the walk must be the console's and not group- or
/// other-writable, and the file must have one link. A directory owned by another uid needs root to make, so
/// the ownership half is proven on the pure predicate (`api::sources::tests`, `walked_dir_ok`).
#[test]
#[allow(clippy::too_many_lines)]
fn a_writable_parent_or_a_second_link_refuses_the_credential() {
    let d = scratch("sources-cred-walk");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let sources = d.join(SOURCES_DIR);
    let creds = sources.join(CREDENTIALS_DIR);
    place(&d, "good", 0o600);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        serve!(&d, console, ask, admin, server, c, addr);
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let create = |name: &str| {
            req(
                "POST",
                PACKAGE_SOURCES_PATH,
                &admin,
                None,
                Some(&with(doc(), "credential_ref", cred(name))),
            )
        };
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        // DENY: each directory of the walk made group- or other-writable in turn; nothing is written
        let before = journal();
        for (dir, bad) in [
            (&creds, 0o770),
            (&creds, 0o702),
            (&sources, 0o720),
            (&sources, 0o703),
            (&d, 0o770),
            (&d, 0o702),
        ] {
            mode(dir, bad);
            let (st, body) = ask(create("good")).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{} at {bad:o}: {body}",
                dir.display()
            );
            mode(dir, 0o700);
        }
        assert_eq!(journal(), before, "a refused create wrote");
        // ALLOW: the same file once every directory is 0700 again, and a 0750 parent (group read only)
        let (st, body) = ask(create("good")).await.unwrap();
        assert_eq!(st, 201, "{body}");
        mode(&creds, 0o750);
        let (st, body) = ask(create("good")).await.unwrap();
        assert_eq!(st, 201, "0750 credentials dir: {body}");
        mode(&creds, 0o700);

        // ALLOW (#1423 review MED-1): real DNS names whose earlier labels are numeric or hex-like, and a last
        // label that only starts like a number, are names and not IP literals
        let (st, body) = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&serde_json::json!({
                "kind": "oci_registry",
                "base_url": "https://reg-01.example.com/v2",
                "allowed_hosts": ["reg-01.example.com", "0xdeadbeef.example.com", "127.0.0.1x", "10.0x1.example.com"],
            })),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");

        // DENY: a hard link `twin` to `good`; both names refuse while the file has two links
        std::fs::hard_link(creds.join("good"), creds.join("twin")).unwrap();
        let before = journal();
        for name in ["good", "twin"] {
            let (st, body) = ask(create(name)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{name} with two links: {body}"
            );
        }
        assert_eq!(journal(), before, "a refused create wrote");
        // ALLOW: the twin removed, `good` has one link again
        std::fs::remove_file(creds.join("twin")).unwrap();
        let (st, body) = ask(create("good")).await.unwrap();
        assert_eq!(st, 201, "{body}");
        drop(console);
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

fn seeded(i: usize) -> PackageSource {
    let mut b = [0x70; 16];
    b[15] = u8::try_from(i).unwrap();
    PackageSource {
        id: PackageSourceId::from_bytes(b).unwrap().to_text(),
        kind: SourceKind::HttpsDirectory,
        base_url: "https://cdn.example.com/".to_owned(),
        allowed_hosts: vec!["cdn.example.com".to_owned()],
        max_redirects: 3,
        max_artifact_bytes: 1,
        max_concurrent_downloads: 1,
        bandwidth_limit_bytes_per_s: None,
        tls_trust: "system".to_owned(),
        credential_ref: None,
        revision: 1,
        created_unix_ms: 0,
        deleted: i == 0,
    }
}

#[test]
fn the_32nd_source_is_created_and_the_33rd_is_over_the_limit() {
    let d = scratch("sources-limit");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    {
        // 31 live sources and one tombstone, which does not count
        let s = ConsoleStore::open(&d).unwrap();
        let done: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                (0..MAX_PACKAGE_SOURCES)
                    .map(|i| Rec::Source(seeded(i)))
                    .collect(),
                (),
            ))
        });
        assert!(done.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        serve!(&d, console, ask, admin, server, c, addr);
        // ALLOW: the 32nd
        let (st, body) = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&doc()),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        // DENY: the 33rd; nothing is written
        let before = std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let (st, body) = ask(req(
            "POST",
            PACKAGE_SOURCES_PATH,
            &admin,
            None,
            Some(&doc()),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_LIMIT_EXCEEDED"),
            "{body}"
        );
        assert_eq!(std::fs::read(d.join(JOURNAL_FILE)).unwrap().len(), before);
        let (_, body) = ask(get(PACKAGE_SOURCES_PATH, Some(&admin))).await.unwrap();
        assert_eq!(
            val(&body)["items"].as_array().unwrap().len(),
            MAX_PACKAGE_SOURCES
        );
        // AUDIT: the 32nd's C1 record only; the refused 33rd wrote none
        let audits = source_audits(console.store());
        assert_eq!(audits.len(), 1, "{audits:?}");
        assert_eq!((audits[0].0, audits[0].2), (1, 34));
        drop(console);
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// The journal of `d` with one more single-frame batch of `payload` as a `0xC012` record.
fn with_source_frame(d: &Path, payload: &[u8]) -> Vec<u8> {
    let mut bytes = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    let (mut at, mut last) = (0, 0);
    while at < bytes.len() {
        let Decoded::Ok(f, len) = frame::decode(&bytes[at..]) else {
            panic!("an intact journal decodes");
        };
        (at, last) = (at + len, f.seq);
    }
    let f = Frame {
        flags: FLAG_BATCH_START | FLAG_BATCH_END,
        seq: last + 1,
        record_type: REC_PACKAGE_SOURCE,
        payload_version: 1,
        payload: payload.to_vec(),
    };
    bytes.extend_from_slice(&f.encode().unwrap());
    bytes
}

#[test]
fn a_damaged_package_source_record_fails_the_open() {
    let d = scratch("sources-damaged");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let good = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    // DENY: an unknown member, and a record that is not JSON
    for bad in [
        serde_json::to_vec(&serde_json::json!({"id": "po_x", "value": 1})).unwrap(),
        b"not json".to_vec(),
    ] {
        std::fs::write(d.join(JOURNAL_FILE), with_source_frame(&d, &bad)).unwrap();
        assert!(matches!(
            ConsoleStore::open(&d),
            Err(ConsoleStoreError::Damaged(_))
        ));
        std::fs::write(d.join(JOURNAL_FILE), &good).unwrap();
    }
    // ALLOW: an intact record replays
    let ok = serde_json::to_vec(&seeded(1)).unwrap();
    std::fs::write(d.join(JOURNAL_FILE), with_source_frame(&d, &ok)).unwrap();
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.read(|e| e.live_package_sources().count()).unwrap(), 1);
    let _ = std::fs::remove_dir_all(&d);
}
