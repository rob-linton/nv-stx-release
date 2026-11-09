//! WP-D3-29 end to end over loopback TLS: `DELETE /v1/system/package-cache/{digest}` (SEAM-23 §3.16.4, the §11
//! `S/package-cache` row; nv-stx3's owner rulings D329e-R1..R7, 8 November 2026). Entries and their files are seeded
//! through the store, as an upload's complete leaves them.
//!
//! - DENY (authz): a `console.read-only` session and a `console.admin` under `must_change` are 403 `AUZ_DENIED`, with
//!   nothing written and the file kept.
//! - DENY (concealment): a malformed digest (uppercase, short, another algorithm), an unknown one, an extra segment, a
//!   query and another method are the concealed 404, with nothing written.
//! - DENY (pinned): an entry a deployment job pins is 409 `CON_TARGET_INELIGIBLE`; its entry and file stay.
//! - ALLOW: an admin's DELETE is 200 `{artifact, evicted: true}`; the listing no longer shows it, the file is gone and
//!   exactly one `con.package.evicted` (action 36) audit record names the actor; a repeat is 404 and writes nothing.
//! - Durability: a reopen keeps it gone (the `0xC014` replay); a `0xC00D` for the digest after the eviction (a
//!   re-upload) adds the entry again; a damaged `0xC014` record fails the open, and a canonical one opens.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_journal::frame::{self, Decoded, FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_types::id::PrincipalId;

use super::enroll::{get, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::cache_evict::{AUDIT_PACKAGE_EVICTED, AUDIT_PACKAGE_EVICTED_ACTION};
use crate::store::tests::scratch;
use crate::store::{
    CacheEntry, ConsoleRole, ConsoleStore, ConsoleStoreError, CorePrecheck, Enrollment,
    JOURNAL_FILE, REC_CACHE_EVICTED, Rec,
};
use crate::{TLS_CERT_FILE, init, prepare};

const CACHE: &str = "/v1/system/package-cache";
/// `ERR_CONCEALED_NOT_FOUND` renders as a plain `not_found` problem with no `detail_code` (nothing to tell apart).
const CONCEALED: &str = "";
const A_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B_HEX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn entry(hex: &str, pinned_by: &[&str]) -> CacheEntry {
    CacheEntry {
        artifact: format!("sha256:{hex}"),
        stream_sha256: hex.to_owned(),
        size: 5,
        kind: "core".to_owned(),
        package_id: "nv-stxctl".to_owned(),
        release_id: "r1".to_owned(),
        version: "0.1.0".to_owned(),
        precheck: CorePrecheck {
            signature_status: "not_required_development".to_owned(),
            provenance_status: "not_required_development".to_owned(),
            development_only: false,
            trust_generation: 0,
            verified_at_unix_ms: 1,
            steps: Vec::new(),
        },
        visibility: "development".to_owned(),
        pinned_by: pinned_by.iter().map(|s| (*s).to_owned()).collect(),
        source: "upload".to_owned(),
        uploaded_by: PrincipalId::from_bytes([4; 16]).unwrap().to_text(),
        imported_at_unix_ms: 1,
        last_used_at_unix_ms: 1,
    }
}

fn cached_file(d: &Path, hex: &str) -> PathBuf {
    d.join("packages").join("cache").join(format!("{hex}.nvx"))
}

fn journal_len(d: &Path) -> u64 {
    std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len()
}

fn delete(path: &str, auth: &str) -> String {
    format!("DELETE {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\n\r\n")
}

fn artifacts(e: &Enrollment) -> Vec<String> {
    e.cache.iter().map(|c| c.artifact.clone()).collect()
}

fn evictions_audited(e: &Enrollment) -> Vec<(Option<String>, String, Option<u16>)> {
    e.audit
        .iter()
        .filter(|a| a.kind == AUDIT_PACKAGE_EVICTED)
        .map(|a| (a.principal.clone(), a.outcome.clone(), a.action))
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn an_admin_evicts_an_unpinned_entry_once_durably_and_audited_and_every_other_caller_or_digest_is_refused()
 {
    let d = scratch("cache-evict");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let (a, b) = (format!("sha256:{A_HEX}"), format!("sha256:{B_HEX}"));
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
        let token = val(&body)["access_token"].as_str().unwrap().to_owned();
        let me = val(&body)["session"]["principal"]["principal_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let principal = PrincipalId::parse_text(&me).unwrap();

        // two entries with their files, as a complete leaves them: A unpinned, B pinned by a deployment job
        held.store()
            .transact(|_| {
                Ok::<_, ()>((
                    vec![
                        Rec::Cache(entry(A_HEX, &[])),
                        Rec::Cache(entry(B_HEX, &["dj_00000000000000000000000001"])),
                    ],
                    (),
                ))
            })
            .unwrap();
        for h in [A_HEX, B_HEX] {
            std::fs::write(cached_file(&d, h), b"bytes").unwrap();
        }
        let item_a = format!("{CACHE}/{a}");

        // DENY: a read-only session, then a console.admin under must_change; nothing written, the file kept
        held.store()
            .set_role(principal, ConsoleRole::ReadOnly)
            .unwrap();
        let before = journal_len(&d);
        let (st, body) = ask(delete(&item_a, &token)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        assert_eq!(journal_len(&d), before, "a refused DELETE writes nothing");
        held.store()
            .set_role(principal, ConsoleRole::Admin)
            .unwrap();
        held.store().set_must_change(principal, true).unwrap();
        let before = journal_len(&d);
        let (st, body) = ask(delete(&item_a, &token)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        assert_eq!(journal_len(&d), before, "a refused DELETE writes nothing");
        held.store().set_must_change(principal, false).unwrap();
        assert!(cached_file(&d, A_HEX).exists());

        // DENY: every malformed, unknown or extra-segment digest, a query and another method: the concealed 404
        let before = journal_len(&d);
        let upper = format!("{CACHE}/sha256:{}", A_HEX.to_ascii_uppercase());
        let unknown = format!("{CACHE}/sha256:{}", "c".repeat(64));
        for target in [
            upper,
            format!("{CACHE}/sha256:{}", &A_HEX[..63]),
            format!("{CACHE}/md5:{A_HEX}"),
            format!("{CACHE}/{A_HEX}"),
            unknown,
            format!("{item_a}/x"),
            format!("{item_a}?x=1"),
            format!("{CACHE}/"),
        ] {
            let (st, body) = ask(delete(&target, &token)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (404, CONCEALED),
                "{target}: {body}"
            );
        }
        let (st, body) = ask(get(&item_a, Some(&token))).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (404, CONCEALED), "{body}");
        assert_eq!(journal_len(&d), before, "a concealed 404 writes nothing");

        // DENY: the pinned entry is refused; its entry and file stay
        let (st, body) = ask(delete(&format!("{CACHE}/{b}"), &token)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (409, "CON_TARGET_INELIGIBLE"),
            "{body}"
        );
        assert_eq!(journal_len(&d), before, "a pinned refusal writes nothing");
        assert!(cached_file(&d, B_HEX).exists());

        // ALLOW: the admin evicts A
        let (st, body) = ask(delete(&item_a, &token)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            val(&body),
            serde_json::json!({"artifact": a, "evicted": true})
        );
        assert!(!cached_file(&d, A_HEX).exists(), "the file is unlinked");
        let (st, body) = ask(get(CACHE, Some(&token))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let listed: Vec<String> = val(&body)["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["artifact"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(listed, vec![b.clone()]);
        let want = vec![(
            Some(me.clone()),
            format!("evicted:{a}"),
            Some(AUDIT_PACKAGE_EVICTED_ACTION),
        )];
        assert_eq!(held.store().read(evictions_audited).unwrap(), want);

        // a repeat is the concealed 404 and writes nothing more
        let before = journal_len(&d);
        let (st, body) = ask(delete(&item_a, &token)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (404, CONCEALED), "{body}");
        assert_eq!(journal_len(&d), before);
        assert_eq!(held.store().read(evictions_audited).unwrap(), want);
        server.abort();
    });

    // durability: the 0xC014 replay keeps A gone, and its audit record with it
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.read(artifacts).unwrap(), vec![b.clone()]);
    assert_eq!(s.read(evictions_audited).unwrap().len(), 1);
    // a re-upload's 0xC00D after the eviction adds the entry again, durably
    s.transact(|_| Ok::<_, ()>((vec![Rec::Cache(entry(A_HEX, &[]))], ())))
        .unwrap();
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.read(artifacts).unwrap(), vec![b, a]);
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

/// The number of frames in the journal (each well formed).
fn frames(bytes: &[u8]) -> u64 {
    let (mut at, mut n) = (0usize, 0u64);
    while at < bytes.len() {
        match frame::decode(&bytes[at..]) {
            Decoded::Ok(_, len) => {
                at += len;
                n += 1;
            }
            _ => panic!("a damaged journal before the test's frame"),
        }
    }
    n
}

/// A well-formed one-frame batch of `0xC014` with `payload` after the journal's last frame.
fn with_eviction_frame(journal: &[u8], payload: &[u8]) -> Vec<u8> {
    let f = Frame {
        flags: FLAG_BATCH_START | FLAG_BATCH_END,
        seq: frames(journal) + 1,
        record_type: REC_CACHE_EVICTED,
        payload_version: 1,
        payload: payload.to_vec(),
    }
    .encode()
    .unwrap();
    [journal, &f].concat()
}

/// DENY: a `0xC014` record whose frame is intact but whose payload is not a canonical eviction (not JSON, an unknown
/// field, an uppercase digest, an actor that is not `pr_…`) fails the open. PRESERVE: a canonical one opens, and
/// evicting a digest with no entry changes nothing.
#[test]
fn a_damaged_eviction_record_fails_the_open_and_a_canonical_one_opens() {
    let d = scratch("cache-evict-damaged");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let path = d.join(JOURNAL_FILE);
    let good = std::fs::read(&path).unwrap();
    let pr = PrincipalId::from_bytes([5; 16]).unwrap().to_text();
    let digest = format!("sha256:{A_HEX}");
    let record = |artifact: &str, by: &str| serde_json::json!({"artifact": artifact, "evicted_by": by, "evicted_at_unix_ms": 9});
    let mut extra = record(&digest, &pr);
    extra["pinned"] = serde_json::json!(false);
    for bad in [
        b"not json".to_vec(),
        serde_json::to_vec(&extra).unwrap(),
        serde_json::to_vec(&record(
            &format!("sha256:{}", A_HEX.to_ascii_uppercase()),
            &pr,
        ))
        .unwrap(),
        serde_json::to_vec(&record(&digest, "root-admin")).unwrap(),
    ] {
        std::fs::write(&path, with_eviction_frame(&good, &bad)).unwrap();
        assert!(
            matches!(ConsoleStore::open(&d), Err(ConsoleStoreError::Damaged(_))),
            "{}",
            String::from_utf8_lossy(&bad)
        );
    }
    let ok = serde_json::to_vec(&record(&digest, &pr)).unwrap();
    std::fs::write(&path, with_eviction_frame(&good, &ok)).unwrap();
    let s = ConsoleStore::open(&d).unwrap();
    assert!(s.read(|e: &Enrollment| e.cache.is_empty()).unwrap());
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}
