//! S1.6 part 3 through the real handler (`session::respond`): `POST /v1/system/config/apply` (SEAM-17 §3.22 interim,
//! the `services` section only), and what `GET /v1/system/config` and `POST /v1/system/config/export` show after it;
//! S1.6 task 5's side-effect-free `POST /v1/system/config/validate` of the same documents.
//! Every DENY is paired with an ALLOW on the same host, and every refusal is checked against the journal on disk read
//! by an independent reader (`disk_frames`): nothing is journalled.

use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
use nv_stx_mgmt_api::config::{
    APPLY_PATH, CONFIG_PATH, ChangeKind, ConfigApplied, ConfigValidation, MAX_CHANGES,
    NodeConfigExport, NodeConfigView, VALIDATE_PATH,
};

use super::*;

/// The kms document of the DONE-TEST chain (`tests/fixtures/s16-kms-desired.json`), already canonical.
const KMS_DOC: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/s16-kms-desired.json"
));
const LB_DOC: &str = r#"{"services":[{"service":"lb","values":{"listen_port":7480}}]}"#;

/// `POST /v1/system/config/apply` with `body`, the bearer `t`, `If-Match` and `Idempotency-Key` when given.
fn apply(
    h: &Arc<ClaimHost>,
    t: Option<&str>,
    if_match: Option<&str>,
    key: Option<&str>,
    body: &[u8],
) -> (u16, String, String) {
    let mut rq = format!("POST {APPLY_PATH} HTTP/1.1\r\nhost: node\r\n");
    if let Some(t) = t {
        rq.push_str(&format!("authorization: Bearer {t}\r\n"));
    }
    if let Some(m) = if_match {
        rq.push_str(&format!("if-match: {m}\r\n"));
    }
    if let Some(k) = key {
        rq.push_str(&format!("idempotency-key: {k}\r\n"));
    }
    rq.push_str(&format!(
        "content-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    ));
    let mut bytes = rq.into_bytes();
    bytes.extend_from_slice(body);
    ask(h, &bytes)
}

fn get(h: &Arc<ClaimHost>, path: &str, t: &str) -> (u16, String, String) {
    ask(h, &with_auth("GET", path, Some(&format!("Bearer {t}"))))
}

fn export(h: &Arc<ClaimHost>, t: &str) -> (u16, String, String) {
    ask(
        h,
        nv_stx_mgmt_api::config::export_request("node", Some(t), "t/1")
            .unwrap()
            .as_bytes(),
    )
}

/// The `0x8081` frames among `frames`.
fn desired_frames(frames: &[nv_stx_journal::frame::Frame]) -> usize {
    frames
        .iter()
        .filter(|f| f.record_type == nv_stx_config::desired_config::RECORD_TYPE)
        .count()
}

/// DENY: no session is 401 `AUZ_TOKEN_INVALID`; the claim's restricted session and a full `node.read-only` session
/// are 403 `AUZ_DENIED`, each before the body or the Idempotency-Key is read; nothing is journalled. ALLOW: the
/// node administrator's apply on the same host is 200.
#[test]
fn system_config_apply_needs_node_admin() {
    let d = tmp("cfg-apply-deny");
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(161).as_bytes()).unwrap(),
    ));
    let h = Arc::new(
        ClaimHost::open(Arc::clone(&j), node(161), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    let first = h;
    let restricted = claim(&first, "admin");
    // DENY: the claim's restricted session, on the host that issued it (sessions are in memory)
    let (status, _, body) = apply(
        &first,
        Some(&restricted),
        Some("\"0\""),
        Some("cfg-apply-key-00001"),
        KMS_DOC,
    );
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "restricted: {body}"
    );
    let (status, _, _) = apply(&first, Some(&restricted), None, None, KMS_DOC);
    assert_eq!(status, 403, "refused before the Idempotency-Key is read");
    assert_eq!(desired_frames(&disk_frames(&d.0)), 0, "nothing journalled");
    drop(first);
    seed_account(&j, "reader", &["node.read-only"], 0x62);
    let h = Arc::new(
        ClaimHost::open(Arc::clone(&j), node(161), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    let reader = login(&h, "reader");
    let before = disk_frames(&d.0).len();

    let (status, _, body) = apply(
        &h,
        None,
        Some("\"0\""),
        Some("cfg-apply-key-00001"),
        KMS_DOC,
    );
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    // DENY: a full session of a node.read-only account
    let (status, _, body) = apply(
        &h,
        Some(&reader),
        Some("\"0\""),
        Some("cfg-apply-key-00001"),
        KMS_DOC,
    );
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "read-only: {body}"
    );
    let (status, _, _) = apply(&h, Some(&reader), None, None, KMS_DOC);
    assert_eq!(status, 403, "read-only, before the Idempotency-Key is read");
    assert_eq!(
        disk_frames(&d.0).len(),
        before,
        "the refusals journal nothing"
    );

    // ALLOW: the node administrator
    let admin = login(&h, "admin");
    let (status, _, body) = apply(
        &h,
        Some(&admin),
        Some("\"0\""),
        Some("cfg-apply-key-00001"),
        KMS_DOC,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(desired_frames(&disk_frames(&d.0)), 1);
}

/// ALLOW, read back by the independent reader: the first apply (`If-Match: "0"`) is 200 with ETag `"1"` and
/// `{"generation":"1","services":["kms"]}`, and the disk journal gained exactly one batch: the `0x8081` record (the
/// document's canonical bytes, generation 1, the administrator as issuer), then its `mgt.config.applied` audit record
/// (action 97). The same key and body replay with `Idempotent-Replayed` and journal nothing; the same key with another
/// body is 409. No Idempotency-Key is 400, no If-Match 428, a stale one 412, two 412: each journals nothing.
/// `GET /v1/system/config` and the export then show generation `"1"` and the document; a restart folds it; a second
/// apply under `If-Match: "1"` is generation 2.
#[test]
fn system_config_apply_journals_one_batch_and_get_shows_it() {
    let d = tmp("cfg-apply-allow");
    let h = config_host(&d.0, 162, None);
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let me = json(&get(&h, ME_PATH, &admin).2);
    let principal = PrincipalId::parse_text(me["principal_id"].as_str().unwrap()).unwrap();

    // before any apply: generation "0", desired null
    let (status, _, body) = get(&h, CONFIG_PATH, &admin);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json(&body)["generation"], "0");
    assert!(json(&body)["desired"].is_null());

    let before = disk_frames(&d.0).len();
    let key = "cfg-apply-key-00002";
    let (status, head, body1) = apply(&h, Some(&admin), Some("\"0\""), Some(key), KMS_DOC);
    assert_eq!(status, 200, "{body1}");
    assert!(head.contains("etag: \"1\"\r\n"), "{head}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    let a: ConfigApplied = serde_json::from_str(&body1).unwrap();
    assert_eq!(
        (a.generation.get(), a.services),
        (1, vec!["kms".to_owned()])
    );
    assert_eq!(body1, r#"{"generation":"1","services":["kms"]}"#);

    // the independent reader: one batch, the record then its audit record
    let frames = disk_frames(&d.0);
    let new = &frames[before..];
    assert_eq!(new.len(), 2, "one batch of two frames");
    assert_eq!(
        (new[0].record_type, new[1].record_type),
        (0x8081, crate::journal::store::AUDIT_RECORD)
    );
    assert!(new[0].flags & FLAG_BATCH_START != 0 && new[0].flags & FLAG_BATCH_END == 0);
    assert!(new[1].flags & FLAG_BATCH_START == 0 && new[1].flags & FLAG_BATCH_END != 0);
    let rec =
        nv_stx_config::desired_config::decode(&new[0].payload, new[0].payload_version).unwrap();
    assert_eq!(rec.generation, 1);
    assert_eq!(rec.document, KMS_DOC, "the canonical bytes");
    assert_eq!(&rec.issuer_principal, principal.as_bytes());
    let ev = nv_stx_telemetry::audit::decode(&new[1].payload).unwrap();
    let ev = ev.event();
    assert_eq!(
        ev.kind_code,
        nv_stx_telemetry::audit::kinds::MGT_CONFIG_APPLIED
    );
    assert_eq!(ev.action, 97);
    assert!(
        !String::from_utf8_lossy(&new[1].payload).contains("/var/lib/nv-stx/kms"),
        "no document value in the audit record"
    );
    let unchanged = |what: &str| assert_eq!(disk_frames(&d.0).len(), frames.len(), "{what}");

    // the same key and body replay the first answer
    let (status, head, body) = apply(&h, Some(&admin), Some("\"0\""), Some(key), KMS_DOC);
    assert_eq!((status, &body), (200, &body1));
    assert!(
        head.contains("idempotent-replayed: true\r\n") && head.contains("etag: \"1\"\r\n"),
        "{head}"
    );
    unchanged("replay");
    // DENY: the same key with another body
    let (status, _, body) = apply(
        &h,
        Some(&admin),
        Some("\"1\""),
        Some(key),
        LB_DOC.as_bytes(),
    );
    assert_eq!(
        (status, detail(&body)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned())
    );
    unchanged("key reused");
    // DENY: no Idempotency-Key
    let (status, _, body) = apply(&h, Some(&admin), Some("\"1\""), None, LB_DOC.as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    // DENY: no If-Match
    let (status, _, body) = apply(
        &h,
        Some(&admin),
        None,
        Some("cfg-apply-key-00003"),
        LB_DOC.as_bytes(),
    );
    assert_eq!(
        (status, detail(&body)),
        (428, "ERR_PRECONDITION_REQUIRED".to_owned())
    );
    // DENY: a stale If-Match, and one that is not the quoted generation
    for stale in ["\"0\"", "\"2\"", "1", "*"] {
        let (status, _, body) = apply(
            &h,
            Some(&admin),
            Some(stale),
            Some("cfg-apply-key-00004"),
            LB_DOC.as_bytes(),
        );
        assert_eq!(
            (status, detail(&body)),
            (412, "ERR_REVISION_CONFLICT".to_owned()),
            "{stale}"
        );
    }
    // DENY: two If-Match headers
    let rq = format!(
        "POST {APPLY_PATH} HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {admin}\r\nif-match: \"1\"\r\n\
         if-match: \"1\"\r\nidempotency-key: cfg-apply-key-00005\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n{LB_DOC}",
        LB_DOC.len()
    );
    let (status, _, body) = ask(&h, rq.as_bytes());
    assert_eq!(
        (status, detail(&body)),
        (412, "ERR_REVISION_CONFLICT".to_owned())
    );
    unchanged("the head refusals");

    // GET shows the applied generation and document, strictly decoded
    let (status, _, body) = get(&h, CONFIG_PATH, &admin);
    assert_eq!(status, 200, "{body}");
    let v: NodeConfigView = serde_json::from_str(&body).expect("the strict decode");
    assert_eq!(v.generation.get(), 1);
    let doc = v.desired.expect("the applied document");
    assert_eq!(serde_json::to_vec(&doc).unwrap(), KMS_DOC);
    // the export is the same document
    let (status, _, body) = export(&h, &admin);
    assert_eq!(status, 200, "{body}");
    let e: NodeConfigExport = serde_json::from_str(&body).unwrap();
    assert_eq!((e.generation.get(), e.document), (1, Some(doc)));

    // a restart over the same journal folds the applied document
    drop(h);
    let h = config_host(&d.0, 162, None);
    let admin = login(&h, "admin");
    let (_, _, body) = get(&h, CONFIG_PATH, &admin);
    assert_eq!(json(&body)["generation"], "1");
    assert_eq!(json(&body)["desired"]["services"][0]["service"], "kms");
    // ALLOW: a second apply under the current tag is generation 2
    let (status, head, body) = apply(
        &h,
        Some(&admin),
        Some("\"1\""),
        Some("cfg-apply-key-00006"),
        LB_DOC.as_bytes(),
    );
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("etag: \"2\"\r\n"), "{head}");
    assert_eq!(body, r#"{"generation":"2","services":["lb"]}"#);
    assert_eq!(desired_frames(&disk_frames(&d.0)), 2);
}

/// DENY: a §3.22 section other than `services` is 501 `ERR_FEATURE_PLANNED` naming it; an unknown member, an unknown
/// or repeated service, a float, a mode/epoch/unsigned/debug key, a secret-looking key or a PEM value is 422
/// `MGT_FIELD_INVALID` naming its fixed path, never the value; a body over the bound is 413; a query is 422. Each
/// journals nothing. ALLOW: a well-formed document on the same host is 200.
#[test]
fn system_config_apply_refuses_bad_documents_and_journals_nothing() {
    let d = tmp("cfg-apply-bad");
    let h = config_host(&d.0, 163, None);
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let before = disk_frames(&d.0).len();
    let kms = |values: &str| format!(r#"{{"services":[{{"service":"kms","values":{values}}}]}}"#);
    for (body, status, code, field) in [
        (
            r#"{"network":{"planes":[]}}"#.to_owned(),
            501,
            "ERR_FEATURE_PLANNED",
            "network",
        ),
        (
            r#"{"services":[],"topology_tags":{}}"#.to_owned(),
            501,
            "ERR_FEATURE_PLANNED",
            "topology_tags",
        ),
        (
            r#"{"services":[],"extra":1}"#.to_owned(),
            422,
            "MGT_FIELD_INVALID",
            "document",
        ),
        (
            r#"{"services":[{"service":"verifier","values":{}}]}"#.to_owned(),
            422,
            "MGT_FIELD_INVALID",
            "services[].service",
        ),
        (
            r#"{"services":[{"service":"lb","values":{}},{"service":"lb","values":{}}]}"#
                .to_owned(),
            422,
            "MGT_FIELD_INVALID",
            "services[].service",
        ),
        (
            kms(r#"{"limit":0.5}"#),
            422,
            "MGT_FIELD_INVALID",
            "services[].values",
        ),
        (
            kms(r#"{"development":{"epoch":3}}"#),
            422,
            "MGT_FIELD_INVALID",
            "services[].values",
        ),
        (
            kms(r#"{"allow_unsigned":true}"#),
            422,
            "MGT_FIELD_INVALID",
            "services[].values",
        ),
        (
            kms(r#"{"unseal_share":"s3cr3t-value"}"#),
            422,
            "MGT_FIELD_INVALID",
            "services[].values",
        ),
        (
            kms(r#"{"tls":{"cert":"-----BEGIN CERTIFICATE-----x"}}"#),
            422,
            "MGT_FIELD_INVALID",
            "services[].values",
        ),
    ] {
        let (s, _, b) = apply(
            &h,
            Some(&admin),
            Some("\"0\""),
            Some("cfg-apply-key-00010"),
            body.as_bytes(),
        );
        assert_eq!((s, detail(&b)), (status, code.to_owned()), "{body}: {b}");
        assert_eq!(
            json(&b)["field_errors"][0]["field_id"],
            field,
            "{body}: {b}"
        );
        assert!(!b.contains("s3cr3t-value"), "no value echoed: {b}");
    }
    // a body over the route's bound
    let big = kms(&format!(r#"{{"pad":"{}"}}"#, "x".repeat(62_000)));
    let (s, _, b) = apply(
        &h,
        Some(&admin),
        Some("\"0\""),
        Some("cfg-apply-key-00011"),
        big.as_bytes(),
    );
    assert_eq!(s, 413, "{b}");
    // a query
    let rq = format!(
        "POST {APPLY_PATH}?dry_run=1 HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {admin}\r\nif-match: \"0\"\r\n\
         idempotency-key: cfg-apply-key-00012\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{LB_DOC}",
        LB_DOC.len()
    );
    let (s, _, b) = ask(&h, rq.as_bytes());
    assert_eq!(
        (s, detail(&b)),
        (422, "MGT_FIELD_INVALID".to_owned()),
        "{b}"
    );
    assert_eq!(
        disk_frames(&d.0).len(),
        before,
        "the refusals journal nothing"
    );
    let (_, _, body) = get(&h, CONFIG_PATH, &admin);
    assert_eq!(json(&body)["generation"], "0");

    // ALLOW: the same host takes a good document
    let (s, _, b) = apply(
        &h,
        Some(&admin),
        Some("\"0\""),
        Some("cfg-apply-key-00013"),
        LB_DOC.as_bytes(),
    );
    assert_eq!(s, 200, "{b}");
}

/// A damaged `0x8081` history (a record whose document apply would refuse) leaves the store unopened: `GET
/// /v1/system/config`, its export and the apply answer 503 `ERR_DEPENDENCY_UNAVAILABLE`, never generation `"0"`
/// (SEAM-17 INV-MGT-04).
#[test]
fn a_damaged_desired_history_is_503_never_generation_zero() {
    let d = tmp("cfg-apply-damaged");
    {
        let mut s = Store::open_settled(&d.0, *node(164).as_bytes()).unwrap();
        let payload =
            nv_stx_config::desired_config::encode(&nv_stx_config::desired_config::DesiredRecord {
                document: br#"{"network":{}}"#.to_vec(),
                generation: 1,
                issuer_principal: [0x70; 16],
            })
            .unwrap();
        s.append_batch(&[(0x8081, 1, payload)]).unwrap();
    }
    let h = config_host(&d.0, 164, None);
    assert!(h.desired.is_none(), "the damaged history does not fold");
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let (s, _, b) = get(&h, CONFIG_PATH, &admin);
    assert_eq!(
        (s, detail(&b)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{b}"
    );
    assert!(!b.contains("generation"), "{b}");
    let (s, _, b) = export(&h, &admin);
    assert_eq!(
        (s, detail(&b)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{b}"
    );
    let (s, _, b) = apply(
        &h,
        Some(&admin),
        Some("\"0\""),
        Some("cfg-apply-key-00020"),
        LB_DOC.as_bytes(),
    );
    assert_eq!(
        (s, detail(&b)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{b}"
    );
    // S1.6 task 5: the validate has no document to diff against either
    let (s, _, b) = validate(&h, Some(&admin), &[], LB_DOC.as_bytes());
    assert_eq!(
        (s, detail(&b)),
        (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
        "{b}"
    );
}

/// `POST /v1/system/config/validate` with `body`, the bearer `t` and the `extra` header lines (name, value).
fn validate(
    h: &Arc<ClaimHost>,
    t: Option<&str>,
    extra: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut rq = format!("POST {VALIDATE_PATH} HTTP/1.1\r\nhost: node\r\n");
    if let Some(t) = t {
        rq.push_str(&format!("authorization: Bearer {t}\r\n"));
    }
    for (n, v) in extra {
        rq.push_str(&format!("{n}: {v}\r\n"));
    }
    rq.push_str(&format!(
        "content-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    ));
    let mut bytes = rq.into_bytes();
    bytes.extend_from_slice(body);
    ask(h, &bytes)
}

/// Every file under `d` (recursively) with its bytes, in path order: the journal's whole on-disk state.
fn dir_bytes(d: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![d.to_path_buf()];
    while let Some(p) = todo.pop() {
        for e in std::fs::read_dir(&p).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                out.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// The `(path, change)` pairs of a validation answer.
fn changes(v: &ConfigValidation) -> Vec<(&str, ChangeKind)> {
    v.changes
        .iter()
        .map(|c| (c.path.as_str(), c.change))
        .collect()
}

/// S1.6 task 5, node.admin-gated, through the real handler.
/// - DENY: no session is 401 `AUZ_TOKEN_INVALID`; the claim's restricted (HostMaintenance) session and a full
///   `node.read-only` session are 403 `AUZ_DENIED`; nothing is journalled.
/// - ALLOW: the node administrator's validate of the kms document before any apply is 200, `valid: true`, generation
///   `"0"` and every candidate field `added`, paths only: no value of the candidate appears anywhere in the answer.
///   The journal on disk is byte-identical before and after (an `Idempotency-Key` and an `If-Match` sent with it are
///   ignored), the applied state is unchanged, and an apply under `If-Match: "0"` and the same key then succeeds as a
///   first apply, never a replay.
#[test]
fn system_config_validate_needs_node_admin_and_has_no_side_effect() {
    let d = tmp("cfg-validate-deny");
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.0, *node(165).as_bytes()).unwrap(),
    ));
    let h = Arc::new(
        ClaimHost::open(Arc::clone(&j), node(165), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    // DENY: the claim's restricted session, on the host that issued it (sessions are in memory)
    let restricted = claim(&h, "admin");
    let (status, _, body) = validate(&h, Some(&restricted), &[], KMS_DOC);
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "restricted: {body}"
    );
    drop(h);
    seed_account(&j, "reader", &["node.read-only"], 0x63);
    let h = Arc::new(
        ClaimHost::open(Arc::clone(&j), node(165), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    let reader = login(&h, "reader");
    let (status, _, body) = validate(&h, None, &[], KMS_DOC);
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    let (status, _, body) = validate(&h, Some(&reader), &[], KMS_DOC);
    assert_eq!(
        (status, detail(&body)),
        (403, "AUZ_DENIED".to_owned()),
        "read-only: {body}"
    );
    assert_eq!(desired_frames(&disk_frames(&d.0)), 0, "nothing journalled");

    // ALLOW: the node administrator, with a key and a stale If-Match that the route never reads
    let admin = login(&h, "admin");
    let store = h.desired.as_ref().unwrap();
    let before = dir_bytes(&d.0);
    let state = store.current();
    let key = "cfg-validate-key-0001";
    let (status, head, body) = validate(
        &h,
        Some(&admin),
        &[("idempotency-key", key), ("if-match", "\"9\"")],
        KMS_DOC,
    );
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("cache-control: no-store\r\n"), "{head}");
    assert!(
        !head.contains("etag") && !head.contains("idempotent-replayed"),
        "{head}"
    );
    let v: ConfigValidation = serde_json::from_str(&body).expect("the strict decode");
    assert!(v.valid && !v.truncated);
    assert_eq!(v.generation.get(), 0);
    let p = "services.kms.values";
    let mut want: Vec<(String, ChangeKind)> = [
        "ausk_public",
        "client_uids",
        "kms_local_socket",
        "separation",
        "state_dir",
        "supervisor.agent_uid",
        "supervisor.socket",
        "tls.cert_chain",
        "tls.client_ca",
        "tls.key_file",
    ]
    .iter()
    .map(|k| (format!("{p}.{k}"), ChangeKind::Added))
    .collect();
    want.sort();
    let got: Vec<(String, ChangeKind)> = changes(&v)
        .into_iter()
        .map(|(p, c)| (p.to_owned(), c))
        .collect();
    assert_eq!(got, want);
    // SEAM-17 INV-MGT-13: paths and kinds only, never a value of the candidate
    for value in [
        "/var/lib/nv-stx",
        "/run/nv-stx",
        "/etc/nv-stx",
        "1001",
        "990",
        "dpu",
        ".pem",
    ] {
        assert!(!body.contains(value), "{value} echoed: {body}");
    }
    // no side effect: the journal's bytes and the applied state are what they were
    assert_eq!(dir_bytes(&d.0), before, "the journal is byte-identical");
    assert_eq!(store.current(), state);
    assert!(state.is_none());
    // (this host has no footprint source, so the export, not GET /v1/system/config, reads the generation back)
    let (status, _, body) = export(&h, &admin);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json(&body)["generation"], "0");
    assert!(json(&body)["document"].is_null());
    // the key was never recorded: an apply under it is a first apply (no replay), at generation "0"
    let (status, head, body) = apply(&h, Some(&admin), Some("\"0\""), Some(key), KMS_DOC);
    assert_eq!(status, 200, "{body}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    assert_eq!(body, r#"{"generation":"1","services":["kms"]}"#);
}

/// S1.6 task 5. DENY: every document `config apply` refuses, validate refuses with the same status, detail code and
/// field path (apply's own check: a planned section 501 naming it, an ill-formed or secret-looking field 422 naming its
/// fixed path, never the value); a body over apply's bound is 413 for both; a query is 422. Nothing is journalled.
/// ALLOW: a good document on the same host is 200.
#[test]
fn system_config_validate_refuses_what_apply_refuses() {
    let d = tmp("cfg-validate-bad");
    let h = config_host(&d.0, 166, None);
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let kms = |values: &str| format!(r#"{{"services":[{{"service":"kms","values":{values}}}]}}"#);
    let mut bad: Vec<String> = [
        r#"{"network":{"planes":[]}}"#,
        r#"{"services":[],"topology_tags":{}}"#,
        r#"{"services":[],"extra":1}"#,
        r#"{"services":[{"service":"verifier","values":{}}]}"#,
        r#"{"services":[{"service":"lb","values":{}},{"service":"lb","values":{}}]}"#,
        r#"{"services":[{"service":"lb","values":{"a":1,"a":2}}]}"#,
        "not json",
        "[]",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    bad.extend([
        kms(r#"{"limit":0.5}"#),
        kms(r#"{"development":{"epoch":3}}"#),
        kms(r#"{"allow_unsigned":true}"#),
        kms(r#"{"unseal_share":"s3cr3t-value"}"#),
        kms(r#"{"tls":{"cert":"-----BEGIN CERTIFICATE-----s3cr3t-value"}}"#),
        // a body over the route's bound (61440): 413 for both, before the document is read
        kms(&format!(r#"{{"pad":"{}"}}"#, "x".repeat(62_000))),
    ]);
    let before = dir_bytes(&d.0);
    for body in &bad {
        let (vs, _, vb) = validate(&h, Some(&admin), &[], body.as_bytes());
        let (as_, _, ab) = apply(
            &h,
            Some(&admin),
            Some("\"0\""),
            Some("cfg-validate-key-0010"),
            body.as_bytes(),
        );
        assert_ne!(vs, 200, "{body}: {vb}");
        let shape = |b: &str| {
            let v = json(b);
            (
                v["code"].clone(),
                v["detail_code"].clone(),
                v["field_errors"].clone(),
            )
        };
        assert_eq!((vs, shape(&vb)), (as_, shape(&ab)), "{body}: {vb} / {ab}");
        assert!(!vb.contains("s3cr3t-value"), "no value echoed: {vb}");
    }
    // a query is refused, never ignored
    let rq = format!(
        "POST {VALIDATE_PATH}?dry_run=1 HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {admin}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{LB_DOC}",
        LB_DOC.len()
    );
    let (s, _, b) = ask(&h, rq.as_bytes());
    assert_eq!(
        (s, detail(&b)),
        (422, "MGT_FIELD_INVALID".to_owned()),
        "{b}"
    );
    assert_eq!(dir_bytes(&d.0), before, "the refusals journal nothing");

    // ALLOW: the same host takes a good document
    let (s, _, b) = validate(&h, Some(&admin), &[], LB_DOC.as_bytes());
    assert_eq!(s, 200, "{b}");
    let v: ConfigValidation = serde_json::from_str(&b).unwrap();
    assert_eq!(
        changes(&v),
        [("services.lb.values.listen_port", ChangeKind::Added)]
    );
}

/// S1.6 task 5: the diff against an applied document (generation 1): one changed, one added and one removed field,
/// a role added, sorted by path and with no value; the same document is no change; a role with empty values is one
/// field; more than [`MAX_CHANGES`] changes are cut there and `truncated`. Each validate leaves generation 1 in force.
#[test]
fn system_config_validate_diffs_against_the_applied_document() {
    let d = tmp("cfg-validate-diff");
    let h = config_host(&d.0, 167, None);
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let applied = br#"{"services":[{"service":"kms","values":{"keep":7,"old_name":"gone-value","port":1111,"tls":{"ca":"/ca-value"}}}]}"#;
    let (s, _, b) = apply(
        &h,
        Some(&admin),
        Some("\"0\""),
        Some("cfg-validate-key-0020"),
        applied,
    );
    assert_eq!(s, 200, "{b}");
    let check = |body: &[u8]| {
        let (s, _, b) = validate(&h, Some(&admin), &[], body);
        assert_eq!(s, 200, "{b}");
        for value in [
            "gone-value",
            "/ca-value",
            "1111",
            "2222",
            "new-value",
            "777",
        ] {
            assert!(!b.contains(value), "{value} echoed: {b}");
        }
        let v: ConfigValidation = serde_json::from_str(&b).unwrap();
        assert_eq!(v.generation.get(), 1);
        v
    };
    let candidate = br#"{"services":[{"service":"lb","values":{}},{"service":"kms","values":{"keep":7,"new_name":"new-value","port":2222,"tls":{"ca":"/ca-value"}}}]}"#;
    let v = check(candidate);
    assert!(!v.truncated);
    assert_eq!(
        changes(&v),
        [
            ("services.kms.values.new_name", ChangeKind::Added),
            ("services.kms.values.old_name", ChangeKind::Removed),
            ("services.kms.values.port", ChangeKind::Changed),
            ("services.lb.values", ChangeKind::Added),
        ]
    );
    // the applied document itself: no change
    let v = check(applied);
    assert!(v.changes.is_empty() && !v.truncated);
    // a nested value changed is its leaf; an emptied object is one field
    let v = check(br#"{"services":[{"service":"kms","values":{"keep":777,"old_name":"gone-value","port":1111,"tls":{}}}]}"#);
    assert_eq!(
        changes(&v),
        [
            ("services.kms.values.keep", ChangeKind::Changed),
            ("services.kms.values.tls", ChangeKind::Added),
            ("services.kms.values.tls.ca", ChangeKind::Removed),
        ]
    );
    // the bound: 300 new keys list the first 256 by path and set truncated
    let many: Vec<String> = (0..300).map(|i| format!(r#""k{i:03}":1"#)).collect();
    let big = format!(
        r#"{{"services":[{{"service":"storage","values":{{{}}}}}]}}"#,
        many.join(",")
    );
    let v = check(big.as_bytes());
    assert!(v.truncated);
    assert_eq!(v.changes.len(), MAX_CHANGES);
    assert_eq!(v.changes[0].path, "services.kms.values.keep");
    assert_eq!(v.changes[0].change, ChangeKind::Removed);
    let mut sorted = v.changes.clone();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(sorted, v.changes, "sorted by path");
    // nothing applied by any of it
    let (_, _, body) = get(&h, CONFIG_PATH, &admin);
    assert_eq!(json(&body)["generation"], "1");
    assert_eq!(desired_frames(&disk_frames(&d.0)), 1);
}
