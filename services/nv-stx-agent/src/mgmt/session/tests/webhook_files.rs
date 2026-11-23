//! CP-001 / S4.23 T2 (b) P1 through the real handler (`session::respond`): `PUT
//! /v1/system/config/webhook-files/{webhook_file_name}` (`system.config.webhook_files.put`, audit action 162).
//! The privileged step is a double ([`Play`]) that records the request it is bound to and plays the helper on scratch
//! directories (it reads the staged copy, checks its SHA-256 and writes the file 0600); the helper's own refusals and
//! the file's owner are the helper's tests. Every DENY is checked against the journal on disk read by an independent
//! reader (`disk_frames`), the double's calls and the two directories: nothing is journalled, asked or written.

use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

use nv_stx_config::webhook_file::{self as wf, WebhookFileDelivery};
use nv_stx_mgmt_api::webhook_files::{PATH_PREFIX, b64_std_encode};

use super::*;
use crate::mgmt::webhook_files::{Install, Installed, WebhookFiles};

/// The helper's stand-in: every request it was asked, and the answer it gives.
struct Play {
    staged: PathBuf,
    webhook: PathBuf,
    calls: Mutex<Vec<(NodeId, u64, WebhookFileDelivery)>>,
    answer: Mutex<Installed>,
}

impl Install for Play {
    fn install(&self, node: NodeId, journal_seq: u64, record: &WebhookFileDelivery) -> Installed {
        self.calls
            .lock()
            .unwrap()
            .push((node, journal_seq, record.clone()));
        let answer = self.answer.lock().unwrap().clone();
        if answer != Installed::Executed {
            return answer;
        }
        let content = std::fs::read(self.staged.join(record.sha256_hex())).unwrap();
        let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &content);
        assert_eq!(
            sha.as_ref(),
            record.sha256,
            "the staged copy is the record's"
        );
        std::fs::create_dir_all(&self.webhook).unwrap();
        let file = self
            .webhook
            .join(record.kind.file_name(&record.name).unwrap());
        let tmp = file.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .unwrap();
        std::io::Write::write_all(&mut f, &content).unwrap();
        std::fs::rename(&tmp, &file).unwrap();
        Installed::Executed
    }
}

/// A node `last` over a fresh journal under `d`, its webhook files under `files` (`staged/`, `webhook/`).
struct Bed {
    j: Arc<Mutex<dyn Journal>>,
    play: Arc<Play>,
    files: Arc<WebhookFiles>,
    last: u8,
}

impl Bed {
    fn new(d: &Path, files: &Path, last: u8) -> Self {
        // the card's parent of both (`/var/lib/nv-stx`) exists; each of the two is created by its writer
        std::fs::create_dir_all(files).unwrap();
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            Store::open_settled(d, *node(last).as_bytes()).unwrap(),
        ));
        let play = Arc::new(Play {
            staged: files.join("staged"),
            webhook: files.join("webhook"),
            calls: Mutex::new(Vec::new()),
            answer: Mutex::new(Installed::Executed),
        });
        let install: Arc<dyn Install> = play.clone();
        let wh = Arc::new(WebhookFiles::new(
            Arc::clone(&j),
            files.join("staged"),
            files.join("webhook"),
            install,
            1_762_400_000_000,
        ));
        Self {
            j,
            play,
            files: wh,
            last,
        }
    }

    /// A host over the bed's journal (a second one folds what the first journalled, as a restart would).
    fn host(&self) -> Arc<ClaimHost> {
        Arc::new(
            ClaimHost::open(Arc::clone(&self.j), node(self.last), 1_762_400_000_000)
                .unwrap()
                .0
                .with_webhook_files(Some(Arc::clone(&self.files))),
        )
    }

    fn calls(&self) -> usize {
        self.play.calls.lock().unwrap().len()
    }
}

/// `PUT <PATH_PREFIX><name>` with `body`, the bearer `t` and the `Idempotency-Key` when given.
fn put(
    h: &Arc<ClaimHost>,
    t: Option<&str>,
    name: &str,
    key: Option<&str>,
    body: &[u8],
) -> (u16, String, String) {
    let mut rq = format!("PUT {PATH_PREFIX}{name} HTTP/1.1\r\nhost: node\r\n");
    if let Some(t) = t {
        rq.push_str(&format!("authorization: Bearer {t}\r\n"));
    }
    if let Some(k) = key {
        // padded to the 16-byte minimum
        rq.push_str(&format!("idempotency-key: ik-webhook-{k}\r\n"));
    }
    rq.push_str(&format!(
        "content-type: application/json\r\ncontent-length: {}\r\n\r\n",
        body.len()
    ));
    let mut bytes = rq.into_bytes();
    bytes.extend_from_slice(body);
    ask(h, &bytes)
}

fn body(kind: &str, content: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"kind":"{kind}","content_b64":"{}"}}"#,
        b64_std_encode(content)
    )
    .into_bytes()
}

/// The refused field of a problem document.
fn field(body: &str) -> String {
    json(body)["field_errors"][0]["field_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The `0x0045` frames among `frames`.
fn deliveries(frames: &[nv_stx_journal::frame::Frame]) -> Vec<&nv_stx_journal::frame::Frame> {
    frames
        .iter()
        .filter(|f| f.record_type == wf::RECORD_TYPE)
        .collect()
}

/// The names in `dir` (none when it does not exist).
fn listing(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<String> = rd
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// DENY: no session is 401; the claim's restricted session and a full `node.read-only` session are 403 `AUZ_DENIED`,
/// each before the body or the Idempotency-Key is read; nothing is journalled, the helper is never asked and no file
/// is written. ALLOW: the node administrator's put on the same host is 200.
#[test]
fn webhook_file_put_needs_node_admin() {
    let d = tmp("wh-deny");
    let f = tmp("wh-deny-files");
    let bed = Bed::new(&d.0, &f.0, 171);
    let first = bed.host();
    let restricted = claim(&first, "admin");
    let ok = body("key", &[0x5a; 32]);
    let (status, _, b) = put(&first, Some(&restricted), "hooks", Some("wh-key-0001"), &ok);
    assert_eq!((status, detail(&b)), (403, "AUZ_DENIED".to_owned()), "{b}");
    let (status, _, _) = put(&first, Some(&restricted), "hooks", None, &ok);
    assert_eq!(status, 403, "refused before the Idempotency-Key is read");
    drop(first);
    seed_account(&bed.j, "reader", &["node.read-only"], 0x71);
    let h = bed.host();
    let reader = login(&h, "reader");
    let before = disk_frames(&d.0).len();
    let (status, _, b) = put(&h, None, "hooks", Some("wh-key-0001"), &ok);
    assert_eq!((status, detail(&b)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (status, _, b) = put(&h, Some(&reader), "hooks", Some("wh-key-0001"), &ok);
    assert_eq!((status, detail(&b)), (403, "AUZ_DENIED".to_owned()), "{b}");
    let (status, _, _) = put(&h, Some(&reader), "../etc", None, b"not json");
    assert_eq!(
        status, 403,
        "read-only: refused before the name and the body"
    );
    assert_eq!(
        disk_frames(&d.0).len(),
        before,
        "the refusals journal nothing"
    );
    assert_eq!(bed.calls(), 0, "the helper is never asked");
    assert!(listing(&f.0.join("webhook")).is_empty());
    assert!(listing(&f.0.join("staged")).is_empty());

    // ALLOW: the node administrator
    let admin = login(&h, "admin");
    let (status, _, b) = put(&h, Some(&admin), "hooks", Some("wh-key-0001"), &ok);
    assert_eq!(status, 200, "{b}");
    assert_eq!(deliveries(&disk_frames(&d.0)).len(), 1);
    assert_eq!(bed.calls(), 1);
}

/// DENY: a name outside `[a-z0-9][a-z0-9._-]{0,63}` (an encoded `/`, `..`, an encoded NUL, empty, `../x`, a leading
/// `.`, upper case, 65 bytes) is 422 `MGT_FIELD_INVALID` on `name`: nothing journalled, no helper request, no file in
/// the webhook directory or beside it. No Idempotency-Key is 400 and a query is 422, both before the body. ALLOW:
/// `hooks` and the 64-byte name on the same host.
#[test]
fn webhook_file_put_refuses_a_name_outside_the_grammar() {
    let d = tmp("wh-name");
    let f = tmp("wh-name-files");
    let bed = Bed::new(&d.0, &f.0, 172);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let ok = body("key", &[0x5a; 32]);
    let before = disk_frames(&d.0).len();
    let long = "a".repeat(65);
    for (i, bad) in [
        "a%2Fb", "%2e%2e", "..", "a%00b", "", "../x", "..%2Fx", ".a", "-a", "Hooks", &long,
    ]
    .into_iter()
    .enumerate()
    {
        let (status, _, b) = put(&h, Some(&admin), bad, Some(&format!("wh-name-{i:04}")), &ok);
        assert_eq!(
            (status, detail(&b), field(&b)),
            (422, "MGT_FIELD_INVALID".to_owned(), "name".to_owned()),
            "{bad:?}: {b}"
        );
    }
    let (status, _, b) = put(&h, Some(&admin), "hooks", None, &ok);
    assert_eq!(
        (status, detail(&b)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned()),
        "{b}"
    );
    let (status, _, b) = put(&h, Some(&admin), "hooks?x=1", Some("wh-name-q"), &ok);
    assert_eq!(status, 422, "{b}");
    assert_eq!(disk_frames(&d.0).len(), before, "nothing journalled");
    assert_eq!(bed.calls(), 0, "the helper is never asked");
    assert_eq!(listing(&f.0), Vec::<String>::new(), "no file anywhere");

    // ALLOW: the grammar's names
    let (status, _, b) = put(&h, Some(&admin), "hooks", Some("wh-name-ok-1"), &ok);
    assert_eq!(status, 200, "{b}");
    let z = "z".repeat(64);
    let (status, _, b) = put(&h, Some(&admin), &z, Some("wh-name-ok-2"), &ok);
    assert_eq!(status, 200, "{b}");
    assert_eq!(
        listing(&f.0.join("webhook")),
        vec!["hooks.key".to_owned(), format!("{z}.key")]
    );
    assert_eq!(
        listing(&f.0),
        vec!["staged".to_owned(), "webhook".to_owned()]
    );
}

/// DENY: a kind outside {key, trust_anchor} or missing is 422 on `kind`; content that is not canonical padded standard
/// base64, a 23- or 65-byte key, anchors that are not PEM certificates and a 65 537-byte anchor file are 422 on
/// `content_b64`; an unknown member and a non-object are 422. Each journals nothing, asks nothing and writes nothing.
/// ALLOW: a 24- and a 64-byte key on the same host.
#[test]
fn webhook_file_put_refuses_bad_bodies() {
    let d = tmp("wh-body");
    let f = tmp("wh-body-files");
    let bed = Bed::new(&d.0, &f.0, 173);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let before = disk_frames(&d.0).len();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (body("cert", &[1; 32]), "kind"),
        (body("ca", &[1; 32]), "kind"),
        (body("Key", &[1; 32]), "kind"),
        (br#"{"content_b64":"AAAA"}"#.to_vec(), "kind"),
        (b"[]".to_vec(), "kind"),
        (
            br#"{"kind":"key","content_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"#.to_vec(),
            "kind",
        ),
        (
            br#"{"kind":"key","content_b64":"Zg"}"#.to_vec(),
            "content_b64",
        ),
        (
            br#"{"kind":"key","content_b64":"Zh=="}"#.to_vec(),
            "content_b64",
        ),
        (
            br#"{"kind":"key","content_b64":"AAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAAAAAA"}"#
                .to_vec(),
            "content_b64",
        ),
        (
            br#"{"kind":"key","content_b64":"____AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#.to_vec(),
            "content_b64",
        ),
        (br#"{"kind":"key"}"#.to_vec(), "content_b64"),
        (body("key", &[1; 23]), "content_b64"),
        (body("key", &[1; 65]), "content_b64"),
        (body("key", b""), "content_b64"),
        (body("trust_anchor", b"not a pem"), "content_b64"),
        (
            body(
                "trust_anchor",
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            ),
            "content_b64",
        ),
        (body("trust_anchor", &vec![b'a'; 65_537]), "content_b64"),
    ];
    for (i, (b, want)) in cases.iter().enumerate() {
        let (status, _, answer) = put(
            &h,
            Some(&admin),
            "hooks",
            Some(&format!("wh-body-{i:04}")),
            b,
        );
        assert_eq!(
            (status, detail(&answer), field(&answer).as_str()),
            (422, "MGT_FIELD_INVALID".to_owned(), *want),
            "case {i}: {answer}"
        );
    }
    let unknown =
        br#"{"kind":"key","content_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","path":"/etc/shadow"}"#;
    let (status, _, answer) = put(&h, Some(&admin), "hooks", Some("wh-body-unknown"), unknown);
    assert_eq!(
        (status, detail(&answer)),
        (422, "MGT_FIELD_INVALID".to_owned()),
        "{answer}"
    );
    assert_eq!(disk_frames(&d.0).len(), before, "nothing journalled");
    assert_eq!(bed.calls(), 0, "the helper is never asked");
    assert!(listing(&f.0.join("webhook")).is_empty());
    assert!(listing(&f.0.join("staged")).is_empty(), "nothing staged");

    // ALLOW: the signer's bounds
    for (i, n) in [24usize, 64].into_iter().enumerate() {
        let (status, _, answer) = put(
            &h,
            Some(&admin),
            "hooks",
            Some(&format!("wh-body-ok-{i}")),
            &body("key", &vec![7; n]),
        );
        assert_eq!(status, 200, "{answer}");
        assert_eq!(json(&answer)["bytes"], n);
    }
}

/// ALLOW, read back by the independent reader: a key put is 200 with the name, the kind, the derived path, the
/// SHA-256 and the length; the disk journal gained one batch, its `dep.storage.webhook_file_installed` audit record
/// then the `0x0045` record of the same name, kind, digest and length; the helper was asked once, bound to that
/// record's seq; the file holds the content, 0600, and the staged copy is gone. A trust-anchor put of a real PEM CA
/// certificate writes `<name>-ca.pem`. A refusing helper is that refusal, and an unanswered one `ERR_OUTCOME_UNKNOWN`.
#[test]
fn webhook_file_put_journals_one_batch_and_the_helper_writes_the_file() {
    let d = tmp("wh-allow");
    let f = tmp("wh-allow-files");
    let bed = Bed::new(&d.0, &f.0, 174);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let key: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(29).wrapping_add(3))
        .collect();
    let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &key);
    let before = disk_frames(&d.0).len();
    let (status, head, b) = put(
        &h,
        Some(&admin),
        "hooks",
        Some("wh-allow-0001"),
        &body("key", &key),
    );
    assert_eq!(status, 200, "{b}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    let path = f.0.join("webhook").join("hooks.key");
    assert_eq!(
        json(&b),
        serde_json::json!({
            "name": "hooks",
            "kind": "key",
            "path": path.to_string_lossy(),
            "sha256": hex(sha.as_ref()),
            "bytes": 32,
        })
    );
    let frames = disk_frames(&d.0);
    let new = &frames[before..];
    assert_eq!(new.len(), 2, "one batch of two records");
    assert_eq!(new[0].record_type, crate::journal::store::AUDIT_RECORD);
    assert_ne!(new[0].flags & nv_stx_journal::frame::FLAG_BATCH_START, 0);
    assert_eq!(new[1].record_type, wf::RECORD_TYPE);
    assert_ne!(new[1].flags & nv_stx_journal::frame::FLAG_BATCH_END, 0);
    let ev = nv_stx_telemetry::audit::decode(&new[0].payload).unwrap();
    assert_eq!(
        (ev.event().kind_code, ev.event().action),
        (
            nv_stx_telemetry::audit::kinds::DEP_STORAGE_WEBHOOK_FILE_INSTALLED,
            162
        )
    );
    let rec = wf::decode(&new[1].payload, new[1].payload_version).unwrap();
    assert_eq!(
        (
            rec.name.as_str(),
            rec.kind,
            rec.sha256.as_slice(),
            rec.bytes
        ),
        ("hooks", wf::WebhookFileKind::Key, sha.as_ref(), 32)
    );
    {
        let calls = bed.play.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, node(174));
        assert_eq!(calls[0].1, new[1].seq, "bound to the 0x0045 record's seq");
        assert_eq!(calls[0].2, rec);
    }
    assert_eq!(std::fs::read(&path).unwrap(), key);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        listing(&f.0.join("staged")).is_empty(),
        "the staged copy is removed"
    );

    // ALLOW: trust anchors, a real CA certificate as storage loads it
    let ca = nv_stx_identity::cert::bed_pki::BedCa::new("webhook CA", 1_762_000_000, 1_900_000_000)
        .unwrap();
    let pem = ca.cert_pem();
    let (status, _, b) = put(
        &h,
        Some(&admin),
        "hooks",
        Some("wh-allow-0002"),
        &body("trust_anchor", pem.as_bytes()),
    );
    assert_eq!(status, 200, "{b}");
    let v = json(&b);
    assert_eq!(v["kind"], "trust_anchor");
    assert_eq!(v["bytes"], pem.len());
    let anchors = f.0.join("webhook").join("hooks-ca.pem");
    assert_eq!(v["path"], *anchors.to_string_lossy());
    assert_eq!(std::fs::read(&anchors).unwrap(), pem.as_bytes());
    assert_eq!(
        listing(&f.0.join("webhook")),
        vec!["hooks-ca.pem".to_owned(), "hooks.key".to_owned()]
    );

    // the helper's refusal is the answer; no answer is an unknown outcome; the staged copy is removed either way
    *bed.play.answer.lock().unwrap() = Installed::Refused(nv_stx_errors::dep::DEP_HELPER_REFUSED);
    let (status, _, b) = put(
        &h,
        Some(&admin),
        "other",
        Some("wh-allow-0003"),
        &body("key", &[9; 40]),
    );
    assert_eq!(detail(&b), "DEP_HELPER_REFUSED", "{status}: {b}");
    assert!(status >= 400, "{b}");
    *bed.play.answer.lock().unwrap() = Installed::Unknown;
    let (status, _, b) = put(
        &h,
        Some(&admin),
        "other",
        Some("wh-allow-0004"),
        &body("key", &[9; 41]),
    );
    assert_eq!(detail(&b), "ERR_OUTCOME_UNKNOWN", "{status}: {b}");
    assert!(listing(&f.0.join("staged")).is_empty());
    assert!(!f.0.join("webhook").join("other.key").exists());
}

/// SEAM-17 INV-MGT-10: the same key, name and body replay the first 200 with `Idempotent-Replayed`, journal nothing and
/// ask the helper nothing; the same key with another body or another name is 409 `ERR_IDEMPOTENCY_KEY_REUSED`, which
/// journals and writes nothing. ALLOW: another key with the same body is a second delivery.
#[test]
fn webhook_file_put_replays_and_refuses_a_reused_key() {
    let d = tmp("wh-idem");
    let f = tmp("wh-idem-files");
    let bed = Bed::new(&d.0, &f.0, 175);
    let h = bed.host();
    claim(&h, "admin");
    let admin = login(&h, "admin");
    let first = body("key", &[0x31; 32]);
    let (status, _, b1) = put(&h, Some(&admin), "hooks", Some("wh-idem-0001"), &first);
    assert_eq!(status, 200, "{b1}");
    let after_first = disk_frames(&d.0).len();
    let (status, head, b2) = put(&h, Some(&admin), "hooks", Some("wh-idem-0001"), &first);
    assert_eq!(status, 200, "{b2}");
    assert!(head.contains("idempotent-replayed: true\r\n"), "{head}");
    assert_eq!(b1, b2, "the first answer");
    assert_eq!(
        disk_frames(&d.0).len(),
        after_first,
        "a replay journals nothing"
    );
    assert_eq!(bed.calls(), 1, "a replay asks nothing");
    for (name, b) in [
        ("hooks", body("key", &[0x32; 32])),
        ("other", first.clone()),
    ] {
        let (status, _, answer) = put(&h, Some(&admin), name, Some("wh-idem-0001"), &b);
        assert_eq!(
            (status, detail(&answer)),
            (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()),
            "{name}: {answer}"
        );
    }
    assert_eq!(disk_frames(&d.0).len(), after_first);
    assert_eq!(bed.calls(), 1);
    assert_eq!(listing(&f.0.join("webhook")), vec!["hooks.key".to_owned()]);
    assert_eq!(
        std::fs::read(f.0.join("webhook/hooks.key")).unwrap(),
        vec![0x31; 32]
    );

    // ALLOW: another key is another delivery
    let (status, head, b) = put(&h, Some(&admin), "hooks", Some("wh-idem-0002"), &first);
    assert_eq!(status, 200, "{b}");
    assert!(!head.contains("idempotent-replayed"), "{head}");
    assert_eq!(deliveries(&disk_frames(&d.0)).len(), 2);
    assert_eq!(bed.calls(), 2);
}

/// SEAM-17 INV-MGT-13, SEAM-18 §3.4: the content and its base64 never reach a log line, the journal (the audit record
/// and the `0x0045` record) or an answer; the SHA-256 does (the positive control that the capture and the reader see
/// the delivery). The puts run on this thread under the agent's own log subscriber (`log_sink`), through an accepted
/// delivery, a refused content, a helper refusal and an unknown outcome.
#[test]
fn webhook_file_put_never_logs_or_journals_the_content() {
    use crate::log_sink::{LOG_FILE, LOG_FILE_CAP, LOG_SUBDIR, LogSink, LogSubscriber};
    use crate::mgmt::session::Answer;
    static SINK: LogSink = LogSink::new(LOG_FILE_CAP);
    let d = tmp("wh-secret");
    let f = tmp("wh-secret-files");
    let logs = tmp("wh-secret-log");
    std::fs::create_dir_all(&logs.0).unwrap();
    SINK.attach(&logs.0).unwrap();
    let bed = Bed::new(&d.0, &f.0, 176);
    let key = b"webhook-signing-key-canary-0123456789".to_vec();
    let key_b64 = b64_std_encode(&key);
    let sha = hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &key).as_ref());
    let principal = PrincipalId::from_bytes([0x76; 16]).unwrap();
    let request = nv_stx_types::id::RequestId::from_bytes([0x41; 16]).unwrap();
    let mut answers: Vec<Vec<u8>> = Vec::new();
    let mut take = |a: Answer| match a {
        Answer::Json(_, b) | Answer::Replayed(_, b) => answers.push(b),
        Answer::Refused(r) => answers.push(format!("{r:?}").into_bytes()),
        _ => panic!("an answer of another form"),
    };
    tracing::subscriber::with_default(LogSubscriber::new(&SINK), || {
        take(bed.files.put(
            principal,
            "wh-secret-1",
            "hooks",
            &body("key", &key),
            &request,
        ));
        take(bed.files.put(
            principal,
            "wh-secret-1",
            "hooks",
            &body("key", &key),
            &request,
        ));
        let mut long = key.clone();
        long.extend_from_slice(&key);
        take(bed.files.put(
            principal,
            "wh-secret-2",
            "hooks",
            &body("key", &long),
            &request,
        ));
        *bed.play.answer.lock().unwrap() =
            Installed::Refused(nv_stx_errors::dep::DEP_HELPER_REFUSED);
        take(bed.files.put(
            principal,
            "wh-secret-3",
            "other",
            &body("key", &key),
            &request,
        ));
        *bed.play.answer.lock().unwrap() = Installed::Unknown;
        take(bed.files.put(
            principal,
            "wh-secret-4",
            "third",
            &body("key", &key),
            &request,
        ));
    });
    let log = std::fs::read(logs.0.join(LOG_SUBDIR).join(LOG_FILE)).unwrap();
    let text = String::from_utf8_lossy(&log);
    assert!(text.contains(&sha), "the capture saw the delivery: {text}");
    assert!(text.contains("the helper refused"), "{text}");
    assert!(text.contains("the outcome is unknown"), "{text}");
    let mut journal = Vec::new();
    for e in std::fs::read_dir(&d.0).unwrap() {
        journal.extend(std::fs::read(e.unwrap().path()).unwrap_or_default());
    }
    let raw_sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &key);
    let holds = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(
        holds(&journal, raw_sha.as_ref()),
        "the reader sees the records"
    );
    assert_eq!(deliveries(&disk_frames(&d.0)).len(), 3);
    for needle in [
        key.as_slice(),
        key_b64.as_bytes(),
        &key[..16],
        &key_b64.as_bytes()[..16],
    ] {
        assert!(!holds(&log, needle), "the log holds the content: {text}");
        assert!(!holds(&journal, needle), "the journal holds the content");
        for a in &answers {
            assert!(!holds(a, needle), "an answer holds the content");
        }
    }
}
