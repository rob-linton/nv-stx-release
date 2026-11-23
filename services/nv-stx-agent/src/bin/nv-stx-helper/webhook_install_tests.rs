//! `drain-queue`'s `install_webhook_file` (CP-001 / S4.23 T2 (b) P1) in a temporary root laid out as a card (owners this
//! process's uid and gid; the storage account the same uid unless the tests run as root, then 995), through the real
//! `drain_queue_with` and a journal source holding hand-built host-journal type `0x0045` records encoded with the one
//! codec. Every DENY checks that nothing was written, and is paired with its ALLOW on the same fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // tests; SEAM-01 §3.11

use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

use nv_stx_config::webhook_file::{self as wf, WebhookFileDelivery, WebhookFileKind};
use nv_stx_types::generation::DevelopmentEpoch;
use serde_json::{Value, json};

use crate::install::NoFailpoints;
use crate::install::tests::{Bed, NoSystemctl, bed, mode, result};
use crate::queue::Refusal;
use crate::unit_control::{Done, JournalSource, drain_queue_with};

const ND: &str = "nd_01h00000000000000000000000";
const EPOCH: u64 = 3;
const KEY: &[u8] = b"helper-side-webhook-key-canary-0123456789";

fn op(n: u32) -> String {
    format!("op_01h{n:0>23}")
}

/// The storage account's ids: this process's, or 995 when the tests run as root (who may chown to it).
fn storage_ids(b: &Bed) -> (u32, u32) {
    (
        if b.uid == 0 { 995 } else { b.uid },
        if b.gid == 0 { 995 } else { b.gid },
    )
}

/// The installer's bed plus `/etc/passwd` and `/etc/group` naming `nvstx-storage`, the agent's state directory with
/// its staging directory, and the storage role's 2750 services directory.
fn card() -> Bed {
    let b = bed();
    let (su, sg) = storage_ids(&b);
    std::fs::create_dir_all(b.dir.join("etc")).unwrap();
    mode(&b.dir.join("etc"), 0o755);
    std::fs::write(
        b.dir.join("etc/passwd"),
        format!(
            "{}nvstx-storage:x:{su}:{sg}::/:/usr/sbin/nologin\n",
            crate::tests::BASE_PASSWD
        ),
    )
    .unwrap();
    std::fs::write(
        b.dir.join("etc/group"),
        format!("{}nvstx-storage:x:{sg}:\n", crate::tests::BASE_GROUP),
    )
    .unwrap();
    for f in ["etc/passwd", "etc/group"] {
        mode(&b.dir.join(f), 0o644);
    }
    for (rel, m) in [
        ("agent", 0o700),
        ("agent/webhook-staged", 0o700),
        ("services", 0o755),
        ("services/storage", 0o2750),
    ] {
        std::fs::create_dir_all(b.state.join(rel)).unwrap();
        mode(&b.state.join(rel), m);
    }
    b
}

/// A journal source at the persisted epoch [`EPOCH`] whose `0x0045` frames are `records` (`(seq, record)`), each
/// encoded and decoded by the one codec, as the reader would see them.
struct Deliveries(Vec<(u64, WebhookFileDelivery)>);

impl JournalSource for Deliveries {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Ok(DevelopmentEpoch::new(EPOCH).unwrap())
    }

    fn installations(&mut self) -> Result<nv_stx_config::provider_run::Fold, Refusal> {
        panic!("install_webhook_file read the 0x8032 records");
    }

    fn role_activations(
        &mut self,
    ) -> Result<std::collections::BTreeMap<u16, nv_stx_config::role_activation::RoleFold>, Refusal>
    {
        panic!("install_webhook_file read the RoleActivation records");
    }

    fn webhook_delivery_at(&mut self, seq: u64) -> Result<Option<WebhookFileDelivery>, Refusal> {
        Ok(self
            .0
            .iter()
            .find(|(s, _)| *s == seq)
            .map(|(_, r)| wf::decode(&wf::encode(r).unwrap(), wf::PAYLOAD_VERSION).unwrap()))
    }
}

fn delivery(name: &str, kind: WebhookFileKind, content: &[u8]) -> WebhookFileDelivery {
    WebhookFileDelivery {
        name: name.to_owned(),
        kind,
        sha256: nv_stx_package::sha256(content),
        bytes: u64::try_from(content.len()).unwrap(),
    }
}

fn action(r: &WebhookFileDelivery) -> Value {
    json!({"verb": "install_webhook_file", "service": "storage", "name": r.name, "kind": r.kind.as_str(),
           "sha256": r.sha256_hex()})
}

/// The agent's staged copy of `content` under `as_sha`'s hex.
fn stage(b: &Bed, as_sha: &[u8; 32], content: &[u8]) -> PathBuf {
    let p = b.state.join("agent/webhook-staged").join(wf::hex(as_sha));
    std::fs::write(&p, content).unwrap();
    mode(&p, 0o600);
    p
}

fn run(b: &Bed, id: &str, seq: u64, action: &Value, j: &mut Deliveries) -> Result<Done, Refusal> {
    let v = json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND, "journal_seq": seq,
                   "expected_development_epoch": EPOCH, "action": action});
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    mode(&p, 0o600);
    drain_queue_with(&b.host, &mut NoSystemctl, j, &mut NoFailpoints)
}

fn webhook(b: &Bed) -> PathBuf {
    b.state.join("services/storage/webhook")
}

fn names(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<String> = rd
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// A refusal recorded in the result.
fn refused(b: &Bed, id: &str, r: Result<Done, Refusal>) -> Refusal {
    let e = r.unwrap_err();
    assert_eq!(result(b, id)["outcome"], "refused", "{}", e.detail);
    e
}

/// ALLOW: the key lands as `webhook/<name>.key`, its bytes, 0600, owned by the account `core_layout::role_account`
/// names (resolved through `/etc/passwd`), in a webhook directory the helper created 0700 for that account; the
/// anchors as `<name>-ca.pem`. A repeat with the same SHA-256 is executed and writes nothing (the same inode); a new
/// delivery of the same name replaces the bytes.
#[test]
fn p1_install_webhook_file_writes_0600_for_the_storage_account_and_repeats_idempotently() {
    let b = card();
    let (su, sg) = storage_ids(&b);
    let key = delivery("hooks", WebhookFileKind::Key, KEY);
    stage(&b, &key.sha256, KEY);
    let mut j = Deliveries(vec![(7, key.clone())]);
    assert_eq!(
        run(&b, &op(1), 7, &action(&key), &mut j),
        Ok(Done::Executed)
    );
    assert_eq!(result(&b, &op(1))["outcome"], "executed");
    let file = webhook(&b).join("hooks.key");
    assert_eq!(std::fs::read(&file).unwrap(), KEY);
    let m = std::fs::symlink_metadata(&file).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!((m.mode() & 0o7777, m.uid(), m.gid()), (0o600, su, sg));
    let d = std::fs::symlink_metadata(webhook(&b)).unwrap();
    assert_eq!((d.mode() & 0o7777, d.uid(), d.gid()), (0o700, su, sg));
    assert_eq!(names(&webhook(&b)), ["hooks.key"], "no temporary file left");

    // a repeat with the same sha: executed, nothing rewritten
    let ino = m.ino();
    assert_eq!(
        run(&b, &op(2), 7, &action(&key), &mut j),
        Ok(Done::Executed)
    );
    let detail = result(&b, &op(2))["detail"].as_str().unwrap().to_owned();
    assert!(detail.contains("already holds"), "{detail}");
    assert_eq!(std::fs::symlink_metadata(&file).unwrap().ino(), ino);

    // the anchors, and a new key for the same name
    let pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let anchors = delivery("hooks", WebhookFileKind::TrustAnchor, pem);
    stage(&b, &anchors.sha256, pem);
    let key2 = delivery("hooks", WebhookFileKind::Key, &[0x5a; 32]);
    stage(&b, &key2.sha256, &[0x5a; 32]);
    j.0.push((9, anchors.clone()));
    j.0.push((11, key2.clone()));
    assert_eq!(
        run(&b, &op(3), 9, &action(&anchors), &mut j),
        Ok(Done::Executed)
    );
    assert_eq!(
        run(&b, &op(4), 11, &action(&key2), &mut j),
        Ok(Done::Executed)
    );
    assert_eq!(
        std::fs::read(webhook(&b).join("hooks-ca.pem")).unwrap(),
        pem
    );
    assert_eq!(std::fs::read(&file).unwrap(), vec![0x5a; 32]);
    assert_eq!(names(&webhook(&b)), ["hooks-ca.pem", "hooks.key"]);
}

/// DENY, nothing written (the webhook directory is not even created): no record at `journal_seq`, a record of
/// another name, kind or digest, a staged file whose SHA-256 differs from the record's, a missing staged file; a
/// service other than storage, a name with `/`, `..` or a NUL or outside the grammar, a kind outside {key,
/// trust_anchor}, and a stale epoch. ALLOW: the same bed then installs the bound delivery.
#[test]
fn p1_install_webhook_file_refuses_what_it_cannot_bind() {
    let b = card();
    let key = delivery("hooks", WebhookFileKind::Key, KEY);
    let other_name = delivery("other", WebhookFileKind::Key, KEY);
    let other_kind = delivery("hooks", WebhookFileKind::TrustAnchor, KEY);
    let other_sha = delivery("hooks", WebhookFileKind::Key, &[1; 32]);
    let mut j = Deliveries(vec![
        (3, other_name.clone()),
        (4, other_kind.clone()),
        (5, other_sha.clone()),
        (7, key.clone()),
    ]);
    let mut n = 0;
    let mut deny = |seq: u64, a: Value, j: &mut Deliveries, cause: &str| {
        n += 1;
        let id = op(n);
        if cause.is_empty() {
            // a request the parser refuses is never acted on and gets no result
            let e = run(&b, &id, seq, &a, j).unwrap_err();
            assert!(e.detail.starts_with("helper request:"), "{a}: {}", e.detail);
            assert!(
                !b.dir
                    .join(format!("run/nv-stx/helper/results/{id}.json"))
                    .exists()
            );
        } else {
            let e = refused(&b, &id, run(&b, &id, seq, &a, j));
            assert!(
                e.detail.contains(cause),
                "{a}: {} does not name {cause}",
                e.detail
            );
        }
        assert!(
            !webhook(&b).exists(),
            "{a}: the webhook directory was created"
        );
    };
    // the binding: nothing at seq 6, and records that are not this delivery
    deny(
        6,
        action(&key),
        &mut j,
        "names no host-journal type 0x0045 record",
    );
    deny(3, action(&key), &mut j, "is not this name, kind and sha256");
    deny(4, action(&key), &mut j, "is not this name, kind and sha256");
    deny(5, action(&key), &mut j, "is not this name, kind and sha256");
    // the staged copy: missing, then bytes whose SHA-256 is not the record's
    deny(7, action(&key), &mut j, "is missing");
    let planted = stage(&b, &key.sha256, &[2; 41]);
    deny(
        7,
        action(&key),
        &mut j,
        "does not hold the bound record's bytes",
    );
    let mut longer = KEY.to_vec();
    longer.push(b'x');
    std::fs::write(&planted, &longer).unwrap();
    deny(
        7,
        action(&key),
        &mut j,
        "does not hold the bound record's bytes",
    );
    // the request's own shape: the parser refuses it before anything is read
    let mut a = action(&key);
    a["service"] = json!("lb");
    deny(7, a, &mut j, "");
    for bad in ["a/b", "..", "../hooks", "a\u{0}b", "", "Hooks", ".hooks"] {
        let mut a = action(&key);
        a["name"] = json!(bad);
        deny(7, a, &mut j, "");
    }
    for bad in ["cert", "ca", "trust-anchor"] {
        let mut a = action(&key);
        a["kind"] = json!(bad);
        deny(7, a, &mut j, "");
    }
    // a stale development epoch
    n += 1;
    let id = op(n);
    let v = json!({"schema": "nv-stx.helper-request.v1", "request_id": id, "node_id": ND, "journal_seq": 7,
                   "expected_development_epoch": EPOCH + 1, "action": action(&key)});
    let p = b.dir.join(format!("run/nv-stx/helper/queue/{id}.json"));
    std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    mode(&p, 0o600);
    let e = refused(
        &b,
        &id,
        drain_queue_with(&b.host, &mut NoSystemctl, &mut j, &mut NoFailpoints),
    );
    assert_eq!(e.code, "DEP_MODE_EPOCH_STALE", "{}", e.detail);
    assert!(!webhook(&b).exists());

    // ALLOW: the right bytes under the bound record
    std::fs::write(&planted, KEY).unwrap();
    n += 1;
    assert_eq!(
        run(&b, &op(n), 7, &action(&key), &mut j),
        Ok(Done::Executed)
    );
    assert_eq!(std::fs::read(webhook(&b).join("hooks.key")).unwrap(), KEY);
}

/// DENY: a symlink planted at `webhook/`, at the target file, at the staged copy or at the staging directory is never
/// followed: the request is refused and nothing is written through it (the outside directory stays empty, the outside
/// file keeps its bytes, the symlink stays a symlink). ALLOW: with each symlink gone the same request installs.
#[test]
fn p1_install_webhook_file_never_follows_a_symlink() {
    let b = card();
    let key = delivery("hooks", WebhookFileKind::Key, KEY);
    let staged = stage(&b, &key.sha256, KEY);
    let mut j = Deliveries(vec![(7, key.clone())]);
    let outside = b.dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("victim"), b"keep").unwrap();

    // webhook/ is a symlink to a directory outside
    symlink(&outside, webhook(&b)).unwrap();
    let e = refused(&b, &op(1), run(&b, &op(1), 7, &action(&key), &mut j));
    assert!(e.detail.contains("without a symlink"), "{}", e.detail);
    assert_eq!(
        names(&outside),
        ["victim"],
        "nothing written through the link"
    );
    std::fs::remove_file(webhook(&b)).unwrap();

    // the target is a symlink to a file outside
    std::fs::create_dir_all(webhook(&b)).unwrap();
    mode(&webhook(&b), 0o700);
    symlink(outside.join("victim"), webhook(&b).join("hooks.key")).unwrap();
    let e = refused(&b, &op(2), run(&b, &op(2), 7, &action(&key), &mut j));
    assert!(e.detail.contains("not a regular file"), "{}", e.detail);
    assert_eq!(std::fs::read(outside.join("victim")).unwrap(), b"keep");
    assert!(
        std::fs::symlink_metadata(webhook(&b).join("hooks.key"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(names(&webhook(&b)), ["hooks.key"], "no temporary file left");
    std::fs::remove_file(webhook(&b).join("hooks.key")).unwrap();

    // the staged copy is a symlink to a file with the right bytes
    std::fs::remove_file(&staged).unwrap();
    std::fs::write(outside.join("staged"), KEY).unwrap();
    symlink(outside.join("staged"), &staged).unwrap();
    let e = refused(&b, &op(3), run(&b, &op(3), 7, &action(&key), &mut j));
    assert!(e.detail.contains("is a symlink"), "{}", e.detail);
    assert!(names(&webhook(&b)).is_empty());
    std::fs::remove_file(&staged).unwrap();

    // the staging directory is a symlink to a directory holding the right file
    let staging = b.state.join("agent/webhook-staged");
    std::fs::rename(&staging, b.dir.join("outside-staging")).unwrap();
    symlink(b.dir.join("outside-staging"), &staging).unwrap();
    std::fs::write(b.dir.join("outside-staging").join(key.sha256_hex()), KEY).unwrap();
    mode(&b.dir.join("outside-staging").join(key.sha256_hex()), 0o600);
    let e = refused(&b, &op(4), run(&b, &op(4), 7, &action(&key), &mut j));
    assert!(e.detail.contains("without a symlink"), "{}", e.detail);
    assert!(names(&webhook(&b)).is_empty());
    std::fs::remove_file(&staging).unwrap();
    std::fs::rename(b.dir.join("outside-staging"), &staging).unwrap();

    // ALLOW: no symlink anywhere
    assert_eq!(
        run(&b, &op(5), 7, &action(&key), &mut j),
        Ok(Done::Executed)
    );
    assert_eq!(std::fs::read(webhook(&b).join("hooks.key")).unwrap(), KEY);
    assert_eq!(std::fs::read(outside.join("victim")).unwrap(), b"keep");
}

/// SEAM-18 §3.4: the helper's log lines and its result files carry the name, the kind and the SHA-256, never a byte of
/// the content (an executed delivery, an idempotent repeat and a refused one whose staged bytes differ), captured
/// through the agent's own subscriber on this thread.
#[test]
fn p1_install_webhook_file_never_logs_the_content() {
    use crate::log_sink::{LOG_FILE, LOG_FILE_CAP, LOG_SUBDIR, LogSink, LogSubscriber};
    static SINK: LogSink = LogSink::new(LOG_FILE_CAP);
    crate::tests::hold_callsite_interest();
    let b = card();
    let logs = b.dir.join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    SINK.attach(&logs).unwrap();
    let key = delivery("hooks", WebhookFileKind::Key, KEY);
    let wrong = delivery("other", WebhookFileKind::Key, KEY);
    stage(&b, &key.sha256, KEY);
    let mut j = Deliveries(vec![(7, key.clone()), (8, wrong.clone())]);
    tracing::subscriber::with_default(LogSubscriber::new(&SINK), || {
        assert_eq!(
            run(&b, &op(1), 7, &action(&key), &mut j),
            Ok(Done::Executed)
        );
        assert_eq!(
            run(&b, &op(2), 7, &action(&key), &mut j),
            Ok(Done::Executed)
        );
        assert!(run(&b, &op(3), 7, &action(&wrong), &mut j).is_err());
    });
    let log = std::fs::read(logs.join(LOG_SUBDIR).join(LOG_FILE)).unwrap();
    let text = String::from_utf8_lossy(&log);
    assert!(
        text.contains(&key.sha256_hex()),
        "the capture saw the install: {text}"
    );
    let mut results = Vec::new();
    for id in [op(1), op(2), op(3)] {
        results.extend(
            std::fs::read(b.dir.join(format!("run/nv-stx/helper/results/{id}.json"))).unwrap(),
        );
    }
    let holds = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(holds(&results, key.sha256_hex().as_bytes()));
    for needle in [KEY, &KEY[..12], b"webhook-key-canary".as_slice()] {
        assert!(!holds(&log, needle), "the log holds the content: {text}");
        assert!(!holds(&results, needle), "a result holds the content");
    }
}
