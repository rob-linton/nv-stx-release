//! `POST /v1/system/console-bindings` (MASTER_PLAN §9.4.19 task 1, slices 1 and 2a) through the real router
//! (`session::respond`) over a real host journal, a real file-backed key store and the TLS console double
//! ([`crate::mgmt::console_double`], owner ruling G6). Every DENY checks what was journalled (nothing, or batch 1 only)
//! and is paired with an ALLOW on the same host.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_auth::node::journal::{ClaimKind, ClaimRecord, decode_claim_record};
use nv_stx_console_proto::binding::{
    BindingState, CodecError, ConsoleBinding, PendingTarget, decode_binding, decode_console_claim,
    encode_binding, pending_binding,
};
use nv_stx_identity::keystore::FileKeyStore;
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_mgmt_api::console::CONSOLE_BINDINGS_PATH;
use nv_stx_mgmt_api::idempotency::RECORD_TYPE as IDEMPOTENCY_RECORD;
use nv_stx_telemetry::audit::decode as decode_audit;
use nv_stx_telemetry::audit::kinds::CON_BINDING_REQUESTED;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::journal::store::{AUDIT_RECORD, Store};
use crate::log_sink::{LOG_SUBDIR, LogSink, LogSubscriber};
use crate::mgmt::console_double::{
    CONSOLE, DEVICE_CODE, DZ, Double, FixedEpoch, Script, USER_CODE, device_code_b64url, now_s,
};
use crate::mgmt::console_seal;
use crate::mgmt::local;
use crate::mgmt::session::{Authority, respond};

const PW: &str = "correct horse battery staple";
const WALL_MS: u64 = 1_762_400_000_000;
const KEY: &str = "ik_console_register_0001";
const KEY_EPOCH: u64 = 3;

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&self.0));
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-console-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    // the store's audit directory is the sibling `<dir>.audit`, outside the directory: cleared too, or a later same-named
    // journal opens read-only beside its orphan audit- files (train evictions, 23 Nov 2026)
    let _ = std::fs::remove_dir_all(&p);
    let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&p));
    std::fs::create_dir_all(&p).unwrap();
    TmpDir(p)
}

/// The host journal's directory below a test's directory.
fn jdir(d: &Path) -> PathBuf {
    d.join("journal")
}

fn node(last: u8) -> NodeId {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = last;
    NodeId::from_bytes(b).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A journal double over a real store: `force_read_only` refuses appends (nothing written), `fail_next` gives one
/// `Io` (the outcome unknown; this double writes nothing).
struct FaultJournal {
    store: Store,
    fail_next: bool,
    force_read_only: bool,
}
impl Journal for FaultJournal {
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        if self.force_read_only {
            return Err(PersistError::ReadOnly);
        }
        if std::mem::take(&mut self.fail_next) {
            return Err(PersistError::Io(io::Error::other("injected")));
        }
        self.store.append_batch(records)
    }
    // the teardown and audit-only doors keep the store's own batch classes (SEAM-13 §3.3 item 8), behind the same faults
    fn append_teardown(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        if self.force_read_only {
            return Err(PersistError::ReadOnly);
        }
        if std::mem::take(&mut self.fail_next) {
            return Err(PersistError::Io(io::Error::other("injected")));
        }
        self.store
            .append::<crate::journal::store::Teardown>(records)
    }
    fn append_local_only(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        if self.force_read_only {
            return Err(PersistError::ReadOnly);
        }
        if std::mem::take(&mut self.fail_next) {
            return Err(PersistError::Io(io::Error::other("injected")));
        }
        self.store
            .append::<crate::journal::store::LocalOnlyMutation>(records)
    }
    fn append_audit_event(
        &mut self,
        ev: &nv_stx_telemetry::audit::DecodedAuditEvent,
    ) -> Result<u64, PersistError> {
        if self.force_read_only {
            return Err(PersistError::ReadOnly);
        }
        self.store.append_audit_event(ev)
    }
    fn frames(&self) -> &[Frame] {
        self.store.frames()
    }
    // the injected refusal is the append's only: the account store's reads stay served, so the route is reached
    fn read_only(&self) -> bool {
        self.store.read_only().is_some()
    }
    fn node_id(&self) -> Option<[u8; 16]> {
        Some(self.store.node_id())
    }
}

/// A node over the journal in `d`, with the console store and its key store (kept in `d` across restarts), and a
/// console double.
struct Card {
    host: Arc<ClaimHost>,
    journal: Arc<Mutex<FaultJournal>>,
    keys: Keys,
    double: Double,
}

impl Card {
    /// The conforming register body for this card's double.
    fn body(&self) -> String {
        format!(
            r#"{{"console_url":"{}","expected_trust":{{"ca_sha256":"{}"}}}}"#,
            self.double.url(),
            hex(&self.double.anchor_sha256())
        )
    }
}

fn keys_in(d: &Path) -> Keys {
    let dir = d.join("keys");
    if dir.exists() {
        Arc::new(FileKeyStore::open(dir).unwrap())
    } else {
        crate::mgmt::console_double::mk_store(&dir)
    }
}

fn card(d: &Path, last: u8, claim: bool) -> (Card, String, String) {
    card_with(d, last, claim, Double::localhost("card"))
}

/// The long-lived runtime the console store's redeem poller runs on (a request's `rt()` is dropped after it).
fn fixture_rt() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    })
}

/// A poller that never sends within a test (the first poll waits five hours): the slice-2a tests' timing.
const QUIET: PollTiming = PollTiming {
    unit: std::time::Duration::from_secs(3600),
    grace: std::time::Duration::from_secs(600),
};

/// A poller in milliseconds: 4 ms units (the first poll after 20 ms), a 300 ms grace.
const FAST: PollTiming = PollTiming {
    unit: std::time::Duration::from_millis(4),
    grace: std::time::Duration::from_millis(300),
};

/// A console store over `j` on the fixture runtime.
fn open_console(
    j: &Arc<Mutex<dyn Journal>>,
    keys: &Keys,
    epochs: Arc<dyn KeyEpochs>,
    wall_ms: u64,
    timing: PollTiming,
) -> Result<ConsoleHost, ConsoleOpenError> {
    ConsoleHost::open(
        Arc::clone(j),
        Arc::clone(keys),
        epochs,
        wall_ms,
        fixture_rt().handle().clone(),
        timing,
    )
}

fn card_with(d: &Path, last: u8, claim: bool, double: Double) -> (Card, String, String) {
    card_timed(d, last, claim, double, QUIET, WALL_MS)
}

fn card_timed(
    d: &Path,
    last: u8,
    claim: bool,
    double: Double,
    timing: PollTiming,
    wall_ms: u64,
) -> (Card, String, String) {
    card_retained(
        d,
        last,
        claim,
        double,
        timing,
        wall_ms,
        crate::mgmt::idempotency::Retention::unwired(),
    )
}

/// [`card_timed`] whose console store stamps and expires its `0x0042` records on `retention`'s clock.
fn card_retained(
    d: &Path,
    last: u8,
    claim: bool,
    double: Double,
    timing: PollTiming,
    wall_ms: u64,
    retention: crate::mgmt::idempotency::Retention,
) -> (Card, String, String) {
    let fj = Arc::new(Mutex::new(FaultJournal {
        store: Store::open_settled(&jdir(d), *node(last).as_bytes()).unwrap(),
        fail_next: false,
        force_read_only: false,
    }));
    let j: Arc<Mutex<dyn Journal>> = fj.clone();
    let keys = keys_in(d);
    let console = open_console(&j, &keys, Arc::new(FixedEpoch(KEY_EPOCH)), wall_ms, timing)
        .unwrap()
        .with_retention(retention);
    let host = Arc::new(
        ClaimHost::open(j, node(last), wall_ms)
            .unwrap()
            .0
            .with_console(Some(Arc::new(console))),
    );
    let c = Card {
        host,
        journal: fj,
        keys,
        double,
    };
    if !claim {
        return (c, String::new(), String::new());
    }
    let restricted = local_claim(&c.host);
    let admin = login(&c.host);
    (c, format!("Bearer {admin}"), format!("Bearer {restricted}"))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

async fn exchange<F, Fut>(request: &[u8], serve: F) -> (u16, String, String)
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve(server));
    client.write_all(request).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    let text = String::from_utf8(out).unwrap();
    if text.is_empty() {
        return (0, String::new(), String::new());
    }
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (
        text[9..12].parse().unwrap(),
        head.to_owned(),
        body.to_owned(),
    )
}

fn ask_on(h: &Arc<ClaimHost>, authority: Authority, request: &[u8]) -> (u16, String, String) {
    let h = Arc::clone(h);
    rt().block_on(exchange(request, move |mut s| async move {
        respond(&mut s, vec![4, 192, 0, 2, 7], &h, authority).await;
    }))
}

fn local_claim(h: &Arc<ClaimHost>) -> String {
    let body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let h = Arc::clone(h);
    let (status, _, body) = rt().block_on(exchange(req.as_bytes(), move |mut s| async move {
        local::respond(&mut s, 0, &h).await;
    }));
    assert_eq!(status, 201, "{body}");
    json(&body)["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn login(h: &Arc<ClaimHost>) -> String {
    let body = format!(r#"{{"mechanism":"local","username":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, body) = ask_on(h, Authority::Node, req.as_bytes());
    assert_eq!(status, 201, "{body}");
    json(&body)["access_token"].as_str().unwrap().to_owned()
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

/// The problem's `detail_code`.
fn detail(body: &str) -> String {
    json(body)["detail_code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The register request: `bearer` and `key` when given, `body` with its true length unless `declared` overrides it.
fn register(
    bearer: Option<&str>,
    key: Option<&str>,
    body: &str,
    declared: Option<usize>,
) -> Vec<u8> {
    let auth = bearer.map_or_else(String::new, |b| format!("authorization: {b}\r\n"));
    let key = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    format!(
        "POST {CONSOLE_BINDINGS_PATH} HTTP/1.1\r\nhost: node\r\n{auth}{key}content-length: {}\r\n\r\n{body}",
        declared.unwrap_or(body.len())
    )
    .into_bytes()
}

fn post(c: &Card, bearer: &str, key: &str, body: &str) -> (u16, String, String) {
    ask_on(
        &c.host,
        Authority::Node,
        &register(Some(bearer), Some(key), body, None),
    )
}

/// The journal's `(record_type, flags)` sequence.
fn frames(c: &Card) -> Vec<(u16, u16)> {
    c.journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .map(|f| (f.record_type, f.flags))
        .collect()
}

/// Every `0x8021` record in the journal.
fn bindings(c: &Card) -> Vec<ConsoleBinding> {
    c.journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == BINDING_RECORD_TYPE)
        .map(|f| decode_binding(&f.payload, f.payload_version).unwrap())
        .collect()
}

/// Every console `0x8023` claim in the journal, in order (the node claim's kinds 4 and 5 are SEAM-17's, skipped).
fn claims(c: &Card) -> Vec<ConsoleClaim> {
    c.journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == CLAIM_RECORD_TYPE)
        .filter_map(
            |f| match decode_console_claim(&f.payload, f.payload_version) {
                Err(CodecError::UnknownKind) => None,
                r => Some(r.unwrap()),
            },
        )
        .collect()
}

/// Every byte of every file below `d`.
fn raw_bytes(d: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stack = vec![d.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in std::fs::read_dir(&p).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            } else {
                out.extend_from_slice(&std::fs::read(e.path()).unwrap());
            }
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Asserts the journal holds exactly `before` then one register's batch 1 (`0x8021`, `0x8023` pending, audit), and the
/// claim is still `pending` with nothing sealed.
fn only_batch_1(c: &Card, before: &[(u16, u16)]) {
    let after = frames(c);
    assert_eq!(&after[..before.len()], before);
    assert_eq!(
        after[before.len()..]
            .iter()
            .map(|f| f.0)
            .collect::<Vec<_>>(),
        vec![BINDING_RECORD_TYPE, CLAIM_RECORD_TYPE, AUDIT_RECORD],
        "batch 1 only"
    );
    let last = claims(c).pop().unwrap();
    assert_eq!(
        (last.state, last.rev, last.sealed),
        (ClaimState::Pending, 1, None)
    );
}

/// ALLOW: batch 1 (`0x8021` pending with key 6 = 1, key 22 = 0, key 23 = {}; the `0x8023` claim pending; the J1 audit),
/// the §3.4.2 create to the console, then batch 2 (the claim at rev 2, `authorized`, its secrets sealed), and a `202`
/// with the display fields. The sealed claim opens under this card's MK to the console's dz, the request's nonce and
/// the device code. The auth crate's own `0x8023` decoder reads both claims as console_pairing records it does not
/// own, so the bootstrap replay tolerates them: the host reopens over the journal and the admin still logs in.
#[test]
fn register_journals_two_batches_and_answers_202() {
    let d = tmp("allow");
    let (c, admin, _) = card(&d.0, 1, true);
    let before = frames(&c).len();
    let (status, head, body) = post(&c, &admin, KEY, &c.body());
    assert_eq!(status, 202, "{body}");
    assert!(!head.to_ascii_lowercase().contains("idempotent-replayed"));
    assert!(!head.to_ascii_lowercase().contains("location:"));
    let v = json(&body);
    assert_eq!(v.as_object().unwrap().len(), 13, "{body}");
    assert_eq!(
        (v["binding_generation"].as_str(), v["state"].as_str()),
        (Some("1"), Some("pending"))
    );
    assert_eq!(v["user_code"], USER_CODE);
    assert_eq!(
        v["verification_uri"],
        format!("https://localhost:{}/device", c.double.port)
    );
    assert_eq!(v["expires_in"], 900);
    assert_eq!(
        v["console_id"],
        nv_stx_types::id::ConsoleId::from_bytes(CONSOLE)
            .unwrap()
            .to_text()
    );
    assert_eq!(v["console_identity"], "localhost");
    assert_eq!(v["console_role"], "pdk");
    let spki = c.keys.public_key_spki(MK_KEY_NAME).unwrap();
    let fp = NodeFingerprint::compute(node(1).as_bytes(), &spki)
        .unwrap()
        .display();
    assert_eq!(v["fingerprint"], fp);

    // the two batches: three frames, then two (the authorized claim and the 202's 0x0042 IdempotencyRecord)
    let after = frames(&c);
    let batch = &after[before..];
    assert_eq!(
        batch.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![
            BINDING_RECORD_TYPE,
            CLAIM_RECORD_TYPE,
            AUDIT_RECORD,
            CLAIM_RECORD_TYPE,
            IDEMPOTENCY_RECORD
        ]
    );
    assert_ne!(batch[0].1 & FLAG_BATCH_START, 0);
    assert_ne!(batch[2].1 & FLAG_BATCH_END, 0);
    assert_eq!(batch[1].1 & (FLAG_BATCH_START | FLAG_BATCH_END), 0);
    assert_eq!(batch[0].1 & FLAG_BATCH_END, 0);
    assert_ne!(batch[3].1 & FLAG_BATCH_START, 0);
    assert_eq!(batch[3].1 & FLAG_BATCH_END, 0);
    assert_eq!(batch[4].1 & FLAG_BATCH_START, 0);
    assert_ne!(batch[4].1 & FLAG_BATCH_END, 0);

    // the create the console received
    let sent = c.double.request_json(0);
    assert_eq!(sent["schema"], "nv-stx.device-authorization-request.v1");
    assert_eq!(sent["node_id"], node(1).to_text());
    assert_eq!(sent["key_epoch"], KEY_EPOCH);
    assert_eq!(sent["binding_floor"], 0);
    assert_eq!(sent["fingerprint"], fp);
    assert_eq!(sent["expected_console_identity"], "localhost");
    assert_eq!(
        sent["requested_actions"].as_array().unwrap().len(),
        ActionGroup::DEFAULT_CEILING.len()
    );

    let j = c.journal.lock().unwrap();
    let fs = &j.frames()[before..];
    let b = decode_binding(&fs[0].payload, fs[0].payload_version).unwrap();
    assert_eq!(b.state, BindingState::Pending);
    assert_eq!(b.binding_generation, 1);
    let r = b.reservation.as_ref().unwrap();
    assert_eq!((r.binding_floor, r.clamps.len()), (0, 0));
    assert!(b.established.is_none());
    assert_eq!(b.console_identity, "localhost");
    assert_eq!(
        b.console_pin.trust,
        TrustRef::CaSha256(c.double.anchor_sha256())
    );
    assert!(b.channel_enabled);
    assert_eq!(b.card_ceiling, ActionGroup::DEFAULT_CEILING.to_vec());
    assert_eq!(v["binding_id"].as_str().unwrap(), b.binding_id.to_text());
    assert_eq!(sent["request_id"], {
        let p = decode_console_claim(&fs[1].payload, fs[1].payload_version).unwrap();
        p.request_id.to_text()
    });
    let pending = decode_console_claim(&fs[1].payload, fs[1].payload_version).unwrap();
    assert_eq!(pending.kind, ConsoleClaimKind::ConsolePairing);
    assert_eq!(pending.binding_id, b.binding_id);
    assert_eq!(
        (pending.state, pending.rev, &pending.sealed),
        (ClaimState::Pending, 1, &None)
    );
    assert_eq!(v["claim_id"].as_str().unwrap(), pending.claim_id.to_text());
    assert_eq!(sent["claim_ref"], pending.claim_id.to_text());
    let authorized = decode_console_claim(&fs[3].payload, fs[3].payload_version).unwrap();
    assert_eq!(
        (
            authorized.claim_id,
            authorized.binding_id,
            authorized.request_id
        ),
        (pending.claim_id, pending.binding_id, pending.request_id)
    );
    assert_eq!(
        (authorized.state, authorized.rev),
        (ClaimState::Authorized, 2)
    );
    let sealed = authorized.sealed.clone().unwrap();
    assert_eq!(sealed.seal_key_epoch, KEY_EPOCH);
    let ctx = console_seal::SealContext {
        kind: ConsoleClaimKind::ConsolePairing,
        node_id: *node(1).as_bytes(),
        claim_id: pending.claim_id,
        binding_id: pending.binding_id,
        request_id: pending.request_id,
    };
    let opened = console_seal::open(c.keys.as_ref(), &ctx, KEY_EPOCH, &sealed).unwrap();
    assert_eq!(opened.dz, DZ);
    assert_eq!(*opened.device_code, DEVICE_CODE);
    assert_eq!(
        sent["request_nonce_b64"],
        crate::mgmt::console_contact::b64(&opened.request_nonce[..])
    );
    // both claims are console_pairing records the auth decoder (SEAM-17's envelope owner) does not own
    for f in [&fs[1], &fs[3]] {
        assert_eq!(
            decode_claim_record(&f.payload, f.payload_version).unwrap(),
            ClaimRecord::Other(ClaimKind::ConsolePairing)
        );
    }
    let ev = decode_audit(&fs[2].payload).unwrap();
    assert_eq!(ev.event().kind_code, CON_BINDING_REQUESTED);
    // SEAM-17 INV-MGT-07: the 202's idempotency record: this principal and key, the 202 body exactly as answered,
    // the binding as its resource, the register's audit event (batch 1's) as its audit_ref
    let idem = nv_stx_mgmt_api::idempotency::decode_idempotency_record(
        &fs[4].payload,
        fs[4].payload_version,
    )
    .unwrap();
    assert_eq!(
        (
            idem.key.as_str(),
            idem.operation.as_str(),
            idem.http_status,
            idem.resource_id,
            idem.etag.as_deref()
        ),
        (
            KEY,
            "system.console_bindings.create",
            202,
            Some(*b.binding_id.as_bytes()),
            None
        )
    );
    assert_eq!(
        idem.body,
        nv_stx_mgmt_api::idempotency::ReplayBody::Inline(body.as_bytes().to_vec())
    );
    assert_eq!(
        idem.audit_ref.as_bytes().as_slice(),
        ev.event().event_id.as_slice()
    );
    assert!(!idem.time_qualified);
    let Some(Details::ConBindingRequested(det)) =
        ev.event().details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("the con.binding.requested details");
    };
    assert_eq!(det.binding_id, b.binding_id.as_bytes().to_vec());
    assert_eq!(det.claim_id, pending.claim_id.as_bytes().to_vec());
    assert_eq!((det.binding_generation, det.binding_floor), (1, 0));
    assert_eq!(det.requested_groups, vec![1, 2, 3, 4, 5, 6, 7]);
    // no URL in the audit record
    let text = String::from_utf8_lossy(&fs[2].payload).into_owned();
    assert!(!text.contains("https://"));
    drop(j);

    // bootstrap replay and the console store both tolerate the authorized claim: a second host over the same journal
    // opens, folds floor 1, and the admin logs in
    regression_reopen(&c, 1, 1);
}

/// The reopen half of the regression: a new console store and a new claim host over `c`'s journal open, the floor is
/// `floor`, and the admin logs in.
fn regression_reopen(c: &Card, last: u8, floor: u64) {
    let dynj: Arc<Mutex<dyn Journal>> = c.journal.clone();
    let console = open_console(
        &dynj,
        &c.keys,
        Arc::new(FixedEpoch(KEY_EPOCH)),
        WALL_MS,
        QUIET,
    )
    .unwrap();
    assert_eq!(console.floor(), floor);
    let reopened = Arc::new(
        ClaimHost::open(dynj, node(last), WALL_MS)
            .unwrap()
            .0
            .with_console(Some(Arc::new(console))),
    );
    login(&reopened);
}

/// SEAM-23 §3.4.3 (nv-stx3's ruling, 21 November 2026), unit, both halves. ALLOW: the register `202` (and its replay)
/// carries `request_nonce_sha256`, the SHA-256 of the 32-byte nonce the card sent the console in its create (read back
/// from the console double's copy of the request) and sealed in its claim, as 64 lowercase hex characters. DENY: the
/// nonce itself is not in the `202` in any encoding (raw bytes, lowercase or uppercase hex, standard or url-safe base64).
#[test]
fn apn_the_register_answer_carries_the_nonce_digest_never_the_nonce() {
    let d = tmp("apn-digest");
    let (c, admin, _) = card(&d.0, 3, true);
    let (status, _, body) = post(&c, &admin, KEY, &c.body());
    assert_eq!(status, 202, "{body}");
    let v = json(&body);
    let sent = c.double.request_json(0);
    let nonce =
        crate::mgmt::console_contact::unb64(sent["request_nonce_b64"].as_str().unwrap()).unwrap();
    assert_eq!(nonce.len(), 32);
    let authorized = claims(&c)
        .into_iter()
        .find(|k| k.state == ClaimState::Authorized)
        .unwrap();
    let ctx = console_seal::SealContext {
        kind: ConsoleClaimKind::ConsolePairing,
        node_id: *node(3).as_bytes(),
        claim_id: authorized.claim_id,
        binding_id: authorized.binding_id,
        request_id: authorized.request_id,
    };
    let opened = console_seal::open(
        c.keys.as_ref(),
        &ctx,
        KEY_EPOCH,
        authorized.sealed.as_ref().unwrap(),
    )
    .unwrap();
    assert_eq!(
        &opened.request_nonce[..],
        nonce.as_slice(),
        "the sealed nonce is the one sent"
    );
    let digest = v["request_nonce_sha256"].as_str().unwrap();
    // an independent oracle: aws-lc-rs's SHA-256 of the nonce the console received, not the agent's helper
    let want: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &nonce)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, want);
    let hex_nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let b64 = crate::mgmt::console_contact::b64(&nonce);
    let b64url = b64
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    for text in [
        hex_nonce.clone(),
        hex_nonce.to_ascii_uppercase(),
        b64,
        b64url,
    ] {
        assert!(!body.contains(&text), "the 202 carries the nonce as {text}");
    }
    assert!(!contains(body.as_bytes(), &nonce));
    // the replay answers the same digest
    let (status, _, again) = post(&c, &admin, KEY, &c.body());
    assert_eq!((status, again.as_str()), (202, body.as_str()));
}

/// Keys, both halves. DENY: the device code (its base64url text or its 32 raw bytes) appears in none of the `202`, the
/// replayed `202`, the agent's log (a real `nvstx.log.v1` sink in a temporary state root) or the raw bytes of the host
/// journal; the request nonce is not in the journal in the clear either. ALLOW: the console did send it, and the sealed
/// claim opens to it under the card's MK.
#[test]
fn the_device_code_never_leaves_the_seal() {
    static SINK: LogSink = LogSink::new(1 << 20);
    let d = tmp("keys");
    let (c, admin, _) = card(&d.0, 2, true);
    SINK.attach(&d.0).unwrap();
    let b64 = device_code_b64url();
    let (first, again) = tracing::subscriber::with_default(LogSubscriber::new(&SINK), || {
        tracing::warn!("console test: the sink is live");
        let first = post(&c, &admin, KEY, &c.body());
        // a refused attempt logs too: nothing of the console's answer may reach the log
        c.double.set(Script::Created {
            g_delta: 1,
            identity: None,
            verification_uri: None,
        });
        let refused = post(&c, &admin, "ik_console_register_0002", &c.body());
        assert_eq!(detail(&refused.2), "CON_OWNER_CONFLICT");
        (first, post(&c, &admin, KEY, &c.body()))
    });
    assert_eq!(first.0, 202, "{}", first.2);
    assert_eq!((again.0, &again.2), (202, &first.2));
    for text in [&first.1, &first.2, &again.1, &again.2] {
        assert!(!text.contains(&b64));
        assert!(!text.contains("device_code"));
    }
    let log = raw_bytes(&d.0.join(LOG_SUBDIR));
    assert!(
        contains(&log, b"the sink is live"),
        "harness: the sink saw nothing (NO DATA)"
    );
    assert!(
        contains(&log, b"console contact"),
        "harness: the contact logged nothing (NO DATA)"
    );
    assert!(!contains(&log, b64.as_bytes()));
    assert!(!contains(&log, &DEVICE_CODE));
    let raw = raw_bytes(&jdir(&d.0));
    assert!(!raw.is_empty());
    assert!(!contains(&raw, b64.as_bytes()));
    assert!(!contains(&raw, &DEVICE_CODE));
    let first_claim = claims(&c)
        .into_iter()
        .find(|k| k.state == ClaimState::Authorized)
        .unwrap();
    let ctx = console_seal::SealContext {
        kind: ConsoleClaimKind::ConsolePairing,
        node_id: *node(2).as_bytes(),
        claim_id: first_claim.claim_id,
        binding_id: first_claim.binding_id,
        request_id: first_claim.request_id,
    };
    let opened = console_seal::open(
        c.keys.as_ref(),
        &ctx,
        KEY_EPOCH,
        first_claim.sealed.as_ref().unwrap(),
    )
    .unwrap();
    assert!(!contains(&raw, &opened.request_nonce[..]));
    assert!(!contains(&raw, &DZ));
    // the ALLOW half: the console sent it, and only this card's MK opens it
    assert_eq!(*opened.device_code, DEVICE_CODE);
    assert!(contains(&c.double.requests()[0], b"request_nonce_b64"));
    let t2 = tmp("keys-other");
    let other = crate::mgmt::console_double::mk_store(&t2.0.join("k"));
    assert!(
        console_seal::open(
            other.as_ref(),
            &ctx,
            KEY_EPOCH,
            first_claim.sealed.as_ref().unwrap()
        )
        .is_err()
    );
}

/// Pin, both halves. DENY: a wrong anchor hash and a wrong SPKI pin are `ID_CERT_CHAIN_INVALID`, a leaf for another
/// name `CON_WRONG_CONSOLE`; the double receives no request byte and the journal holds batch 1 only. ALLOW: the
/// matching pin on the same card.
#[test]
fn a_console_that_does_not_match_the_pin_is_refused_before_any_request() {
    let d = tmp("pin");
    let (c, admin, _) = card(&d.0, 3, true);
    let url = c.double.url();
    let anchor = hex(&c.double.anchor_sha256());
    let cases = [
        (
            format!(
                r#"{{"console_url":"{url}","expected_trust":{{"ca_sha256":"{}"}}}}"#,
                hex(&[0x11; 32])
            ),
            401,
            "ID_CERT_CHAIN_INVALID",
        ),
        (
            format!(
                r#"{{"console_url":"{url}","expected_trust":{{"ca_sha256":"{anchor}","spki_sha256":"{}"}}}}"#,
                hex(&[0x22; 32])
            ),
            401,
            "ID_CERT_CHAIN_INVALID",
        ),
    ];
    for (i, (body, status, code)) in cases.iter().enumerate() {
        let before = frames(&c);
        let (s, _, out) = post(&c, &admin, &format!("ik_console_pin_{i:04}_0000"), body);
        assert_eq!((s, detail(&out).as_str()), (*status, *code), "{out}");
        only_batch_1(&c, &before);
    }
    assert!(c.double.requests().is_empty());
    assert_eq!(c.double.connections(), 2);
    // a leaf for another name
    let other = Double::start("other-name", &["other.example"], now_s());
    let body = format!(
        r#"{{"console_url":"{}","expected_trust":{{"ca_sha256":"{}"}}}}"#,
        other.url(),
        hex(&other.anchor_sha256())
    );
    let before = frames(&c);
    let (s, _, out) = post(&c, &admin, "ik_console_pin_name_0000", &body);
    assert_eq!(
        (s, detail(&out).as_str()),
        (421, "CON_WRONG_CONSOLE"),
        "{out}"
    );
    only_batch_1(&c, &before);
    assert!(other.requests().is_empty());
    // the paired ALLOW, with the SPKI pin
    let body = format!(
        r#"{{"console_url":"{url}","expected_trust":{{"ca_sha256":"{anchor}","spki_sha256":"{}"}}}}"#,
        hex(&c.double.spki_sha256())
    );
    let (s, _, out) = post(&c, &admin, KEY, &body);
    assert_eq!(s, 202, "{out}");
    assert_eq!(json(&out)["binding_generation"], "4");
    assert_eq!(c.double.requests().len(), 1);
}

/// The 201 checks, both halves. DENY: a `binding_generation` of g + 1 or g - 1 is 409 `CON_OWNER_CONFLICT`, another
/// console identity and a verification URI off the console's origin 421 `CON_WRONG_CONSOLE`; each journals batch 1
/// only, and the floor is that batch's g. ALLOW: the conforming 201 on the same card.
#[test]
fn a_201_that_fails_its_checks_journals_nothing_more() {
    let d = tmp("201");
    let (c, admin, _) = card(&d.0, 4, true);
    let cases = [
        (
            Script::Created {
                g_delta: 1,
                identity: None,
                verification_uri: None,
            },
            409,
            "CON_OWNER_CONFLICT",
        ),
        (
            Script::Created {
                g_delta: -1,
                identity: None,
                verification_uri: None,
            },
            409,
            "CON_OWNER_CONFLICT",
        ),
        (
            Script::Created {
                g_delta: 0,
                identity: Some("console.example.com".into()),
                verification_uri: None,
            },
            421,
            "CON_WRONG_CONSOLE",
        ),
        (
            Script::Created {
                g_delta: 0,
                identity: None,
                verification_uri: Some("https://phish.example/device".into()),
            },
            421,
            "CON_WRONG_CONSOLE",
        ),
        (
            Script::Created {
                g_delta: 0,
                identity: None,
                verification_uri: Some("http://localhost/device".into()),
            },
            421,
            "CON_WRONG_CONSOLE",
        ),
    ];
    for (i, (script, status, code)) in cases.into_iter().enumerate() {
        c.double.set(script);
        let before = frames(&c);
        let (s, _, out) = post(
            &c,
            &admin,
            &format!("ik_console_201_{i:04}_0000"),
            &c.body(),
        );
        assert_eq!((s, detail(&out).as_str()), (status, code), "{out}");
        only_batch_1(&c, &before);
        let g = u64::try_from(i).unwrap() + 1;
        assert_eq!(c.host.console.as_ref().unwrap().floor(), g);
    }
    c.double.set(Script::created());
    let (s, _, out) = post(&c, &admin, KEY, &c.body());
    assert_eq!(s, 202, "{out}");
    assert_eq!(json(&out)["binding_generation"], "6");
    assert_eq!(claims(&c).last().unwrap().state, ClaimState::Authorized);
}

/// Console problems: a pass-through code is answered as itself, anything else as `ERR_DEPENDENCY_UNAVAILABLE`. Each
/// refusal is remembered under its key: the replay answers it again without a second batch or a second request.
#[test]
fn console_problems_pass_through_or_become_dependency_unavailable() {
    let d = tmp("problems");
    let (c, admin, _) = card(&d.0, 5, true);
    c.double.set(Script::Problem {
        status: 429,
        detail_code: "CON_ENROLLMENT_BUDGET_EXHAUSTED".into(),
    });
    let before = frames(&c);
    let (s, _, out) = post(&c, &admin, KEY, &c.body());
    assert_eq!(
        (s, detail(&out).as_str()),
        (429, "CON_ENROLLMENT_BUDGET_EXHAUSTED")
    );
    only_batch_1(&c, &before);
    let after = frames(&c);
    let (s2, _, out2) = post(&c, &admin, KEY, &c.body());
    assert_eq!((s2, detail(&out2)), (s, detail(&out)));
    assert_eq!(frames(&c), after);
    assert_eq!(c.double.requests().len(), 1);
    for (i, code) in [
        "ERR_INTERNAL",
        "CON_AUTHORIZATION_PENDING",
        "MGT_FIELD_INVALID",
    ]
    .into_iter()
    .enumerate()
    {
        c.double.set(Script::Problem {
            status: 500,
            detail_code: code.into(),
        });
        let before = frames(&c);
        let (s, _, out) = post(&c, &admin, &format!("ik_console_problem_{i:04}"), &c.body());
        assert_eq!(
            (s, detail(&out).as_str()),
            (503, "ERR_DEPENDENCY_UNAVAILABLE"),
            "{code}"
        );
        only_batch_1(&c, &before);
    }
    c.double.set(Script::Raw(
        b"HTTP/1.1 302 Found\r\nLocation: https://localhost/x\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
    ));
    let before = frames(&c);
    let (s, _, out) = post(&c, &admin, "ik_console_problem_redirect", &c.body());
    assert_eq!(
        (s, detail(&out).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE")
    );
    only_batch_1(&c, &before);
    c.double.set(Script::created());
    assert_eq!(
        post(&c, &admin, "ik_console_problem_allow", &c.body()).0,
        202
    );
}

/// An unreachable console is `ERR_DEPENDENCY_UNAVAILABLE` after batch 1; the reservation stays counted.
#[test]
fn an_unreachable_console_keeps_the_reservation() {
    let d = tmp("unreachable");
    let (c, admin, _) = card(&d.0, 6, true);
    // a port nothing listens on: bind one, read it, drop it
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let body = format!(
        r#"{{"console_url":"https://localhost:{port}","expected_trust":{{"ca_sha256":"{}"}}}}"#,
        hex(&c.double.anchor_sha256())
    );
    let before = frames(&c);
    let (s, _, out) = post(&c, &admin, "ik_console_unreachable_0", &body);
    assert_eq!(
        (s, detail(&out).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE")
    );
    only_batch_1(&c, &before);
    let (s, _, out) = post(&c, &admin, KEY, &c.body());
    assert_eq!(s, 202, "{out}");
    assert_eq!(json(&out)["binding_generation"], "2");
}

/// ALLOW: a second register under a new key reserves g = 2 over floor 1, with its own groups, channel setting and SPKI
/// pin; the floor in memory follows.
#[test]
fn a_second_register_reserves_the_next_generation() {
    let d = tmp("second");
    let (c, admin, _) = card(&d.0, 7, true);
    assert_eq!(post(&c, &admin, KEY, &c.body()).0, 202);
    let body = format!(
        r#"{{"console_url":"{}","expected_trust":{{"ca_sha256":"{}","spki_sha256":"{}"}},"requested_groups":["transfer","observe"],"channel_enabled":false}}"#,
        c.double.url(),
        hex(&c.double.anchor_sha256()),
        hex(&c.double.spki_sha256())
    );
    let (status, _, out) = post(&c, &admin, "ik_console_register_0002", &body);
    assert_eq!(status, 202, "{out}");
    assert_eq!(json(&out)["binding_generation"], "2");
    let bs = bindings(&c);
    assert_eq!(bs.len(), 2);
    assert_eq!(bs[1].binding_generation, 2);
    assert_eq!(bs[1].reservation.as_ref().unwrap().binding_floor, 1);
    assert_eq!(
        bs[1].card_ceiling,
        vec![ActionGroup::Observe, ActionGroup::Transfer]
    );
    assert!(!bs[1].channel_enabled);
    assert!(bs[1].console_pin.spki_sha256.is_some());
    assert_eq!(c.host.console.as_ref().unwrap().floor(), 2);
    assert_eq!(c.double.request_json(1)["binding_floor"], 1);
    assert_eq!(
        c.double.request_json(1)["requested_actions"],
        serde_json::json!(["observe", "transfer"])
    );
}

/// DENY: no bearer is 401 and the claim's restricted session 403 `AUZ_DENIED`, nothing journalled and nothing sent;
/// ALLOW: the unrestricted node.admin session on the same host.
#[test]
fn register_needs_an_unrestricted_node_admin() {
    let d = tmp("authz");
    let (c, admin, restricted) = card(&d.0, 8, true);
    let before = frames(&c);
    let (status, head, body) = ask_on(
        &c.host,
        Authority::Node,
        &register(None, Some(KEY), &c.body(), None),
    );
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("www-authenticate: bearer")
    );
    let (status, _, body) = post(&c, &restricted, KEY, &c.body());
    assert_eq!((status, detail(&body)), (403, "AUZ_DENIED".to_owned()));
    assert_eq!(frames(&c), before, "nothing journalled");
    assert!(bindings(&c).is_empty());
    assert_eq!(c.double.connections(), 0);
    assert_eq!(post(&c, &admin, KEY, &c.body()).0, 202);
}

/// DENY: the cluster listener refuses before the bearer (503 `AUZ_DEPENDENCY_UNAVAILABLE`), nothing journalled; ALLOW:
/// the same request on agent.mgmt.
#[test]
fn the_cluster_listener_refuses_register() {
    let d = tmp("cluster");
    let (c, admin, _) = card(&d.0, 9, true);
    let before = frames(&c);
    let req = register(Some(&admin), Some(KEY), &c.body(), None);
    let (status, _, body) = ask_on(&c.host, Authority::Cluster, &req);
    assert_eq!(
        (status, detail(&body)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    assert_eq!(frames(&c), before);
    assert_eq!(ask_on(&c.host, Authority::Node, &req).0, 202);
}

/// DENY: a missing key is 400 `ERR_IDEMPOTENCY_KEY_REQUIRED` and a malformed one 400 `ERR_IDEMPOTENCY_KEY_INVALID`,
/// both before the body is read: a declared body over the route's cap would otherwise be 413. Nothing journalled.
#[test]
fn the_idempotency_key_is_checked_before_the_body() {
    let d = tmp("idem-key");
    let (c, admin, _) = card(&d.0, 10, true);
    let before = frames(&c);
    let over = Some(MAX_BODY_BYTES + 1);
    let (status, _, body) = ask_on(
        &c.host,
        Authority::Node,
        &register(Some(&admin), None, "", over),
    );
    assert_eq!(
        (status, detail(&body)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    for bad in ["short", "ik_has space in it_00000", &"k".repeat(129)] {
        let (status, _, body) = ask_on(
            &c.host,
            Authority::Node,
            &register(Some(&admin), Some(bad), "", over),
        );
        assert_eq!(
            (status, detail(&body)),
            (400, "ERR_IDEMPOTENCY_KEY_INVALID".to_owned()),
            "{bad}"
        );
    }
    // the body cap itself still holds once the key is good
    let (status, _, _) = ask_on(
        &c.host,
        Authority::Node,
        &register(Some(&admin), Some(KEY), "", over),
    );
    assert_eq!(status, 413);
    assert_eq!(frames(&c), before);
    assert_eq!(post(&c, &admin, KEY, &c.body()).0, 202);
}

/// The same key and body replay the first `202` byte for byte with `Idempotent-Replayed: true`, journal nothing and send
/// nothing; a different body under the key is 409 `ERR_IDEMPOTENCY_KEY_REUSED`, nothing journalled.
#[test]
fn a_replay_answers_the_same_202_and_a_different_body_conflicts() {
    let d = tmp("replay");
    let (c, admin, _) = card(&d.0, 11, true);
    let (status, _, first) = post(&c, &admin, KEY, &c.body());
    assert_eq!(status, 202);
    let after = frames(&c);
    let (status, head, again) = post(&c, &admin, KEY, &c.body());
    assert_eq!((status, &again), (202, &first));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    assert_eq!(frames(&c), after);
    assert_eq!(c.double.requests().len(), 1);
    let other = format!(
        r#"{{"console_url":"{}/other","expected_trust":{{"ca_sha256":"{}"}}}}"#,
        c.double.url(),
        hex(&c.double.anchor_sha256())
    );
    let (status, _, body) = post(&c, &admin, KEY, &other);
    assert_eq!(
        (status, detail(&body)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned())
    );
    assert_eq!(frames(&c), after);
    assert_eq!(bindings(&c).len(), 1);
}

/// CT-ERR-14 (SEAM-20 §3.16 binding digest): the record binds the canonical body, not its bytes. ALLOW: the same
/// request with other whitespace and member order replays the first `202`, journalling and sending nothing; DENY: a
/// body with no RFC 8785 form (a duplicate member, which serde_json alone would take) is malformed and runs nothing.
#[test]
fn the_binding_digest_replays_a_reordered_body_and_refuses_a_duplicate_member() {
    let d = tmp("binding");
    let (c, admin, _) = card(&d.0, 12, true);
    let (status, _, first) = post(&c, &admin, KEY, &c.body());
    assert_eq!(status, 202);
    let after = frames(&c);
    let reordered = format!(
        "{{ \"expected_trust\" : {{ \"ca_sha256\" : \"{}\" }},\n  \"console_url\" : \"{}\" }}",
        hex(&c.double.anchor_sha256()),
        c.double.url()
    );
    assert_ne!(reordered, c.body());
    let (status, head, again) = post(&c, &admin, KEY, &reordered);
    assert_eq!((status, &again), (202, &first));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    assert_eq!(frames(&c), after);
    assert_eq!(c.double.requests().len(), 1);
    let duplicate = format!(
        r#"{{"console_url":"{u}/other","console_url":"{u}","expected_trust":{{"ca_sha256":"{}"}}}}"#,
        hex(&c.double.anchor_sha256()),
        u = c.double.url()
    );
    let (_, _, body) = post(&c, &admin, "ik_console_register_0002", &duplicate);
    assert_eq!(detail(&body), "ERR_MALFORMED_MESSAGE");
    assert_eq!(frames(&c), after);
    assert_eq!(c.double.requests().len(), 1);
}

/// The binding digest's `operation_id` and `target` are the register route's row in the compiled registry.
#[test]
fn the_binding_names_the_register_route() {
    let row = nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.operation.0 == super::REGISTER_OPERATION)
        .expect("the register route");
    assert_eq!(
        row.path_template,
        nv_stx_mgmt_api::console::CONSOLE_BINDINGS_PATH
    );
    assert_eq!(row.method, nv_stx_mgmt_api::route::Method::Post);
    assert_eq!(
        row.idempotency,
        nv_stx_mgmt_api::route::IdempotencyRule::Required
    );
}

/// SEAM-17 INV-MGT-10 (review HIGH-1): the listener drops a request at `HEAD_TIMEOUT`, sooner than the console
/// exchange's deadline. DENY: a register whose handler is dropped while the console delays its `201` neither leaves
/// the key unremembered nor lets the retry journal a second batch 1 or call the console again; PRESERVE: the retry
/// under the same key waits for the first to finish and replays its remembered `202`.
#[test]
fn a_cancelled_register_finishes_and_its_retry_replays_it() {
    let d = tmp("cancel");
    let (c, admin, _) = card(&d.0, 13, true);
    let before = frames(&c);
    c.double.set_delay(std::time::Duration::from_secs(4));
    let req = register(Some(&admin), Some(KEY), &c.body(), None);
    let rt = rt();
    let (cancelled, sent_at_cancel, (status, head, body)) = rt.block_on(async {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        client.write_all(&req).await.unwrap();
        // the first request's handler is dropped at 2 s, as the listener drops it at HEAD_TIMEOUT
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            respond(&mut server, vec![4, 192, 0, 2, 7], &c.host, Authority::Node),
        )
        .await
        .is_err();
        let sent_at_cancel = c.double.requests().len();
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert!(out.is_empty(), "the cancelled request answered");
        let h = Arc::clone(&c.host);
        let retry = exchange(&req, move |mut s| async move {
            respond(&mut s, vec![4, 192, 0, 2, 7], &h, Authority::Node).await;
        })
        .await;
        (cancelled, sent_at_cancel, retry)
    });
    assert!(cancelled, "the first request finished inside the deadline");
    assert_eq!(
        sent_at_cancel, 1,
        "the cancel did not land inside the contact"
    );
    assert_eq!(status, 202, "{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    assert_eq!(json(&body)["user_code"], USER_CODE);
    assert_eq!(c.double.connections(), 1);
    assert_eq!(c.double.requests().len(), 1);
    let new: Vec<u16> = frames(&c)[before.len()..].iter().map(|f| f.0).collect();
    assert_eq!(
        new,
        vec![
            BINDING_RECORD_TYPE,
            CLAIM_RECORD_TYPE,
            AUDIT_RECORD,
            CLAIM_RECORD_TYPE,
            IDEMPOTENCY_RECORD
        ],
        "exactly one batch 1, then batch 2 with its idempotency record"
    );
    assert_eq!(bindings(&c).len(), 1);
    assert_eq!(c.host.console.as_ref().unwrap().floor(), 1);
}

/// DENY: an unknown member or a body that is not the request is 400 `ERR_MALFORMED_MESSAGE`; an http URL, userinfo,
/// more than 16 groups, an unknown group, bad hex and (ruling G2) a missing `ca_sha256` are 422 `MGT_FIELD_INVALID`
/// naming the member (SEAM-20 §3.21). Nothing journalled, nothing sent; PRESERVE: the valid body after them.
#[test]
fn bad_bodies_are_refused_and_nothing_is_journalled() {
    let d = tmp("bodies");
    let (c, admin, _) = card(&d.0, 12, true);
    let before = frames(&c);
    let ca = hex(&c.double.anchor_sha256());
    let trust = format!(r#""expected_trust":{{"ca_sha256":"{ca}"}}"#);
    let groups17: Vec<String> = (0..17).map(|i| format!("\"g{i}\"")).collect();
    let cases: Vec<(String, u16, &str, Option<&str>)> = vec![
        (
            format!(r#"{{"console_url":"https://c.test",{trust},"x":1}}"#),
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (
            r#"{"console_url":"https://c.test"}"#.to_owned(),
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (
            r#"["https://c.test"]"#.to_owned(),
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (
            format!(r#"{{"console_url":"http://c.test",{trust}}}"#),
            422,
            "MGT_FIELD_INVALID",
            Some("console_url"),
        ),
        (
            format!(r#"{{"console_url":"https://u:p@c.test",{trust}}}"#),
            422,
            "MGT_FIELD_INVALID",
            Some("console_url"),
        ),
        (
            format!(
                r#"{{"console_url":"https://c.test",{trust},"requested_groups":[{}]}}"#,
                groups17.join(",")
            ),
            422,
            "MGT_FIELD_INVALID",
            Some("requested_groups"),
        ),
        (
            format!(r#"{{"console_url":"https://c.test",{trust},"requested_groups":["root"]}}"#),
            422,
            "MGT_FIELD_INVALID",
            Some("requested_groups"),
        ),
        (
            r#"{"console_url":"https://c.test","expected_trust":{"ca_sha256":"ABCD"}}"#.to_owned(),
            422,
            "MGT_FIELD_INVALID",
            Some("expected_trust"),
        ),
        (
            format!(
                r#"{{"console_url":"https://c.test","expected_trust":{{"ca_sha256":"{ca}","spki_sha256":"8BA4E5E1463714D5BD766CC442B278E842426B615157B193A1BE871BE82E779E"}}}}"#
            ),
            422,
            "MGT_FIELD_INVALID",
            Some("expected_trust"),
        ),
        // ruling G2: provisioned trust is refused for now, before the batch
        (
            r#"{"console_url":"https://c.test","expected_trust":{}}"#.to_owned(),
            422,
            "MGT_FIELD_INVALID",
            Some("expected_trust"),
        ),
        (
            r#"{"console_url":"https://c.test","expected_trust":{"spki_sha256":"8ba4e5e1463714d5bd766cc442b278e842426b615157b193a1be871be82e779e"}}"#.to_owned(),
            422,
            "MGT_FIELD_INVALID",
            Some("expected_trust"),
        ),
    ];
    for (i, (body, want_status, want_code, field)) in cases.iter().enumerate() {
        let key = format!("ik_console_bad_body_{i:04}");
        let (status, _, out) = post(&c, &admin, &key, body);
        assert_eq!(
            (status, detail(&out).as_str()),
            (*want_status, *want_code),
            "{body}"
        );
        if let Some(f) = field {
            assert_eq!(json(&out)["field_errors"][0]["field_id"], *f, "{body}");
            // the value is never echoed
            assert!(!out.contains("u:p@") && !out.contains("ABCD"));
        }
    }
    assert_eq!(frames(&c), before);
    assert_eq!(c.double.connections(), 0);
    assert_eq!(post(&c, &admin, KEY, &c.body()).0, 202);
}

fn target() -> PendingTarget {
    PendingTarget {
        console_url: "https://c.test".to_owned(),
        console_identity: "c.test".to_owned(),
        console_pin: ConsolePin {
            trust: TrustRef::Provisioned,
            spki_sha256: None,
        },
        card_ceiling: ActionGroup::DEFAULT_CEILING.to_vec(),
        channel_enabled: true,
    }
}

/// DENY: with a durable binding at key 6 = u64::MAX the floor has no successor: 500 `DM_GENERATION_OVERFLOW`, nothing
/// written and nothing sent. The seeded record is valid (floor u64::MAX - 1), so the refusal is the route's, not a
/// decode failure.
#[test]
fn a_floor_of_u64_max_is_dm_generation_overflow() {
    let d = tmp("overflow");
    {
        let mut s = Store::open_settled(&jdir(&d.0), *node(13).as_bytes()).unwrap();
        let id = ConsoleBindingId::from_bytes([0x5A; 16]).unwrap();
        let b = pending_binding(id, target(), u64::MAX - 1, Vec::new()).unwrap();
        assert_eq!(b.binding_generation, u64::MAX);
        s.append_batch(&[(
            BINDING_RECORD_TYPE,
            PAYLOAD_VERSION,
            encode_binding(&b).unwrap(),
        )])
        .unwrap();
    }
    let (c, admin, _) = card(&d.0, 13, true);
    assert_eq!(c.host.console.as_ref().unwrap().floor(), u64::MAX);
    let before = frames(&c);
    let (status, _, body) = post(&c, &admin, KEY, &c.body());
    assert_eq!(
        (status, detail(&body)),
        (500, "DM_GENERATION_OVERFLOW".to_owned())
    );
    assert_eq!(frames(&c), before);
    assert_eq!(bindings(&c).len(), 1);
    assert_eq!(c.double.connections(), 0);
}

/// A read-only journal is 503 `MGT_LOCAL_PERSIST_FAILED`, nothing written and nothing sent; an I/O failure is
/// `ERR_OUTCOME_UNKNOWN` (closed unrendered, see below) and raises the floor in memory (the batch may be durable). A
/// failure of batch 2 is the same, after the console answered. After a restart the floor is folded from the journal
/// again, the authorized claims replay, and the next register reserves the prior durable maximum + 1.
#[test]
fn a_persist_failure_is_503_and_a_restart_continues_the_floor() {
    let d = tmp("persist");
    let (first_body, first_202) = {
        let (c, admin, _) = card(&d.0, 14, true);
        let first_body = c.body();
        let (status, _, first_202) = post(&c, &admin, KEY, &first_body);
        assert_eq!(status, 202, "{first_202}");
        let before = frames(&c);
        c.journal.lock().unwrap().force_read_only = true;
        let (status, _, body) = post(&c, &admin, "ik_console_register_0002", &c.body());
        assert_eq!(
            (status, detail(&body)),
            (503, "MGT_LOCAL_PERSIST_FAILED".to_owned())
        );
        assert_eq!(
            c.host.console.as_ref().unwrap().floor(),
            1,
            "nothing written: the floor stays"
        );
        assert_eq!(c.double.requests().len(), 1, "nothing sent");
        {
            let mut j = c.journal.lock().unwrap();
            j.force_read_only = false;
            j.fail_next = true;
        }
        // ERR_OUTCOME_UNKNOWN has effect unknown, and SEAM-20 INV-ERR-13 refuses that problem without a reconcile
        // identity, which this slice has none of (the replay map is in memory): the connection closes with nothing
        // rendered, as package.rs's Io path does. The client sees a transport failure, an unknown outcome. Reported as
        // a finding (a reconcile reference lands with the 0x0042 idempotency record)
        let (status, head, body) = post(&c, &admin, "ik_console_register_0003", &c.body());
        assert_eq!((status, head.as_str(), body.as_str()), (0, "", ""));
        assert_eq!(
            c.host.console.as_ref().unwrap().floor(),
            2,
            "an unknown outcome never reuses g"
        );
        assert_eq!(frames(&c), before);
        // the next register in this process skips the possibly durable g = 2
        let (status, _, body) = post(&c, &admin, "ik_console_register_0004", &c.body());
        assert_eq!(status, 202, "{body}");
        assert_eq!(json(&body)["binding_generation"], "3");
        // the process exits: its (quiet) redeem poller goes with it and releases the journal's lock
        c.host.console.as_ref().unwrap().stop_polling();
        (first_body, first_202)
    };
    // restart: a new store and console host over the same directory fold the durable maximum (3)
    let (c, _, _) = card(&d.0, 14, false);
    assert_eq!(c.host.console.as_ref().unwrap().floor(), 3);
    let admin = format!("Bearer {}", login(&c.host));
    let (status, _, body) = post(&c, &admin, "ik_console_register_0005", &c.body());
    assert_eq!(status, 202, "{body}");
    assert_eq!(json(&body)["binding_generation"], "4");
    // the restart kept the first key's 0x0042 record: its body replays the generation-1 202, sending nothing
    let sent = c.double.requests().len();
    let (status, head, body) = post(&c, &admin, KEY, &first_body);
    assert_eq!((status, &body), (202, &first_202));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    // and the same key with this console's (other) body is a conflict, nothing journalled or sent
    let before = frames(&c);
    let (status, _, body) = post(&c, &admin, KEY, &c.body());
    assert_eq!(
        (status, detail(&body)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned())
    );
    assert_eq!(frames(&c), before);
    assert_eq!(c.double.requests().len(), sent);
    regression_reopen(&c, 14, 4);
}

/// SEAM-17 INV-MGT-07/-10 (CT-MGT-10), console register across a restart. DENY: a host rebuilt from the same journal
/// directory answers the same key and body with the stored 202 (`Idempotent-Replayed`), sending nothing to the
/// console and journalling nothing, where without the `0x0042` record it would register a second binding; the same
/// key with another body is 409 and runs nothing. Binding (SEAM-20 INV-ERR-24): another principal retrying with the
/// same key and body never receives the first principal's 202; its request is its own (a new binding generation).
#[test]
fn ct_mgt_10_console_register_replays_its_202_after_a_restart() {
    let d = tmp("register-restart");
    // the console outlives the card's restart: one double serves both card instances
    let (first_body, first_202, double) = {
        let (c, admin, _) = card(&d.0, 16, true);
        let body = c.body();
        let (status, _, answer) = post(&c, &admin, KEY, &body);
        assert_eq!(status, 202, "{answer}");
        assert_eq!(json(&answer)["binding_generation"], "1");
        c.host.console.as_ref().unwrap().stop_polling();
        let Card { double, .. } = c;
        (body, answer, double)
    };
    assert_eq!(double.requests().len(), 1);
    let (c, _, _) = card_with(&d.0, 16, false, double);
    let admin = format!("Bearer {}", login(&c.host));
    let before = frames(&c);
    let (status, head, body) = post(&c, &admin, KEY, &first_body);
    assert_eq!(
        (status, &body),
        (202, &first_202),
        "the stored answer, byte for byte"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    assert_eq!(frames(&c), before, "a replay journals nothing");
    assert_eq!(c.double.requests().len(), 1, "a replay sends nothing");
    assert_eq!(c.host.console.as_ref().unwrap().floor(), 1);
    // DENY: the same key with another body (the same console, another action-group ceiling)
    let mut other_body: serde_json::Value = serde_json::from_str(&first_body).unwrap();
    other_body["requested_groups"] = serde_json::json!(["observe"]);
    let other_body = other_body.to_string();
    assert_ne!(other_body, first_body);
    let (status, _, b) = post(&c, &admin, KEY, &other_body);
    assert_eq!(
        (status, detail(&b)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned())
    );
    assert_eq!(frames(&c), before);
    assert_eq!(c.double.requests().len(), 1);
    // Binding: another principal with the first principal's key and body is a fresh register of its own
    let other = PrincipalId::from_bytes([0x5c; 16]).unwrap();
    let console = Arc::clone(c.host.console.as_ref().unwrap());
    let answer = rt().block_on(console.register(other, KEY, first_body.as_bytes()));
    match answer {
        Answer::Json(202, b) => {
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(
                v["binding_generation"], "2",
                "its own binding, not the replay"
            );
        }
        Answer::Replayed(..) | Answer::ReplayedTagged(..) => {
            panic!("another principal got the first principal's stored 202")
        }
        Answer::Refused(r) => panic!("another principal's register was refused: {r:?}"),
        _ => panic!("another principal's register was not run"),
    }
    assert_eq!(
        c.double.requests().len(),
        2,
        "the other principal's register was sent"
    );
    let recs: Vec<nv_stx_mgmt_api::idempotency::IdempotencyRecord> = c
        .journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == IDEMPOTENCY_RECORD)
        .map(|f| {
            nv_stx_mgmt_api::idempotency::decode_idempotency_record(&f.payload, f.payload_version)
                .unwrap()
        })
        .collect();
    assert_eq!(recs.len(), 2);
    assert_eq!((recs[0].key.as_str(), recs[1].key.as_str()), (KEY, KEY));
    assert_eq!(recs[1].actor, other);
    assert_ne!(recs[0].actor, recs[1].actor);
    console.stop_polling();
}

/// The review's HIGH, pinned (register half; XO ruling, 10 November 2026, under SEAM-20 §3.16). DENY: 1,024
/// `0x0042` records one nanosecond short of `R` fill the capacity, so the register is 503 `MGT_LOCAL_PERSIST_FAILED`
/// with nothing journalled and nothing sent. ALLOW: once they have expired on the boot clock, a register succeeds
/// again (202).
#[test]
fn ct_mgt_10_console_register_succeeds_after_1024_expired_records() {
    use crate::mgmt::idempotency::{Binding, FakeBoot, Outcome, RETENTION_NS, Retention, record};
    const LAST: u8 = 17;
    const BOOT_A: [u8; 16] = [0xA1; 16];
    let d = tmp("register-1024-expired");
    {
        let mut s = Store::open_settled(&jdir(&d.0), *node(LAST).as_bytes()).unwrap();
        let actor = PrincipalId::from_bytes([0x5d; 16]).unwrap();
        let audit = nv_stx_types::id::AuditEventId::from_bytes([0xA3; 16]).unwrap();
        let stamp = Some(nv_stx_mgmt_api::idempotency::BootStamp {
            boot_id: BOOT_A,
            boottime_ns: 0,
        });
        let recs: Vec<(u16, u16, Vec<u8>)> = (0..1024)
            .map(|i| {
                let key = format!("ik_seeded_{i:08}_xxxx");
                let b = Binding::new(
                    *node(LAST).as_bytes(),
                    actor,
                    &key,
                    REGISTER_OPERATION,
                    CONSOLE_BINDINGS_PATH,
                    None,
                    [0; 32],
                )
                .unwrap();
                let o = Outcome {
                    status: 202,
                    body: b"{}",
                    link: CONSOLE_BINDINGS_PATH,
                    etag: None,
                    resource_id: Some([0xC1; 16]),
                };
                record(&b, &o, audit, WALL_MS, stamp).unwrap()
            })
            .collect();
        for batch in recs.chunks(64) {
            s.append_batch(batch).unwrap();
        }
    }
    let boot = FakeBoot::at(BOOT_A, RETENTION_NS - 1);
    let (c, admin, _) = card_retained(
        &d.0,
        LAST,
        true,
        Double::localhost("card"),
        QUIET,
        WALL_MS,
        Retention::new(boot.clone(), *node(LAST).as_bytes()),
    );
    let before = frames(&c);
    let (status, _, body) = post(&c, &admin, KEY, &c.body());
    assert_eq!(
        (status, detail(&body)),
        (503, "MGT_LOCAL_PERSIST_FAILED".to_owned()),
        "{body}"
    );
    assert_eq!(frames(&c), before, "nothing journalled");
    assert_eq!(c.double.requests().len(), 0, "nothing sent");
    boot.advance(1);
    let (status, _, body) = post(&c, &admin, "ik_console_register_0002", &c.body());
    assert_eq!(status, 202, "{body}");
    assert_eq!(json(&body)["binding_generation"], "1");
    // the 202's record is stamped with the boot clock at its outcome
    let stamped = c
        .journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == IDEMPOTENCY_RECORD)
        .map(|f| {
            nv_stx_mgmt_api::idempotency::decode_idempotency_record(&f.payload, f.payload_version)
                .unwrap()
        })
        .next_back()
        .unwrap();
    assert_eq!(stamped.key, "ik_console_register_0002");
    assert_eq!(
        stamped.boot.map(|b| (b.boot_id, b.boottime_ns)),
        Some((BOOT_A, RETENTION_NS))
    );
    c.host.console.as_ref().unwrap().stop_polling();
}

/// An `0x8021` frame that does not decode fails the store's open closed (no floor is guessed).
#[test]
fn an_undecodable_binding_fails_the_open_closed() {
    let d = tmp("undecodable");
    let mut s = Store::open_settled(&jdir(&d.0), *node(15).as_bytes()).unwrap();
    s.append_batch(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, vec![0xA0])])
        .unwrap();
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(s));
    assert!(matches!(
        open_console(&j, &keys_in(&d.0), Arc::new(FixedEpoch(1)), WALL_MS, QUIET),
        Err(ConsoleOpenError::Undecodable)
    ));
}

/// The key epoch unreadable after batch 1 is `ERR_DEPENDENCY_UNAVAILABLE`, nothing sent and nothing more journalled.
#[test]
fn an_unreadable_key_epoch_sends_nothing() {
    struct NoEpoch;
    impl KeyEpochs for NoEpoch {
        fn key_epoch(&self) -> Option<u64> {
            None
        }
    }
    let d = tmp("no-epoch");
    let (c, admin, _) = card(&d.0, 16, true);
    let dynj: Arc<Mutex<dyn Journal>> = c.journal.clone();
    let console = open_console(&dynj, &c.keys, Arc::new(NoEpoch), WALL_MS, QUIET).unwrap();
    let host = Arc::new(
        ClaimHost::open(dynj, node(16), WALL_MS)
            .unwrap()
            .0
            .with_console(Some(Arc::new(console))),
    );
    let c2 = Card {
        host,
        journal: c.journal.clone(),
        keys: Arc::clone(&c.keys),
        double: Double::localhost("no-epoch"),
    };
    let admin2 = format!("Bearer {}", login(&c2.host));
    let before = frames(&c2);
    let (s, _, out) = post(&c2, &admin2, KEY, &c2.body());
    assert_eq!(
        (s, detail(&out).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE")
    );
    only_batch_1(&c2, &before);
    assert_eq!(c2.double.connections(), 0);
    // the paired ALLOW on the readable host over the same journal
    assert_eq!(post(&c, &admin, "ik_console_epoch_allow", &c.body()).0, 202);
}

/// Slice 2b: the same register path against the real `nv-stx-console serve` process.
mod real_console_e2e;

/// Slice 3b against the double: redeem, activation, failure, resume and the view.
mod redeem;

/// WP-D1-01 C3: the card's §3.12 checks and con.delegation.update, each authz check with both halves.
mod delegation;

/// WP-D1-01 T5: con.desired_state.put, the signed receipt's deny and allow halves.
mod desired;

/// S1.9 C2c: the install of a renewed credential (RN-7), each DENY paired with an ALLOW.
mod renew;

/// S5.5 slice 2: the card's console renew (re-authorization, recovery after an MK rotation), each DENY paired with an
/// ALLOW, and the recovery path on real floors.
mod reauth;

/// WP-D1-01 S2.1: the card-local unregister, node-root on agent.mgmt.local only, each DENY paired with an ALLOW.
mod unbind;

/// S5.16 task 5: the card-local credential revoke (console offline) and the console-revocation handler, each DENY paired
/// with an ALLOW.
mod revoke;

/// S5.5 slice 2 (Q4): DENY: a credential of another MK key epoch (an MK rotation) or unreadable floors dial nothing.
/// ALLOW: the credential at the floors' key epoch dials.
#[test]
fn the_channel_dials_only_a_credential_at_the_floors_key_epoch() {
    assert!(credential_at_key_epoch(2, Some(2)));
    assert!(!credential_at_key_epoch(1, Some(2)), "rotated: down");
    assert!(!credential_at_key_epoch(2, None), "unreadable floors: down");
}

/// CT-NET-37: a wall clock behind the card's management credential is readiness `clock_untrusted`, both halves.
mod clock;
