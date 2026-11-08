//! WP-D1-02 E2: the deployment executor (`api::rollout`) against a scripted card that serves the upload routes as the
//! card's own handlers would (reserve replayed by key, ranges, chunk digests, complete, verification), over a real
//! console store (nv-stx3's rulings of 8 November 2026).
//!
//! - ALLOW: a stage job moves its card desired → downloading → verifying → staged in 60 KiB chunks, the job
//!   `completed`, one valid `con.rollout.state_changed` per move.
//! - DENY: a cached file that no longer matches its entry is `failed` `CON_PACKAGE_INTEGRITY` with no call to the card,
//!   the entry quarantined, and the job's other card fails fast the same way.
//! - DENY: a card's definite `DEP_*` refusal of a chunk is `failed` with that code, after a `DELETE` of the upload.
//! - Retryable: a `backoff` refusal of a chunk is `waiting`/`transfer_slots`; the next pass resumes at that chunk's
//!   offset, never resending the chunks before it.
//! - Ambiguous: a chunk the card applied whose answer was lost is `waiting`/`channel_unavailable`; the next pass
//!   replays the reserve by its key, reads the ranges and never resends that chunk. A card answering
//!   `ERR_OUTCOME_UNKNOWN` records that code with the wait.
//! - The rollout states, wait reasons and edges are `schemas/records/con/rollout-states.v1.json`'s.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_auth::local::PasswordPolicy;
use nv_stx_console_proto::envelope::{BodyDescriptor, ChannelResponse, HttpMethod, RequestHeader};
use nv_stx_errors::map::problem::http_status_for;
use nv_stx_errors::map::rpc::ErrorStatus;
use nv_stx_errors::{ErrorCode, con, dep, err, registry};
use nv_stx_mgmt_api::package::UPLOADS_PATH;
use nv_stx_telemetry::audit::kinds::CON_ROLLOUT_STATE_CHANGED;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{NodeId, RequestId};
use tokio::sync::oneshot;

use super::PASSWORD;
use crate::api::Console;
use crate::api::channel::HttpOp;
use crate::api::rollout::{self, CHUNK_BYTES, CardLink, EDGES, RolloutState, WaitReason, is_edge};
use crate::store::tests::scratch;
use crate::store::{
    CacheEntry, CorePrecheck, DeploymentJob, DeviceRollout, Enrollment, JobTarget, Rec, TxnError,
};
use crate::{init, prepare};

const ARTIFACT: &str = "sha256:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
const DJ_BYTES: [u8; 16] = [0x64, 0x6a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc2];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn node(b: u8) -> String {
    NodeId::from_bytes([b; 16]).unwrap().to_text()
}

/// What the scripted card does to one call (the `n`th call of `method`, from 0), once.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Refused with this code (the card's own refusal: its registry status and retry class).
    Code(ErrorCode),
    /// Applied, then the answer was lost.
    Lost,
}

#[derive(Default)]
struct Session {
    size: usize,
    received: Vec<(usize, usize)>,
    state: &'static str,
    deleted: bool,
}

#[derive(Default)]
struct CardState {
    /// Reserve key → upload ID (a replay answers the session it reserved).
    keys: HashMap<String, String>,
    sessions: HashMap<String, Session>,
    calls: Vec<(HttpMethod, String)>,
    fault: Option<(HttpMethod, usize, Fault)>,
    /// What verification ends in.
    verdict: &'static str,
    /// An `upload_id` the card answers every reserve with instead of a real one.
    bad_upload_id: Option<String>,
}

/// A card whose channel is live and whose upload routes are scripted.
struct Card {
    st: Mutex<CardState>,
}

impl Card {
    fn new() -> Self {
        Self {
            st: Mutex::new(CardState {
                verdict: "verified",
                ..CardState::default()
            }),
        }
    }

    fn fail(&self, method: HttpMethod, n: usize, f: Fault) {
        self.st.lock().unwrap().fault = Some((method, n, f));
    }

    fn calls(&self) -> Vec<(HttpMethod, String)> {
        self.st.lock().unwrap().calls.clone()
    }

    /// The chunk offsets PUT, in order.
    fn puts(&self) -> Vec<usize> {
        self.calls()
            .iter()
            .filter(|(m, _)| *m == HttpMethod::Put)
            .map(|(_, p)| p.rsplit('/').next().unwrap().parse().unwrap())
            .collect()
    }
}

fn answer(status: u16, body: &serde_json::Value) -> ChannelResponse {
    ChannelResponse {
        request_id: RequestId::from_bytes([1; 16]).unwrap(),
        http_status: status,
        error: None,
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Inline(serde_json::to_vec(body).unwrap()),
        critical_keys: Vec::new(),
    }
}

fn refused(code: ErrorCode) -> ChannelResponse {
    let entry = registry::lookup(code).unwrap();
    ChannelResponse {
        request_id: RequestId::from_bytes([1; 16]).unwrap(),
        http_status: http_status_for(entry),
        error: Some(ErrorStatus {
            code: code.get(),
            kind: u32::from(entry.kind().to_wire()),
            retry: u32::from(entry.retry().to_wire()),
            effect: u32::from(entry.effect().to_wire()),
            ..ErrorStatus::default()
        }),
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Empty,
        critical_keys: Vec::new(),
    }
}

fn session_view(id: &str, s: &Session) -> serde_json::Value {
    let received: Vec<_> = s
        .received
        .iter()
        .map(|(a, b)| serde_json::json!({"start": a, "end": b}))
        .collect();
    serde_json::json!({"upload_id": id, "state": s.state, "received": received})
}

impl CardState {
    fn apply(&mut self, op: &HttpOp) -> ChannelResponse {
        let rest = op.path.strip_prefix(UPLOADS_PATH).unwrap_or_default();
        let parts: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
        match (op.method, parts.as_slice()) {
            (HttpMethod::Post, [""]) => {
                let key = op.operation_key.clone().unwrap();
                if let Some(bad) = &self.bad_upload_id {
                    return answer(
                        201,
                        &serde_json::json!({"upload_id": bad, "state": "open", "received": []}),
                    );
                }
                let id = self
                    .keys
                    .entry(key)
                    .or_insert_with(|| {
                        nv_stx_types::id::PackageUploadId::generate(&mut crate::api::entropy())
                            .unwrap()
                            .to_text()
                    })
                    .clone();
                let res: serde_json::Value = serde_json::from_slice(&op.body).unwrap();
                let s = self.sessions.entry(id.clone()).or_insert_with(|| Session {
                    size: usize::try_from(res["total_size"].as_u64().unwrap()).unwrap(),
                    state: "open",
                    ..Session::default()
                });
                answer(201, &session_view(&id, s))
            }
            (method, [id, tail @ ..]) => {
                let verdict = self.verdict;
                let Some(s) = self.sessions.get_mut(*id).filter(|s| !s.deleted) else {
                    return refused(err::ERR_CONCEALED_NOT_FOUND);
                };
                match (method, tail) {
                    (HttpMethod::Get, []) => {
                        let v = session_view(id, s);
                        if s.state == "completing" {
                            s.state = verdict;
                        }
                        answer(200, &v)
                    }
                    (HttpMethod::Put, ["chunks", off]) => {
                        let start: usize = off.parse().unwrap();
                        let sha = op
                            .headers
                            .iter()
                            .find(|(h, _)| *h == RequestHeader::ChunkSha256)
                            .map(|(_, v)| v.clone());
                        assert_eq!(sha, Some(hex(digest(&SHA256, &op.body).as_ref())));
                        assert!(op.body.len() <= CHUNK_BYTES);
                        s.received.push((start, start + op.body.len()));
                        answer(200, &session_view(id, s))
                    }
                    (HttpMethod::Post, ["complete"]) => {
                        let mut total: Vec<_> = s.received.clone();
                        total.sort_unstable();
                        total.dedup();
                        assert_eq!(total.iter().map(|(a, b)| b - a).sum::<usize>(), s.size);
                        s.state = "completing";
                        answer(202, &session_view(id, s))
                    }
                    (HttpMethod::Delete, []) => {
                        s.deleted = true;
                        answer(204, &serde_json::Value::Null)
                    }
                    _ => refused(err::ERR_CONCEALED_NOT_FOUND),
                }
            }
            _ => refused(err::ERR_CONCEALED_NOT_FOUND),
        }
    }
}

impl CardLink for Card {
    fn is_live(&self, _node: &str) -> bool {
        true
    }

    fn call(
        &self,
        _node: &str,
        op: HttpOp,
    ) -> Result<oneshot::Receiver<ChannelResponse>, ErrorCode> {
        let (tx, rx) = oneshot::channel();
        let mut s = self.st.lock().unwrap();
        let n = s.calls.iter().filter(|(m, _)| *m == op.method).count();
        s.calls.push((op.method, op.path.clone()));
        match s
            .fault
            .take_if(|(m, k, _)| *m == op.method && *k == n)
            .map(|f| f.2)
        {
            Some(Fault::Code(c)) => {
                let _ = tx.send(refused(c));
            }
            Some(Fault::Lost) => {
                let _ = s.apply(&op);
                drop(tx);
            }
            None => {
                let r = s.apply(&op);
                let _ = tx.send(r);
            }
        }
        Ok(rx)
    }
}

/// A console with a stage job of a cached `plugin` artifact of `len` bytes to the cards `nodes`.
struct Bed {
    console: Arc<Console>,
    bytes: Vec<u8>,
    rt: tokio::runtime::Runtime,
}

fn bed(tag: &str, len: usize, nodes: &[String]) -> Bed {
    let d = scratch(tag);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let (console, _) = prepare(
        &d,
        "127.0.0.1:0".parse().unwrap(),
        None,
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    let bytes: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
    std::fs::write(console.cache_file_for_test(ARTIFACT).unwrap(), &bytes).unwrap();
    let dj = nv_stx_types::id::DeploymentJobId::from_bytes(DJ_BYTES)
        .unwrap()
        .to_text();
    let entry = CacheEntry {
        artifact: ARTIFACT.to_owned(),
        stream_sha256: hex(digest(&SHA256, &bytes).as_ref()),
        size: u64::try_from(len).unwrap(),
        kind: "plugin".to_owned(),
        package_id: "nv-stx-fixture".to_owned(),
        release_id: "fixture-0.3.0".to_owned(),
        version: "0.3.0".to_owned(),
        precheck: CorePrecheck {
            signature_status: "unsigned".to_owned(),
            provenance_status: "unverified".to_owned(),
            development_only: true,
            trust_generation: 0,
            verified_at_unix_ms: 1,
            steps: Vec::new(),
        },
        visibility: "development".to_owned(),
        pinned_by: vec![dj.clone()],
        source: "upload".to_owned(),
        uploaded_by: "pr_test".to_owned(),
        imported_at_unix_ms: 1,
        last_used_at_unix_ms: 1,
        quarantined: false,
    };
    let mut recs = vec![
        Rec::Cache(entry),
        Rec::Job(DeploymentJob {
            id: dj.clone(),
            artifact: ARTIFACT.to_owned(),
            artifact_kind: "plugin".to_owned(),
            action: "stage".to_owned(),
            targets: nodes
                .iter()
                .map(|n| JobTarget {
                    node_id: n.clone(),
                    group_index: 0,
                    binding_generation: 1,
                    credential_generation: 1,
                })
                .collect(),
            excluded: Vec::new(),
            state: "created".to_owned(),
            revision: 1,
            created_by: "pr_test".to_owned(),
            idempotency_key_sha256: "33".repeat(32),
            request_sha256: "44".repeat(32),
            created_unix_ms: 1,
        }),
    ];
    for n in nodes {
        recs.push(Rec::Rollout(DeviceRollout {
            job: dj.clone(),
            node_id: n.clone(),
            state: "desired".to_owned(),
            wait_reason: None,
            error_code: None,
            upload_id: None,
            attempt: 0,
            updated_unix_ms: 1,
        }));
    }
    let seeded: Result<(), TxnError<()>> = console.store().transact(|_| Ok((recs, ())));
    assert!(seeded.is_ok());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    Bed { console, bytes, rt }
}

impl Bed {
    fn step(&self, card: &Card) {
        self.rt.block_on(rollout::step(&self.console, card));
    }

    fn rollout(&self, n: &str) -> DeviceRollout {
        self.console
            .store()
            .read(|e: &Enrollment| e.rollouts.iter().find(|r| r.node_id == n).cloned())
            .unwrap()
            .unwrap()
    }

    fn job_state(&self) -> String {
        self.console
            .store()
            .read(|e: &Enrollment| e.jobs[0].state.clone())
            .unwrap()
    }

    fn quarantined(&self) -> bool {
        self.console
            .store()
            .read(|e: &Enrollment| e.cache[0].quarantined)
            .unwrap()
    }

    /// Every `con.rollout.state_changed` record: (card byte, from, to, wait reason, error code, attempt).
    fn moves(&self) -> Vec<(u8, u32, u32, u32, String, u32)> {
        self.console
            .store()
            .read(|e: &Enrollment| {
                e.c1.iter()
                    .filter_map(|r| {
                        let d =
                            nv_stx_telemetry::audit::decode(&r.event).expect("a valid C1 event");
                        let ev = d.event();
                        if ev.kind_code != CON_ROLLOUT_STATE_CHANGED {
                            return None;
                        }
                        let Some(Details::ConRolloutStateChanged(x)) =
                            ev.details.as_ref().and_then(|x| x.details.clone())
                        else {
                            panic!("con.rollout.state_changed without its details");
                        };
                        assert_eq!(x.job, DJ_BYTES.to_vec());
                        Some((
                            x.node_id[0],
                            x.from,
                            x.to,
                            x.wait_reason,
                            x.error_code,
                            x.attempt,
                        ))
                    })
                    .collect()
            })
            .unwrap()
    }
}

const D: u32 = RolloutState::Desired as u32;
const W: u32 = RolloutState::Waiting as u32;
const DL: u32 = RolloutState::Downloading as u32;
const V: u32 = RolloutState::Verifying as u32;
const S: u32 = RolloutState::Staged as u32;
const F: u32 = RolloutState::Failed as u32;

/// ALLOW: 150 KiB in three chunks of at most 60 KiB, staged, the job completed, three recorded moves.
#[test]
fn a_stage_job_moves_its_card_to_staged_in_inline_chunks() {
    let a = node(0x61);
    let b = bed("rollout-allow", 150 * 1024, std::slice::from_ref(&a));
    let card = Card::new();
    b.step(&card);
    let r = b.rollout(&a);
    assert_eq!((r.state.as_str(), r.attempt), ("staged", 1), "{r:?}");
    assert!(r.upload_id.is_some());
    assert_eq!(card.puts(), vec![0, CHUNK_BYTES, 2 * CHUNK_BYTES]);
    assert_eq!(b.job_state(), "completed");
    assert_eq!(
        b.moves(),
        vec![
            (0x61, D, DL, 0, String::new(), 1),
            (0x61, DL, V, 0, String::new(), 1),
            (0x61, V, S, 0, String::new(), 1),
        ]
    );
    // a later pass has nothing to do
    let calls = card.calls().len();
    b.step(&card);
    assert_eq!(card.calls().len(), calls);
}

/// DENY (cond 2): the cached file changed after import: failed CON_PACKAGE_INTEGRITY, no call to the card, the entry
/// quarantined; the job's other card fails fast with the same code.
#[test]
fn cached_bytes_that_no_longer_match_fail_with_no_byte_sent_and_quarantine_the_entry() {
    let (a, c) = (node(0x61), node(0x62));
    let b = bed("rollout-integrity", 70 * 1024, &[a.clone(), c.clone()]);
    let mut bad = b.bytes.clone();
    bad[100] ^= 1;
    std::fs::write(b.console.cache_file_for_test(ARTIFACT).unwrap(), &bad).unwrap();
    let card = Card::new();
    b.step(&card);
    assert!(card.calls().is_empty(), "{:?}", card.calls());
    for n in [&a, &c] {
        let r = b.rollout(n);
        assert_eq!(
            (r.state.as_str(), r.error_code.as_deref()),
            ("failed", Some("CON_PACKAGE_INTEGRITY")),
            "{r:?}"
        );
    }
    assert!(b.quarantined());
    assert_eq!(b.job_state(), "completed_with_failures");
    let code = || "CON_PACKAGE_INTEGRITY".to_owned();
    assert_eq!(
        b.moves(),
        vec![
            (0x61, D, DL, 0, String::new(), 1),
            (0x61, DL, F, 0, code(), 1),
            (0x62, D, DL, 0, String::new(), 1),
            (0x62, DL, F, 0, code(), 1),
        ]
    );
}

/// DENY: a definite DEP_* refusal of the second chunk fails the card with that code, after a DELETE of the upload.
#[test]
fn a_card_refusing_a_chunk_definitely_fails_the_rollout_and_releases_the_upload() {
    let a = node(0x61);
    let b = bed("rollout-dep", 130 * 1024, std::slice::from_ref(&a));
    let card = Card::new();
    card.fail(
        HttpMethod::Put,
        1,
        Fault::Code(dep::DEP_ARTIFACT_DIGEST_MISMATCH),
    );
    b.step(&card);
    let r = b.rollout(&a);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("DEP_ARTIFACT_DIGEST_MISMATCH")),
        "{r:?}"
    );
    let calls = card.calls();
    let (m, p) = calls.last().unwrap();
    assert_eq!(*m, HttpMethod::Delete, "{calls:?}");
    assert!(card.st.lock().unwrap().sessions[p.rsplit('/').next().unwrap()].deleted);
    assert_eq!(card.puts(), vec![0, CHUNK_BYTES]);
    assert_eq!(b.job_state(), "completed_with_failures");
}

/// Retryable: a backoff-class refusal of the second chunk is waiting/transfer_slots; the next pass resumes at that
/// chunk, never resending the first.
#[test]
fn a_retryable_refusal_waits_for_transfer_slots_and_resumes_at_its_offset() {
    let a = node(0x61);
    let b = bed("rollout-retry", 130 * 1024, std::slice::from_ref(&a));
    let card = Card::new();
    card.fail(
        HttpMethod::Put,
        1,
        Fault::Code(nv_stx_errors::auz::AUZ_RATE_LIMITED),
    );
    b.step(&card);
    let r = b.rollout(&a);
    assert_eq!(
        (
            r.state.as_str(),
            r.wait_reason.as_deref(),
            r.error_code.as_deref()
        ),
        ("waiting", Some("transfer_slots"), None),
        "{r:?}"
    );
    b.step(&card);
    assert_eq!(b.rollout(&a).state, "staged");
    // chunk 1 was refused, then sent once on the resume; chunk 0 never again
    assert_eq!(
        card.puts(),
        vec![0, CHUNK_BYTES, CHUNK_BYTES, 2 * CHUNK_BYTES]
    );
    assert_eq!(
        b.moves()
            .iter()
            .map(|m| (m.1, m.2, m.3))
            .collect::<Vec<_>>(),
        vec![
            (D, DL, 0),
            (DL, W, WaitReason::TransferSlots as u32),
            (W, DL, 0),
            (DL, V, 0),
            (V, S, 0)
        ]
    );
}

/// Ambiguous: the card applied the second chunk and its answer was lost: waiting/channel_unavailable; the next pass
/// replays the reserve (the same session), reads the ranges and never resends that chunk. ERR_OUTCOME_UNKNOWN from the
/// card records that code with the wait.
#[test]
fn a_lost_answer_waits_and_reconciles_by_key_without_a_resend() {
    let a = node(0x61);
    let b = bed("rollout-lost", 130 * 1024, std::slice::from_ref(&a));
    let card = Card::new();
    card.fail(HttpMethod::Put, 1, Fault::Lost);
    b.step(&card);
    let r = b.rollout(&a);
    assert_eq!(
        (
            r.state.as_str(),
            r.wait_reason.as_deref(),
            r.error_code.as_deref()
        ),
        ("waiting", Some("channel_unavailable"), None),
        "{r:?}"
    );
    b.step(&card);
    assert_eq!(b.rollout(&a).state, "staged");
    assert_eq!(card.puts(), vec![0, CHUNK_BYTES, 2 * CHUNK_BYTES]);
    // one reserve key: the replay answered the same session
    assert_eq!(card.st.lock().unwrap().keys.len(), 1);

    let c = node(0x62);
    let b = bed("rollout-unknown", 10 * 1024, std::slice::from_ref(&c));
    let card = Card::new();
    card.fail(HttpMethod::Put, 0, Fault::Code(err::ERR_OUTCOME_UNKNOWN));
    b.step(&card);
    let r = b.rollout(&c);
    assert_eq!(
        (
            r.state.as_str(),
            r.wait_reason.as_deref(),
            r.error_code.as_deref()
        ),
        (
            "waiting",
            Some("channel_unavailable"),
            Some("ERR_OUTCOME_UNKNOWN")
        ),
        "{r:?}"
    );
    b.step(&card);
    assert_eq!(b.rollout(&c).state, "staged");
}

/// Review H1: a card session that expired while the console waited, or after complete, fails the rollout with
/// MGT_UPLOAD_EXPIRED (downloading -> failed with a DELETE; verifying -> failed), never leaving it verifying.
#[test]
fn an_expired_card_session_fails_the_rollout_instead_of_leaving_it_verifying() {
    let a = node(0x61);
    let b = bed("rollout-expired", 130 * 1024, std::slice::from_ref(&a));
    let card = Card::new();
    card.fail(HttpMethod::Put, 1, Fault::Lost);
    b.step(&card);
    assert_eq!(b.rollout(&a).state, "waiting");
    for s in card.st.lock().unwrap().sessions.values_mut() {
        s.state = "expired";
    }
    b.step(&card);
    let r = b.rollout(&a);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("MGT_UPLOAD_EXPIRED")),
        "{r:?}"
    );
    assert_eq!(card.calls().last().unwrap().0, HttpMethod::Delete);
    assert_eq!(b.job_state(), "completed_with_failures");

    // expired after complete: verifying -> failed
    let c = node(0x62);
    let b = bed(
        "rollout-expired-verify",
        10 * 1024,
        std::slice::from_ref(&c),
    );
    let card = Card::new();
    card.st.lock().unwrap().verdict = "expired";
    b.step(&card);
    let r = b.rollout(&c);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("MGT_UPLOAD_EXPIRED")),
        "{r:?}"
    );
    assert_eq!(
        b.moves().iter().map(|m| (m.1, m.2)).collect::<Vec<_>>(),
        vec![(D, DL), (DL, V), (V, F)]
    );
}

/// Review M1: an `upload_id` that is not a PackageUploadId's canonical text never reaches a request path or the record:
/// the card is failed ERR_MALFORMED_MESSAGE after its reserve, with no further call.
#[test]
fn a_card_answering_a_malformed_upload_id_is_failed_and_the_id_is_never_used() {
    let a = node(0x61);
    let b = bed("rollout-bad-id", 10 * 1024, std::slice::from_ref(&a));
    let card = Card::new();
    card.st.lock().unwrap().bad_upload_id = Some("../../v1/system/trust?x=1".to_owned());
    b.step(&card);
    let r = b.rollout(&a);
    assert_eq!(
        (
            r.state.as_str(),
            r.error_code.as_deref(),
            r.upload_id.as_deref()
        ),
        ("failed", Some("ERR_MALFORMED_MESSAGE"), None),
        "{r:?}"
    );
    let calls = card.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert!(calls.iter().all(|(_, p)| !p.contains("..")), "{calls:?}");
}

/// A channel that is not up: a desired card waits channel_unavailable, nothing sent; `con.job.created`'s waiting
/// state is left as it is until the channel is up.
#[test]
fn a_card_without_a_channel_waits_and_nothing_is_sent() {
    struct Down;
    impl CardLink for Down {
        fn is_live(&self, _: &str) -> bool {
            false
        }
        fn call(
            &self,
            _: &str,
            _: HttpOp,
        ) -> Result<oneshot::Receiver<ChannelResponse>, ErrorCode> {
            Err(con::CON_CHANNEL_DISCONNECTED)
        }
    }
    let a = node(0x61);
    let b = bed("rollout-down", 1024, std::slice::from_ref(&a));
    b.rt.block_on(rollout::step(&b.console, &Down));
    let r = b.rollout(&a);
    assert_eq!(
        (r.state.as_str(), r.wait_reason.as_deref()),
        ("waiting", Some("channel_unavailable"))
    );
    b.rt.block_on(rollout::step(&b.console, &Down));
    assert_eq!(b.moves().len(), 1);
}

/// The enums and edges are `rollout-states.v1.json`'s; Installing → Cancelled is not an edge, Downloading → Failed is.
#[test]
fn rollout_states_and_edges_are_the_registry_files() {
    let reg: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../schemas/records/con/rollout-states.v1.json"
    ))
    .unwrap();
    let list = |k: &str| -> Vec<(u32, String)> {
        reg[k]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    u32::try_from(x["code"].as_u64().unwrap()).unwrap(),
                    x["name"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let states: Vec<_> = RolloutState::ALL
        .iter()
        .map(|s| (s.code(), s.name().to_owned()))
        .collect();
    assert_eq!(states, list("states"));
    let reasons: Vec<_> = WaitReason::ALL
        .iter()
        .map(|s| (s.code(), s.name().to_owned()))
        .collect();
    assert_eq!(reasons, list("wait_reasons"));
    let edges: Vec<(String, String)> = reg["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e[0].as_str().unwrap().to_owned(),
                e[1].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let ours: Vec<_> = EDGES
        .iter()
        .map(|(a, b)| (a.name().to_owned(), b.name().to_owned()))
        .collect();
    assert_eq!(ours, edges);
    assert!(!is_edge(RolloutState::Installing, RolloutState::Cancelled));
    assert!(is_edge(RolloutState::Downloading, RolloutState::Failed));
}
