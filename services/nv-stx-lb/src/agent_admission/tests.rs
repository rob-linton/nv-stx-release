//! WP-D3-17 L2: the lb's side of `agent.svcadmit.local` against a fake agent (a real Unix socket speaking the shared
//! `nv_stx_identity::svcadmit` codec), and the refresh loop on the product identity of `admission::product_tests`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;

use nv_stx_identity::keystore::FileKeyStore;
use nv_stx_identity::svcadmit::{
    AdmissionParams, Kind, MAX_REQUEST_BODY, ServiceDecisionReply, ServicePop, decode_canonical,
    encode_frame, read_frame, write_frame,
};
use nv_stx_types::id::NodeId;

use super::*;
use crate::admission::product_tests::World;

/// What the fake agent answers to connection `n`'s proof.
pub(crate) enum Reply {
    /// The decision bytes.
    Decision(Vec<u8>),
    /// A refusal.
    Refuse(RefusalCode),
}

/// A fake nv-stx-agent on `<runtime_dir>/agent/svcadmit.sock`: answers each connection's parameters request, then its
/// proof with `replies(n)`, until stopped. Records each proof's role.
pub(crate) struct FakeAgent {
    stop: Arc<AtomicBool>,
    served: Arc<AtomicUsize>,
    handle: Option<JoinHandle<Vec<u32>>>,
}

impl FakeAgent {
    pub(crate) fn spawn(
        runtime_dir: &Path,
        mut replies: impl FnMut(usize) -> Reply + Send + 'static,
    ) -> FakeAgent {
        let path = runtime_dir.join(AGENT_SOCKET);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let served = Arc::new(AtomicUsize::new(0));
        let (s2, n2) = (Arc::clone(&stop), Arc::clone(&served));
        let handle = std::thread::spawn(move || {
            let mut roles = Vec::new();
            while !s2.load(Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                c.set_nonblocking(false).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                if read_frame(&mut c, &[Kind::AdmissionParamsRequest], MAX_REQUEST_BODY).is_err() {
                    continue;
                }
                let node = NodeId::from_bytes([0x3B; 16]).unwrap();
                let p = AdmissionParams::new("prod", &node, &[0xD1; 16]);
                write_frame(&mut c, &encode_frame(Kind::AdmissionParams, &p).unwrap()).unwrap();
                let Ok((_, body)) = read_frame(&mut c, &[Kind::ServicePop], MAX_REQUEST_BODY)
                else {
                    continue;
                };
                let pop: ServicePop = decode_canonical(&body).unwrap();
                assert!(pop.shape_ok(), "the lb's proof has the codec's shape");
                roles.push(pop.role);
                let n = n2.fetch_add(1, Ordering::SeqCst);
                let f = match replies(n) {
                    Reply::Decision(d) => {
                        encode_frame(Kind::ServiceDecision, &ServiceDecisionReply { decision: d })
                            .unwrap()
                    }
                    Reply::Refuse(code) => code.frame().unwrap(),
                };
                let _ = write_frame(&mut c, &f);
            }
            roles
        });
        FakeAgent {
            stop,
            served,
            handle: Some(handle),
        }
    }

    /// How many proofs were answered so far.
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "only the refresh tests (CP-021 builds) count polls"
        )
    )]
    pub(crate) fn served(&self) -> usize {
        self.served.load(Ordering::SeqCst)
    }

    /// Stops the agent; the role code of every proof it was sent.
    pub(crate) fn stop(mut self) -> Vec<u32> {
        self.stop.store(true, Ordering::SeqCst);
        self.handle.take().unwrap().join().unwrap()
    }
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvlb-l2-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The lb's key from a product world's store.
fn world_key(
    tag: &str,
) -> (
    World,
    crate::config::IdentityStore,
    Arc<dyn ServiceKeyStore + Send + Sync>,
) {
    let w = World::new(tag);
    let s = w.lb_store(&w.content(), ServiceRole::Lb);
    let key: Arc<dyn ServiceKeyStore + Send + Sync> =
        Arc::new(FileKeyStore::open(&s.key_store).unwrap());
    (w, s, key)
}

/// L2 DENY: with no agent socket the start has no agent decision at once (no wait), so the dev-* file fallback or the
/// non-dev refusal follows at once.
#[test]
fn l2_no_agent_is_no_decision_at_once() {
    let (_w, _s, key) = world_key("l2-none");
    let d = scratch("none");
    let mut c = AgentClient::new(&d, key).unwrap();
    let t = Instant::now();
    assert_eq!(c.fetch(), Err(Fetched::NoAgent));
    assert!(c.fetch_at_start(START_WAIT, START_RETRY).is_none());
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "no wait without an agent"
    );
}

/// L2 ALLOW: the agent answers `ID_ADMISSION_MISSING` while it obtains the lb's decision; the start retries and takes
/// the decision when it arrives, and the proof the agent saw names the lb role.
#[test]
fn l2_the_start_waits_out_admission_missing_then_takes_the_decision() {
    let (_w, _s, key) = world_key("l2-wait");
    let d = scratch("wait");
    let agent = FakeAgent::spawn(&d, |n| {
        if n < 3 {
            Reply::Refuse(RefusalCode::AdmissionMissing)
        } else {
            Reply::Decision(b"the decision".to_vec())
        }
    });
    let mut c = AgentClient::new(&d, key).unwrap();
    let got = c.fetch_at_start(START_WAIT, Duration::from_millis(20));
    let roles = agent.stop();
    assert_eq!(got.as_deref(), Some(&b"the decision"[..]));
    assert_eq!(roles.len(), 4);
    assert!(
        roles
            .iter()
            .all(|r| *r == u32::from(ServiceRole::Lb.code()))
    );
}

/// L2 DENY: a revocation (or any refusal other than `ID_ADMISSION_MISSING`) ends the start's wait with no decision, and
/// an agent that keeps answering `ID_ADMISSION_MISSING` is given up at the start wait.
#[test]
fn l2_a_revoked_or_role_refusal_at_start_is_no_decision() {
    let (_w, _s, key) = world_key("l2-refused");
    for code in [RefusalCode::AdmissionRevoked, RefusalCode::RoleMismatch] {
        let d = scratch("refused");
        let agent = FakeAgent::spawn(&d, move |_| Reply::Refuse(code));
        let mut c = AgentClient::new(&d, Arc::clone(&key)).unwrap();
        assert!(
            c.fetch_at_start(START_WAIT, START_RETRY).is_none(),
            "{code:?}"
        );
        assert_eq!(agent.stop().len(), 1, "{code:?}: no retry");
    }
    let d = scratch("missing");
    let agent = FakeAgent::spawn(&d, |_| Reply::Refuse(RefusalCode::AdmissionMissing));
    let mut c = AgentClient::new(&d, key).unwrap();
    let t = Instant::now();
    assert!(
        c.fetch_at_start(Duration::from_millis(300), Duration::from_millis(50))
            .is_none()
    );
    assert!(t.elapsed() < Duration::from_secs(2), "bounded");
    assert!(agent.stop().len() >= 2, "retried while missing");
}

/// L2 ALLOW, the refresh across several TTLs (scaled: each served decision lives 2 s, so the poll runs every 500 ms):
/// every new decision the agent serves is adopted and sent to the session supervisor in order, each a full identity on
/// the served bytes (the HELLO a re-formed session sends). Unit level (the loop with a fake agent; the re-form itself is
/// `lb_ready`'s).
#[cfg(feature = "provider-cp-021")]
#[test]
fn l2_refresh_adopts_each_new_decision_across_several_ttls() {
    use crate::admission::product_tests::{NOW_MS, at_now};
    let (w, s, _) = world_key("l2-refresh");
    let (id, _, _) = crate::admission::load_product(&s, at_now, "test").unwrap();
    let first: Vec<u8> = w.served_with(&s, None, |d| {
        d.common.issued_at_ms = NOW_MS;
        d.common.not_after_ms = NOW_MS + 2000;
    });
    let id = Arc::new(id.adopt(&first, NOW_MS).unwrap());
    let decisions: Vec<Vec<u8>> = (3..9)
        .map(|g| {
            w.served_with(&s, None, |d| {
                d.common.generation = g;
                d.common.issued_at_ms = NOW_MS;
                d.common.not_after_ms = NOW_MS + 2000;
            })
        })
        .collect();
    let serve = decisions.clone();
    let d = scratch("refresh");
    let agent = FakeAgent::spawn(&d, move |n| {
        Reply::Decision(serve[n.min(serve.len() - 1)].clone())
    });
    let client = AgentClient::new(&d, Arc::clone(&id.service_key)).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let got = rt.block_on(async {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(refresh(client, Arc::clone(&id), tx));
        let mut got = Vec::new();
        while got.len() < 3 {
            match tokio::time::timeout(Duration::from_secs(4), rx.recv()).await {
                Ok(Some(n)) => got.push(n),
                _ => break,
            }
        }
        task.abort();
        got
    });
    agent.stop();
    assert_eq!(got.len(), 3, "three refreshes within the run");
    for (i, n) in got.iter().enumerate() {
        assert_eq!(
            n.admission_result, decisions[i],
            "refresh {i}: the served bytes"
        );
        assert_eq!(
            n.admission_ref.generation.get(),
            3 + u64::try_from(i).unwrap()
        );
        assert!(Arc::ptr_eq(&n.service_key, &id.service_key));
    }
}

/// L2 DENY, the refresh never adopts: the decision already held, `ID_ADMISSION_MISSING`, `ID_ADMISSION_REVOKED`, a
/// Storage decision, and one whose `not_after` is past the skew cap: nothing reaches the session supervisor (no re-form
/// with a decision that is not current and checked), however many polls.
#[cfg(feature = "provider-cp-021")]
#[test]
fn l2_refresh_never_adopts_a_stale_or_failing_decision() {
    use crate::admission::product_tests::{NOW_MS, at_now};
    let (w, s, _) = world_key("l2-refresh-deny");
    let (id, _, _) = crate::admission::load_product(&s, at_now, "test").unwrap();
    let held: Vec<u8> = w.served_with(&s, None, |d| {
        d.common.issued_at_ms = NOW_MS;
        d.common.not_after_ms = NOW_MS + 800;
    });
    let id = Arc::new(id.adopt(&held, NOW_MS).unwrap());
    let storage = w.served_with(&s, None, |d| {
        d.service.as_mut().unwrap().role = u64::from(ServiceRole::Storage.code());
    });
    let over_cap = w.served_with(&s, None, |d| {
        d.common.not_after_ms = NOW_MS
            + nv_stx_identity::svcadmit::SERVICE_TTL_MAX_MS
            + nv_stx_identity::svcadmit::SERVICE_TTL_SKEW_SLACK_MS
            + 1;
    });
    let d = scratch("refresh-deny");
    let agent = FakeAgent::spawn(&d, move |n| match n % 5 {
        0 => Reply::Decision(held.clone()),
        1 => Reply::Refuse(RefusalCode::AdmissionMissing),
        2 => Reply::Refuse(RefusalCode::AdmissionRevoked),
        3 => Reply::Decision(storage.clone()),
        _ => Reply::Decision(over_cap.clone()),
    });
    let client = AgentClient::new(&d, Arc::clone(&id.service_key)).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let got = rt.block_on(async {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(refresh(client, Arc::clone(&id), tx));
        let r = tokio::time::timeout(Duration::from_millis(2600), rx.recv()).await;
        task.abort();
        r
    });
    let polls = agent.served();
    agent.stop();
    assert!(got.is_err(), "DENY: nothing adopted");
    assert!(polls >= 5, "every case was served ({polls} polls)");
}
