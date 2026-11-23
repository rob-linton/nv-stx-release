//! An `object.committed` delivery during which the binding's state failed on the host side is answered undelivered,
//! as an undelivered webhook is (S4.23 piece C, `s423c_webhook_undelivered.rs`), through the real broker
//! `BrokerSession` and a real SDK worker over a `SOCK_SEQPACKET` pair. The binding's store is a double over a
//! `MemoryStateStore` that fails `state_get` or `state_compare_exchange` while it is down; the store itself (read back
//! outside the wire) and the worker's own view of each call are the oracles beside the session's answer.
//!
//! DENY: a store failure on either method makes `notify` and `notify_job` answer `EXT_DEPENDENCY_UNAVAILABLE`, whatever
//! the observer answered (its own error, or `Ok` when it ignored the failure), so the host's job delivers the event
//! again; on the redelivery with a healthy store the observer's count catches up with the events. ALLOW: the
//! observer's own error with a healthy store stays its own error (`EXT_HOOK_ERROR`, consumed by the host), and so does
//! one after a store limit the worker caused; a version mismatch is an answer, never a fault. The session stays open.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;
use std::time::Duration;

use nv_stx_extension::broker::job::JobLease;
use nv_stx_extension::broker::state::{CasOutcome, MemoryStateStore, StateStore};
use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::session::{BrokerSession, HELLO_DEADLINE};
use nv_stx_extension::sandbox::peer::ExpectedPeer;
use nv_stx_extension_api::capability::{CapabilityName, CapabilitySet};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::HookId;
use nv_stx_plugin_sdk::prelude::*;
use nv_stx_plugin_sdk_rt::session::{self, Exit, WorkerConfig};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

const NONCE: [u8; 32] = [0x11; 32];
const DIGEST: [u8; 32] = [0x22; 32];

fn this_process() -> ExpectedPeer {
    ExpectedPeer {
        pid: rustix::process::getpid().as_raw_nonzero().get(),
        uid: rustix::process::getuid().as_raw(),
    }
}

fn offer() -> BrokerOffer {
    BrokerOffer {
        rpc_min: 1,
        rpc_max: 1,
        known_features: 0,
        required_features: 0,
        pinned_digest: DIGEST,
        launched_digest: DIGEST,
        spawn_nonce: NONCE,
        config: Default::default(),
    }
}

fn cfg() -> WorkerConfig {
    WorkerConfig {
        sdk_version: "0.1.0".to_owned(),
        entry: "state-fault-test".to_owned(),
        features: 0,
        features_required: 0,
    }
}

fn hook() -> HookId {
    HookId::from_name("object.committed").unwrap()
}

fn ctx(id: u8) -> bp::InvocationContext {
    bp::InvocationContext {
        invocation_id: vec![id],
        hook: 0,
        binding_set_generation: 7,
        deadline_ms: 0,
        correlation: Vec::new(),
    }
}

fn committed(key: &str) -> bp::CommittedInput {
    bp::CommittedInput {
        bucket: "b1".to_owned(),
        key: key.to_owned(),
        size: 4096,
        content_type: "application/json".to_owned(),
        user_metadata: BTreeMap::new(),
        source_handle: Vec::new(),
        job_handle: Vec::new(),
        ..Default::default()
    }
}

// ---- the real SDK worker ----

/// What each of the worker's state calls that did not succeed answered it, in order.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The code of a state call's failure, recorded in [`SEEN`].
fn record(e: &HostError) -> String {
    let code = if e.is_version_mismatch() {
        "mismatch".to_owned()
    } else {
        e.code().to_owned()
    };
    SEEN.lock().unwrap().push(code.clone());
    code
}

/// A test plugin's observer, written against the public SDK prelude only. `count` adds one to the binding's `count`
/// (get, then compare-exchange at the version read) and answers a failed call as its own error; `count+ignore` does the
/// same and answers `Ok` whatever happened; `err` answers its own error and calls nothing; `stale` exchanges at a
/// version that never matches and answers `Ok` (`stale+err`: its own error).
#[hook("object.committed")]
fn counts(ev: &CommittedEvent) -> Result<(), Reason> {
    let key = BindingKey::new("count").unwrap();
    match ev.key() {
        "err" => Err(Reason::new("the observer's own error")),
        "stale" | "stale+err" => match ev.state_compare_exchange(&key, Some(999), b"x") {
            Ok(_) => panic!("a version that never matches was exchanged"),
            Err(e) if ev.key() == "stale" => {
                record(&e);
                Ok(())
            }
            Err(e) => Err(Reason::new(&record(&e))),
        },
        k @ ("count" | "count+ignore") => {
            let r = ev.state_get(&key).and_then(|v| {
                let (expected, n) = match v {
                    None => (None, 0u64),
                    Some((version, value)) => (
                        Some(version),
                        String::from_utf8(value).unwrap().parse().unwrap(),
                    ),
                };
                ev.state_compare_exchange(&key, expected, (n + 1).to_string().as_bytes())
            });
            match r {
                Ok(_) => Ok(()),
                Err(e) => {
                    let code = record(&e);
                    if k == "count+ignore" {
                        Ok(())
                    } else {
                        Err(Reason::new(&code))
                    }
                }
            }
        }
        other => panic!("no case {other}"),
    }
}

// ---- the binding's store ----

const HEALTHY: u8 = 0;
/// `state_get` fails on the host side.
const GET_DOWN: u8 = 1;
/// `state_compare_exchange` fails on the host side.
const CAS_DOWN: u8 = 2;
/// `state_compare_exchange` is refused at a store limit (the worker's request it cannot make).
const FULL: u8 = 3;

/// The binding's store: `state` while healthy; while down, the product store's answer for an unavailable,
/// timed-out or failed metadata call (`EXT_DEPENDENCY_UNAVAILABLE`, `exec::binding_state_store`).
struct Flaky {
    state: MemoryStateStore,
    mode: Arc<AtomicU8>,
}

impl StateStore for Flaky {
    fn get(&self, key: &[u8]) -> Result<Option<(u64, Vec<u8>)>, ExtError> {
        if self.mode.load(Ordering::SeqCst) == GET_DOWN {
            return Err(ExtError::DependencyUnavailable);
        }
        self.state.get(key)
    }

    fn compare_exchange(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, ExtError> {
        match self.mode.load(Ordering::SeqCst) {
            CAS_DOWN => Err(ExtError::DependencyUnavailable),
            FULL => Err(ExtError::WorkerResourceExceeded),
            _ => self.state.compare_exchange(key, expected, value),
        }
    }
}

/// A lease the coordinator holds.
struct Held;

impl JobLease for Held {
    fn heartbeat(&self) -> Result<(), ExtError> {
        Ok(())
    }

    fn checkpoint(&self, _progress: &[u8]) -> Result<(), ExtError> {
        Ok(())
    }
}

/// One session and the worker's statics, so the cases run in one test.
#[test]
fn s85_a_state_fault_answers_the_delivery_undelivered_and_the_redelivery_catches_up() {
    let (b, w) = {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        (UnixDatagram::from(a), UnixDatagram::from(b))
    };
    let worker = thread::spawn(move || session::run(w, &[counts::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(CapabilitySet::from_names([CapabilityName::new(
        "state.private",
    )
    .unwrap()]));
    let (state, mode) = (MemoryStateStore::new(), Arc::new(AtomicU8::new(HEALTHY)));
    s.set_state_store(Box::new(Flaky {
        state: state.clone(),
        mode: mode.clone(),
    }));
    let deadline = Duration::from_secs(5);
    let seen = || std::mem::take(&mut *SEEN.lock().unwrap());
    let count = || state.get(b"count").unwrap();
    let mut id = 0u8;
    let mut notify = |s: &mut BrokerSession<UnixDatagram>, key: &str| {
        id += 1;
        s.notify(hook(), ctx(id), committed(key), deadline)
    };
    let set = |m: u8| mode.store(m, Ordering::SeqCst);

    // DENY: each event's first delivery meets a store failure (state_get, then state_compare_exchange) and is
    // undelivered; its redelivery with a healthy store is delivered, and the count catches up with the events
    for (n, down) in [(1u64, GET_DOWN), (2, CAS_DOWN)] {
        set(down);
        assert_eq!(
            notify(&mut s, "count"),
            Err(ExtError::DependencyUnavailable),
            "mode {down}"
        );
        assert_eq!(seen(), ["EXT_DEPENDENCY_UNAVAILABLE"], "mode {down}");
        let before = (n > 1).then(|| (n - 1, (n - 1).to_string().into_bytes()));
        assert_eq!(count(), before, "a failed delivery changed nothing");
        set(HEALTHY);
        assert_eq!(notify(&mut s, "count"), Ok(()), "the redelivery");
        assert!(seen().is_empty());
        assert_eq!(count(), Some((n, n.to_string().into_bytes())));
    }

    // DENY: an observer that ignores the failure and answers Ok is undelivered too
    set(GET_DOWN);
    assert_eq!(
        notify(&mut s, "count+ignore"),
        Err(ExtError::DependencyUnavailable)
    );
    assert_eq!(seen(), ["EXT_DEPENDENCY_UNAVAILABLE"]);
    set(HEALTHY);
    assert_eq!(notify(&mut s, "count+ignore"), Ok(()));
    assert_eq!(count(), Some((3, b"3".to_vec())));

    // as a job (`notify_job`): the same rule
    set(CAS_DOWN);
    assert_eq!(
        s.notify_job(hook(), ctx(100), committed("count"), deadline, &Held),
        Err(ExtError::DependencyUnavailable)
    );
    set(HEALTHY);
    assert_eq!(
        s.notify_job(hook(), ctx(101), committed("count"), deadline, &Held),
        Ok(())
    );
    assert_eq!(seen(), ["EXT_DEPENDENCY_UNAVAILABLE"]);
    assert_eq!(count(), Some((4, b"4".to_vec())));

    // ALLOW: the observer's own error with a healthy store stays its own error (consumed by the host)
    assert_eq!(notify(&mut s, "err"), Err(ExtError::HookError));
    // ALLOW: a version mismatch is an answer: delivered when the observer acks it, its own error when it does not
    assert_eq!(notify(&mut s, "stale"), Ok(()));
    assert_eq!(notify(&mut s, "stale+err"), Err(ExtError::HookError));
    assert_eq!(seen(), ["mismatch", "mismatch"]);
    // ALLOW: a store limit the worker's request ran into is the worker's to handle, never a fault
    set(FULL);
    assert_eq!(notify(&mut s, "count"), Err(ExtError::HookError));
    assert_eq!(seen(), ["EXT_WORKER_RESOURCE_EXCEEDED"]);
    set(HEALTHY);
    assert_eq!(count(), Some((4, b"4".to_vec())), "nothing was stored");

    // the session stays open through every state fault: the worker is not at fault
    assert!(!s.is_closed());
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}
