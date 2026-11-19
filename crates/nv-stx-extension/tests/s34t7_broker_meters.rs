//! WP-D2-04 task 7 (SEAM-16 §3.25, INV-EXT-61; SEAM-25 INV-BIL-25): plugin self-reported usage never reaches the
//! broker's plugin-work counters. Through the real broker `BrokerSession` and a real SDK worker over a
//! `SOCK_SEQPACKET` pair, a job invocation stages one derived output and reports a far larger figure of its own (a
//! declared counter named `output_bytes`); the broker's usage, and the series sealed from it, carry the bytes the
//! broker staged only.
//!
//! ALLOW: the staged output's 12 bytes and one invocation are counted, and the next invocation starts from zero.
//! DENY: the worker's own figure (1,000,000) appears in no series, and an invocation that stages nothing counts no
//! output bytes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::net::UnixDatagram;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use nv_stx_billing::evidence::{Body, decode};
use nv_stx_billing::producer::{ProducerEpoch, ProducerId};
use nv_stx_extension::broker::job::JobLease;
use nv_stx_extension::broker::meters::{InvocationCharge, PluginMeters, PluginSeries};
use nv_stx_extension::broker::metrics::{DeclaredMetric, DeclaredMetrics, MetricKind};
use nv_stx_extension::rpc::hello::BrokerOffer;
use nv_stx_extension::rpc::proto as bp;
use nv_stx_extension::rpc::session::{BrokerSession, HELLO_DEADLINE};
use nv_stx_extension::sandbox::peer::ExpectedPeer;
use nv_stx_extension_api::capability::{CapabilityName, CapabilitySet};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::HookId;
use nv_stx_extension_api::publication::DerivedOutput;
use nv_stx_plugin_sdk::prelude::*;
use nv_stx_plugin_sdk_rt::session::{self, Exit, WorkerConfig};
use nv_stx_types::id::{BindingId, BucketId};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

const NONCE: [u8; 32] = [0x11; 32];
const DIGEST: [u8; 32] = [0x22; 32];
const GRANT: [u8; 16] = [0xD8; 16];
const BINDING: [u8; 16] = [0xB1; 16];
const NS: [u8; 16] = [0x4E; 16];
/// What the worker claims it produced: never billing evidence.
const CLAIMED: u64 = 1_000_000;
const BODY: &[u8] = b"hello, world";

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
        entry: "broker-meters-test".to_owned(),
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
        content_type: "text/csv".to_owned(),
        user_metadata: BTreeMap::new(),
        source_handle: Vec::new(),
        job_handle: Vec::new(),
        output_grant: Vec::new(),
        version_seq: 1,
        version_kind: 1,
    }
}

// ---- the real SDK worker ----

/// What the worker's calls answered, in order.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn shown<T>(r: Result<T, HostError>) -> String {
    match r {
        Ok(_) => "ok".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

/// A test plugin, against the public SDK prelude only: it reports its own usage as a huge `output_bytes` counter, and
/// on key `work` stages one 12-byte output through its job.
#[hook("object.committed")]
fn produce(ev: &CommittedEvent) -> Result<(), Reason> {
    let mut seen = SEEN.lock().unwrap();
    seen.push(shown(ev.emit_counter("output_bytes", CLAIMED)));
    if let ("work", Some(j)) = (ev.key(), ev.job()) {
        let out = j.begin_output(&GRANT, b".nvstx-derived/a.txt", "text/plain", &[0x1D; 32]);
        match out {
            Ok(o) => {
                seen.push(shown(j.write_output(&o, BODY)));
                let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, BODY);
                let mut sha = [0u8; 32];
                sha.copy_from_slice(d.as_ref());
                seen.push(shown(j.finish_output(&o, &sha)));
            }
            Err(e) => seen.push(e.code().to_owned()),
        }
    }
    Ok(())
}

/// A host lease naming `GRANT` that stages whatever the broker hands it.
#[derive(Default)]
struct Staging {
    staged: Mutex<Vec<DerivedOutput>>,
}

impl JobLease for Staging {
    fn heartbeat(&self) -> Result<(), ExtError> {
        Ok(())
    }

    fn checkpoint(&self, _: &[u8]) -> Result<(), ExtError> {
        Ok(())
    }

    fn output_grant(&self) -> Option<[u8; 16]> {
        Some(GRANT)
    }

    fn open_output(&self, _: [u8; 16], _: &[u8], _: &[u8]) -> Result<usize, ExtError> {
        Ok(usize::MAX)
    }

    fn stage_output(&self, out: DerivedOutput) -> Result<(), ExtError> {
        self.staged.lock().unwrap().push(out);
        Ok(())
    }
}

#[test]
fn s34t7_a_workers_self_reported_usage_never_reaches_the_broker_counters() {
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
    let worker = thread::spawn(move || session::run(w, &[produce::ENTRY], &cfg()));
    let mut s = BrokerSession::start(b, &offer(), HELLO_DEADLINE, &this_process()).unwrap();
    s.set_host_capabilities(CapabilitySet::from_names(
        ["derived.create", "metric.emit"].map(|c| CapabilityName::new(c).unwrap()),
    ));
    s.set_metrics(
        DeclaredMetrics::new(
            BindingId::from_bytes(BINDING).unwrap(),
            vec![DeclaredMetric {
                name: "output_bytes".to_owned(),
                kind: MetricKind::Counter,
            }],
        )
        .unwrap(),
    );
    let meters = PluginMeters::new(
        ProducerId::from_bytes([0x3C; 16]).unwrap(),
        0,
        ProducerEpoch {
            boot_seq: 1,
            boot_nonce: 1,
        },
        false,
    )
    .unwrap();
    let series = PluginSeries::of(
        Some(NS),
        BINDING,
        3,
        &InvocationCharge {
            bucket: Some(BucketId::from_bytes([0xBB; 16]).unwrap()),
            principal: None,
        },
    )
    .unwrap();
    let deadline = Duration::from_secs(5);

    // ALLOW: the worker's metric was accepted (it is observability) and its output written and staged
    let lease = Staging::default();
    s.notify_job(hook(), ctx(1), committed("work"), deadline, &lease)
        .unwrap();
    assert_eq!(
        std::mem::take(&mut *SEEN.lock().unwrap()),
        ["ok", "ok", "ok"]
    );
    assert_eq!(lease.staged.lock().unwrap()[0].body, BODY);
    let usage = s.last_usage();
    assert_eq!(usage.output_bytes(), BODY.len() as u64, "the staged bytes");
    assert_eq!(usage.egress_bytes(), 0);
    assert_eq!(usage.cpu_ms(), 0);
    meters.record(&series, usage);

    // DENY: an invocation that stages nothing counts no output bytes, whatever the worker claims
    let idle = Staging::default();
    s.notify_job(hook(), ctx(2), committed("idle"), deadline, &idle)
        .unwrap();
    assert_eq!(std::mem::take(&mut *SEEN.lock().unwrap()), ["ok"]);
    assert_eq!(s.last_usage().output_bytes(), 0, "a fresh invocation");
    meters.record(&series, s.last_usage());

    let sealed = meters.cut(false, true);
    assert_eq!(sealed.len(), 1);
    let Some(Body::Counter(c)) = decode(&sealed[0].parts[0]).unwrap().body else {
        panic!("not a counter checkpoint");
    };
    let got: Vec<(u32, u64)> = c
        .series
        .iter()
        .map(|d| (d.meter_ordinal, d.delta))
        .collect();
    assert_eq!(got, [(0x0030, 2), (0x0032, BODY.len() as u64)]);
    assert!(
        c.series.iter().all(|d| d.delta != CLAIMED),
        "the worker's own figure is in no series"
    );

    assert!(!s.is_closed());
    drop(s);
    assert_eq!(worker.join().unwrap(), Ok(Exit::PeerClosed));
}
