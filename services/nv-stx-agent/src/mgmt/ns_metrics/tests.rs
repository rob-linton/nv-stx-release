//! S4.22 slice 1b: the agent's lb SCC client and namespace metric store. The lb is a scripted double that answers with
//! reports packed by `nv_stx_mgmt_api::scc::pack_reports` (the lb's own packer) from families built here, and records
//! every packet it receives, decoded with the SEAM-17 codec; the expected exposition lines come from those families.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_mgmt_api::scc::{
    CAP_NS_METRICS_V1, HelloAck, NamespaceMetricsReport, ScBody, decode_packet, encode_packet,
    pack_reports,
};
use nv_stx_telemetry::export::channel::sample_value;
use nv_stx_telemetry::export::prometheus::{RenderError, Sample, Value};
use nv_stx_telemetry::metric::metrics;

use super::*;

const TOKEN: [u8; 32] = [7; 32];

pub(crate) fn ns(i: u128) -> NamespaceId {
    NamespaceId::from_bytes(i.to_be_bytes()).unwrap()
}

/// One `op`/`outcome` histogram sample of `id` with `count` requests.
fn sample(id: NamespaceId, op: &str, outcome: &str, count: u64) -> Sample {
    let mut buckets = vec![0; metrics::S3_REQUEST_DURATION_SECONDS.buckets.len()];
    buckets[4] = count;
    Sample {
        scope: ExportScope::Namespace(id.to_text()),
        labels: vec![("op", op.to_owned()), ("outcome", outcome.to_owned())],
        value: Value::Histogram {
            buckets,
            sum: 0.002 * count as f64,
        },
    }
}

fn family(samples: Vec<Sample>) -> Family {
    Family {
        desc: &metrics::S3_REQUEST_DURATION_SECONDS,
        samples,
    }
}

/// Namespace A: three GETs served, one PUT denied; namespace B: one HEAD served.
fn namespaces(epoch_bump: u64) -> Vec<(NamespaceId, Vec<Family>)> {
    let (a, b) = (ns(1), ns(2));
    vec![
        (
            a,
            vec![family(vec![
                sample(a, "GetObject", "ok", 3 + epoch_bump),
                sample(a, "PutObject", "denied", 1),
            ])],
        ),
        (b, vec![family(vec![sample(b, "HeadBucket", "ok", 1)])]),
    ]
}

/// What the scripted lb does.
#[derive(Clone)]
pub(crate) struct Script {
    pub(crate) token: [u8; 32],
    caps: Vec<String>,
    parts: Vec<NamespaceMetricsReport>,
}

impl Script {
    pub(crate) fn good(epoch: u64) -> Self {
        Self {
            token: TOKEN,
            caps: vec![CAP_NS_METRICS_V1.to_owned()],
            parts: pack_reports(epoch, epoch, 0, &namespaces(epoch)).parts,
        }
    }
}

/// One dialled connection to the scripted lb.
struct Conn {
    script: Script,
    got: Arc<Mutex<Vec<ScBody>>>,
    out: VecDeque<Vec<u8>>,
}

impl SccTransport for Conn {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        let body = decode_packet(packet).unwrap();
        let answer = match &body {
            ScBody::Hello(_) => Some(ScBody::HelloAck(HelloAck {
                protocol_major: 1,
                protocol_minor: 0,
                role: Role::Lb as i32,
                pid: 11,
                instance_token: self.script.token.to_vec(),
                loaded_artifact_digest: vec![0xd1; 32],
                release_version: "0.1.0".into(),
                capabilities: self.script.caps.clone(),
            })),
            ScBody::NamespaceMetricsQuery(q) => self.script.parts.get(q.part as usize).map(|p| {
                let mut r = p.clone();
                r.request_id.clone_from(&q.request_id);
                ScBody::NamespaceMetricsReport(r)
            }),
            _ => None,
        };
        self.got.lock().unwrap().push(body);
        if let Some(a) = answer {
            self.out.push_back(encode_packet(a).unwrap());
        }
        Ok(())
    }

    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.out.pop_front())
    }
}

/// The scripted lb behind a [`SupervisorLbScc`]: its script (replaceable), the packets it received and the dials.
pub(crate) struct Lb {
    pub(crate) script: Arc<Mutex<Script>>,
    got: Arc<Mutex<Vec<ScBody>>>,
    pub(crate) dials: Arc<AtomicUsize>,
}

impl Lb {
    pub(crate) fn new(script: Script) -> (Self, Arc<SupervisorLbScc>) {
        let lb = Self {
            script: Arc::new(Mutex::new(script)),
            got: Arc::new(Mutex::new(Vec::new())),
            dials: Arc::new(AtomicUsize::new(0)),
        };
        let (script, got, dials) = (
            Arc::clone(&lb.script),
            Arc::clone(&lb.got),
            Arc::clone(&lb.dials),
        );
        let scc = SupervisorLbScc::dialling(move || {
            dials.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Conn {
                script: script.lock().unwrap().clone(),
                got: Arc::clone(&got),
                out: VecDeque::new(),
            }) as Box<dyn SccTransport + Send>)
        });
        (lb, Arc::new(scc))
    }

    pub(crate) fn queries(&self) -> usize {
        self.got
            .lock()
            .unwrap()
            .iter()
            .filter(|b| matches!(b, ScBody::NamespaceMetricsQuery(_)))
            .count()
    }
}

fn store(scc: &Arc<SupervisorLbScc>, cache_for: Duration) -> NamespaceMetricStore {
    NamespaceMetricStore::with_cache(Arc::clone(scc) as Arc<dyn NsMetricsSource>, cache_for)
}

fn launched(scc: &SupervisorLbScc) {
    scc.hold(InstanceToken::from_wire(&TOKEN).unwrap());
}

/// ALLOW: a good session returns the namespace families; namespace A renders its own counts and no namespace B
/// series, and B's families are refused under A's scope.
#[test]
fn a_good_session_renders_namespace_a_without_b() {
    let (lb, scc) = Lb::new(Script::good(9));
    launched(&scc);
    let s = store(&scc, CACHE_FOR);
    let a = s.render(&ns(1)).unwrap();
    assert!(
        a.contains("nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 12\n"),
        "{a}"
    );
    assert!(
        a.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"PutObject\",outcome=\"denied\"} 1\n"
        ),
        "{a}"
    );
    assert!(!a.contains("HeadBucket"), "no B series under A: {a}");
    let b = s.fetch(&ns(2)).unwrap();
    assert_eq!(
        render(&ExportScope::Namespace(ns(1).to_text()), &b),
        Err(RenderError::ForeignScope {
            metric: metrics::S3_REQUEST_DURATION_SECONDS.name
        })
    );
    assert!(s.render(&ns(2)).unwrap().contains("op=\"HeadBucket\""));
    assert_eq!(s.epoch(), Some(9));
    // a namespace the lb holds no series of is absent, never 0
    assert_eq!(s.render(&ns(3)), None);
    // within the cache window: one dial and one fetch served every read above
    assert_eq!(lb.dials.load(Ordering::SeqCst), 1);
    assert_eq!(lb.queries(), 1);
}

/// XO ruling on #2692 review L4: past the lb recorder's total series cap (the report's `series_dropped` > 0), a
/// namespace the snapshot holds no series of shows "not recorded (recorder cap)", never "no data"; a namespace it holds
/// still renders. Below the cap (`series_dropped` 0) the same namespace is absent.
#[test]
fn s422_slice2_past_the_recorder_cap_an_absent_namespace_is_not_recorded() {
    let script = Script {
        parts: pack_reports(4, 4, 3, &namespaces(4)).parts,
        ..Script::good(4)
    };
    let (_lb, scc) = Lb::new(script);
    launched(&scc);
    let s = store(&scc, CACHE_FOR);
    assert_eq!(
        s.exposition(&ns(3)),
        Some(NsExposition::NotRecorded {
            series_dropped: 3,
            unrecorded: 0
        })
    );
    assert_eq!(NOT_RECORDED, "not recorded (recorder cap)");
    assert_eq!(s.render(&ns(3)), None, "never rendered as a series");
    match s.exposition(&ns(1)) {
        Some(NsExposition::Rendered(text)) => assert!(
            text.contains(
                "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 7\n"
            ),
            "{text}"
        ),
        other => panic!("namespace A renders: {other:?}"),
    }
    // below the cap: absent, never 0 (INV-TEL-15)
    let (_lb, scc) = Lb::new(Script::good(4));
    launched(&scc);
    assert_eq!(store(&scc, CACHE_FOR).exposition(&ns(3)), None);
}

/// XO ruling on #2692 review M2: past the lb recorder's namespace limit (the report's `unrecorded` > 0, `series_dropped`
/// 0), a namespace the snapshot holds no series of shows "not recorded", never "no data"; a namespace it holds still
/// renders.
#[test]
fn s422_slice2_past_the_namespace_limit_an_absent_namespace_is_not_recorded() {
    let mut parts = pack_reports(4, 4, 0, &namespaces(4)).parts;
    for p in &mut parts {
        p.unrecorded = 1;
    }
    let script = Script {
        parts,
        ..Script::good(4)
    };
    let (_lb, scc) = Lb::new(script);
    launched(&scc);
    let s = store(&scc, CACHE_FOR);
    assert_eq!(
        s.exposition(&ns(3)),
        Some(NsExposition::NotRecorded {
            series_dropped: 0,
            unrecorded: 1
        })
    );
    assert_eq!(s.render(&ns(3)), None, "never rendered as a series");
    match s.exposition(&ns(1)) {
        Some(NsExposition::Rendered(text)) => assert!(
            text.contains(
                "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 7\n"
            ),
            "{text}"
        ),
        other => panic!("namespace A renders: {other:?}"),
    }
}

/// A refresh after the cache window replaces the snapshot whole (a new epoch, new counts) on the same session.
#[test]
fn a_refresh_replaces_the_snapshot() {
    let (lb, scc) = Lb::new(Script::good(1));
    launched(&scc);
    let s = store(&scc, Duration::ZERO);
    assert!(s.render(&ns(1)).unwrap().contains("outcome=\"ok\"} 4\n"));
    *lb.script.lock().unwrap() = Script::good(2);
    // the session stays open: the new script reaches only a new dial, so force one with a new launch token
    launched(&scc);
    assert!(s.render(&ns(1)).unwrap().contains("outcome=\"ok\"} 5\n"));
    assert_eq!(s.epoch(), Some(2));
    assert_eq!(lb.dials.load(Ordering::SeqCst), 2);
}

/// DENY: with no lb launch held nothing is dialled and the store is empty (absent).
#[test]
fn no_launch_dials_nothing() {
    let (lb, scc) = Lb::new(Script::good(1));
    let s = store(&scc, CACHE_FOR);
    assert_eq!(s.render(&ns(1)), None);
    assert_eq!(s.epoch(), None);
    assert_eq!(lb.dials.load(Ordering::SeqCst), 0);
}

/// DENY: an lb whose HelloAck lacks `ns-metrics.v1` is never queried; the store stays empty.
#[test]
fn an_lb_without_the_capability_is_never_queried() {
    let mut script = Script::good(1);
    script.caps = vec![
        "mgmt-handler.v1:s3_adapter".to_owned(),
        "ns-metrics.v2".to_owned(),
    ];
    let (lb, scc) = Lb::new(script);
    launched(&scc);
    let s = store(&scc, Duration::ZERO);
    assert_eq!(s.render(&ns(1)), None);
    assert_eq!(lb.dials.load(Ordering::SeqCst), 1);
    assert_eq!(lb.queries(), 0);
}

/// DENY: an lb answering with another launch's token is not managed: no query is sent.
#[test]
fn a_stale_token_is_not_managed() {
    let mut script = Script::good(1);
    script.token = [8; 32];
    let (lb, scc) = Lb::new(script);
    launched(&scc);
    let s = store(&scc, Duration::ZERO);
    assert_eq!(s.render(&ns(1)), None);
    assert_eq!(lb.queries(), 0);
}

/// DENY: a report naming an unknown metric or an undeclared label key is refused; a held snapshot is dropped, never
/// served stale after a failed refresh.
#[test]
fn an_unknown_metric_or_label_key_refuses_the_report() {
    let (lb, scc) = Lb::new(Script::good(1));
    launched(&scc);
    let s = store(&scc, Duration::ZERO);
    assert!(s.render(&ns(1)).is_some(), "harness: a good first fetch");
    for edit in [
        (|r: &mut NamespaceMetricsReport| {
            r.families[0].family.as_mut().unwrap().name = "nvstx_not_registered".into();
        }) as fn(&mut NamespaceMetricsReport),
        |r| {
            r.families[0].family.as_mut().unwrap().samples[0].labels[0].key = "bucket".into();
        },
        |r| {
            r.families[0].family.as_mut().unwrap().samples[0].value =
                Some(sample_value::Value::GaugeU64(1));
        },
    ] {
        let mut script = Script::good(1);
        edit(&mut script.parts[0]);
        *lb.script.lock().unwrap() = script;
        launched(&scc);
        assert_eq!(s.render(&ns(1)), None);
        assert_eq!(s.epoch(), None, "the earlier snapshot is dropped");
    }
}
