//! S4.22 slice 1b: the namespace metrics pull's packing, assembly and session (oracles: the input families, the
//! telemetry registry and the packet bound; no packed byte is compared with itself).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::VecDeque;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_telemetry::export::channel::{LabelPair, sample_value};
use nv_stx_telemetry::export::prometheus::{Sample, Value};
use nv_stx_telemetry::metric::metrics;

use super::super::{CAP_NS_METRICS_V1, HelloAck, Role, ScBody, SccRefusal};
use super::*;
use crate::scc::ProductDispatchError;

fn ns(i: u128) -> NamespaceId {
    NamespaceId::from_bytes(i.to_be_bytes()).unwrap()
}

fn sample(ns: NamespaceId, op: &str, outcome: &str, count: u64) -> Sample {
    let mut buckets = vec![0; metrics::S3_REQUEST_DURATION_SECONDS.buckets.len()];
    buckets[3] = count;
    Sample {
        scope: ExportScope::Namespace(ns.to_text()),
        labels: vec![("op", op.to_owned()), ("outcome", outcome.to_owned())],
        value: Value::Histogram {
            buckets,
            sum: 0.001 * count as f64,
        },
    }
}

fn family(_ns: NamespaceId, samples: Vec<Sample>) -> Family {
    Family {
        desc: &metrics::S3_REQUEST_DURATION_SECONDS,
        samples,
    }
}

/// `n` samples of namespace `id`, each a distinct (op, outcome) label pair.
fn many(id: NamespaceId, n: usize) -> Family {
    family(
        id,
        (0..n)
            .map(|i| sample(id, &format!("Op{i:05}"), "ok", i as u64 + 1))
            .collect(),
    )
}

fn rid() -> [u8; 16] {
    [0x41; 16]
}

/// Every part of `packed` through a fresh assembler, as the lb answers each query.
fn assemble(packed: &Packed) -> Result<Option<NsMetricsSnapshot>, NsMetricsRefusal> {
    let mut a = NsMetricsAssembler::new(rid());
    let mut out = None;
    for p in &packed.parts {
        let q = a.query();
        assert_eq!(q.part, p.part);
        let mut r = p.clone();
        r.request_id = q.request_id;
        out = a.push(r)?;
    }
    Ok(out)
}

/// ALLOW: two namespaces' families pack and come back whole, each under its own namespace only.
#[test]
fn a_snapshot_round_trips_per_namespace() {
    let (a, b) = (ns(1), ns(2));
    let input = vec![
        (
            a,
            vec![family(
                a,
                vec![
                    sample(a, "GetObject", "ok", 2),
                    sample(a, "PutObject", "denied", 1),
                ],
            )],
        ),
        (b, vec![family(b, vec![sample(b, "HeadBucket", "ok", 5)])]),
    ];
    let packed = pack_reports(7, 99, 3, &input);
    assert_eq!(packed.parts.len(), 1);
    assert_eq!((packed.families_left_out, packed.samples_left_out), (0, 0));
    assert!(packed.parts[0].last);
    assert_eq!(packed.parts[0].total_families, 2);
    let s = assemble(&packed).unwrap().unwrap();
    assert_eq!((s.snapshot_id, s.epoch, s.series_dropped), (7, 99, 3));
    assert_eq!(s.namespaces.len(), 2);
    assert_eq!(s.namespaces[&a], input[0].1);
    assert_eq!(s.namespaces[&b], input[1].1);
}

/// An empty snapshot is one last report with no family, and assembles to no namespace.
#[test]
fn an_empty_snapshot_is_one_last_report() {
    let packed = pack_reports(1, 2, 0, &[]);
    assert_eq!(packed.parts.len(), 1);
    assert!(packed.parts[0].last && packed.parts[0].families.is_empty());
    assert!(assemble(&packed).unwrap().unwrap().namespaces.is_empty());
}

/// A family too large for one report continues in the next; every packet stays within the pack target (so within
/// 64 KiB), and the agent appends the continuation to the same family.
#[test]
fn a_large_family_splits_across_parts_within_the_packet_bound() {
    let (a, b) = (ns(1), ns(2));
    let input = vec![(a, vec![many(a, 3000)]), (b, vec![many(b, 10)])];
    let packed = pack_reports(5, 1, 0, &input);
    assert!(packed.parts.len() > 2, "{}", packed.parts.len());
    for (i, p) in packed.parts.iter().enumerate() {
        let mut r = p.clone();
        r.request_id = rid().to_vec();
        let bytes = encode_packet(ScBody::NamespaceMetricsReport(r)).unwrap();
        assert!(
            bytes.len() <= PACK_TARGET_BYTES,
            "part {i}: {}",
            bytes.len()
        );
        assert_eq!(p.last, i + 1 == packed.parts.len());
    }
    let s = assemble(&packed).unwrap().unwrap();
    assert_eq!(s.namespaces[&a], input[0].1);
    assert_eq!(s.namespaces[&b], input[1].1);
}

/// `n` namespaces 1..=n, each with one family of one sample (`GetObject` ok, count 1).
fn one_family_each(n: u128) -> Vec<(NamespaceId, Vec<Family>)> {
    (1..=n)
        .map(|i| {
            (
                ns(i),
                vec![family(ns(i), vec![sample(ns(i), "GetObject", "ok", 1)])],
            )
        })
        .collect()
}

/// The samples the packed parts carry, counted from the parts themselves.
fn packed_samples(packed: &Packed) -> usize {
    packed
        .parts
        .iter()
        .flat_map(|p| &p.families)
        .map(|e| e.family.as_ref().unwrap().samples.len())
        .sum()
}

/// The lb leaves out what passes the bounds and says so on every part; the agent refuses a report set over them, and
/// any report set that says something was left out (ruling R22).
#[test]
fn the_bounds_are_kept_by_the_lb_and_refused_by_the_agent() {
    // more than MAX_REPORT_FAMILIES namespaces of one family each (one sample each: the sample bound is reached too)
    let input = one_family_each(MAX_REPORT_FAMILIES as u128 + 3);
    let packed = pack_reports(1, 1, 0, &input);
    assert_eq!(packed.parts[0].total_families as usize, MAX_REPORT_FAMILIES);
    assert_eq!((packed.families_left_out, packed.samples_left_out), (3, 3));
    assert_eq!(packed_samples(&packed), MAX_REPORT_SAMPLES);
    for p in &packed.parts {
        assert_eq!(
            (p.families_left_out, p.samples_left_out),
            (3, 3),
            "part {}",
            p.part
        );
    }
    // DENY (ruling R22): the cut snapshot is refused whole
    assert_eq!(
        assemble(&packed),
        Err(NsMetricsRefusal::Incomplete {
            families: 3,
            samples: 3
        })
    );
    // one family over MAX_SAMPLES: the lb keeps MAX_SAMPLES of it, says 2 left out, and the agent refuses the cut
    let a = ns(1);
    let packed = pack_reports(1, 1, 0, &[(a, vec![many(a, MAX_SAMPLES + 2)])]);
    assert_eq!((packed.families_left_out, packed.samples_left_out), (0, 2));
    assert_eq!(packed_samples(&packed), MAX_SAMPLES);
    assert_eq!(
        assemble(&packed),
        Err(NsMetricsRefusal::Incomplete {
            families: 0,
            samples: 2
        })
    );
    // DENY: a report claiming more than MAX_REPORT_FAMILIES
    let mut r = pack_reports(1, 1, 0, &[]).parts.remove(0);
    r.request_id = rid().to_vec();
    r.total_families = MAX_REPORT_FAMILIES as u32 + 1;
    assert_eq!(
        NsMetricsAssembler::new(rid()).push(r),
        Err(NsMetricsRefusal::TooManyFamilies)
    );
    // DENY: one family over MAX_SAMPLES, sent as a continuation across two parts
    let mut parts = pack_reports(1, 1, 0, &[(a, vec![many(a, MAX_SAMPLES)])]).parts;
    let extra = pack_reports(1, 1, 0, &[(a, vec![many(a, 1)])])
        .parts
        .remove(0);
    let last = parts.len() - 1;
    parts[last].last = false;
    let mut more = extra;
    more.part = parts.len() as u32;
    more.total_families = 1;
    parts.push(more);
    let set = Packed {
        parts,
        families_left_out: 0,
        samples_left_out: 0,
    };
    assert_eq!(assemble(&set), Err(NsMetricsRefusal::TooManySamples));
    // DENY: a family's samples over MAX_SAMPLES in one entry
    let mut r = pack_reports(1, 1, 0, &[(a, vec![many(a, 1)])])
        .parts
        .remove(0);
    r.request_id = rid().to_vec();
    let fv = r.families[0].family.as_mut().unwrap();
    let one = fv.samples[0].clone();
    fv.samples = vec![one; MAX_SAMPLES + 1];
    assert_eq!(
        NsMetricsAssembler::new(rid()).push(r),
        Err(NsMetricsRefusal::Family(BodyError::TooMany))
    );
}

/// ALLOW (XO MAJOR, #2669 review M1): 1025 namespaces of one family each, past the telemetry channel's 1,024, are
/// packed with nothing left out and rebuilt whole by the agent, the highest namespace ID included, whose `_count`
/// renders.
#[test]
fn s422_slice2_namespace_1025_is_served_not_cut() {
    let input = one_family_each(1025);
    let packed = pack_reports(3, 4, 0, &input);
    assert_eq!((packed.families_left_out, packed.samples_left_out), (0, 0));
    assert_eq!(packed.parts[0].total_families, 1025);
    for p in &packed.parts {
        assert_eq!(
            (p.families_left_out, p.samples_left_out),
            (0, 0),
            "part {}",
            p.part
        );
    }
    let s = assemble(&packed).unwrap().unwrap();
    assert_eq!(s.namespaces.len(), 1025);
    for (id, fams) in &input {
        assert_eq!(&s.namespaces[id], fams);
    }
    let top = ns(1025);
    let text = render(&ExportScope::Namespace(top.to_text()), &s.namespaces[&top]).unwrap();
    assert!(
        text.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 1\n"
        ),
        "{text}"
    );
}

/// DENY (ruling R22): a report set whose part 0 says families or samples were left out is refused `Incomplete`, in
/// the first part, before any family is held; ALLOW: the same set with nothing left out assembles.
#[test]
fn a_left_out_count_abandons_the_fetch_incomplete() {
    let a = ns(1);
    let packed = pack_reports(2, 1, 0, &[(a, vec![many(a, 3000)])]);
    assert!(packed.parts.len() >= 2, "harness: several parts");
    assert!(assemble(&packed).unwrap().is_some());
    for (fam, smp) in [(1u64, 0u64), (0, 1)] {
        let mut set = packed.clone();
        for p in &mut set.parts {
            p.families_left_out = fam;
            p.samples_left_out = smp;
        }
        let mut x = NsMetricsAssembler::new(rid());
        let mut r = set.parts[0].clone();
        r.request_id = rid().to_vec();
        assert_eq!(
            x.push(r),
            Err(NsMetricsRefusal::Incomplete {
                families: fam,
                samples: smp
            })
        );
        assert!(x.namespaces.is_empty(), "nothing held");
        assert_eq!(
            assemble(&set),
            Err(NsMetricsRefusal::Incomplete {
                families: fam,
                samples: smp
            })
        );
    }
    // the refusal's text gives the counts only
    assert_eq!(
        NsMetricsRefusal::Incomplete {
            families: 2,
            samples: 7
        }
        .to_string(),
        "the lb left 2 families and 7 samples out of the snapshot"
    );
}

/// DENY: a part out of order, a changed snapshot (ID, epoch, drops, count, left-out counts), another request's report
/// and part 0 with snapshot 0 abandon the fetch.
#[test]
fn parts_out_of_order_or_a_changed_snapshot_abandon_the_fetch() {
    let a = ns(1);
    let packed = pack_reports(9, 4, 0, &[(a, vec![many(a, 3000)])]);
    assert!(packed.parts.len() >= 3);
    let at = |i: usize| {
        let mut r = packed.parts[i].clone();
        r.request_id = rid().to_vec();
        r
    };
    let started = || {
        let mut x = NsMetricsAssembler::new(rid());
        assert_eq!(x.push(at(0)), Ok(None));
        x
    };
    assert_eq!(
        started().push(at(2)),
        Err(NsMetricsRefusal::PartOrder { want: 1, got: 2 })
    );
    assert_eq!(
        started().push(at(0)),
        Err(NsMetricsRefusal::PartOrder { want: 1, got: 0 })
    );
    for change in [
        |r: &mut NamespaceMetricsReport| r.snapshot_id = 10,
        |r: &mut NamespaceMetricsReport| r.epoch = 5,
        |r: &mut NamespaceMetricsReport| r.series_dropped = 1,
        |r: &mut NamespaceMetricsReport| r.total_families = 0,
        // ruling R22: a later part's left-out counts differ from part 0's
        |r: &mut NamespaceMetricsReport| r.families_left_out = 1,
        |r: &mut NamespaceMetricsReport| r.samples_left_out = 1,
        // XO ruling, #2692 M2: a later part's recorder `unrecorded` differs from part 0's
        |r: &mut NamespaceMetricsReport| r.unrecorded = 1,
    ] {
        let mut r = at(1);
        change(&mut r);
        assert_eq!(started().push(r), Err(NsMetricsRefusal::SnapshotChanged));
    }
    let mut other = at(0);
    other.request_id = vec![0x42; 16];
    assert_eq!(
        NsMetricsAssembler::new(rid()).push(other),
        Err(NsMetricsRefusal::RequestId)
    );
    let mut zero = at(0);
    zero.snapshot_id = 0;
    assert_eq!(
        NsMetricsAssembler::new(rid()).push(zero),
        Err(NsMetricsRefusal::SnapshotIdZero)
    );
    // ALLOW: the same parts in order
    assert!(assemble(&packed).unwrap().is_some());
}

/// DENY: an unknown metric name, a metric not exported at namespace scope, an undeclared label key, a value of the wrong
/// kind, a bucket count off the registry's, a non-canonical namespace and a family repeated after another refuse the
/// report.
#[test]
fn an_unknown_name_key_or_namespace_refuses_the_report() {
    let a = ns(1);
    let base = || {
        let mut r = pack_reports(1, 1, 0, &[(a, vec![many(a, 1)])])
            .parts
            .remove(0);
        r.request_id = rid().to_vec();
        r
    };
    let refused = |edit: &dyn Fn(&mut NamespaceMetricsReport)| {
        let mut r = base();
        edit(&mut r);
        NsMetricsAssembler::new(rid()).push(r).unwrap_err()
    };
    assert_eq!(
        refused(&|r| r.families[0].family.as_mut().unwrap().name = "nvstx_not_registered".into()),
        NsMetricsRefusal::Family(BodyError::UnknownFamily)
    );
    assert_eq!(
        refused(&|r| r.families[0].family.as_mut().unwrap().name =
            metrics::CORE_MEMORY_BYTES.name.into()),
        NsMetricsRefusal::Family(BodyError::UnknownFamily)
    );
    assert_eq!(
        refused(&|r| r.families[0].family.as_mut().unwrap().samples[0]
            .labels
            .push(LabelPair {
                key: "bucket".into(),
                value: "b".into(),
            })),
        NsMetricsRefusal::Family(BodyError::UndeclaredLabel)
    );
    assert_eq!(
        refused(
            &|r| r.families[0].family.as_mut().unwrap().samples[0].value =
                Some(sample_value::Value::CounterU64(1))
        ),
        NsMetricsRefusal::Family(BodyError::WrongValue)
    );
    // review M2: a bucket count off the registry's is refused at decode now, before render
    assert_eq!(
        refused(&|r| {
            if let Some(sample_value::Value::Histogram(h)) =
                &mut r.families[0].family.as_mut().unwrap().samples[0].value
            {
                h.buckets.pop();
            }
        }),
        NsMetricsRefusal::Family(BodyError::WrongValue)
    );
    assert_eq!(
        refused(&|r| r.families[0].namespace = r.families[0].namespace.to_uppercase()),
        NsMetricsRefusal::Namespace
    );
    assert_eq!(
        refused(&|r| r.families[0].family = None),
        NsMetricsRefusal::Family(BodyError::Malformed)
    );
    let b = ns(2);
    assert_eq!(
        refused(&|r| {
            let first = r.families[0].clone();
            let mut other = first.clone();
            other.namespace = b.to_text();
            r.families.push(other);
            r.families.push(first);
            r.total_families = 3;
        }),
        NsMetricsRefusal::Repeated
    );
    assert_eq!(refused(&|r| r.total_families = 2), NsMetricsRefusal::Count);
}

/// DENY (review M2, XO MAJOR): a report whose histogram carries more buckets than the registered set (one more, and
/// far more) is refused at decode, in the part that carries it, and the assembler keeps none of it; ALLOW: the
/// registered count assembles.
#[test]
fn an_oversize_histogram_is_refused_at_decode_and_nothing_is_held() {
    let a = ns(1);
    let reg = metrics::S3_REQUEST_DURATION_SECONDS.buckets.len();
    let with = |n: usize| {
        let mut r = pack_reports(1, 1, 0, &[(a, vec![many(a, 2)])])
            .parts
            .remove(0);
        r.request_id = rid().to_vec();
        if let Some(sample_value::Value::Histogram(h)) =
            &mut r.families[0].family.as_mut().unwrap().samples[1].value
        {
            h.buckets.resize(n, 7);
        }
        r
    };
    let mut ok = NsMetricsAssembler::new(rid());
    assert!(ok.push(with(reg)).unwrap().is_some());
    for n in [reg + 1, 1 << 20] {
        let mut x = NsMetricsAssembler::new(rid());
        assert_eq!(
            x.push(with(n)),
            Err(NsMetricsRefusal::Family(BodyError::WrongValue)),
            "{n}"
        );
        assert!(x.namespaces.is_empty(), "{n}: nothing held");
        assert_eq!((x.families, x.last), (0, None), "{n}");
    }
}

/// A scripted lb on the session: answers `Hello` with `ack` and each query with the next packed part (its request ID
/// set), and records every packet it received.
struct LbDouble {
    ack: HelloAck,
    parts: Vec<NamespaceMetricsReport>,
    got: Vec<ScBody>,
    out: VecDeque<Vec<u8>>,
}

impl SccTransport for LbDouble {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        let body = decode_packet(packet).unwrap();
        let answer = match &body {
            ScBody::Hello(_) => Some(ScBody::HelloAck(self.ack.clone())),
            ScBody::NamespaceMetricsQuery(q) => self.parts.get(q.part as usize).map(|p| {
                let mut r = p.clone();
                r.request_id.clone_from(&q.request_id);
                ScBody::NamespaceMetricsReport(r)
            }),
            _ => None,
        };
        self.got.push(body);
        if let Some(a) = answer {
            self.out.push_back(encode_packet(a).unwrap());
        }
        Ok(())
    }

    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.out.pop_front())
    }
}

fn token() -> InstanceToken {
    InstanceToken::from_wire(&[7u8; 32]).unwrap()
}

fn lb_ack(token: [u8; 32], caps: &[&str]) -> HelloAck {
    HelloAck {
        protocol_major: 1,
        protocol_minor: 0,
        role: Role::Lb as i32,
        pid: 11,
        instance_token: token.to_vec(),
        loaded_artifact_digest: vec![0xd1; 32],
        release_version: "0.1.0".into(),
        capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
    }
}

fn double(ack: HelloAck) -> LbDouble {
    let a = ns(1);
    LbDouble {
        ack,
        parts: pack_reports(3, 8, 0, &[(a, vec![many(a, 3000)])]).parts,
        got: Vec::new(),
        out: VecDeque::new(),
    }
}

fn queries(d: &LbDouble) -> usize {
    d.got
        .iter()
        .filter(|b| matches!(b, ScBody::NamespaceMetricsQuery(_)))
        .count()
}

/// ALLOW: an lb that offered ns-metrics.v1, checked against the current launch, answers the whole snapshot.
#[test]
fn a_good_session_pulls_the_whole_snapshot() {
    let mut d = double(lb_ack([7; 32], &[CAP_NS_METRICS_V1]));
    let n = d.parts.len();
    let mut s = SccSession::open(&mut d, &token(), Role::Lb).unwrap();
    let snap = s.namespace_metrics(rid()).unwrap();
    assert!(!s.broken());
    assert_eq!((snap.snapshot_id, snap.epoch), (3, 8));
    assert_eq!(snap.namespaces[&ns(1)][0].samples.len(), 3000);
    assert_eq!(queries(&d), n, "one query per part");
}

/// DENY: an lb whose HelloAck lacks ns-metrics.v1 is never queried; nor is a role other than an lb offering it, nor a
/// role whose token is another launch's (the session never opens).
#[test]
fn no_capability_or_a_stale_token_is_never_queried() {
    let mut d = double(lb_ack([7; 32], &["mgmt-handler.v1:s3_adapter"]));
    let mut s = SccSession::open(&mut d, &token(), Role::Lb).unwrap();
    assert_eq!(s.namespace_metrics(rid()), Err(NsMetricsError::NotOffered));
    assert_eq!(queries(&d), 0);
    let mut d = double(HelloAck {
        role: Role::Storage as i32,
        ..lb_ack([7; 32], &[CAP_NS_METRICS_V1])
    });
    let mut s = SccSession::open(&mut d, &token(), Role::Storage).unwrap();
    assert_eq!(s.namespace_metrics(rid()), Err(NsMetricsError::NotOffered));
    assert_eq!(queries(&d), 0);
    let mut d = double(lb_ack([8; 32], &[CAP_NS_METRICS_V1]));
    assert_eq!(
        SccSession::open(&mut d, &token(), Role::Lb).map(|_| ()),
        Err(ProductDispatchError::Refused(SccRefusal::TokenMismatch))
    );
    assert_eq!(queries(&d), 0);
    // an all-zero request ID sends nothing
    let mut d = double(lb_ack([7; 32], &[CAP_NS_METRICS_V1]));
    let mut s = SccSession::open(&mut d, &token(), Role::Lb).unwrap();
    assert_eq!(s.namespace_metrics([0; 16]), Err(NsMetricsError::Malformed));
    assert_eq!(queries(&d), 0);
}

/// A report refused mid-fetch abandons it and leaves the session broken; a silent lb is unavailable.
#[test]
fn a_refused_report_abandons_the_fetch_and_breaks_the_session() {
    let mut d = double(lb_ack([7; 32], &[CAP_NS_METRICS_V1]));
    d.parts[1].snapshot_id = 4;
    let mut s = SccSession::open(&mut d, &token(), Role::Lb).unwrap();
    assert_eq!(
        s.namespace_metrics(rid()),
        Err(NsMetricsError::Abandoned(NsMetricsRefusal::SnapshotChanged))
    );
    assert!(s.broken());
    assert_eq!(s.namespace_metrics(rid()), Err(NsMetricsError::Unavailable));
    let mut d = double(lb_ack([7; 32], &[CAP_NS_METRICS_V1]));
    d.parts.clear();
    let mut s = SccSession::open(&mut d, &token(), Role::Lb).unwrap();
    assert_eq!(s.namespace_metrics(rid()), Err(NsMetricsError::Unavailable));
}
