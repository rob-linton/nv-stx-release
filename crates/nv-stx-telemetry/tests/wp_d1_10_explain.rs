//! WP-D1-10 task 4 (S2.10 a1): `nv_stx_telemetry::explain`, SEAM-18 §3.14's causal explanation from span lines.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_telemetry::explain::{
    GapReason, HookRef, MAX_DEPTH, Publication, ROOT_PARENT, SourceRead, SpanLine, SpanService,
    explain,
};

const RQ: &str = "rq_0123456789abcdefghijklmnop";
const READ: [(SpanService, SourceRead); 2] = [
    (SpanService::Lb, SourceRead::Read),
    (SpanService::Storage, SourceRead::Read),
];

fn span(svc: SpanService, op: &str, id: Option<&str>, parent: &str, start: u64) -> SpanLine {
    SpanLine {
        svc,
        op: op.into(),
        trace_id: "ab".repeat(16),
        span_id: id.map(str::to_owned),
        parent_span_id: parent.into(),
        start_unix_ns: start,
        duration_ns: 1,
        status: "OK".into(),
        code: None,
        calls: None,
        failed: None,
        hook: None,
        policy_generation: None,
        quota: None,
        version_generation: None,
        outbox_events: None,
        inline: Vec::new(),
    }
}

/// S2.10 c: a storage Dispatch answered `OUTCOME_UNKNOWN` is `ambiguous`, even when its publication line said OK and
/// when it left none; a Dispatch answered OK with an OK publication stays `confirmed`.
#[test]
fn an_outcome_unknown_dispatch_is_ambiguous() {
    let lines = |status: &str, publish: bool| {
        let mut d = span(SpanService::Storage, "put", Some("bb"), "aa", 3);
        d.status = status.into();
        let mut v = vec![
            span(SpanService::Lb, "PutObject", Some("aa"), ROOT_PARENT, 1),
            span(SpanService::Lb, "exec.dispatch", None, "aa", 2),
            d,
        ];
        if publish {
            v.push(span(SpanService::Storage, "cp019.publish", None, "bb", 4));
        }
        v
    };
    for publish in [true, false] {
        let x = explain(RQ, &lines("OUTCOME_UNKNOWN", publish), &READ);
        assert_eq!(
            x.publication,
            Some(Publication::Ambiguous),
            "publish line {publish}"
        );
        assert!(
            !x.missing
                .iter()
                .any(|(_, r)| *r == GapReason::PublicationUnrecorded)
        );
    }
    let x = explain(RQ, &lines("OK", true), &READ);
    assert_eq!(x.publication, Some(Publication::Confirmed));
}

/// S2.10 c: a step's policy generation and a quota reservation's outcome reach the explanation and its JSON; the
/// quota classes are kind `quota`; a step without them writes `null`.
#[test]
fn authz_generation_and_quota_outcome_are_explained() {
    use nv_stx_telemetry::explain::{QuotaOutcome, SpanAttr, StepKind, step_kind};
    let mut authz = span(SpanService::Lb, "lb.authz", None, "aa", 2);
    authz.policy_generation = Some(7);
    let mut quota = span(SpanService::Storage, "kernel.quota.reserve", None, "bb", 4);
    quota.quota = Some(QuotaOutcome::Reserved.name().into());
    let x = explain(
        RQ,
        &[
            span(SpanService::Lb, "PutObject", Some("aa"), ROOT_PARENT, 1),
            authz,
            span(SpanService::Lb, "exec.dispatch", None, "aa", 3),
            span(SpanService::Storage, "put", Some("bb"), "aa", 3),
            quota,
            span(SpanService::Storage, "cp019.publish", None, "bb", 5),
        ],
        &READ,
    );
    let step = |op: &str| x.steps.iter().find(|s| s.op == op).unwrap();
    assert_eq!(step("lb.authz").policy_generation, Some(7));
    assert_eq!(
        step("kernel.quota.reserve").quota.as_deref(),
        Some("reserved")
    );
    assert_eq!(step("kernel.quota.reserve").kind, Some(StepKind::Quota));
    for op in [
        "cp019.quota_ceiling",
        "cp019.quota_reserve",
        "cp019.quota_release",
    ] {
        assert_eq!(step_kind(op), Some(StepKind::Quota), "{op}");
    }
    let j: serde_json::Value = serde_json::from_str(&x.to_json()).unwrap();
    let js = |op: &str| {
        j["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["op"] == op)
            .unwrap()
            .clone()
    };
    assert_eq!(js("lb.authz")["policy_generation"], 7);
    assert_eq!(js("kernel.quota.reserve")["quota"], "reserved");
    assert_eq!(js("kernel.quota.reserve")["kind"], "quota");
    assert!(js("PutObject")["policy_generation"].is_null());
    assert!(js("PutObject")["quota"].is_null());
    // the writers' form is the keys the reader parses
    let mut o = String::new();
    SpanAttr::PolicyGeneration(7).push_json(&mut o);
    SpanAttr::Quota(QuotaOutcome::AdmittedLocal).push_json(&mut o);
    assert_eq!(o, ",\"policy_generation\":7,\"quota\":\"admitted_local\"");
}

/// A write refused at the lb (no dispatch) has no storage gap and is `uncommitted`.
#[test]
fn a_refused_put_is_uncommitted_and_complete() {
    let mut root = span(SpanService::Lb, "PutObject", Some("aa"), ROOT_PARENT, 1);
    root.status = "403".into();
    root.code = Some("AccessDenied".into());
    let x = explain(
        RQ,
        &[root, span(SpanService::Lb, "lb.authz", None, "aa", 2)],
        &READ,
    );
    assert!(x.complete(), "{:?}", x.missing);
    assert_eq!(x.publication, Some(Publication::Uncommitted));
    assert_eq!(
        x.final_response.unwrap().code.as_deref(),
        Some("AccessDenied")
    );
}

/// A span whose parent is absent is listed and reported `unlinked`; no lb root is `no_spans` for the lb.
#[test]
fn an_orphan_is_unlinked_and_a_missing_root_is_a_gap() {
    let x = explain(
        RQ,
        &[span(SpanService::Storage, "get", Some("bb"), "aa", 5)],
        &READ,
    );
    assert_eq!(x.steps.len(), 1);
    assert_eq!(
        x.missing,
        vec![
            (SpanService::Lb, GapReason::NoSpans),
            (SpanService::Storage, GapReason::Unlinked)
        ]
    );
    assert!(x.final_response.is_none());
}

/// A parent chain deeper than [`MAX_DEPTH`] (or a cycle) never recurses past it: the rest is listed as unlinked.
#[test]
fn a_deep_chain_is_bounded() {
    let mut lines = vec![span(
        SpanService::Lb,
        "GetObject",
        Some("s0"),
        ROOT_PARENT,
        0,
    )];
    for i in 1..200u64 {
        lines.push(span(
            SpanService::Storage,
            "x",
            Some(&format!("s{i}")),
            &format!("s{}", i - 1),
            i,
        ));
    }
    // a cycle: two spans naming each other
    lines.push(span(SpanService::Storage, "c", Some("c1"), "c2", 300));
    lines.push(span(SpanService::Storage, "c", Some("c2"), "c1", 301));
    let x = explain(RQ, &lines, &READ);
    assert_eq!(x.steps.len(), lines.len());
    assert!(x.steps.iter().all(|s| s.depth <= MAX_DEPTH + 1));
    assert!(
        x.missing
            .contains(&(SpanService::Storage, GapReason::Unlinked))
    );
}

/// Pilot review HIGH 1: a dispatched PutObject whose publication left no span (one-sync publishes on a pool thread)
/// is never `uncommitted` and never complete.
#[test]
fn a_put_without_a_publication_span_is_unknown_not_uncommitted() {
    let lines = [
        span(SpanService::Lb, "PutObject", Some("aa"), ROOT_PARENT, 1),
        span(SpanService::Lb, "exec.dispatch", None, "aa", 2),
        span(SpanService::Storage, "put", Some("bb"), "aa", 3),
        span(SpanService::Storage, "cp014.write", None, "bb", 4),
    ];
    let x = explain(RQ, &lines, &READ);
    assert!(!x.complete());
    assert_eq!(
        x.missing,
        vec![(SpanService::Storage, GapReason::PublicationUnrecorded)]
    );
    assert_eq!(x.publication, None);
    // the same request with a `publish_group` line is confirmed
    let mut with = lines.to_vec();
    with.push(span(
        SpanService::Storage,
        "cp019.publish_group",
        None,
        "bb",
        5,
    ));
    let y = explain(RQ, &with, &READ);
    assert!(y.complete(), "{:?}", y.missing);
    assert_eq!(y.publication, Some(Publication::Confirmed));
}

/// Pilot review HIGH 2: a write the lb records as a root line only (DeleteObject) whose storage spans are gone is a
/// storage `no_spans` gap, never complete.
#[test]
fn a_root_only_write_without_storage_spans_is_a_gap() {
    let x = explain(
        RQ,
        &[span(
            SpanService::Lb,
            "DeleteObject",
            Some("aa"),
            ROOT_PARENT,
            1,
        )],
        &READ,
    );
    assert!(!x.complete());
    assert_eq!(x.missing, vec![(SpanService::Storage, GapReason::NoSpans)]);
    assert_eq!(x.publication, None);
}

/// Every string is escaped: the output is one JSON object even when a spool line carries quotes and control bytes.
#[test]
fn json_escapes_spool_strings() {
    let mut root = span(SpanService::Lb, "Put\"Object\n", Some("aa"), ROOT_PARENT, 1);
    root.code = Some("X\\\u{1}".into());
    let x = explain(
        RQ,
        &[root],
        &[
            (SpanService::Lb, SourceRead::Read),
            (SpanService::Storage, SourceRead::Unreadable),
        ],
    );
    let v: serde_json::Value = serde_json::from_str(&x.to_json()).unwrap();
    assert_eq!(v["schema"], "nv-stx.causal-explanation.v1");
    assert_eq!(v["steps"][0]["op"], "Put\"Object\n");
    assert_eq!(v["final_response"]["code"], "X\\\u{1}");
    assert_eq!(v["coverage"]["missing"][0]["reason"], "source_unreadable");
    assert_eq!(v["instrumentation"]["sources"][1]["state"], "unreadable");
}

/// S3.7 (WP-D2-07 task 4): a hook step names the binding generation the hook ran under, and `null` when the span had
/// none (an older spool line), beside the package digest, mode and outcome.
#[test]
fn a_hook_step_names_its_binding_generation() {
    let root = span(SpanService::Lb, "PutObject", Some("aa"), ROOT_PARENT, 1);
    let mut d = span(SpanService::Storage, "put", Some("bb"), "aa", 2);
    d.op = "put".into();
    let hook = |g: Option<u64>| HookRef {
        hook: "put.admit".into(),
        package_digest: "ab".repeat(32),
        binding_generation: g,
        mode: "veto".into(),
        outcome: "continue".into(),
        receipt: None,
        release: None,
        job_id: None,
        lease_fence: None,
        attempt: None,
    };
    let mut h7 = span(SpanService::Storage, "ext.hook", None, "bb", 3);
    h7.hook = Some(hook(Some(7)));
    let mut hn = span(SpanService::Storage, "ext.hook", None, "bb", 4);
    hn.hook = Some(hook(None));
    let j = explain(RQ, &[root, d, h7, hn], &READ).to_json();
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    let hooks: Vec<_> = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["op"] == "ext.hook")
        .map(|s| s["hook"]["binding_generation"].clone())
        .collect();
    assert_eq!(
        hooks,
        [serde_json::json!(7), serde_json::Value::Null],
        "{j}"
    );
    // a synchronous hook runs as no job: its job and lease are null
    assert!(
        j.contains("\"job_id\":null,\"lease_fence\":null,\"attempt\":null"),
        "{j}"
    );
    // S3.7 task 1 PRESERVE: a hook that took no receipt or release step (or an older line) names both null
    assert!(j.contains("\"receipt\":null,\"release\":null"), "{j}");
}

/// S3.7 (WP-D2-07 tasks 1-2): a PUT's explanation lists the `object.committed` deliveries of the version it published,
/// joined by `version_generation` (they run under no trace), by start, each a root of its own; a delivery of another
/// version, a non-committed hook carrying the same version, and a line of another service are not listed. A request
/// whose publication names no version lists none.
#[test]
fn a_put_lists_the_committed_deliveries_of_its_version() {
    let (mine, other) = ("3c".repeat(16), "4d".repeat(16));
    let root = span(SpanService::Lb, "PutObject", Some("aa"), ROOT_PARENT, 1);
    let d = span(SpanService::Storage, "put", Some("bb"), "aa", 2);
    let mut publish = span(SpanService::Storage, "cp019.publish", None, "bb", 3);
    publish.version_generation = Some(mine.clone());
    let delivery = |start: u64, g: &str, hook: &str, svc: SpanService, outcome: &str| {
        let mut l = span(svc, "ext.hook", Some("cc"), ROOT_PARENT, start);
        l.trace_id = String::new();
        l.hook = Some(HookRef {
            hook: hook.into(),
            package_digest: "d7".repeat(32),
            binding_generation: None,
            mode: "async".into(),
            outcome: outcome.into(),
            receipt: None,
            release: None,
            job_id: Some(format!("jb_{}", "0".repeat(25) + "1")),
            lease_fence: Some(start),
            attempt: Some(start / 10),
        });
        l.version_generation = Some(g.to_owned());
        l
    };
    let candidates = [
        delivery(20, &mine, "object.committed", SpanService::Storage, "ack"),
        delivery(
            10,
            &mine,
            "object.committed",
            SpanService::Storage,
            "EXT_PROVIDER_UNAVAILABLE",
        ),
        delivery(15, &other, "object.committed", SpanService::Storage, "ack"),
        delivery(16, &mine, "put.admit", SpanService::Storage, "continue"),
        delivery(17, &mine, "object.committed", SpanService::Lb, "ack"),
    ];
    let x = explain(RQ, &[root.clone(), d.clone(), publish], &READ).with_deliveries(&candidates);
    assert_eq!(x.published_generations(), [mine.as_str()]);
    let j = x.to_json();
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    let got: Vec<_> = v["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["start_unix_ns"].as_u64().unwrap(),
                s["hook"]["outcome"].as_str().unwrap().to_owned(),
                s["kind"].clone(),
                s["depth"].as_u64().unwrap(),
                s["version_generation"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let want = |start, outcome: &str| {
        (
            start,
            outcome.to_owned(),
            serde_json::json!("hook"),
            0,
            mine.clone(),
        )
    };
    assert_eq!(
        got,
        [want(10, "EXT_PROVIDER_UNAVAILABLE"), want(20, "ack")],
        "{j}"
    );
    // S3.7 task 4: each delivery names its job and the lease the attempt ran under
    let leases: Vec<_> = v["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["hook"]["job_id"].clone(),
                s["hook"]["lease_fence"].clone(),
                s["hook"]["attempt"].clone(),
            )
        })
        .collect();
    let job = serde_json::json!(format!("jb_{}", "0".repeat(25) + "1"));
    assert_eq!(
        leases,
        [
            (job.clone(), serde_json::json!(10), serde_json::json!(1)),
            (job, serde_json::json!(20), serde_json::json!(2))
        ],
        "{j}"
    );
    let publish_step = v["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["op"] == "cp019.publish")
        .unwrap();
    assert_eq!(publish_step["version_generation"], mine.as_str());
    // a publication that names no version (an older spool): nothing to join, no delivery listed
    let bare = span(SpanService::Storage, "cp019.publish", None, "bb", 3);
    let x = explain(RQ, &[root, d, bare], &READ).with_deliveries(&candidates);
    assert!(x.deliveries.is_empty());
    let v: serde_json::Value = serde_json::from_str(&x.to_json()).unwrap();
    assert_eq!(v["deliveries"], serde_json::json!([]));
}
