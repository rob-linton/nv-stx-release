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
}
