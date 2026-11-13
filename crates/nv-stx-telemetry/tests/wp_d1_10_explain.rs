//! WP-D1-10 task 4 (S2.10 a1): `nv_stx_telemetry::explain`, SEAM-18 §3.14's causal explanation from span lines.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_telemetry::explain::{
    GapReason, MAX_DEPTH, Publication, ROOT_PARENT, SourceRead, SpanLine, SpanService, explain,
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
        inline: Vec::new(),
    }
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
