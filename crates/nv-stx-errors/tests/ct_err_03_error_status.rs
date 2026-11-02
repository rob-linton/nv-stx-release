//! CT-ERR-03 golden half (SEAM-20 0.14 §3.22): the `ErrorStatus` encodings in
//! `schemas/errors/fixtures/error-status.v1/cases.tsv`, produced by the independent encoder
//! `tools/fixture-ref/error_status.py`. Each case is decoded with a prost mirror of `error-status.v1.proto`, which
//! re-encodes it byte for byte. Its classification by `decode_status` must equal the expectation the reference
//! derived from its own implementation of the decoding rules. The mirror is checked against the proto file, so neither
//! can drift alone.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_errors::ReconcileRef;
use nv_stx_errors::map::rpc::{
    Call, DecodedStatus, ErrorStatus, PeerDefect, WireParam, WirePartial, WireReconcile, WireValue,
    decode_status,
};
use prost::Message;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

mod pb {
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub(crate) struct ErrorStatus {
        #[prost(fixed32, tag = "1")]
        pub code: u32,
        #[prost(uint32, tag = "2")]
        pub kind: u32,
        #[prost(uint32, tag = "3")]
        pub retry: u32,
        #[prost(uint32, tag = "4")]
        pub effect: u32,
        #[prost(string, tag = "5")]
        pub guard: String,
        #[prost(uint32, tag = "6")]
        pub retry_after_ms: u32,
        #[prost(message, optional, tag = "7")]
        pub reconcile: Option<ReconcileRef>,
        #[prost(message, repeated, tag = "8")]
        pub params: Vec<DetailParam>,
        #[prost(message, optional, tag = "9")]
        pub partial: Option<PartialSummary>,
        #[prost(string, tag = "10")]
        pub origin: String,
        #[prost(string, tag = "11")]
        pub message_id: String,
        #[prost(bytes = "vec", tag = "12")]
        pub vendor: Vec<u8>,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub(crate) struct DetailParam {
        #[prost(string, tag = "1")]
        pub key: String,
        #[prost(oneof = "Value", tags = "2, 3, 4, 5")]
        pub value: Option<Value>,
        #[prost(bytes = "vec", tag = "6")]
        pub owner_scope: Vec<u8>,
    }

    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub(crate) enum Value {
        #[prost(uint64, tag = "2")]
        U(u64),
        #[prost(sint64, tag = "3")]
        I(i64),
        #[prost(string, tag = "4")]
        S(String),
        #[prost(bytes, tag = "5")]
        Id(Vec<u8>),
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub(crate) struct ReconcileRef {
        #[prost(uint32, tag = "1")]
        pub kind: u32,
        #[prost(bytes = "vec", tag = "2")]
        pub id: Vec<u8>,
        #[prost(uint32, tag = "3")]
        pub part: u32,
        #[prost(bytes = "vec", tag = "4")]
        pub digest: Vec<u8>,
        #[prost(uint32, tag = "5")]
        pub attempt: u32,
    }

    #[derive(Clone, PartialEq, ::prost::Message)]
    pub(crate) struct PartialSummary {
        #[prost(uint64, tag = "1")]
        pub total: u64,
        #[prost(uint64, tag = "2")]
        pub succeeded: u64,
        #[prost(uint64, tag = "3")]
        pub failed: u64,
        #[prost(uint64, tag = "4")]
        pub indeterminate: u64,
        #[prost(uint64, tag = "5")]
        pub skipped: u64,
        #[prost(uint64, tag = "6")]
        pub cancelled: u64,
        #[prost(bytes = "vec", tag = "7")]
        pub items_cursor: Vec<u8>,
    }
}

/// The mirror's (message, field, tag) set, checked against the proto file.
const FIELDS: &[(&str, &str, u32)] = &[
    ("ErrorStatus", "code", 1),
    ("ErrorStatus", "kind", 2),
    ("ErrorStatus", "retry", 3),
    ("ErrorStatus", "effect", 4),
    ("ErrorStatus", "guard", 5),
    ("ErrorStatus", "retry_after_ms", 6),
    ("ErrorStatus", "reconcile", 7),
    ("ErrorStatus", "params", 8),
    ("ErrorStatus", "partial", 9),
    ("ErrorStatus", "origin", 10),
    ("ErrorStatus", "message_id", 11),
    ("ErrorStatus", "vendor", 12),
    ("DetailParam", "key", 1),
    ("DetailParam", "u", 2),
    ("DetailParam", "i", 3),
    ("DetailParam", "s", 4),
    ("DetailParam", "id", 5),
    ("DetailParam", "owner_scope", 6),
    ("ReconcileRef", "kind", 1),
    ("ReconcileRef", "id", 2),
    ("ReconcileRef", "part", 3),
    ("ReconcileRef", "digest", 4),
    ("ReconcileRef", "attempt", 5),
    ("PartialSummary", "total", 1),
    ("PartialSummary", "succeeded", 2),
    ("PartialSummary", "failed", 3),
    ("PartialSummary", "indeterminate", 4),
    ("PartialSummary", "skipped", 5),
    ("PartialSummary", "cancelled", 6),
    ("PartialSummary", "items_cursor", 7),
];

fn from_pb(m: pb::ErrorStatus) -> ErrorStatus {
    ErrorStatus {
        code: m.code,
        kind: m.kind,
        retry: m.retry,
        effect: m.effect,
        guard: m.guard,
        retry_after_ms: m.retry_after_ms,
        reconcile: m.reconcile.map(|r| WireReconcile {
            kind: r.kind,
            id: r.id,
            part: r.part,
            digest: r.digest,
            attempt: r.attempt,
        }),
        params: m
            .params
            .into_iter()
            .map(|p| WireParam {
                key: p.key,
                value: p.value.map(|v| match v {
                    pb::Value::U(x) => WireValue::U(x),
                    pb::Value::I(x) => WireValue::I(x),
                    pb::Value::S(x) => WireValue::S(x),
                    pb::Value::Id(x) => WireValue::Id(x),
                }),
                owner_scope: p.owner_scope,
            })
            .collect(),
        partial: m.partial.map(|p| WirePartial {
            total: p.total,
            succeeded: p.succeeded,
            failed: p.failed,
            indeterminate: p.indeterminate,
            skipped: p.skipped,
            cancelled: p.cancelled,
            items_cursor: p.items_cursor,
        }),
        origin: m.origin,
        message_id: m.message_id,
        vendor: m.vendor,
    }
}

fn defect_name(d: PeerDefect) -> &'static str {
    match d {
        PeerDefect::InvalidCode => "invalid_code",
        PeerDefect::KindMismatch { .. } => "kind_mismatch",
        PeerDefect::RetryNotAllowed { .. } => "retry_not_allowed",
        PeerDefect::EffectNotAllowed { .. } => "effect_not_allowed",
        PeerDefect::PartialUnsupported => "partial_unsupported",
        PeerDefect::UnknownWithoutReconcile => "unknown_without_reconcile",
        PeerDefect::InvalidReconcile => "invalid_reconcile",
        PeerDefect::Oversize { .. } => "oversize",
        PeerDefect::ParamsOverBound => "params_over_bound",
        PeerDefect::BadGuard => "bad_guard",
        PeerDefect::OriginOverBound => "origin_over_bound",
        PeerDefect::VendorOverBound => "vendor_over_bound",
        PeerDefect::MissingStatus => "missing_status",
        PeerDefect::Malformed => "malformed",
    }
}

/// The reference's expectation format.
fn render(d: &DecodedStatus) -> String {
    let mut defects: Vec<&str> = d.defects.iter().map(|x| defect_name(*x)).collect();
    defects.sort_unstable();
    defects.dedup();
    let dash = |s: Option<&str>| s.map_or_else(|| "-".to_owned(), str::to_owned);
    format!(
        "code={:#010x} kind={} retry={} effect={} reconcile={} guard={} origin={} params={} vendor={} defects={}",
        d.code.get(),
        d.kind.to_wire(),
        d.retry.to_wire(),
        d.effect.to_wire(),
        d.reconcile
            .map_or_else(|| "-".to_owned(), |r| r.to_wire().kind.to_string()),
        dash(d.guard.as_deref()),
        dash(d.origin.as_deref()),
        d.params.len(),
        d.vendor.len(),
        if defects.is_empty() {
            "-".to_owned()
        } else {
            defects.join(",")
        },
    )
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn ct_err_03_error_status_golden() {
    let tsv = std::fs::read_to_string(format!(
        "{ROOT}/schemas/errors/fixtures/error-status.v1/cases.tsv"
    ))
    .expect("fixture");
    let caller = ReconcileRef::Operation { operation_id: 3 };
    let mut n = 0;
    for line in tsv.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let cols: Vec<&str> = line.split('\t').collect();
        let &[name, call, body, expect] = cols.as_slice() else {
            panic!("bad line: {line}");
        };
        let body = hex(body);
        let m = pb::ErrorStatus::decode(body.as_slice()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            m.encode_to_vec(),
            body,
            "{name}: re-encode is not byte-exact"
        );
        let call = match call {
            "read" => Call::Read,
            "mutation" => Call::Mutation(None),
            "mutation-ref" => Call::Mutation(Some(caller)),
            other => panic!("{name}: call {other}"),
        };
        let d = decode_status(&from_pb(m), body.len(), call);
        assert_eq!(render(&d), expect, "{name}");
        n += 1;
    }
    assert_eq!(n, 26, "the fixture has 26 cases");
}

#[test]
fn the_mirror_matches_the_proto_file() {
    let proto = std::fs::read_to_string(format!("{ROOT}/schemas/errors/error-status.v1.proto"))
        .expect("proto");
    assert!(proto.contains("// x-nv-stx-seam: SEAM-20\n"));
    assert!(proto.contains(&format!(
        "// x-nv-stx-seam-version: {}\n",
        nv_stx_errors::SEAM_VERSION
    )));
    assert!(proto.contains("package nvstx.errors.v1;"));
    for (message, field, tag) in FIELDS {
        let block = proto
            .split(&format!("message {message} {{"))
            .nth(1)
            .and_then(|b| b.split("\n}").next())
            .unwrap_or_else(|| panic!("message {message}"));
        let found = block.lines().any(|l| {
            let l = l.split("//").next().unwrap_or("").trim();
            l.ends_with(&format!(" {field} = {tag};"))
        });
        assert!(found, "{message}.{field} = {tag} is not in the proto file");
    }
    // Every numbered field of the proto file is mirrored.
    let numbered = proto
        .lines()
        .filter(|l| {
            let l = l.split("//").next().unwrap_or("").trim();
            l.ends_with(';')
                && l.contains(" = ")
                && !l.starts_with("syntax")
                && !l.starts_with("package")
        })
        .count();
    assert_eq!(numbered, FIELDS.len());
}
