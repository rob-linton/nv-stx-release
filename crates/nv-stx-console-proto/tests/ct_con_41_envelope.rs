//! SEAM-23 CT-CON-41 (bodies refused before use; unknown critical keys rejected, never stripped) and CT-CON-44 (one
//! deterministic encoding pinned by golden bytes) for the §3.11 `channel-request` / `channel-response` envelopes and
//! the §3.6.1 credential-renewal bodies (owner rulings RN-1..RN-3), S1.9 C2a. (Named for CT-CON-41, not CT-CON-45:
//! CT-CON-45 is the job-targeting test of INV-CON-45.)
//!
//! The vectors come from `tools/fixture-ref/con_channel_ref.py --print-envelope`, a stdlib encoder written from the
//! seam text and the rulings, never from this crate; `python3 -I tools/fixture-ref/con_channel_ref.py --check` holds
//! the file to it. Refusals are decoded only, never re-encoded to compare. Every refusal class has accepted partners,
//! so a decoder that refused everything fails the suite. The size, path and query boundaries are built here from
//! nv-stx-dcbor values (never the envelope encoder), like ct_con_41_channel's pending-operations boundary.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;

use nv_stx_console_proto::cbor::{BodyError, MAX_BODY_CBOR};
use nv_stx_console_proto::envelope::{
    AllowedHeader, BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, HttpMethod,
    MAX_INLINE_BODY, RENEW_OP, RENEW_TTL_MS, RenewRequest, RenewResponse, is_renew_operation_key,
};
use nv_stx_dcbor::{DValue, DcborError};
use nv_stx_errors::map::rpc::{ErrorStatus, WireParam, WireValue};

const VECTORS: &str = include_str!("vectors/channel-envelope-con-v1.txt");
const MSGS: [&str; 4] = ["request", "response", "renew-req", "renew-resp"];

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hx(b: &[u8]) -> String {
    if b.is_empty() { "-".into() } else { hex(b) }
}

fn lines(verb: &str) -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .filter(|f| f[0] == verb)
        .collect()
}

fn opt(v: Option<&str>) -> String {
    v.map_or_else(|| "-".into(), str::to_owned)
}

fn crit(c: &[u64]) -> String {
    if c.is_empty() {
        "-".into()
    } else {
        c.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
    }
}

fn headers<H: AllowedHeader>(h: &[(H, String)]) -> String {
    if h.is_empty() {
        return "-".into();
    }
    h.iter()
        .map(|(n, v)| format!("{}={v}", n.name()))
        .collect::<Vec<_>>()
        .join(",")
}

fn request_expect(r: &ChannelRequest) -> String {
    let op = match &r.op {
        ChannelOp::Http {
            method,
            path,
            query,
        } => format!(
            "{}:{path}{}",
            method.code(),
            query.as_ref().map_or_else(String::new, |q| format!("?{q}"))
        ),
        ChannelOp::Named(n) => format!("name:{n}"),
    };
    [
        format!("rid={}", hex(r.request_id.as_bytes())),
        format!("seq={}", r.seq),
        format!("target={}", hex(r.target.as_bytes())),
        format!("bg={}", r.binding_generation),
        format!("cg={}", r.credential_generation),
        format!("dr={}", r.delegation_revision),
        format!("group={}", r.action_group.code()),
        format!("op={op}"),
        format!("okey={}", opt(r.operation_key.as_deref())),
        format!("rev={}", opt(r.expected_revision.as_deref())),
        format!("headers={}", headers(&r.headers)),
        format!("ttl={}", r.ttl_ms),
        format!(
            "dev={}",
            r.dev.as_ref().map_or_else(
                || "-".to_owned(),
                |d| format!(
                    "{}/{}/{}/{}/{}/{}/{}",
                    hex(d.node_id.as_bytes()),
                    d.binding_generation,
                    hex(d.principal.as_bytes()),
                    hex(d.dev_session_id.as_bytes()),
                    d.development_epoch,
                    d.grant_id
                        .map_or_else(|| "-".to_owned(), |g| hex(g.as_bytes())),
                    d.ttl_ms
                )
            )
        ),
        format!("body={}", hx(r.body.bytes())),
        format!("crit={}", crit(&r.critical_keys)),
    ]
    .join(";")
}

fn status_expect(s: Option<&ErrorStatus>) -> String {
    let Some(s) = s else { return "-".into() };
    let rec = s.reconcile.as_ref().map_or_else(
        || "-".into(),
        |r| {
            format!(
                "{}/{}/{}/{}/{}",
                r.kind,
                hex(&r.id),
                r.part,
                hx(&r.digest),
                r.attempt
            )
        },
    );
    let guard = if s.guard.is_empty() { "-" } else { &s.guard };
    format!(
        "{}/{}/{}/{}/{guard}/{}/{rec}",
        s.code, s.kind, s.retry, s.effect, s.retry_after_ms
    )
}

fn response_expect(r: &ChannelResponse) -> String {
    [
        format!("rid={}", hex(r.request_id.as_bytes())),
        format!("status={}", r.http_status),
        format!("error={}", status_expect(r.error.as_ref())),
        format!("headers={}", headers(&r.headers)),
        format!(
            "opid={}",
            r.operation_id
                .as_ref()
                .map_or_else(|| "-".into(), |o| hex(o.as_bytes()))
        ),
        format!("body={}", hx(r.body.bytes())),
        format!("crit={}", crit(&r.critical_keys)),
    ]
    .join(";")
}

fn renew_req_expect(r: &RenewRequest) -> String {
    format!(
        "bg={};cg={};ke={};nonce={};sig={};crit={}",
        r.binding_generation,
        r.credential_generation,
        r.key_epoch,
        hex(&r.renew_nonce),
        hex(&r.pop_sig),
        crit(&r.critical_keys)
    )
}

fn renew_resp_expect(r: &RenewResponse) -> String {
    format!(
        "cg={};chain={};na={};crit={}",
        r.credential_generation,
        r.credential_chain
            .iter()
            .map(|c| hex(c))
            .collect::<Vec<_>>()
            .join(","),
        r.credential_not_after,
        crit(&r.critical_keys)
    )
}

/// Decode `raw` as `msg`; on success, its expect string and its re-encoding.
fn roundtrip(msg: &str, raw: &[u8]) -> Result<(String, Vec<u8>), BodyError> {
    Ok(match msg {
        "request" => {
            let r = ChannelRequest::decode(raw)?;
            (request_expect(&r), r.encode()?)
        }
        "response" => {
            let r = ChannelResponse::decode(raw)?;
            (response_expect(&r), r.encode()?)
        }
        "renew-req" => {
            let r = RenewRequest::decode(raw)?;
            (renew_req_expect(&r), r.encode()?)
        }
        "renew-resp" => {
            let r = RenewResponse::decode(raw)?;
            (renew_resp_expect(&r), r.encode()?)
        }
        other => panic!("unknown message {other}"),
    })
}

/// Decode only (refusals are never re-encoded to compare).
fn decode_only(msg: &str, raw: &[u8]) -> Result<(), BodyError> {
    match msg {
        "request" => ChannelRequest::decode(raw).map(drop),
        "response" => ChannelResponse::decode(raw).map(drop),
        "renew-req" => RenewRequest::decode(raw).map(drop),
        "renew-resp" => RenewResponse::decode(raw).map(drop),
        other => panic!("unknown message {other}"),
    }
}

#[test]
fn ct_con_41_envelope_vectors_cover_every_message_and_class() {
    for msg in MSGS {
        for verb in ["accept", "ignore", "refuse"] {
            assert!(
                lines(verb).iter().any(|f| f[1] == msg),
                "no {verb} vector for {msg}"
            );
        }
    }
    let classes: BTreeSet<&str> = lines("refuse").iter().map(|f| f[3]).collect();
    assert_eq!(
        classes,
        BTreeSet::from(["Malformed", "Rule", "UnknownCriticalKey", "UnknownKey"])
    );
    // the RN-1 refusals the brief names are present by label
    let labels: BTreeSet<String> = lines("refuse")
        .iter()
        .map(|f| format!("{} {}", f[1], f[2]))
        .collect();
    for want in [
        "request key-13-present",
        "request key-15-present",
        // T6a (nv-stx3's ruling): key 14 is built; a dev.* op needs it, nothing else may carry it, and its map
        // refuses an unknown key
        "request dev-op-without-key-14",
        "request key-14-on-a-route",
        "request key-14-on-a-con-op",
        "request dev-unknown-key-8",
        "request body-streamed",
        "response body-streamed",
        "request op-path-local",
        "request op-name-65-bytes",
        "request ttl-999",
        "request ttl-900001",
        "request headers-9",
        "request header-not-allowlisted",
        "renew-req nonce-31-bytes",
        "renew-req credential-generation-0",
        "renew-resp chain-empty",
    ] {
        assert!(labels.contains(want), "missing refusal vector {want}");
    }
}

#[test]
fn ct_con_44_envelopes_decode_to_the_reference_and_reencode_byte_identically() {
    let mut n = 0;
    for f in lines("accept") {
        let raw = unhex(f[4]);
        let (expect, again) =
            roundtrip(f[1], &raw).unwrap_or_else(|e| panic!("{} {}: {e}", f[1], f[2]));
        assert_eq!(expect, f[3], "{} {}", f[1], f[2]);
        assert_eq!(hex(&again), f[4], "{} {} re-encoding", f[1], f[2]);
        n += 1;
    }
    assert!(n >= 30, "only {n} accept vectors");
}

#[test]
fn ct_con_41_unlisted_unknown_keys_are_ignored() {
    for f in lines("ignore") {
        let (_, again) =
            roundtrip(f[1], &unhex(f[4])).unwrap_or_else(|e| panic!("{} {}: {e}", f[1], f[2]));
        assert_eq!(hex(&again), f[3], "{} {}", f[1], f[2]);
    }
}

#[test]
fn ct_con_41_bad_envelopes_are_refused_with_their_class() {
    let mut n = 0;
    for f in lines("refuse") {
        match decode_only(f[1], &unhex(f[4])) {
            Ok(()) => panic!("{} {} was accepted", f[1], f[2]),
            Err(e) => assert_eq!(e.class(), f[3], "{} {}: {e}", f[1], f[2]),
        }
        n += 1;
    }
    assert!(n >= 100, "only {n} refusal vectors");
}

#[test]
fn ct_con_41_the_renew_envelope_has_the_rn2_shape() {
    let f = lines("accept")
        .into_iter()
        .find(|f| f[1] == "request" && f[2] == "renew")
        .unwrap();
    let r = ChannelRequest::decode(&unhex(f[4])).unwrap();
    assert_eq!(r.op, ChannelOp::Named(RENEW_OP.into()));
    assert_eq!(r.ttl_ms, RENEW_TTL_MS);
    assert!(is_renew_operation_key(r.operation_key.as_deref().unwrap()));
    // the body is the RN-3 renew request, carried inline unchanged
    let body = RenewRequest::decode(r.body.bytes()).unwrap();
    assert_eq!(body.credential_generation, r.credential_generation);
    assert_eq!(body.binding_generation, r.binding_generation);
}

// ---- boundaries built from nv-stx-dcbor values

fn u(n: u64) -> DValue {
    DValue::Uint(n)
}

fn id(tag: u8) -> DValue {
    let mut b = vec![0x40];
    b.extend([0u8; 14]);
    b.push(tag);
    DValue::Bytes(b)
}

fn request_value(op: DValue, body: Vec<u8>) -> DValue {
    DValue::Map(vec![
        (u(1), id(0x16)),
        (u(2), u(1)),
        (u(3), id(0x10)),
        (u(4), u(1)),
        (u(5), u(1)),
        (u(6), u(0)),
        (u(7), u(1)),
        (u(8), op),
        (u(11), DValue::Array(vec![])),
        (u(12), u(30_000)),
        (u(16), DValue::Map(vec![(u(1), DValue::Bytes(body))])),
    ])
}

fn http_op(path: &str, query: Option<&str>) -> DValue {
    let mut m = vec![(u(1), u(1)), (u(2), DValue::text(path))];
    if let Some(q) = query {
        m.push((u(3), DValue::text(q)));
    }
    DValue::Map(m)
}

fn enc(v: &DValue) -> Vec<u8> {
    nv_stx_dcbor::encode(v).unwrap()
}

#[test]
fn ct_con_41_path_and_query_boundaries() {
    let path = |n: usize| format!("/v1/{}", "a".repeat(n - 4));
    let ok = enc(&request_value(http_op(&path(2048), None), vec![]));
    assert!(ChannelRequest::decode(&ok).is_ok());
    let long = enc(&request_value(http_op(&path(2049), None), vec![]));
    assert_eq!(ChannelRequest::decode(&long).unwrap_err().class(), "Rule");
    let q = |n: usize| "q".repeat(n);
    let ok = enc(&request_value(http_op("/v1/x", Some(&q(2048))), vec![]));
    assert!(ChannelRequest::decode(&ok).is_ok());
    let long = enc(&request_value(http_op("/v1/x", Some(&q(2049))), vec![]));
    assert_eq!(ChannelRequest::decode(&long).unwrap_err().class(), "Rule");
}

/// R-C2: the 64 KiB structured-body cap covers the whole envelope, so the largest inline body is the cap less the
/// envelope's own bytes; one byte more is refused on decode and on encode.
#[test]
fn ct_con_41_the_64_kib_cap_covers_the_whole_envelope() {
    let op = || http_op("/v1/system/info", None);
    let probe = 1000;
    let overhead = enc(&request_value(op(), vec![0x5a; probe])).len() - probe;
    let largest = MAX_BODY_CBOR - overhead;
    assert!(largest < MAX_INLINE_BODY);
    let fits = enc(&request_value(op(), vec![0x5a; largest]));
    assert_eq!(fits.len(), MAX_BODY_CBOR);
    let r = ChannelRequest::decode(&fits).unwrap();
    assert_eq!(r.body.bytes().len(), largest);
    assert_eq!(r.encode().unwrap(), fits);
    let over = enc(&request_value(op(), vec![0x5a; largest + 1]));
    assert_eq!(
        ChannelRequest::decode(&over),
        Err(BodyError::Malformed(DcborError::TooLarge))
    );
    let mut big = r.clone();
    big.body = BodyDescriptor::Inline(vec![0x5a; largest + 1]);
    assert_eq!(
        big.encode(),
        Err(BodyError::Malformed(DcborError::TooLarge))
    );
    big.body = BodyDescriptor::Inline(vec![0x5a; MAX_INLINE_BODY + 1]);
    assert!(big.encode().is_err());
}

// ---- the encoder never writes what the decoder refuses

fn accepted<T>(msg: &str, label: &str, dec: fn(&[u8]) -> Result<T, BodyError>) -> T {
    let f = lines("accept")
        .into_iter()
        .find(|f| f[1] == msg && f[2] == label)
        .unwrap();
    dec(&unhex(f[4])).unwrap()
}

#[test]
fn ct_con_41_encoders_refuse_what_decoders_refuse() {
    let base: ChannelRequest = accepted("request", "full", ChannelRequest::decode);
    let refused = |m: &dyn Fn(&mut ChannelRequest)| {
        let mut r = base.clone();
        m(&mut r);
        r.encode().unwrap_err()
    };
    // RN-1: a critical list naming an unbuilt key
    assert_eq!(
        refused(&|r| r.critical_keys = vec![13]),
        BodyError::UnknownCriticalKey(13)
    );
    // T6a: key 14 exactly with a dev.* op, and its ttl_ms in range
    let dev: ChannelRequest = accepted("request", "dev-binding", ChannelRequest::decode);
    let binding = dev.dev.clone().unwrap();
    assert_eq!(refused(&|r| r.dev = Some(binding.clone())).class(), "Rule");
    let mut no_binding = dev.clone();
    no_binding.dev = None;
    assert_eq!(no_binding.encode().unwrap_err().class(), "Rule");
    let mut short = dev.clone();
    if let Some(d) = short.dev.as_mut() {
        d.ttl_ms = 999;
    }
    assert_eq!(short.encode().unwrap_err().class(), "Rule");
    assert!(dev.encode().is_ok());
    assert_eq!(refused(&|r| r.ttl_ms = 999).class(), "Rule");
    assert_eq!(refused(&|r| r.ttl_ms = 900_001).class(), "Rule");
    assert_eq!(
        refused(&|r| r.op = ChannelOp::Named("A".into())).class(),
        "Rule"
    );
    assert_eq!(
        refused(&|r| r.op = ChannelOp::Http {
            method: HttpMethod::Get,
            path: "/local/v1/x".into(),
            query: None,
        })
        .class(),
        "Rule"
    );
    assert_eq!(
        refused(&|r| r.body = BodyDescriptor::Inline(vec![])).class(),
        "Rule"
    );
    assert_eq!(
        refused(&|r| r.operation_key = Some("short".into())).class(),
        "Rule"
    );
    assert_eq!(
        refused(&|r| {
            let h = r.headers[0].0;
            r.headers.push((h, "again".into()));
        })
        .class(),
        "Rule"
    );
    // the paired positive: the unchanged envelope encodes
    assert!(base.encode().is_ok());

    let resp: ChannelResponse = accepted("response", "full-error", ChannelResponse::decode);
    let mut r = resp.clone();
    r.error.as_mut().unwrap().params.push(WireParam {
        key: "k".into(),
        value: Some(WireValue::U(1)),
        owner_scope: vec![],
    });
    assert_eq!(r.encode().unwrap_err().class(), "Rule");
    let mut r = resp.clone();
    r.error.as_mut().unwrap().origin = "nv-stx-agent".into();
    assert_eq!(r.encode().unwrap_err().class(), "Rule");
    let mut r = resp.clone();
    r.http_status = 200;
    assert_eq!(r.encode().unwrap_err().class(), "Rule");
    assert!(resp.encode().is_ok());

    let mut q: RenewRequest = accepted("renew-req", "minimal", RenewRequest::decode);
    assert!(q.encode().is_ok());
    q.pop_sig.clear();
    assert_eq!(q.encode().unwrap_err().class(), "Rule");
    let mut p: RenewResponse = accepted("renew-resp", "minimal", RenewResponse::decode);
    assert!(p.encode().is_ok());
    p.credential_chain.clear();
    assert_eq!(p.encode().unwrap_err().class(), "Rule");
}

/// WP-D1-01 T6c, the `dev.capabilities.get` answer (nv-stx3's ruling): ALLOW the empty answer and a full one round
/// trip byte-exactly, and `dev.capabilities.get` carries group `dev`; DENY (`Rule`, on encode and on decode) an
/// unordered or repeated list, an op outside `dev.*`, an empty fault name and a list over the bound.
#[test]
fn dev_capabilities_answer_round_trips_and_refuses_unordered_or_foreign_lists() {
    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::envelope::{
        DEV_CAPABILITIES_GET_OP, DevCapabilities, MAX_DEV_CAPABILITIES, console_op_group,
    };
    assert_eq!(
        console_op_group(DEV_CAPABILITIES_GET_OP),
        Some(ActionGroup::Dev)
    );
    assert_eq!(console_op_group("dev.traces.query"), None);
    let full = DevCapabilities {
        ops: vec!["dev.capabilities.get".into(), "dev.state.snapshot".into()],
        debug: vec![1, 4],
        faults: vec!["io.put.after_stage".into()],
        critical_keys: Vec::new(),
    };
    for c in [DevCapabilities::default(), full.clone()] {
        let b = c.encode().unwrap();
        let back = DevCapabilities::decode(&b).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.encode().unwrap(), b);
    }
    let raw = |ops: Vec<DValue>, debug: Vec<DValue>, faults: Vec<DValue>| {
        nv_stx_dcbor::encode(&DValue::Map(vec![
            (DValue::Uint(1), DValue::Array(ops)),
            (DValue::Uint(2), DValue::Array(debug)),
            (DValue::Uint(3), DValue::Array(faults)),
        ]))
        .unwrap()
    };
    let t = |s: &str| DValue::Text(s.to_owned());
    let mut bad = Vec::new();
    let mut c = full.clone();
    c.ops.reverse();
    bad.push((c, raw(vec![t("dev.z"), t("dev.a")], vec![], vec![])));
    let mut c = full.clone();
    c.ops = vec!["con.delegation.update".into()];
    bad.push((c, raw(vec![t("con.delegation.update")], vec![], vec![])));
    let mut c = full.clone();
    c.debug = vec![4, 4];
    bad.push((
        c,
        raw(vec![], vec![DValue::Uint(4), DValue::Uint(4)], vec![]),
    ));
    let mut c = full.clone();
    c.faults = vec![String::new()];
    bad.push((c, raw(vec![], vec![], vec![t("")])));
    let mut c = full;
    c.faults = (0..=MAX_DEV_CAPABILITIES)
        .map(|i| format!("f{i:03}"))
        .collect();
    let long: Vec<DValue> = c.faults.iter().map(|f| t(f)).collect();
    bad.push((c, raw(vec![], vec![], long)));
    for (c, bytes) in bad {
        assert_eq!(c.encode().unwrap_err().class(), "Rule", "{c:?}");
        assert_eq!(
            DevCapabilities::decode(&bytes).unwrap_err().class(),
            "Rule",
            "{c:?}"
        );
    }
}

/// WP-D1-01 T6d, the `dev.state.snapshot` answer (nv-stx3's ruling (5)): ALLOW with and without `loaded_core`, byte-exact
/// round trips, and the op carries group `dev`; DENY (`Rule`) a generation or epoch of 0, a mode outside 0-4, a digest
/// that is not 32 bytes and a missing key.
#[test]
fn dev_state_snapshot_round_trips_and_refuses_zero_generations_and_unknown_modes() {
    use std::num::NonZeroU64;

    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::envelope::{
        DEV_STATE_SNAPSHOT_OP, DevStateSnapshot, console_op_group,
    };
    use nv_stx_console_proto::hello::ModeCode;
    use nv_stx_types::ArtifactDigest;
    assert_eq!(
        console_op_group(DEV_STATE_SNAPSHOT_OP),
        Some(ActionGroup::Dev)
    );
    let s = DevStateSnapshot {
        binding_generation: NonZeroU64::new(3).unwrap(),
        credential_generation: NonZeroU64::new(2).unwrap(),
        delegation_revision: 4,
        key_epoch: 1,
        mode: ModeCode::Development,
        development_epoch: NonZeroU64::new(5).unwrap(),
        journal_high_seq: 77,
        loaded_core: None,
        critical_keys: Vec::new(),
    };
    let with_core = DevStateSnapshot {
        loaded_core: Some(ArtifactDigest([0xab; 32])),
        ..s.clone()
    };
    for x in [s, with_core] {
        let b = x.encode().unwrap();
        let back = DevStateSnapshot::decode(&b).unwrap();
        assert_eq!(back, x);
        assert_eq!(back.encode().unwrap(), b);
    }
    let map = |entries: Vec<(u64, DValue)>| {
        nv_stx_dcbor::encode(&DValue::Map(
            entries
                .into_iter()
                .map(|(k, v)| (DValue::Uint(k), v))
                .collect(),
        ))
        .unwrap()
    };
    let good = |k: u64| -> DValue {
        match k {
            1 | 2 | 6 => DValue::Uint(1),
            5 => DValue::Uint(2),
            _ => DValue::Uint(0),
        }
    };
    let with = |k: u64, v: Option<DValue>| {
        let e: Vec<(u64, DValue)> = (1..=7)
            .filter_map(|i| {
                if i == k {
                    v.clone().map(|v| (i, v))
                } else {
                    Some((i, good(i)))
                }
            })
            .chain((k == 8).then(|| (8, v.clone().unwrap())))
            .collect();
        map(e)
    };
    assert!(DevStateSnapshot::decode(&with(0, None)).is_ok());
    for (k, v) in [
        (1, Some(DValue::Uint(0))),
        (2, Some(DValue::Uint(0))),
        (6, Some(DValue::Uint(0))),
        (5, Some(DValue::Uint(5))),
        (8, Some(DValue::Bytes(vec![1; 31]))),
        (7, None),
    ] {
        assert_eq!(
            DevStateSnapshot::decode(&with(k, v.clone()))
                .unwrap_err()
                .class(),
            "Rule",
            "key {k} = {v:?}"
        );
    }
}

/// S2.11 WP-D1-11, the `dev.processes.list` answer. ALLOW: the op carries group `dev`; a running entry (digest and
/// uptime) and a `not_installed` one (both `null`) round-trip byte-exactly against an encoding built here from
/// nv-stx-dcbor values (never the body encoder), as does the empty list; an unlisted top-level key and an entry key
/// above 4 are ignored (R-C1). DENY: an unknown critical key is `UnknownCriticalKey`; key 0 or a text key in an entry
/// is `UnknownKey`; a missing key 3, entries out of order or repeated, a 31-byte digest, a text uptime, a bad instance
/// and more than `MAX_DEV_PROCESSES` entries are `Rule`, on decode and on encode alike.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_processes_round_trip_and_refuse_unknown_keys_and_disorder() {
    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::envelope::{
        DEV_PROCESSES_LIST_OP, DevProcess, DevProcesses, MAX_DEV_PROCESSES, console_op_group,
    };
    use nv_stx_types::ArtifactDigest;
    assert_eq!(DEV_PROCESSES_LIST_OP, "dev.processes.list");
    assert_eq!(
        console_op_group(DEV_PROCESSES_LIST_OP),
        Some(ActionGroup::Dev)
    );
    let t = |s: &str| DValue::Text(s.to_owned());
    let u = DValue::Uint;
    let entry = |kv: Vec<(DValue, DValue)>| DValue::Map(kv);
    let good_entry = |instance: &str| {
        entry(vec![
            (u(1), t(instance)),
            (u(2), t("not_installed")),
            (u(3), DValue::Null),
            (u(4), DValue::Null),
        ])
    };
    let top = |entries: Vec<DValue>, extra: Vec<(DValue, DValue)>| {
        let mut m = vec![(u(1), DValue::Array(entries))];
        m.extend(extra);
        nv_stx_dcbor::encode(&DValue::Map(m)).unwrap()
    };

    // ALLOW: byte-exact against the hand-built encoding
    let x = DevProcesses {
        processes: vec![
            DevProcess {
                instance: "cp-005".to_owned(),
                state: "not_installed".to_owned(),
                running_release: None,
                up_for_s: None,
            },
            DevProcess {
                instance: "cp-023".to_owned(),
                state: "running".to_owned(),
                running_release: Some(ArtifactDigest([0xab; 32])),
                up_for_s: Some(90),
            },
        ],
        critical_keys: Vec::new(),
    };
    let want = top(
        vec![
            good_entry("cp-005"),
            entry(vec![
                (u(1), t("cp-023")),
                (u(2), t("running")),
                (u(3), DValue::Bytes(vec![0xab; 32])),
                (u(4), u(90)),
            ]),
        ],
        vec![],
    );
    assert_eq!(x.encode().unwrap(), want);
    assert_eq!(DevProcesses::decode(&want).unwrap(), x);
    let empty = DevProcesses::default();
    assert_eq!(empty.encode().unwrap(), top(vec![], vec![]));
    assert_eq!(DevProcesses::decode(&top(vec![], vec![])).unwrap(), empty);
    // ALLOW: an unlisted top-level key and an entry key above 4 are ignored
    let mut wide = vec![
        (u(1), t("cp-023")),
        (u(2), t("not_installed")),
        (u(3), DValue::Null),
        (u(4), DValue::Null),
    ];
    wide.push((u(5), u(1)));
    let ignored = top(vec![entry(wide)], vec![(u(9), u(1))]);
    assert_eq!(
        DevProcesses::decode(&ignored).unwrap().processes[0].instance,
        "cp-023"
    );

    // DENY: an unknown critical key
    let crit = top(
        vec![good_entry("cp-023")],
        vec![(u(0), DValue::Array(vec![u(2)]))],
    );
    assert_eq!(
        DevProcesses::decode(&crit).unwrap_err(),
        BodyError::UnknownCriticalKey(2)
    );
    let mut bad_crit = x.clone();
    bad_crit.critical_keys = vec![2];
    assert_eq!(
        bad_crit.encode().unwrap_err(),
        BodyError::UnknownCriticalKey(2)
    );
    // DENY: key 0, or a key that is not an unsigned integer, inside an entry
    for k in [u(0), t("x")] {
        let e = entry(vec![
            (u(1), t("cp-023")),
            (u(2), t("running")),
            (u(3), DValue::Null),
            (u(4), DValue::Null),
            (k.clone(), u(1)),
        ]);
        assert_eq!(
            DevProcesses::decode(&top(vec![e], vec![])).unwrap_err(),
            BodyError::UnknownKey,
            "{k:?}"
        );
    }
    // DENY (Rule) on decode: a missing key, a wrong form, disorder, a repeat, too many entries
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "no key 1",
            nv_stx_dcbor::encode(&DValue::Map(vec![])).unwrap(),
        ),
        (
            "no key 3",
            top(
                vec![entry(vec![
                    (u(1), t("cp-023")),
                    (u(2), t("running")),
                    (u(4), DValue::Null),
                ])],
                vec![],
            ),
        ),
        (
            "31-byte digest",
            top(
                vec![entry(vec![
                    (u(1), t("cp-023")),
                    (u(2), t("running")),
                    (u(3), DValue::Bytes(vec![1; 31])),
                    (u(4), u(1)),
                ])],
                vec![],
            ),
        ),
        (
            "text uptime",
            top(
                vec![entry(vec![
                    (u(1), t("cp-023")),
                    (u(2), t("running")),
                    (u(3), DValue::Null),
                    (u(4), t("1")),
                ])],
                vec![],
            ),
        ),
        (
            "out of order",
            top(vec![good_entry("cp-023"), good_entry("cp-005")], vec![]),
        ),
        (
            "repeated",
            top(vec![good_entry("cp-023"), good_entry("cp-023")], vec![]),
        ),
        ("bad instance", top(vec![good_entry("CP-023")], vec![])),
        (
            "too many",
            top(
                (0..=MAX_DEV_PROCESSES)
                    .map(|i| good_entry(&format!("p{i:03}")))
                    .collect(),
                vec![],
            ),
        ),
    ];
    for (what, b) in cases {
        assert_eq!(
            DevProcesses::decode(&b).unwrap_err().class(),
            "Rule",
            "{what}"
        );
    }
    // DENY (Rule) on encode: what the decoder refuses is never written
    let p = |i: &str| DevProcess {
        instance: i.to_owned(),
        state: "running".to_owned(),
        running_release: None,
        up_for_s: None,
    };
    for bad in [
        vec![p("cp-023"), p("cp-005")],
        vec![p("cp-023"), p("cp-023")],
        vec![p("")],
        (0..=MAX_DEV_PROCESSES)
            .map(|i| p(&format!("p{i:03}")))
            .collect(),
    ] {
        let d = DevProcesses {
            processes: bad,
            critical_keys: Vec::new(),
        };
        assert_eq!(d.encode().unwrap_err().class(), "Rule", "{d:?}");
    }
}

// ---- WP-D1-11: dev.faults.arm

mod fault_arm {
    use std::num::{NonZeroU32, NonZeroU64};

    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::envelope::{
        DEV_FAULTS_ARM_OP, DevFaultArm, DevFaultArmed, FaultAction, FaultArmState, FaultCleanup,
        FaultLifetime, FaultTarget, FaultTrigger, console_op_group, valid_error_code,
        valid_failpoint, valid_instance, valid_probability, valid_service,
    };
    use nv_stx_dcbor::DValue;
    use nv_stx_types::id::NodeId;

    fn node() -> NodeId {
        NodeId::from_bytes([0x42; 16]).unwrap()
    }

    fn arm() -> DevFaultArm {
        DevFaultArm {
            seq: NonZeroU32::new(7).unwrap(),
            failpoint: "io.w6.before_commit".to_owned(),
            target: FaultTarget {
                node_id: node(),
                service: "nv-stx-storage".to_owned(),
                instance: Some("w-1".to_owned()),
            },
            action: FaultAction::Delay { ms: 5 },
            trigger: FaultTrigger::Probability {
                p: "0.25".to_owned(),
                seed: 9,
            },
            lifetime: FaultLifetime {
                max_hits: 10,
                expires_ms: 60_000,
            },
            cleanup: FaultCleanup::OnSessionStop,
            selector: None,
            critical_keys: Vec::new(),
        }
    }

    /// S2.13 PR-3: key 8, the storage selector. ALLOW: it encodes to the reference map (key 8 = {1: ns, 2: bucket,
    /// 3: prefix}) and round trips; DENY: an empty or 1025-byte prefix, a short ID, an unknown nested key or a text
    /// prefix is refused. Its Debug prints the prefix's length, never its bytes.
    #[test]
    fn dev_fault_arm_selector_round_trips_and_is_bounded() {
        use nv_stx_console_proto::envelope::FaultSelector;
        use nv_stx_types::id::{BucketId, NamespaceId};
        let mut a = arm();
        a.selector = Some(FaultSelector {
            namespace_id: NamespaceId::from_bytes([0x4E; 16]).unwrap(),
            bucket_id: BucketId::from_bytes([0x14; 16]).unwrap(),
            key_prefix: b"fp-".to_vec(),
        });
        let sel = |ns: DValue, bk: DValue, p: DValue| map(vec![(1, ns), (2, bk), (3, p)]);
        let good = sel(
            DValue::Bytes(vec![0x4E; 16]),
            DValue::Bytes(vec![0x14; 16]),
            DValue::Bytes(b"fp-".to_vec()),
        );
        let mut reference = arm_value();
        reference.push((8, good));
        let enc = a.encode().unwrap();
        assert_eq!(enc, nv_stx_dcbor::encode(&map(reference)).unwrap());
        assert_eq!(DevFaultArm::decode(&enc).unwrap(), a);
        assert!(
            !format!("{:?}", a.selector).contains("102, 112"),
            "prefix bytes in Debug"
        );
        for bad in [
            sel(
                DValue::Bytes(vec![0x4E; 16]),
                DValue::Bytes(vec![0x14; 16]),
                DValue::Bytes(Vec::new()),
            ),
            sel(
                DValue::Bytes(vec![0x4E; 16]),
                DValue::Bytes(vec![0x14; 16]),
                DValue::Bytes(vec![b'k'; 1025]),
            ),
            sel(
                DValue::Bytes(vec![0x4E; 15]),
                DValue::Bytes(vec![0x14; 16]),
                DValue::Bytes(b"fp-".to_vec()),
            ),
            sel(
                DValue::Bytes(vec![0x4E; 16]),
                DValue::Bytes(vec![0x14; 16]),
                t("fp-"),
            ),
            map(vec![
                (1, DValue::Bytes(vec![0x4E; 16])),
                (2, DValue::Bytes(vec![0x14; 16])),
                (3, DValue::Bytes(b"fp-".to_vec())),
                (4, u(1)),
            ]),
        ] {
            let mut e = arm_value();
            e.push((8, bad.clone()));
            assert!(
                DevFaultArm::decode(&nv_stx_dcbor::encode(&map(e)).unwrap()).is_err(),
                "{bad:?}"
            );
        }
    }

    fn u(n: u64) -> DValue {
        DValue::Uint(n)
    }

    fn t(s: &str) -> DValue {
        DValue::Text(s.to_owned())
    }

    fn map(e: Vec<(u64, DValue)>) -> DValue {
        DValue::Map(e.into_iter().map(|(k, v)| (u(k), v)).collect())
    }

    /// The reference map of [`arm`], written from the section comment's key table (never through the body encoder).
    fn arm_value() -> Vec<(u64, DValue)> {
        vec![
            (1, u(7)),
            (2, t("io.w6.before_commit")),
            (
                3,
                map(vec![
                    (1, DValue::Bytes(vec![0x42; 16])),
                    (2, t("nv-stx-storage")),
                    (3, t("w-1")),
                ]),
            ),
            (4, map(vec![(1, u(1)), (2, u(5))])),
            (5, map(vec![(1, u(3)), (2, t("0.25")), (3, u(9))])),
            (6, map(vec![(1, u(10)), (2, u(60_000))])),
            (7, u(2)),
        ]
    }

    fn with(k: u64, v: Option<DValue>) -> Vec<u8> {
        let e: Vec<(u64, DValue)> = arm_value()
            .into_iter()
            .filter_map(|(i, x)| {
                if i == k {
                    v.clone().map(|v| (i, v))
                } else {
                    Some((i, x))
                }
            })
            .collect();
        nv_stx_dcbor::encode(&map(e)).unwrap()
    }

    /// ALLOW: the op carries group `dev`; the body encodes to the reference map byte for byte (CT-CON-44: one
    /// encoding), and every action, trigger and cleanup variant, with and without an instance, round trips
    /// byte-exactly at its bounds.
    #[test]
    fn dev_fault_arm_encodes_to_the_reference_and_every_variant_round_trips() {
        assert_eq!(console_op_group(DEV_FAULTS_ARM_OP), Some(ActionGroup::Dev));
        assert_eq!(
            arm().encode().unwrap(),
            nv_stx_dcbor::encode(&map(arm_value())).unwrap()
        );
        let actions = [
            FaultAction::Delay { ms: 1 },
            FaultAction::Delay { ms: 60_000 },
            FaultAction::Error {
                code: "IO_COMMIT_AMBIGUOUS".to_owned(),
            },
            FaultAction::KillProcess,
            FaultAction::DropConnection,
            FaultAction::ExhaustBudget {
                resource: "adm.credits".to_owned(),
            },
            FaultAction::WithholdDestination,
            FaultAction::Reorder { window: 1 },
            FaultAction::Reorder { window: 1024 },
            FaultAction::Crash,
        ];
        let triggers = [
            FaultTrigger::Always,
            FaultTrigger::Nth { n: 1 },
            FaultTrigger::Nth { n: 1_000_000 },
            FaultTrigger::Probability {
                p: "1".to_owned(),
                seed: u64::MAX,
            },
            FaultTrigger::Probability {
                p: "0.000001".to_owned(),
                seed: 0,
            },
            FaultTrigger::After { ms: 3_600_000 },
        ];
        for (i, action) in actions.iter().enumerate() {
            for trigger in &triggers {
                let mut f = arm();
                f.action = action.clone();
                f.trigger = trigger.clone();
                f.cleanup = if i % 2 == 0 {
                    FaultCleanup::Auto
                } else {
                    FaultCleanup::OnSessionStop
                };
                if i % 3 == 0 {
                    f.target.instance = None;
                }
                f.validate().unwrap();
                let b = f.encode().unwrap();
                let back = DevFaultArm::decode(&b).unwrap();
                assert_eq!(back, f);
                assert_eq!(back.encode().unwrap(), b);
            }
        }
    }

    /// The decoder leaves exactly two checks to the card, in its order: the lifetime bounds and the failpoint form
    /// (an out-of-bounds lifetime and a bad name decode and encode, and `validate` refuses them); everything else out
    /// of form or bounds is refused on decode and on encode.
    #[test]
    fn dev_fault_arm_leaves_the_lifetime_and_the_failpoint_to_the_card() {
        for (max_hits, expires_ms) in [(10, 0), (10, 3_600_001), (0, 60_000), (1_000_001, 60_000)] {
            let mut f = arm();
            f.lifetime = FaultLifetime {
                max_hits,
                expires_ms,
            };
            let back = DevFaultArm::decode(&f.encode().unwrap()).unwrap();
            assert!(!back.lifetime.within_bounds());
            assert_eq!(f.validate().unwrap_err().class(), "Rule");
        }
        for (max_hits, expires_ms) in [(1, 1), (1_000_000, 3_600_000)] {
            assert!(
                FaultLifetime {
                    max_hits,
                    expires_ms
                }
                .within_bounds()
            );
        }
        let mut f = arm();
        f.failpoint = "IO.before".to_owned();
        let back = DevFaultArm::decode(&f.encode().unwrap()).unwrap();
        assert!(!valid_failpoint(&back.failpoint));
        assert_eq!(f.validate().unwrap_err().class(), "Rule");
    }

    /// DENY on decode (each with its class) and, where the struct can express it, on encode: a `seq` of 0 or above
    /// `u32::MAX`, an all-zero node, a bad service or instance, an unknown action, trigger or cleanup code, an
    /// argument on a unit variant or missing on one that needs it, an argument out of bounds, a seed outside
    /// `probability`, a zero, over-precise or non-text `p`, an unknown key in a nested map, a missing key.
    #[test]
    fn dev_fault_arm_refuses_what_is_out_of_form() {
        let target = |e: Vec<(u64, DValue)>| Some(map(e));
        let tgt = |svc: DValue| target(vec![(1, DValue::Bytes(vec![0x42; 16])), (2, svc)]);
        for (k, v, class) in [
            (1, Some(u(0)), "Rule"),
            (1, Some(u(u64::from(u32::MAX) + 1)), "Rule"),
            (2, Some(u(1)), "Rule"),
            (
                3,
                target(vec![(1, DValue::Bytes(vec![0; 16])), (2, t("svc"))]),
                "Rule",
            ),
            (3, tgt(t("Svc")), "Rule"),
            (3, tgt(t("1svc")), "Rule"),
            (3, tgt(t(&"s".repeat(65))), "Rule"),
            (
                3,
                target(vec![
                    (1, DValue::Bytes(vec![0x42; 16])),
                    (2, t("svc")),
                    (3, t("W")),
                ]),
                "Rule",
            ),
            (
                3,
                target(vec![
                    (1, DValue::Bytes(vec![0x42; 16])),
                    (2, t("svc")),
                    (4, u(1)),
                ]),
                "UnknownKey",
            ),
            (4, Some(map(vec![(1, u(9))])), "Rule"),
            (4, Some(map(vec![(1, u(3)), (2, u(1))])), "Rule"),
            (4, Some(map(vec![(1, u(1))])), "Rule"),
            (4, Some(map(vec![(1, u(1)), (2, u(60_001))])), "Rule"),
            (4, Some(map(vec![(1, u(1)), (2, u(0))])), "Rule"),
            (4, Some(map(vec![(1, u(7)), (2, u(1025))])), "Rule"),
            (4, Some(map(vec![(1, u(2)), (2, t("io_x"))])), "Rule"),
            (4, Some(map(vec![(1, u(5)), (2, t("A"))])), "Rule"),
            (
                4,
                Some(map(vec![(1, u(1)), (2, u(5)), (3, u(1))])),
                "UnknownKey",
            ),
            (5, Some(map(vec![(1, u(5))])), "Rule"),
            (5, Some(map(vec![(1, u(1)), (2, u(1))])), "Rule"),
            (5, Some(map(vec![(1, u(2)), (2, u(1)), (3, u(1))])), "Rule"),
            (5, Some(map(vec![(1, u(3)), (2, t("0.5"))])), "Rule"),
            (
                5,
                Some(map(vec![(1, u(3)), (2, t("0")), (3, u(1))])),
                "Rule",
            ),
            (
                5,
                Some(map(vec![(1, u(3)), (2, t("1.0000001")), (3, u(1))])),
                "Rule",
            ),
            // a `p` that is not text (nvstx-dcbor-v1 has no float, so a number is never a probability)
            (5, Some(map(vec![(1, u(3)), (2, u(1)), (3, u(1))])), "Rule"),
            (5, Some(map(vec![(1, u(2)), (2, u(1_000_001))])), "Rule"),
            (5, Some(map(vec![(1, u(4)), (2, u(3_600_001))])), "Rule"),
            (
                6,
                Some(map(vec![(1, u(1)), (2, u(1)), (3, u(1))])),
                "UnknownKey",
            ),
            (6, Some(map(vec![(1, u(1))])), "Rule"),
            (7, Some(u(3)), "Rule"),
            (7, None, "Rule"),
            (4, None, "Rule"),
        ] {
            assert_eq!(
                DevFaultArm::decode(&with(k, v.clone()))
                    .unwrap_err()
                    .class(),
                class,
                "key {k} = {v:?}"
            );
        }
        // the encoder refuses what the decoder refuses
        let mut bad: Vec<DevFaultArm> = Vec::new();
        let mut f = arm();
        f.target.service = "Svc".to_owned();
        bad.push(f);
        let mut f = arm();
        f.target.instance = Some(String::new());
        bad.push(f);
        let mut f = arm();
        f.action = FaultAction::Delay { ms: 60_001 };
        bad.push(f);
        let mut f = arm();
        f.action = FaultAction::Error {
            code: "lower".to_owned(),
        };
        bad.push(f);
        let mut f = arm();
        f.trigger = FaultTrigger::Probability {
            p: "0.0".to_owned(),
            seed: 1,
        };
        bad.push(f);
        let mut f = arm();
        f.trigger = FaultTrigger::After { ms: 0 };
        bad.push(f);
        for f in bad {
            assert_eq!(f.encode().unwrap_err().class(), "Rule", "{f:?}");
        }
    }

    /// The validators the console's `D/faults` create uses (moved here, unchanged): both halves of each.
    #[test]
    fn the_fault_validators_keep_the_console_forms() {
        for ok in [
            "io.w6.before_commit",
            "a.b.c",
            "mgt.journal.after_persist_before_reply",
            "a1.b_2.c3",
        ] {
            assert!(valid_failpoint(ok), "{ok}");
        }
        let long = |mid: usize| format!("{}.{}.c", "a".repeat(64), "b".repeat(mid));
        assert!(valid_failpoint(&long(61)));
        for bad in [
            "io.before".to_owned(),
            "a.b.c.d".to_owned(),
            "IO.w6.x".to_owned(),
            "1o.w6.x".to_owned(),
            "io..x".to_owned(),
            "io.w6.x-y".to_owned(),
            String::new(),
            long(62),
            format!("{}.b.c", "a".repeat(65)),
        ] {
            assert!(!valid_failpoint(&bad), "{bad}");
        }
        assert!(valid_service("nv-stx-provider@cp-019") && !valid_service("-svc"));
        assert!(valid_instance("0.w_1-x") && !valid_instance("W"));
        assert!(
            valid_error_code("ERR_X1") && !valid_error_code("1ERR") && !valid_error_code("err")
        );
        for ok in ["1", "1.0", "1.000000", "0.5", "0.000001"] {
            assert!(valid_probability(ok), "{ok}");
        }
        for bad in [
            "0",
            "0.0",
            "0.000000",
            "1.0000001",
            "0.1234567",
            "1.1",
            "2",
            ".5",
            "0.",
            "-0.5",
            "0.5e0",
        ] {
            assert!(!valid_probability(bad), "{bad}");
        }
    }

    /// The answer: ALLOW a byte-exact round trip to the reference map; DENY (`Rule`) an `armed_id` of 0, an
    /// `expires_in_ms` above 3 600 000 (on decode and on encode), an unknown state and a missing key.
    #[test]
    fn dev_fault_armed_round_trips_and_refuses_out_of_range() {
        let a = DevFaultArmed {
            armed_id: NonZeroU64::new(3).unwrap(),
            expires_in_ms: 3_600_000,
            state: FaultArmState::Armed,
            critical_keys: Vec::new(),
        };
        let b = a.encode().unwrap();
        assert_eq!(
            b,
            nv_stx_dcbor::encode(&map(vec![(1, u(3)), (2, u(3_600_000)), (3, u(1))])).unwrap()
        );
        assert_eq!(DevFaultArmed::decode(&b).unwrap(), a);
        let mut over = a.clone();
        over.expires_in_ms = 3_600_001;
        assert_eq!(over.encode().unwrap_err().class(), "Rule");
        for e in [
            vec![(1, u(0)), (2, u(1)), (3, u(1))],
            vec![(1, u(1)), (2, u(3_600_001)), (3, u(1))],
            vec![(1, u(1)), (2, u(1)), (3, u(2))],
            vec![(1, u(1)), (3, u(1))],
        ] {
            let raw = nv_stx_dcbor::encode(&map(e.clone())).unwrap();
            assert_eq!(
                DevFaultArmed::decode(&raw).unwrap_err().class(),
                "Rule",
                "{e:?}"
            );
        }
    }
}

// ---- WP-D1-04 task 5: dev.workspace.reset|reseed

mod workspace_reset {
    use std::num::NonZeroU64;

    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::envelope::{
        DEV_WORKSPACE_RESEED_OP, DEV_WORKSPACE_RESET_OP, DevWorkspaceReset, DevWorkspaceResult,
        console_op_group,
    };
    use nv_stx_dcbor::DValue;

    fn map(e: Vec<(u64, DValue)>) -> Vec<u8> {
        nv_stx_dcbor::encode(&DValue::Map(
            e.into_iter().map(|(k, v)| (DValue::Uint(k), v)).collect(),
        ))
        .unwrap()
    }

    /// ALLOW: both ops carry group `dev`; each body encodes to the reference map byte for byte (written from the key
    /// table, never through the encoder) and round trips.
    #[test]
    fn workspace_bodies_encode_to_the_reference_and_round_trip() {
        for op in [DEV_WORKSPACE_RESET_OP, DEV_WORKSPACE_RESEED_OP] {
            assert_eq!(console_op_group(op), Some(ActionGroup::Dev), "{op}");
        }
        let req = DevWorkspaceReset {
            generation: NonZeroU64::new(2).unwrap(),
            critical_keys: Vec::new(),
        };
        let b = req.encode().unwrap();
        assert_eq!(b, map(vec![(1, DValue::Uint(2))]));
        assert_eq!(DevWorkspaceReset::decode(&b).unwrap(), req);
        let res = DevWorkspaceResult {
            generation: NonZeroU64::new(u64::MAX).unwrap(),
            faults_cleared: 3,
            fixtures_reseeded: 0,
            critical_keys: Vec::new(),
        };
        let b = res.encode().unwrap();
        assert_eq!(
            b,
            map(vec![
                (1, DValue::Uint(u64::MAX)),
                (2, DValue::Uint(3)),
                (3, DValue::Uint(0))
            ])
        );
        assert_eq!(DevWorkspaceResult::decode(&b).unwrap(), res);
    }

    /// DENY: a generation of 0 or 1, a missing key, an unknown critical key or a text generation is refused by the decoder,
    /// and generation 1 by the encoder too.
    #[test]
    fn a_workspace_body_out_of_its_rules_is_refused() {
        for bad in [
            map(vec![(1, DValue::Uint(0))]),
            map(vec![(1, DValue::Uint(1))]),
            map(vec![]),
            map(vec![
                (0, DValue::Array(vec![DValue::Uint(2)])),
                (1, DValue::Uint(2)),
            ]),
            map(vec![(1, DValue::Text("2".to_owned()))]),
        ] {
            assert!(DevWorkspaceReset::decode(&bad).is_err(), "{bad:02x?}");
        }
        assert!(
            DevWorkspaceReset {
                generation: NonZeroU64::new(1).unwrap(),
                critical_keys: Vec::new(),
            }
            .encode()
            .is_err()
        );
        for bad in [
            map(vec![(1, DValue::Uint(2)), (2, DValue::Uint(0))]),
            map(vec![
                (1, DValue::Uint(0)),
                (2, DValue::Uint(0)),
                (3, DValue::Uint(0)),
            ]),
        ] {
            assert!(DevWorkspaceResult::decode(&bad).is_err(), "{bad:02x?}");
        }
    }
}

// ---- S2.13 WP-D1-13: dev.faults.disarm

mod fault_disarm {
    use std::num::NonZeroU32;

    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::envelope::{
        DEV_FAULTS_DISARM_OP, DevFaultDisarm, DevFaultDisarmed, FaultDisarmState, console_op_group,
    };
    use nv_stx_dcbor::DValue;

    fn map(e: Vec<(u64, DValue)>) -> Vec<u8> {
        nv_stx_dcbor::encode(&DValue::Map(
            e.into_iter().map(|(k, v)| (DValue::Uint(k), v)).collect(),
        ))
        .unwrap()
    }

    /// ALLOW: the op carries group `dev`; both bodies encode to the reference map byte for byte (written from the
    /// section comment's key table, never through the encoder) and round trip, every state at both `seq` bounds.
    #[test]
    fn disarm_bodies_encode_to_the_reference_and_round_trip() {
        assert_eq!(
            console_op_group(DEV_FAULTS_DISARM_OP),
            Some(ActionGroup::Dev)
        );
        for seq in [1, u32::MAX] {
            let d = DevFaultDisarm {
                seq: NonZeroU32::new(seq).unwrap(),
                critical_keys: Vec::new(),
            };
            let want = map(vec![(1, DValue::Uint(u64::from(seq)))]);
            assert_eq!(d.encode().unwrap(), want, "seq {seq}");
            assert_eq!(DevFaultDisarm::decode(&want).unwrap(), d);
        }
        for (state, code, hits) in [
            (FaultDisarmState::Disarmed, 1, 3),
            (FaultDisarmState::Ended, 2, 1_000_000),
            (FaultDisarmState::Absent, 3, 0),
        ] {
            let a = DevFaultDisarmed {
                state,
                hits,
                critical_keys: Vec::new(),
            };
            let want = map(vec![(1, DValue::Uint(code)), (2, DValue::Uint(hits))]);
            assert_eq!(a.encode().unwrap(), want, "{state:?}");
            assert_eq!(DevFaultDisarmed::decode(&want).unwrap(), a);
        }
    }

    /// DENY: a `seq` of 0 or above `u32::MAX`, a missing or text `seq`, an unknown critical key; an unknown state, a
    /// missing key, hits on an absent entry (both directions) are refused.
    #[test]
    fn disarm_bodies_out_of_form_are_refused() {
        for bad in [
            map(vec![(1, DValue::Uint(0))]),
            map(vec![(1, DValue::Uint(u64::from(u32::MAX) + 1))]),
            map(vec![]),
            map(vec![(1, DValue::Text("1".to_owned()))]),
            map(vec![
                (0, DValue::Array(vec![DValue::Uint(2)])),
                (1, DValue::Uint(1)),
            ]),
        ] {
            assert!(DevFaultDisarm::decode(&bad).is_err(), "{bad:02x?}");
        }
        for bad in [
            map(vec![(1, DValue::Uint(0)), (2, DValue::Uint(0))]),
            map(vec![(1, DValue::Uint(4)), (2, DValue::Uint(0))]),
            map(vec![(1, DValue::Uint(1))]),
            map(vec![(2, DValue::Uint(0))]),
            map(vec![(1, DValue::Uint(3)), (2, DValue::Uint(1))]),
        ] {
            assert!(DevFaultDisarmed::decode(&bad).is_err(), "{bad:02x?}");
        }
        assert!(
            DevFaultDisarmed {
                state: FaultDisarmState::Absent,
                hits: 1,
                critical_keys: Vec::new(),
            }
            .encode()
            .is_err()
        );
    }
}

// ---- S2.11 slice 2, WP-D1-11: dev.dumps.capture and dev.dumps.list

mod dumps {
    use std::num::NonZeroU64;

    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::cbor::BodyError;
    use nv_stx_console_proto::envelope::{
        CaptureKind, DEV_DUMPS_CAPTURE_OP, DEV_DUMPS_FETCH_OP, DEV_DUMPS_LIST_OP,
        DEV_PROFILES_START_OP, DevDump, DevDumpCapture, DevDumpCaptured, DevDumpChunk,
        DevDumpFetch, DevDumps, DevProfileStart, DevProfileStarted, MAX_DEV_DUMP_CHUNK,
        MAX_DEV_DUMPS, MAX_DEV_PROFILE_HZ, MAX_DEV_PROFILE_SECONDS, console_op_group,
    };
    use nv_stx_dcbor::DValue;
    use nv_stx_types::id::{CaptureId, InstallationId};

    fn u(n: u64) -> DValue {
        DValue::Uint(n)
    }

    fn t(s: &str) -> DValue {
        DValue::Text(s.to_owned())
    }

    fn b(x: &[u8]) -> DValue {
        DValue::Bytes(x.to_vec())
    }

    fn map(e: Vec<(u64, DValue)>) -> DValue {
        DValue::Map(e.into_iter().map(|(k, v)| (u(k), v)).collect())
    }

    fn enc(e: Vec<(u64, DValue)>) -> Vec<u8> {
        nv_stx_dcbor::encode(&map(e)).unwrap()
    }

    /// A capture ID whose last byte is `n` (never all-zero for `n` >= 1).
    fn cp(n: u8) -> [u8; 16] {
        let mut x = [0x0c; 16];
        x[15] = n;
        x
    }

    fn dump(n: u8) -> DevDump {
        DevDump {
            capture_id: CaptureId::from_bytes(cp(n)).unwrap(),
            installation_id: InstallationId::from_bytes([0x1a; 16]).unwrap(),
            instance: "cp-023".to_owned(),
            size: 4096,
            truncated_bytes: 0,
            unreadable_segments: 2,
            development_epoch: NonZeroU64::new(5).unwrap(),
            kind: CaptureKind::Core,
        }
    }

    /// The reference map of [`dump`], written from the section comment's key table (never through the body encoder).
    fn dump_value(n: u8) -> Vec<(u64, DValue)> {
        vec![
            (1, b(&cp(n))),
            (2, b(&[0x1a; 16])),
            (3, t("cp-023")),
            (4, u(4096)),
            (5, u(0)),
            (6, u(2)),
            (7, u(5)),
            (8, t("core")),
        ]
    }

    /// One dump entry with key `k` replaced by `v` (or dropped for `None`).
    fn dump_with(n: u8, k: u64, v: Option<DValue>) -> DValue {
        map(dump_value(n)
            .into_iter()
            .filter_map(|(i, x)| {
                if i == k {
                    v.clone().map(|v| (i, v))
                } else {
                    Some((i, x))
                }
            })
            .collect())
    }

    fn list(entries: Vec<DValue>, omitted: u64, extra: Vec<(u64, DValue)>) -> Vec<u8> {
        let mut m = vec![(1, DValue::Array(entries)), (2, u(omitted))];
        m.extend(extra);
        enc(m)
    }

    /// ALLOW and DENY of `dev.profiles.start` (S2.11 slice 3): group `dev`; the request and its answer encode to the
    /// reference map and round trip, the bounds themselves accepted; seconds 0 or above 5, hz 0 or above 999, a
    /// missing key and a 31-byte digest are refused (`Rule`, on decode and on encode); an unknown critical key is
    /// refused.
    #[test]
    fn profile_start_bodies_encode_to_the_reference_and_refuse_bad_bounds() {
        assert_eq!(DEV_PROFILES_START_OP, "dev.profiles.start");
        assert_eq!(
            console_op_group(DEV_PROFILES_START_OP),
            Some(ActionGroup::Dev)
        );
        assert_eq!((MAX_DEV_PROFILE_SECONDS, MAX_DEV_PROFILE_HZ), (5, 999));
        let req = DevProfileStart {
            installation_id: InstallationId::from_bytes([0x1a; 16]).unwrap(),
            seconds: 5,
            hz: 999,
            critical_keys: Vec::new(),
        };
        let want = enc(vec![(1, b(&[0x1a; 16])), (2, u(5)), (3, u(999))]);
        assert_eq!(req.encode().unwrap(), want);
        assert_eq!(DevProfileStart::decode(&want).unwrap(), req);
        let low = DevProfileStart {
            seconds: 1,
            hz: 1,
            ..req.clone()
        };
        assert_eq!(
            DevProfileStart::decode(&low.encode().unwrap()).unwrap(),
            low
        );
        let ans = DevProfileStarted {
            capture_id: CaptureId::from_bytes(cp(3)).unwrap(),
            size: 4096,
            sha256: [0x5a; 32],
            seconds: 2,
            hz: 99,
            critical_keys: Vec::new(),
        };
        let want = enc(vec![
            (1, b(&cp(3))),
            (2, u(4096)),
            (3, b(&[0x5a; 32])),
            (4, u(2)),
            (5, u(99)),
        ]);
        assert_eq!(ans.encode().unwrap(), want);
        assert_eq!(DevProfileStarted::decode(&want).unwrap(), ans);
        for (s, h) in [(0, 99), (6, 99), (2, 0), (2, 1000)] {
            let bad = enc(vec![(1, b(&[0x1a; 16])), (2, u(s)), (3, u(h))]);
            assert_eq!(
                DevProfileStart::decode(&bad).unwrap_err().class(),
                "Rule",
                "{s} {h}"
            );
            let r = DevProfileStart {
                seconds: s,
                hz: h,
                ..req.clone()
            };
            assert_eq!(r.encode().unwrap_err().class(), "Rule", "{s} {h}");
            let a = DevProfileStarted {
                seconds: s,
                hz: h,
                ..ans.clone()
            };
            assert_eq!(a.encode().unwrap_err().class(), "Rule", "{s} {h}");
            let bad = enc(vec![
                (1, b(&cp(3))),
                (2, u(4096)),
                (3, b(&[0x5a; 32])),
                (4, u(s)),
                (5, u(h)),
            ]);
            assert_eq!(
                DevProfileStarted::decode(&bad).unwrap_err().class(),
                "Rule",
                "{s} {h}"
            );
        }
        for missing in [
            enc(vec![(2, u(5)), (3, u(9))]),
            enc(vec![(1, b(&[0x1a; 16])), (3, u(9))]),
            enc(vec![(1, b(&[0x1a; 16])), (2, u(5))]),
            enc(vec![(1, b(&[0x1a; 15])), (2, u(5)), (3, u(9))]),
        ] {
            assert_eq!(
                DevProfileStart::decode(&missing).unwrap_err().class(),
                "Rule"
            );
        }
        let short = enc(vec![
            (1, b(&cp(3))),
            (2, u(4096)),
            (3, b(&[0x5a; 31])),
            (4, u(2)),
            (5, u(99)),
        ]);
        assert_eq!(
            DevProfileStarted::decode(&short).unwrap_err().class(),
            "Rule"
        );
        let crit = enc(vec![
            (0, DValue::Array(vec![u(9)])),
            (1, b(&[0x1a; 16])),
            (2, u(5)),
            (3, u(9)),
        ]);
        assert_eq!(
            DevProfileStart::decode(&crit).unwrap_err(),
            BodyError::UnknownCriticalKey(9)
        );
    }

    /// ALLOW and DENY of `dev.dumps.fetch` (S2.11 slice 2b): group `dev`; the request and the chunk encode to the
    /// reference map and round trip; a length of 0 or above 61440, data above 61440 bytes and a digest anywhere but at
    /// offset 0 (or none there) are refused.
    #[test]
    fn dump_fetch_bodies_encode_to_the_reference_and_refuse_bad_bounds() {
        assert_eq!(DEV_DUMPS_FETCH_OP, "dev.dumps.fetch");
        assert_eq!(console_op_group(DEV_DUMPS_FETCH_OP), Some(ActionGroup::Dev));
        assert_eq!(MAX_DEV_DUMP_CHUNK, 61_440);
        let req = DevDumpFetch {
            capture_id: CaptureId::from_bytes(cp(1)).unwrap(),
            offset: u64::MAX,
            length: MAX_DEV_DUMP_CHUNK,
            critical_keys: Vec::new(),
        };
        let want = enc(vec![(1, b(&cp(1))), (2, u(u64::MAX)), (3, u(61_440))]);
        assert_eq!(req.encode().unwrap(), want);
        assert_eq!(DevDumpFetch::decode(&want).unwrap(), req);
        for bad in [0, 61_441] {
            let r = DevDumpFetch {
                length: bad,
                ..req.clone()
            };
            assert!(matches!(r.encode(), Err(BodyError::Rule(_))), "{bad}");
            let w = enc(vec![(1, b(&cp(1))), (2, u(0)), (3, u(bad))]);
            assert!(
                matches!(DevDumpFetch::decode(&w), Err(BodyError::Rule(_))),
                "{bad}"
            );
        }
        let first = DevDumpChunk {
            offset: 0,
            data: vec![7; 61_440],
            total: 1 << 29,
            sha256: Some([0xe3; 32]),
            critical_keys: Vec::new(),
        };
        let want = enc(vec![
            (1, u(0)),
            (2, b(&[7; 61_440])),
            (3, u(1 << 29)),
            (4, b(&[0xe3; 32])),
        ]);
        assert_eq!(first.encode().unwrap(), want);
        assert_eq!(DevDumpChunk::decode(&want).unwrap(), first);
        let later = DevDumpChunk {
            offset: 61_440,
            data: Vec::new(),
            sha256: None,
            ..first.clone()
        };
        let want = enc(vec![(1, u(61_440)), (2, b(&[])), (3, u(1 << 29))]);
        assert_eq!(later.encode().unwrap(), want);
        assert_eq!(DevDumpChunk::decode(&want).unwrap(), later);
        for bad in [
            DevDumpChunk {
                data: vec![0; 61_441],
                ..first.clone()
            },
            DevDumpChunk {
                sha256: None,
                ..first.clone()
            },
            DevDumpChunk {
                sha256: Some([1; 32]),
                ..later.clone()
            },
        ] {
            assert!(matches!(bad.encode(), Err(BodyError::Rule(_))));
        }
        let w = enc(vec![(1, u(5)), (2, b(&[])), (3, u(9)), (4, b(&[1; 32]))]);
        assert!(matches!(DevDumpChunk::decode(&w), Err(BodyError::Rule(_))));
    }

    /// ALLOW: both ops carry group `dev`; the capture request and its answer encode to the reference map byte for byte
    /// (written from the key table, never through the encoder) and round trip, at the u64 bounds.
    #[test]
    fn dump_capture_bodies_encode_to_the_reference_and_round_trip() {
        assert_eq!(DEV_DUMPS_CAPTURE_OP, "dev.dumps.capture");
        assert_eq!(DEV_DUMPS_LIST_OP, "dev.dumps.list");
        for op in [DEV_DUMPS_CAPTURE_OP, DEV_DUMPS_LIST_OP] {
            assert_eq!(console_op_group(op), Some(ActionGroup::Dev), "{op}");
        }
        let req = DevDumpCapture {
            installation_id: InstallationId::from_bytes([0x1a; 16]).unwrap(),
            critical_keys: Vec::new(),
        };
        let want = enc(vec![(1, b(&[0x1a; 16]))]);
        assert_eq!(req.encode().unwrap(), want);
        assert_eq!(DevDumpCapture::decode(&want).unwrap(), req);
        for (size, truncated) in [(0, 0), (u64::MAX, u64::MAX), (1 << 30, 7)] {
            let a = DevDumpCaptured {
                capture_id: CaptureId::from_bytes(cp(1)).unwrap(),
                size,
                sha256: [0xe3; 32],
                truncated_bytes: truncated,
                critical_keys: Vec::new(),
            };
            let want = enc(vec![
                (1, b(&cp(1))),
                (2, u(size)),
                (3, b(&[0xe3; 32])),
                (4, u(truncated)),
            ]);
            assert_eq!(a.encode().unwrap(), want, "{size} {truncated}");
            assert_eq!(DevDumpCaptured::decode(&want).unwrap(), a);
        }
        // ALLOW: an unlisted top-level key is ignored
        let wide = enc(vec![(1, b(&[0x1a; 16])), (5, u(1))]);
        assert_eq!(DevDumpCapture::decode(&wide).unwrap(), req);
    }

    /// DENY: a capture request with an unknown critical key, a 15-byte or all-zero installation ID, a text ID or no
    /// key 1; an answer with a 15-byte or all-zero capture ID, a 31-byte digest, a text size or a missing key. An
    /// unknown critical key is refused on encode as well.
    #[test]
    fn dump_capture_bodies_out_of_form_are_refused() {
        let crit = enc(vec![(0, DValue::Array(vec![u(2)])), (1, b(&[0x1a; 16]))]);
        assert_eq!(
            DevDumpCapture::decode(&crit).unwrap_err(),
            BodyError::UnknownCriticalKey(2)
        );
        for bad in [
            enc(vec![(1, b(&[0x1a; 15]))]),
            enc(vec![(1, b(&[0; 16]))]),
            enc(vec![(1, t("in_x"))]),
            enc(vec![]),
        ] {
            assert_eq!(
                DevDumpCapture::decode(&bad).unwrap_err().class(),
                "Rule",
                "{bad:02x?}"
            );
        }
        assert_eq!(
            DevDumpCapture {
                installation_id: InstallationId::from_bytes([0x1a; 16]).unwrap(),
                critical_keys: vec![2],
            }
            .encode()
            .unwrap_err(),
            BodyError::UnknownCriticalKey(2)
        );
        let good = || vec![(1, b(&cp(1))), (2, u(1)), (3, b(&[0xe3; 32])), (4, u(0))];
        let with = |k: u64, v: Option<DValue>| {
            enc(good()
                .into_iter()
                .filter_map(|(i, x)| {
                    if i == k {
                        v.clone().map(|v| (i, v))
                    } else {
                        Some((i, x))
                    }
                })
                .collect())
        };
        assert!(DevDumpCaptured::decode(&with(0, None)).is_ok());
        for (k, v) in [
            (1, Some(b(&[0x0c; 15]))),
            (1, Some(b(&[0; 16]))),
            (3, Some(b(&[0xe3; 31]))),
            (2, Some(t("1"))),
            (4, Some(t("0"))),
            (1, None),
            (2, None),
            (3, None),
            (4, None),
        ] {
            assert_eq!(
                DevDumpCaptured::decode(&with(k, v.clone()))
                    .unwrap_err()
                    .class(),
                "Rule",
                "key {k} = {v:?}"
            );
        }
        let mut crit = good();
        crit.insert(0, (0, DValue::Array(vec![u(9)])));
        assert_eq!(
            DevDumpCaptured::decode(&enc(crit)).unwrap_err(),
            BodyError::UnknownCriticalKey(9)
        );
    }

    /// ALLOW: a two-entry list and the empty one encode to the reference map byte for byte and round trip; an
    /// unlisted top-level key and an entry key above 7 are ignored (R-C1).
    #[test]
    fn dev_dumps_round_trip_byte_exactly() {
        let x = DevDumps {
            dumps: vec![
                dump(1),
                DevDump {
                    instance: "cp-005".to_owned(),
                    size: u64::MAX,
                    truncated_bytes: 9,
                    unreadable_segments: 0,
                    development_epoch: NonZeroU64::new(u64::MAX).unwrap(),
                    kind: CaptureKind::Profile,
                    ..dump(2)
                },
            ],
            omitted: 3,
            critical_keys: Vec::new(),
        };
        let want = list(
            vec![
                map(dump_value(1)),
                map(vec![
                    (1, b(&cp(2))),
                    (2, b(&[0x1a; 16])),
                    (3, t("cp-005")),
                    (4, u(u64::MAX)),
                    (5, u(9)),
                    (6, u(0)),
                    (7, u(u64::MAX)),
                    (8, t("profile")),
                ]),
            ],
            3,
            vec![],
        );
        assert_eq!(x.encode().unwrap(), want);
        assert_eq!(DevDumps::decode(&want).unwrap(), x);
        let empty = DevDumps::default();
        assert_eq!(empty.encode().unwrap(), list(vec![], 0, vec![]));
        assert_eq!(DevDumps::decode(&list(vec![], 0, vec![])).unwrap(), empty);
        let mut wide = dump_value(1);
        wide.push((9, u(1)));
        let ignored = list(vec![map(wide)], 0, vec![(9, u(1))]);
        assert_eq!(DevDumps::decode(&ignored).unwrap().dumps, vec![dump(1)]);
        // S2.11 slice 3: an entry without key 8 (an older card) is a core dump
        let mut old = dump_value(1);
        old.pop();
        assert_eq!(
            DevDumps::decode(&list(vec![map(old)], 0, vec![]))
                .unwrap()
                .dumps,
            vec![dump(1)]
        );
        // the bound itself is accepted
        let full: Vec<DValue> = (1..=MAX_DEV_DUMPS)
            .map(|i| map(dump_value(u8::try_from(i).unwrap())))
            .collect();
        assert_eq!(
            DevDumps::decode(&list(full, 0, vec![]))
                .unwrap()
                .dumps
                .len(),
            MAX_DEV_DUMPS
        );
    }

    /// DENY: an unknown critical key (`UnknownCriticalKey`, on decode and on encode); key 0 or a text key in an entry
    /// (`UnknownKey`); a missing key, entries out of order or repeated, more than `MAX_DEV_DUMPS` entries, a bad
    /// instance, a 15-byte or all-zero ID, a development epoch of 0 (`Rule`, on decode and, where the struct can
    /// express it, on encode).
    #[test]
    fn dev_dumps_out_of_form_are_refused() {
        let crit = list(
            vec![map(dump_value(1))],
            0,
            vec![(0, DValue::Array(vec![u(3)]))],
        );
        assert_eq!(
            DevDumps::decode(&crit).unwrap_err(),
            BodyError::UnknownCriticalKey(3)
        );
        let bad_crit = DevDumps {
            dumps: vec![dump(1)],
            omitted: 0,
            critical_keys: vec![3],
        };
        assert_eq!(
            bad_crit.encode().unwrap_err(),
            BodyError::UnknownCriticalKey(3)
        );
        for k in [u(0), t("x")] {
            let mut e: Vec<(DValue, DValue)> =
                dump_value(1).into_iter().map(|(i, v)| (u(i), v)).collect();
            e.push((k.clone(), u(1)));
            assert_eq!(
                DevDumps::decode(&list(vec![DValue::Map(e)], 0, vec![])).unwrap_err(),
                BodyError::UnknownKey,
                "{k:?}"
            );
        }
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("no key 1", enc(vec![(2, u(0))])),
            ("no key 2", enc(vec![(1, DValue::Array(vec![]))])),
            ("no instance", list(vec![dump_with(1, 3, None)], 0, vec![])),
            (
                "no development_epoch",
                list(vec![dump_with(1, 7, None)], 0, vec![]),
            ),
            (
                "15-byte capture_id",
                list(vec![dump_with(1, 1, Some(b(&[0x0c; 15])))], 0, vec![]),
            ),
            (
                "all-zero capture_id",
                list(vec![dump_with(1, 1, Some(b(&[0; 16])))], 0, vec![]),
            ),
            (
                "15-byte installation_id",
                list(vec![dump_with(1, 2, Some(b(&[0x1a; 15])))], 0, vec![]),
            ),
            (
                "all-zero installation_id",
                list(vec![dump_with(1, 2, Some(b(&[0; 16])))], 0, vec![]),
            ),
            (
                "bad instance",
                list(vec![dump_with(1, 3, Some(t("CP-023")))], 0, vec![]),
            ),
            (
                "empty instance",
                list(vec![dump_with(1, 3, Some(t("")))], 0, vec![]),
            ),
            (
                "text size",
                list(vec![dump_with(1, 4, Some(t("1")))], 0, vec![]),
            ),
            (
                "epoch 0",
                list(vec![dump_with(1, 7, Some(u(0)))], 0, vec![]),
            ),
            (
                "out of order",
                list(vec![map(dump_value(2)), map(dump_value(1))], 0, vec![]),
            ),
            (
                "repeated",
                list(vec![map(dump_value(1)), map(dump_value(1))], 0, vec![]),
            ),
            (
                "too many",
                list(
                    (1..=MAX_DEV_DUMPS + 1)
                        .map(|i| map(dump_value(u8::try_from(i).unwrap())))
                        .collect(),
                    0,
                    vec![],
                ),
            ),
        ];
        for (what, raw) in cases {
            assert_eq!(
                DevDumps::decode(&raw).unwrap_err().class(),
                "Rule",
                "{what}"
            );
        }
        // S2.11 slice 3: a kind that is not "core" or "profile", or not text
        for k in [t("heap"), t("Core"), u(1)] {
            let raw = list(vec![dump_with(1, 8, Some(k.clone()))], 0, vec![]);
            assert_eq!(DevDumps::decode(&raw).unwrap_err().class(), "Rule", "{k:?}");
        }
        let bad_instance = DevDump {
            instance: "CP-023".to_owned(),
            ..dump(1)
        };
        for bad in [
            vec![dump(2), dump(1)],
            vec![dump(1), dump(1)],
            vec![bad_instance],
            (1..=MAX_DEV_DUMPS + 1)
                .map(|i| dump(u8::try_from(i).unwrap()))
                .collect(),
        ] {
            let d = DevDumps {
                dumps: bad,
                omitted: 0,
                critical_keys: Vec::new(),
            };
            assert_eq!(d.encode().unwrap_err().class(), "Rule", "{d:?}");
        }
    }
}

// ---- S2.13 PR-4, WP-D1-13: dev.bundles.capture

mod bundles {
    use std::num::{NonZeroU32, NonZeroU64};

    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::cbor::BodyError;
    use nv_stx_console_proto::envelope::{
        DEV_BUNDLES_CAPTURE_OP, DevBundleContribution, DevBundleFault, DevBundleInstalled,
        DevBundlePlatform, MAX_DEV_BUNDLE_FAULTS, MAX_DEV_BUNDLE_INSTALLED, MAX_DEV_BUNDLE_TEXT,
        console_op_group, valid_bundle_text,
    };
    use nv_stx_dcbor::DValue;
    use nv_stx_types::ArtifactDigest;

    fn u(n: u64) -> DValue {
        DValue::Uint(n)
    }

    fn t(s: &str) -> DValue {
        DValue::Text(s.to_owned())
    }

    fn b(x: &[u8]) -> DValue {
        DValue::Bytes(x.to_vec())
    }

    fn map(e: Vec<(u64, DValue)>) -> DValue {
        DValue::Map(e.into_iter().map(|(k, v)| (u(k), v)).collect())
    }

    fn enc(e: Vec<(u64, DValue)>) -> Vec<u8> {
        nv_stx_dcbor::encode(&map(e)).unwrap()
    }

    /// `e` with key `k` replaced by `v` (or dropped for `None`).
    fn with(e: Vec<(u64, DValue)>, k: u64, v: Option<DValue>) -> Vec<(u64, DValue)> {
        e.into_iter()
            .filter_map(|(i, x)| {
                if i == k {
                    v.clone().map(|v| (i, v))
                } else {
                    Some((i, x))
                }
            })
            .collect()
    }

    /// fsp01's card facts (the BOM `c2bd9cec…`'s values, written out here).
    fn card() -> DevBundlePlatform {
        DevBundlePlatform {
            card_slug: Some("bf3-b3220".to_owned()),
            part_number: Some("900-9D3B6-00CV-AA0".to_owned()),
            psid: Some("MT_0000000884".to_owned()),
            firmware: Some("32.50.1002".to_owned()),
            bsp: Some("4.16.0.14075".to_owned()),
            doca: Some("3.5.0098".to_owned()),
            kernel: "6.8.0-1030-bluefield".to_owned(),
            execution_mode: Some("dpu".to_owned()),
            bom_digest: [0xc2; 32],
        }
    }

    fn card_value() -> Vec<(u64, DValue)> {
        vec![
            (1, t("bf3-b3220")),
            (2, t("900-9D3B6-00CV-AA0")),
            (3, t("MT_0000000884")),
            (4, t("32.50.1002")),
            (5, t("4.16.0.14075")),
            (6, t("3.5.0098")),
            (7, t("6.8.0-1030-bluefield")),
            (8, t("dpu")),
            (9, b(&[0xc2; 32])),
        ]
    }

    fn installed(instance: &str) -> DevBundleInstalled {
        DevBundleInstalled {
            instance: instance.to_owned(),
            artifact: ArtifactDigest([0xa7; 32]),
            generation: 3,
            state: "active".to_owned(),
        }
    }

    fn installed_value(instance: &str) -> Vec<(u64, DValue)> {
        vec![
            (1, t(instance)),
            (2, b(&[0xa7; 32])),
            (3, u(3)),
            (4, t("active")),
        ]
    }

    fn fault(seq: u32) -> DevBundleFault {
        DevBundleFault {
            seq: NonZeroU32::new(seq).unwrap(),
            failpoint: "mgt.journal.before_fsync".to_owned(),
            hits: 2,
        }
    }

    fn fault_value(seq: u32) -> Vec<(u64, DValue)> {
        vec![
            (1, u(u64::from(seq))),
            (2, t("mgt.journal.before_fsync")),
            (3, u(2)),
        ]
    }

    fn contribution() -> DevBundleContribution {
        DevBundleContribution {
            development_epoch: NonZeroU64::new(2).unwrap(),
            loaded_core: Some(ArtifactDigest([0x1c; 32])),
            core_generation: 4,
            platform: card(),
            installed: vec![installed("cp-005"), installed("cp-023")],
            faults: vec![fault(1), fault(7)],
            critical_keys: Vec::new(),
        }
    }

    /// The reference map of [`contribution`], written from the section comment's key table (never through the encoder).
    fn contribution_value() -> Vec<(u64, DValue)> {
        vec![
            (1, u(2)),
            (2, b(&[0x1c; 32])),
            (3, u(4)),
            (4, map(card_value())),
            (
                5,
                DValue::Array(vec![
                    map(installed_value("cp-005")),
                    map(installed_value("cp-023")),
                ]),
            ),
            (
                6,
                DValue::Array(vec![map(fault_value(1)), map(fault_value(7))]),
            ),
        ]
    }

    /// ALLOW: the op is a `dev` group op; a card's contribution and a generic host's (no card fields, no DOCA, no
    /// loaded core, empty lists) encode to the reference map byte for byte and round trip; full lists at the bounds and
    /// 128-byte texts round trip; an unlisted top-level key and a nested key above its table are ignored (R-C1).
    #[test]
    fn bundle_contributions_encode_to_the_reference_and_round_trip() {
        assert_eq!(DEV_BUNDLES_CAPTURE_OP, "dev.bundles.capture");
        assert_eq!(
            console_op_group(DEV_BUNDLES_CAPTURE_OP),
            Some(ActionGroup::Dev)
        );
        let c = contribution();
        let want = enc(contribution_value());
        assert_eq!(c.encode().unwrap(), want);
        assert_eq!(DevBundleContribution::decode(&want).unwrap(), c);

        // a generic host (XO ruling OQ4): the card fields and DOCA are absent, never empty
        let host = DevBundleContribution {
            loaded_core: None,
            core_generation: 0,
            platform: DevBundlePlatform {
                card_slug: None,
                part_number: None,
                psid: None,
                firmware: None,
                bsp: None,
                doca: None,
                kernel: "6.8.0-1024-aws".to_owned(),
                execution_mode: None,
                bom_digest: [0x04; 32],
            },
            installed: Vec::new(),
            faults: Vec::new(),
            ..contribution()
        };
        let want = enc(vec![
            (1, u(2)),
            (3, u(0)),
            (4, map(vec![(7, t("6.8.0-1024-aws")), (9, b(&[0x04; 32]))])),
            (5, DValue::Array(Vec::new())),
            (6, DValue::Array(Vec::new())),
        ]);
        assert_eq!(host.encode().unwrap(), want);
        assert_eq!(DevBundleContribution::decode(&want).unwrap(), host);

        // the bounds themselves
        let long = "x".repeat(MAX_DEV_BUNDLE_TEXT);
        let full = DevBundleContribution {
            development_epoch: NonZeroU64::MAX,
            core_generation: u64::MAX,
            platform: DevBundlePlatform {
                kernel: long.clone(),
                ..card()
            },
            installed: (0..MAX_DEV_BUNDLE_INSTALLED)
                .map(|i| DevBundleInstalled {
                    generation: u64::MAX,
                    ..installed(&format!("i{i:03}"))
                })
                .collect(),
            // seqs 1..=63, then u32::MAX
            faults: (1..MAX_DEV_BUNDLE_FAULTS)
                .map(|s| u32::try_from(s).unwrap())
                .chain([u32::MAX])
                .map(|s| DevBundleFault {
                    failpoint: long.clone(),
                    hits: u64::MAX,
                    ..fault(s)
                })
                .collect(),
            ..contribution()
        };
        assert_eq!(full.faults.len(), MAX_DEV_BUNDLE_FAULTS);
        let bytes = full.encode().unwrap();
        assert_eq!(DevBundleContribution::decode(&bytes).unwrap(), full);

        // R-C1: unlisted keys are ignored
        let mut wide = contribution_value();
        wide.push((9, u(1)));
        let wide = with(
            wide,
            4,
            Some(map({
                let mut p = card_value();
                p.push((10, t("ignored")));
                p
            })),
        );
        assert_eq!(DevBundleContribution::decode(&enc(wide)).unwrap(), c);
        assert!(valid_bundle_text(" ~"));
    }

    /// DENY, each bound on encode: a list over 64, out of order or repeated; a text empty, of 129 bytes, non-ASCII or
    /// holding a control character, wherever it sits; an unknown critical key.
    #[test]
    fn bundle_contributions_breaking_a_bound_are_not_encoded() {
        let over_installed = DevBundleContribution {
            installed: (0..=MAX_DEV_BUNDLE_INSTALLED)
                .map(|i| installed(&format!("i{i:03}")))
                .collect(),
            ..contribution()
        };
        let over_faults = DevBundleContribution {
            faults: (1..=u32::try_from(MAX_DEV_BUNDLE_FAULTS).unwrap() + 1)
                .map(fault)
                .collect(),
            ..contribution()
        };
        let mut bad = vec![
            over_installed,
            over_faults,
            DevBundleContribution {
                installed: vec![installed("cp-023"), installed("cp-005")],
                ..contribution()
            },
            DevBundleContribution {
                installed: vec![installed("cp-023"), installed("cp-023")],
                ..contribution()
            },
            DevBundleContribution {
                faults: vec![fault(7), fault(1)],
                ..contribution()
            },
            DevBundleContribution {
                faults: vec![fault(7), fault(7)],
                ..contribution()
            },
        ];
        for s in [
            String::new(),
            "x".repeat(MAX_DEV_BUNDLE_TEXT + 1),
            "caf\u{e9}".to_owned(),
            "a\nb".to_owned(),
            "\u{7f}".to_owned(),
        ] {
            assert!(!valid_bundle_text(&s), "{s:?}");
            let c = contribution();
            bad.push(DevBundleContribution {
                platform: DevBundlePlatform {
                    kernel: s.clone(),
                    ..card()
                },
                ..c.clone()
            });
            bad.push(DevBundleContribution {
                platform: DevBundlePlatform {
                    card_slug: Some(s.clone()),
                    ..card()
                },
                ..c.clone()
            });
            bad.push(DevBundleContribution {
                platform: DevBundlePlatform {
                    doca: Some(s.clone()),
                    ..card()
                },
                ..c.clone()
            });
            bad.push(DevBundleContribution {
                installed: vec![DevBundleInstalled {
                    state: s.clone(),
                    ..installed("cp-023")
                }],
                ..c.clone()
            });
            bad.push(DevBundleContribution {
                installed: vec![installed(&s)],
                ..c.clone()
            });
            bad.push(DevBundleContribution {
                faults: vec![DevBundleFault {
                    failpoint: s.clone(),
                    ..fault(1)
                }],
                ..c
            });
        }
        for c in bad {
            assert_eq!(c.encode().unwrap_err().class(), "Rule", "{c:?}");
        }
        assert_eq!(
            DevBundleContribution {
                critical_keys: vec![7],
                ..contribution()
            }
            .encode()
            .unwrap_err(),
            BodyError::UnknownCriticalKey(7)
        );
    }

    /// DENY, each bound on decode: epoch 0; a 31- or 33-byte loaded core, artifact or BOM digest; a seq of 0 or above
    /// `u32::MAX`; `null` for an optional key; a missing required key; lists over 64, out of order or repeated; a
    /// non-ASCII, empty or 129-byte text; key 0 in a nested map; an unknown critical key.
    #[test]
    fn bundle_contributions_breaking_a_bound_are_refused() {
        let base = contribution_value;
        let platform =
            |k: u64, v: Option<DValue>| with(base(), 4, Some(map(with(card_value(), k, v))));
        let one_installed = |k: u64, v: Option<DValue>| {
            with(
                base(),
                5,
                Some(DValue::Array(vec![map(with(
                    installed_value("cp-023"),
                    k,
                    v,
                ))])),
            )
        };
        let one_fault = |k: u64, v: Option<DValue>| {
            with(
                base(),
                6,
                Some(DValue::Array(vec![map(with(fault_value(1), k, v))])),
            )
        };
        let installed_list = |names: Vec<String>| {
            with(
                base(),
                5,
                Some(DValue::Array(
                    names.iter().map(|n| map(installed_value(n))).collect(),
                )),
            )
        };
        let fault_list = |seqs: Vec<u32>| {
            with(
                base(),
                6,
                Some(DValue::Array(
                    seqs.into_iter().map(|s| map(fault_value(s))).collect(),
                )),
            )
        };
        let long = "x".repeat(MAX_DEV_BUNDLE_TEXT + 1);
        let cases: Vec<(&str, Vec<(u64, DValue)>)> = vec![
            ("epoch 0", with(base(), 1, Some(u(0)))),
            ("no epoch", with(base(), 1, None)),
            ("33-byte loaded core", with(base(), 2, Some(b(&[0x1c; 33])))),
            ("31-byte loaded core", with(base(), 2, Some(b(&[0x1c; 31])))),
            ("null loaded core", with(base(), 2, Some(DValue::Null))),
            ("no core generation", with(base(), 3, None)),
            ("text core generation", with(base(), 3, Some(t("4")))),
            ("no platform", with(base(), 4, None)),
            ("no installed", with(base(), 5, None)),
            ("no faults", with(base(), 6, None)),
            ("33-byte bom digest", platform(9, Some(b(&[0xc2; 33])))),
            ("no bom digest", platform(9, None)),
            ("no kernel", platform(7, None)),
            ("null doca", platform(6, Some(DValue::Null))),
            ("null card slug", platform(1, Some(DValue::Null))),
            ("empty psid", platform(3, Some(t("")))),
            (
                "non-ASCII firmware",
                platform(4, Some(t("32.50.1002\u{e9}"))),
            ),
            ("129-byte kernel", platform(7, Some(t(&long)))),
            ("33-byte artifact", one_installed(2, Some(b(&[0xa7; 33])))),
            ("no instance", one_installed(1, None)),
            ("text generation", one_installed(3, Some(t("3")))),
            ("control state", one_installed(4, Some(t("act\tive")))),
            ("seq 0", one_fault(1, Some(u(0)))),
            (
                "seq above u32",
                one_fault(1, Some(u(u64::from(u32::MAX) + 1))),
            ),
            ("no hits", one_fault(3, None)),
            ("empty failpoint", one_fault(2, Some(t("")))),
            (
                "installed out of order",
                installed_list(vec!["cp-023".into(), "cp-005".into()]),
            ),
            (
                "installed repeated",
                installed_list(vec!["cp-023".into(), "cp-023".into()]),
            ),
            (
                "65 installed",
                installed_list(
                    (0..=MAX_DEV_BUNDLE_INSTALLED)
                        .map(|i| format!("i{i:03}"))
                        .collect(),
                ),
            ),
            ("faults out of order", fault_list(vec![7, 1])),
            ("faults repeated", fault_list(vec![7, 7])),
            (
                "65 faults",
                fault_list((1..=u32::try_from(MAX_DEV_BUNDLE_FAULTS).unwrap() + 1).collect()),
            ),
        ];
        for (what, raw) in cases {
            assert_eq!(
                DevBundleContribution::decode(&enc(raw))
                    .unwrap_err()
                    .class(),
                "Rule",
                "{what}"
            );
        }
        // R-C1: key 0 in a nested map is refused, never ignored
        let mut zero = installed_value("cp-023");
        zero.insert(0, (0, u(1)));
        assert_eq!(
            DevBundleContribution::decode(&enc(with(
                base(),
                5,
                Some(DValue::Array(vec![map(zero)]))
            )))
            .unwrap_err(),
            BodyError::UnknownKey
        );
        let mut crit = base();
        crit.insert(0, (0, DValue::Array(vec![u(9)])));
        assert_eq!(
            DevBundleContribution::decode(&enc(crit)).unwrap_err(),
            BodyError::UnknownCriticalKey(9)
        );
    }
}

// ---- SEAM-06 test-clock slice (c): dev.test_clock.set and dev.test_clock.get

mod test_clock {
    use nv_stx_console_proto::action_groups::ActionGroup;
    use nv_stx_console_proto::cbor::BodyError;
    use nv_stx_console_proto::envelope::{
        DEV_TEST_CLOCK_GET_OP, DEV_TEST_CLOCK_SET_OP, DevTestClock, DevTestClockStep,
        console_op_group,
    };
    use nv_stx_dcbor::DValue;

    fn u(n: u64) -> DValue {
        DValue::Uint(n)
    }

    fn map(e: Vec<(u64, DValue)>) -> DValue {
        DValue::Map(e.into_iter().map(|(k, v)| (u(k), v)).collect())
    }

    fn enc(e: Vec<(u64, DValue)>) -> Vec<u8> {
        nv_stx_dcbor::encode(&map(e)).unwrap()
    }

    /// ALLOW: both ops carry group `dev`; a body with a negative offset, a rollback and a forward jump encodes to the
    /// reference map byte for byte (written from the section comment's key table: a negative int is major type 1,
    /// `-1 - m`), round trips, and so do the i64 and u32 extremes.
    #[test]
    fn test_clock_bodies_encode_to_the_reference_and_round_trip() {
        assert_eq!(DEV_TEST_CLOCK_SET_OP, "dev.test_clock.set");
        assert_eq!(DEV_TEST_CLOCK_GET_OP, "dev.test_clock.get");
        for op in [DEV_TEST_CLOCK_SET_OP, DEV_TEST_CLOCK_GET_OP] {
            assert_eq!(console_op_group(op), Some(ActionGroup::Dev), "{op}");
        }
        let body = DevTestClock {
            offset_ms: -5,
            uncertainty_ms: 250,
            steps: vec![
                DevTestClockStep {
                    at_ms: 1_000,
                    jump_ms: -2_000,
                },
                DevTestClockStep {
                    at_ms: 3_000,
                    jump_ms: 120_000,
                },
            ],
            critical_keys: Vec::new(),
        };
        let want = enc(vec![
            (1, DValue::Nint(4)),
            (2, u(250)),
            (
                3,
                DValue::Array(vec![
                    map(vec![(1, u(1_000)), (2, DValue::Nint(1_999))]),
                    map(vec![(1, u(3_000)), (2, u(120_000))]),
                ]),
            ),
        ]);
        assert_eq!(body.encode().unwrap(), want);
        assert_eq!(DevTestClock::decode(&want).unwrap(), body);
        for (offset, unc, at, jump) in [
            (i64::MIN, u32::MAX, u64::MAX, i64::MAX),
            (i64::MAX, 0, 0, i64::MIN),
            (0, 1, 1, -1),
        ] {
            let x = DevTestClock {
                offset_ms: offset,
                uncertainty_ms: unc,
                steps: vec![DevTestClockStep {
                    at_ms: at,
                    jump_ms: jump,
                }],
                critical_keys: Vec::new(),
            };
            assert_eq!(DevTestClock::decode(&x.encode().unwrap()).unwrap(), x);
        }
        let empty = DevTestClock {
            offset_ms: 0,
            uncertainty_ms: 0,
            steps: Vec::new(),
            critical_keys: Vec::new(),
        };
        assert_eq!(
            DevTestClock::decode(&empty.encode().unwrap()).unwrap(),
            empty
        );
    }

    /// DENY: a missing key, an integer outside i64 or u32, a wrong type, a step that is not a map or has key 0, and an
    /// unknown critical key are refused at decode.
    #[test]
    fn test_clock_bodies_refuse_the_wrong_shapes() {
        let steps = || DValue::Array(vec![map(vec![(1, u(1)), (2, u(1))])]);
        let bad = [
            enc(vec![(2, u(1)), (3, steps())]),
            enc(vec![(1, u(0)), (3, steps())]),
            enc(vec![(1, u(0)), (2, u(1))]),
            enc(vec![(1, u(u64::MAX)), (2, u(1)), (3, steps())]),
            enc(vec![(1, DValue::Nint(u64::MAX)), (2, u(1)), (3, steps())]),
            enc(vec![
                (1, u(0)),
                (2, u(u64::from(u32::MAX) + 1)),
                (3, steps()),
            ]),
            enc(vec![(1, u(0)), (2, DValue::Nint(0)), (3, steps())]),
            enc(vec![(1, DValue::Text("0".into())), (2, u(1)), (3, steps())]),
            enc(vec![(1, u(0)), (2, u(1)), (3, map(vec![]))]),
            enc(vec![(1, u(0)), (2, u(1)), (3, DValue::Array(vec![u(1)]))]),
            enc(vec![
                (1, u(0)),
                (2, u(1)),
                (3, DValue::Array(vec![map(vec![(1, u(1))])])),
            ]),
            enc(vec![
                (1, u(0)),
                (2, u(1)),
                (
                    3,
                    DValue::Array(vec![map(vec![(1, DValue::Nint(0)), (2, u(1))])]),
                ),
            ]),
            enc(vec![
                (1, u(0)),
                (2, u(1)),
                (
                    3,
                    DValue::Array(vec![map(vec![(0, u(1)), (1, u(1)), (2, u(1))])]),
                ),
            ]),
        ];
        for (i, b) in bad.iter().enumerate() {
            assert!(DevTestClock::decode(b).is_err(), "case {i}");
        }
        let crit = enc(vec![
            (0, DValue::Array(vec![u(9)])),
            (1, u(0)),
            (2, u(1)),
            (3, steps()),
        ]);
        assert_eq!(
            DevTestClock::decode(&crit).unwrap_err(),
            BodyError::UnknownCriticalKey(9)
        );
    }
}
