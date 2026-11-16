//! S4.13 slice 1 (WP-D3-13 task 1; owner rulings R32 and R32a) through the real handler (`session::respond`):
//! `GET /v1/system/nodes/{node_id}/accelerators`. The storage role is a stand-in behind the agent's own
//! `SupervisorStorageScc` and the real `nv_stx_mgmt_api::scc::query_capability_report` (the real SCC codec, `HelloAck`
//! checked against the launch's token). Every DENY is paired with an ALLOW on the same host.

use std::collections::VecDeque;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::accelerators::accelerators_path;
use nv_stx_mgmt_api::scc::{
    CAP_CAPABILITY_REPORT_V1, CapabilityReport, FaultResult, HelloAck, Role, ScBody, SccTransport,
    decode_packet, encode_packet,
};

use super::g1::{assert_denied, ctl, gated};
use super::*;
use crate::mgmt::cluster_session::SupervisorStorageScc;

/// What the stand-in storage answers the query with.
#[derive(Clone)]
enum Reply {
    /// One `CapabilityReport`.
    Report(CapabilityReport),
    /// It closes the session unanswered (storage holds no definite answer).
    Close,
    /// The receive times out.
    Timeout,
    /// Another message: an older storage's typed refusal of a body it does not know.
    Other,
}

/// How the stand-in behaves on one session.
#[derive(Clone)]
struct Script {
    offer: bool,
    /// A `CapabilityReport` in place of the `HelloAck` (unsolicited).
    unsolicited: bool,
    reply: Reply,
}

/// The stand-in storage role on one SCC session.
struct Stand {
    script: Script,
    inbox: VecDeque<Vec<u8>>,
    timeout: bool,
}

fn token_bytes() -> Vec<u8> {
    (1u8..=32).collect()
}

impl SccTransport for Stand {
    fn send(&mut self, p: &[u8]) -> std::io::Result<()> {
        match decode_packet(p).unwrap() {
            ScBody::Hello(_) if self.script.unsolicited => self.inbox.push_back(
                encode_packet(ScBody::CapabilityReport(CapabilityReport::absent(1))).unwrap(),
            ),
            ScBody::Hello(_) => {
                let mut caps = vec!["mgmt-handler.v1:metadata".to_owned()];
                if self.script.offer {
                    caps.push(CAP_CAPABILITY_REPORT_V1.to_owned());
                }
                self.inbox.push_back(
                    encode_packet(ScBody::HelloAck(HelloAck {
                        protocol_major: 1,
                        protocol_minor: 0,
                        role: Role::Storage as i32,
                        pid: 4242,
                        instance_token: token_bytes(),
                        loaded_artifact_digest: vec![0xd1; 32],
                        release_version: "0.1.0".into(),
                        capabilities: caps,
                    }))
                    .unwrap(),
                );
            }
            ScBody::CapabilityQuery(_) => match &self.script.reply {
                Reply::Report(r) => self
                    .inbox
                    .push_back(encode_packet(ScBody::CapabilityReport(r.clone())).unwrap()),
                Reply::Close => {}
                Reply::Timeout => self.timeout = true,
                Reply::Other => self.inbox.push_back(
                    encode_packet(ScBody::FaultResult(FaultResult::refused(
                        Vec::new(),
                        "ERR_UNSUPPORTED",
                    )))
                    .unwrap(),
                ),
            },
            other => panic!("the agent sent storage {other:?}"),
        }
        Ok(())
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if self.timeout {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        Ok(self.inbox.pop_front())
    }
}

/// The agent's storage handle over the stand-in, launched with the stand-in's token.
fn storage(script: Script) -> Arc<SupervisorStorageScc> {
    Arc::new(SupervisorStorageScc::launched(
        InstanceToken::from_wire(&token_bytes()).unwrap(),
        move || {
            Ok(Box::new(Stand {
                script: script.clone(),
                inbox: VecDeque::new(),
                timeout: false,
            }) as Box<dyn SccTransport + Send>)
        },
    ))
}

fn offered(reply: Reply) -> Script {
    Script {
        offer: true,
        unsolicited: false,
        reply,
    }
}

fn journal(d: &Path, n: u8) -> Arc<Mutex<dyn Journal>> {
    Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), *node(n).as_bytes()).unwrap(),
    ))
}

fn host_with(
    j: &Arc<Mutex<dyn Journal>>,
    n: u8,
    source: Option<Arc<SupervisorStorageScc>>,
) -> Arc<ClaimHost> {
    Arc::new(
        ClaimHost::open(Arc::clone(j), node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_accelerators(
                source.map(|s| s as Arc<dyn crate::mgmt::accelerators::StorageCapability>),
            ),
    )
}

/// One admin GET of this node's accelerators on a fresh gated host over `source`.
fn admin_get(tag: &str, n: u8, source: Option<Arc<SupervisorStorageScc>>) -> (u16, String) {
    let d = tmp(tag);
    let j = journal(&d.0, n);
    let g = gated(&j, &|| host_with(&j, n, source.clone()));
    let (status, _, body) = ask(
        &g.h,
        &ctl(&accelerators_path(&node(n).to_text()), Some(&g.admin)),
    );
    (status, body)
}

/// A SEAM-10 §3.12 report of node `n` with one device and an absent and a simulated engine.
fn report_of(n: u8) -> serde_json::Value {
    serde_json::json!({
        "schema": "nv-stx.ffi.capability-report/1",
        "node_id": node(n).to_text(),
        "boot_id": "0123456789abcdef0123456789abcdef",
        "observed_monotonic_ns": 42,
        "observed_wall_clock_advisory": null,
        "shim": {"abi": "1.0", "build_flags": 2, "null_backend": true},
        "source": {"service": "storage", "provider": "cp-015", "provider_generation": 1},
        "vendor_pins_profile": "dev-bf3-b3220-doca-3_5_0098",
        "devices": [{"name": "mlx5_0", "link_layer": "eth", "engines": [
            {"kind": "doca_dma", "kind_code": 4, "observed": "absent", "effective": {"state": "unsupported"}},
            {"kind": "doca_ec", "kind_code": 1, "observed": "simulated", "effective": {"state": "simulated"}}
        ]}],
        "cuobject_client_limits": null,
        "claim_class": "runtime_observed"
    })
}

fn observed_reply(v: &serde_json::Value) -> Reply {
    Reply::Report(
        CapabilityReport::observed(serde_json::to_vec(v).unwrap(), 1, 1_762_400_000_000).unwrap(),
    )
}

/// Whether any value under `v` is a JSON number.
fn has_number(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Number(_) => true,
        serde_json::Value::Array(a) => a.iter().any(has_number),
        serde_json::Value::Object(o) => o.values().any(has_number),
        _ => false,
    }
}

/// DENY: no session 401; the restricted claim session and a node.read-only session 403, before storage is asked
/// (the stand-in would answer an observed report, and no denied body names it); another node's ID, `nd_` and `x` are
/// the concealed 404, body-equal to an unknown route's. ALLOW: node.admin on this node gets 200.
#[test]
fn s413_accelerators_need_node_admin_and_are_self_only() {
    let d = tmp("s413-gate");
    let j = journal(&d.0, 80);
    let src = storage(offered(observed_reply(&report_of(80))));
    let g = gated(&j, &|| host_with(&j, 80, Some(Arc::clone(&src))));
    let path = accelerators_path(&node(80).to_text());
    assert_denied(&g, &path, "doca_dma");
    let (_, _, unknown) = ask(&g.h, &ctl("/v1/system/no-such-route", Some(&g.admin)));
    for other in [node(81).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&g.admin, &g.reader] {
            let (status, _, body) = ask(&g.h, &ctl(&accelerators_path(&other), Some(t)));
            assert_eq!(status, 404, "{other}: {body}");
            assert_eq!(without_request_id(&body), without_request_id(&unknown));
        }
    }
    let (status, head, body) = ask(&g.h, &ctl(&path, Some(&g.admin)));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert!(!head.to_ascii_lowercase().contains("etag"), "{head}");
}

/// THE pinned no-card test (XO, 16 November 2026): a node whose storage answers the explicit absent report (a generic
/// build, or CP-015 with no discovery source) gets 200 with state absent, every engine and counter the word "absent",
/// report null, and no number anywhere in the body: absent is never shown as 0.
#[test]
fn s413_the_no_card_host_is_absent_never_zero() {
    let (status, body) = admin_get(
        "s413-absent",
        82,
        Some(storage(offered(Reply::Report(CapabilityReport::absent(
            1_762_400_000_000,
        ))))),
    );
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(
        v,
        serde_json::json!({
            "schema": "nv-stx.mgmt.node-accelerators/1",
            "node_id": node(82).to_text(),
            "state": "absent",
            "engines": "absent",
            "counters": "absent",
            "report": null,
            "ownership": "absent"
        })
    );
    assert!(!has_number(&v["engines"]) && !has_number(&v["counters"]));
    assert!(!has_number(&v), "no number anywhere: {body}");
    assert!(!body.contains(":0") && !body.contains(": 0"), "{body}");
}

/// An observed report that passes the strict check for this node is shown: state observed, the report as storage
/// sent it, one engine row per engine (the absent engine's observed word "absent", never 0), counters absent.
#[test]
fn s413_an_observed_report_is_shown_checked() {
    let report = report_of(84);
    let (status, body) = admin_get(
        "s413-observed",
        84,
        Some(storage(offered(observed_reply(&report)))),
    );
    assert_eq!(status, 200, "{body}");
    let v = json(&body);
    assert_eq!(v["schema"], "nv-stx.mgmt.node-accelerators/1");
    assert_eq!(v["state"], "observed");
    assert_eq!(v["counters"], "absent");
    assert_eq!(v["report"], report);
    assert_eq!(
        v["engines"],
        serde_json::json!([
            {"device": "mlx5_0", "kind": "doca_dma", "observed": "absent", "effective": "unsupported"},
            {"device": "mlx5_0", "kind": "doca_ec", "observed": "simulated", "effective": "simulated"}
        ])
    );
    assert!(!has_number(&v["engines"]));
}

/// Unknown is never absent (R32a rule 2): no storage source, no storage launch, no `capability-report.v1` offered, the
/// role closing unanswered, a timeout, another message, and an unsolicited report in place of the `HelloAck` are each
/// 503 `ERR_DEPENDENCY_UNAVAILABLE`, never a 200 absent view. PRESERVE: the same stand-in offering it answers 200.
#[test]
fn s413_unknown_is_503_never_absent() {
    let absent = || Reply::Report(CapabilityReport::absent(1));
    let cases: Vec<(&str, Option<Arc<SupervisorStorageScc>>)> = vec![
        ("no source", None),
        (
            "not launched",
            Some(Arc::new(SupervisorStorageScc::new(
                "/nonexistent/supervisor.sock".into(),
            ))),
        ),
        (
            "not offered",
            Some(storage(Script {
                offer: false,
                unsolicited: false,
                reply: absent(),
            })),
        ),
        ("close", Some(storage(offered(Reply::Close)))),
        ("timeout", Some(storage(offered(Reply::Timeout)))),
        ("other message", Some(storage(offered(Reply::Other)))),
        (
            "unsolicited",
            Some(storage(Script {
                offer: true,
                unsolicited: true,
                reply: absent(),
            })),
        ),
    ];
    for (i, (why, src)) in cases.into_iter().enumerate() {
        let n = 90 + u8::try_from(i).unwrap();
        let (status, body) = admin_get(&format!("s413-503-{i}"), n, src);
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
            "{why}: {body}"
        );
        assert!(!body.contains("absent"), "{why}: {body}");
    }
    let (status, _) = admin_get("s413-503-ok", 99, Some(storage(offered(absent()))));
    assert_eq!(status, 200);
}

/// R32a rule 3: a malformed report is refused with 503, never shown stale or in part: bytes that are not JSON, a
/// report of another node, another schema version, an unknown member, a device engine without its words, a report
/// out of bounds (generation 0) and a generation without a report.
#[test]
fn s413_a_malformed_report_is_503() {
    let n = 100;
    let with = |k: &str, val: serde_json::Value| {
        let mut r = report_of(n);
        r[k] = val;
        r
    };
    let bytes_reply = |b: Vec<u8>| Reply::Report(CapabilityReport::observed(b, 1, 1).unwrap());
    let replies = vec![
        ("not json", bytes_reply(b"{not json".to_vec())),
        ("another node", observed_reply(&report_of(101))),
        (
            "schema v2",
            observed_reply(&with(
                "schema",
                serde_json::json!("nv-stx.ffi.capability-report/2"),
            )),
        ),
        (
            "unknown member",
            observed_reply(&with("extra", serde_json::json!(true))),
        ),
        (
            "claim class",
            observed_reply(&with("claim_class", serde_json::json!("hardware_measured"))),
        ),
        (
            "engine words",
            observed_reply(&with(
                "devices",
                serde_json::json!([{"name": "mlx5_0", "engines": [{"kind": "doca_dma"}]}]),
            )),
        ),
        (
            "generation 0",
            Reply::Report(CapabilityReport {
                report_json: serde_json::to_vec(&report_of(n)).unwrap(),
                provider_generation: 0,
                reported_at_ms: 1,
                claims: Vec::new(),
            }),
        ),
        (
            "generation without report",
            Reply::Report(CapabilityReport {
                report_json: Vec::new(),
                provider_generation: 2,
                reported_at_ms: 1,
                claims: Vec::new(),
            }),
        ),
    ];
    for (i, (why, reply)) in replies.into_iter().enumerate() {
        let (status, body) = admin_get(&format!("s413-bad-{i}"), n, Some(storage(offered(reply))));
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
            "{why}: {body}"
        );
        assert!(
            !body.contains("mlx5_0"),
            "{why}: no part of the report is shown: {body}"
        );
    }
}
