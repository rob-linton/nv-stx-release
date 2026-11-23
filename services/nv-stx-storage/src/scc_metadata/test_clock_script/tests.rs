//! Test-clock slice (c), storage's half (nv-stx3's ruling (ii), nv-stx's SEAM-19 conditions): DENY a foreign caller, a
//! set without this node's own active epoch and a script out of bounds, each with the clock unchanged; ALLOW the local
//! agent's set, get and clear, and the script gone once the epoch ends.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};

use nv_stx_config::devmode::NodeMode;
use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::dispatch::{self, ScopeKind, ScopeRef, decode_response};
use nv_stx_mgmt_api::scc::{
    DispatchOrigin, Hello, HostOrigin, OriginFrom, ProviderOrigin, encode_packet, split_dispatch,
};
use prost::Message as _;

use super::super::{HandlerRole, MetadataHandler, Next, ScBody, SccLaunch, Session};
use super::*;
use crate::node_mode::{NodeState, PILOT_NODE};

const ID: [u8; 16] = [0x7d; 16];
const NODE: [u8; 16] = [0x5A; 16];
const BOOT: u64 = 7_000_000_000;

/// A node whose mode the test moves, with one slot read through it.
struct Host {
    state: Arc<Mutex<Option<NodeState>>>,
    slot: ScriptSlot,
}

fn dev(epoch: u64) -> Option<NodeState> {
    Some(NodeState {
        mode: NodeMode::Development,
        epoch: DevelopmentEpoch::new(epoch).unwrap(),
    })
}

impl Host {
    fn new(state: Option<NodeState>) -> Self {
        let state = Arc::new(Mutex::new(state));
        let read = Arc::clone(&state);
        Self {
            state,
            slot: ScriptSlot::new(Arc::new(move || *read.lock().unwrap())),
        }
    }
    fn set_state(&self, s: Option<NodeState>) {
        *self.state.lock().unwrap() = s;
    }
}

impl ScriptHost for Host {
    fn slot(&self) -> &ScriptSlot {
        &self.slot
    }
    fn boottime_ns(&self) -> u64 {
        BOOT
    }
    fn node(&self) -> NodeId {
        NodeId::from_bytes(NODE).unwrap()
    }
}

impl MetadataHandler for Host {
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse {
        let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap();
        answer(self, origin, &id, request)
    }
}

fn agent_request(body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: ID.to_vec(),
        operation: OP_TEST_CLOCK_SCRIPT.into(),
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: dispatch::DEADLINE_NO_WALL_CLOCK,
        ..Default::default()
    }
}

fn body(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn detail_code(r: &DispatchResponse) -> String {
    body(r)["detail_code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn call(h: &Host, body: &str) -> DispatchResponse {
    answer(h, &Origin::Host, &ID, &agent_request(body))
}

const SCRIPT: &str = r#"{"offset_ms":-5,"uncertainty_ms":250,"steps":[{"at_ms":1000,"jump_ms":-2000},{"at_ms":3000,"jump_ms":120000}]}"#;

fn set(epoch: &str, script: &str) -> String {
    format!(r#"{{"verb":"set","development_epoch":"{epoch}","script":{script}}}"#)
}

fn got(h: &Host) -> serde_json::Value {
    let r = call(h, r#"{"verb":"get"}"#);
    assert_eq!(r.status, 200);
    body(&r)
}

fn held(epoch: &str) -> serde_json::Value {
    serde_json::json!({
        "development_epoch": epoch,
        "script": serde_json::from_str::<serde_json::Value>(SCRIPT).unwrap(),
    })
}

/// ALLOW (nv-stx's condition): inside this node's own epoch the agent's set is answered with the script as sent, a get
/// round-trips it, the slot's script reads at the install's boottime plus the offset (the first step not yet due),
/// and a clear removes it (a second clear finds none).
#[test]
fn tclk_c_allow_set_then_get_round_trips_and_clear_removes() {
    let h = Host::new(dev(3));
    assert_eq!(got(&h), serde_json::json!({"script": null}));
    let r = call(&h, &set("3", SCRIPT));
    assert_eq!((r.status, body(&r)), (200, held("3")));
    assert_eq!(got(&h), held("3"));
    let s = h.slot.script().unwrap();
    assert_eq!((s.offset_ms(), s.uncertainty_ms()), (-5, 250));
    assert_eq!(
        s.steps()
            .iter()
            .map(|x| (x.at_boottime_ns, x.delta_ms))
            .collect::<Vec<_>>(),
        [
            (BOOT + 1_000_000_000, -2_000),
            (BOOT + 3_000_000_000, 120_000)
        ]
    );
    let r = call(&h, r#"{"verb":"clear"}"#);
    assert_eq!(
        (r.status, body(&r)),
        (200, serde_json::json!({"cleared": true}))
    );
    assert_eq!(got(&h), serde_json::json!({"script": null}));
    let r = call(&h, r#"{"verb":"clear"}"#);
    assert_eq!(body(&r), serde_json::json!({"cleared": false}));
}

/// DENY (nv-stx's condition: storage checks the epoch ITSELF, fail closed): a set while this node is in production,
/// in another non-development mode, with its mode unreadable, or in development at another epoch is
/// `MGT_DEV_MODE_REQUIRED`, and the clock is UNCHANGED: the script held before is still the one read.
#[test]
fn tclk_c_deny_set_without_storages_own_active_epoch_leaves_the_clock_unchanged() {
    let h = Host::new(dev(3));
    assert_eq!(call(&h, &set("3", SCRIPT)).status, 200);
    let other = r#"{"offset_ms":0,"uncertainty_ms":1,"steps":[]}"#;
    // another epoch than the node's own
    let r = call(&h, &set("4", other));
    assert_eq!(detail_code(&r), "MGT_DEV_MODE_REQUIRED");
    assert_eq!(got(&h), held("3"));
    for state in [
        Some(PILOT_NODE),
        Some(NodeState {
            mode: NodeMode::Disabling,
            epoch: DevelopmentEpoch::new(3).unwrap(),
        }),
        Some(NodeState {
            mode: NodeMode::ProductionIneligible,
            epoch: DevelopmentEpoch::new(3).unwrap(),
        }),
        None,
    ] {
        let h = Host::new(state);
        let r = call(&h, &set("3", other));
        assert_ne!(r.status, 200);
        assert_eq!(detail_code(&r), "MGT_DEV_MODE_REQUIRED", "{state:?}");
        assert!(h.slot.script().is_none(), "{state:?}");
        h.set_state(dev(3));
        assert_eq!(
            got(&h),
            serde_json::json!({"script": null}),
            "nothing was installed: {state:?}"
        );
    }
}

/// DENY: a script the one constructor refuses (17 steps, an uncertainty above 60 000 ms, a zero jump, steps out of
/// order or repeated, a step instant past the boottime range, an offset past the nanosecond range) is
/// `MGT_FIELD_INVALID` and the held script is unchanged; the bounds themselves are `Script::new`'s (16 steps and
/// 60 000 ms pass).
#[test]
fn tclk_c_deny_an_out_of_bounds_script_leaves_the_clock_unchanged() {
    let h = Host::new(dev(2));
    assert_eq!(call(&h, &set("2", SCRIPT)).status, 200);
    let steps = |n: u64| -> String {
        (1..=n)
            .map(|i| format!(r#"{{"at_ms":{i},"jump_ms":1}}"#))
            .collect::<Vec<_>>()
            .join(",")
    };
    for bad in [
        format!(r#"{{"offset_ms":0,"uncertainty_ms":0,"steps":[{}]}}"#, steps(17)),
        r#"{"offset_ms":0,"uncertainty_ms":60001,"steps":[]}"#.to_owned(),
        r#"{"offset_ms":0,"uncertainty_ms":0,"steps":[{"at_ms":1,"jump_ms":0}]}"#.to_owned(),
        r#"{"offset_ms":0,"uncertainty_ms":0,"steps":[{"at_ms":2,"jump_ms":1},{"at_ms":1,"jump_ms":1}]}"#
            .to_owned(),
        r#"{"offset_ms":0,"uncertainty_ms":0,"steps":[{"at_ms":2,"jump_ms":1},{"at_ms":2,"jump_ms":1}]}"#
            .to_owned(),
        format!(
            r#"{{"offset_ms":0,"uncertainty_ms":0,"steps":[{{"at_ms":{},"jump_ms":1}}]}}"#,
            u64::MAX / 1_000_000
        ),
        format!(r#"{{"offset_ms":{},"uncertainty_ms":0,"steps":[]}}"#, i64::MAX),
    ] {
        let r = call(&h, &set("2", &bad));
        assert_eq!(detail_code(&r), "MGT_FIELD_INVALID", "{bad}");
        assert_eq!(got(&h), held("2"), "{bad}");
    }
    for fine in [
        format!(
            r#"{{"offset_ms":0,"uncertainty_ms":60000,"steps":[{}]}}"#,
            steps(16)
        ),
        r#"{"offset_ms":0,"uncertainty_ms":0,"steps":[]}"#.to_owned(),
    ] {
        assert_eq!(call(&h, &set("2", &fine)).status, 200, "{fine}");
    }
}

/// DENY (nv-stx3's ruling (ii): slice (a)'s caller check): a provider origin, or a dispatch carrying a principal, a
/// listener authority, a session generation, a target chain, an `If-Match`, an idempotency binding or a development
/// epoch (a route's relayed dispatch), is `AUZ_DENIED` and the clock is unchanged; a malformed body is
/// `ERR_MALFORMED_MESSAGE`, also with nothing changed.
#[test]
fn tclk_c_deny_a_foreign_caller_or_body_leaves_the_clock_unchanged() {
    let h = Host::new(dev(5));
    let provider = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    let set5 = set("5", SCRIPT);
    let r = answer(&h, &provider, &ID, &agent_request(&set5));
    assert_eq!(detail_code(&r), "AUZ_DENIED");
    let r = answer(&h, &provider, &ID, &agent_request(r#"{"verb":"clear"}"#));
    assert_eq!(detail_code(&r), "AUZ_DENIED");
    let principal = nv_stx_mgmt_api::dispatch::PrincipalContext {
        principal_id: vec![9; 16],
        kind: 1,
        credential_id: vec![8; 16],
        ..Default::default()
    };
    type Mutation = Box<dyn Fn(&mut DispatchRequest)>;
    let variants: Vec<Mutation> = vec![
        Box::new(move |r| r.principal = Some(principal.clone())),
        Box::new(|r| {
            r.authority = Some(nv_stx_mgmt_api::dispatch::AuthorityScope {
                kind: 1,
                id: vec![3; 16],
            });
        }),
        Box::new(|r| {
            r.idempotency = Some(nv_stx_mgmt_api::dispatch::IdempotencyBinding {
                key_fingerprint: vec![1; 8],
                binding_digest: vec![2; 32],
                actor_key_digest: Vec::new(),
            });
        }),
        Box::new(|r| r.principal_state_generation = 3),
        Box::new(|r| {
            r.target_chain = vec![ScopeRef {
                kind: ScopeKind::Cluster as i32,
                id: vec![1; 16],
            }];
        }),
        Box::new(|r| r.if_match = Some(1)),
        Box::new(|r| r.development_epoch = 5),
        Box::new(|r| r.operation = "system.time.test_clock_frontier".into()),
    ];
    for v in &variants {
        let mut rq = agent_request(&set5);
        v(&mut rq);
        let r = answer(&h, &Origin::Host, &ID, &rq);
        assert_eq!(detail_code(&r), "AUZ_DENIED", "{rq:?}");
    }
    for bad in [
        r#"{}"#.to_owned(),
        r#"{"verb":"set","script":{"offset_ms":0,"uncertainty_ms":0,"steps":[]}}"#.to_owned(),
        r#"{"verb":"set","development_epoch":"5"}"#.to_owned(),
        set("0", SCRIPT),
        set("05", SCRIPT),
        set("18446744073709551616", SCRIPT),
        r#"{"verb":"set","development_epoch":5,"script":{"offset_ms":0,"uncertainty_ms":0,"steps":[]}}"#.to_owned(),
        set("5", r#"{"offset_ms":0,"uncertainty_ms":0}"#),
        set("5", r#"{"offset_ms":0,"uncertainty_ms":0,"steps":[],"x":1}"#),
        set("5", r#"{"offset_ms":0,"uncertainty_ms":-1,"steps":[]}"#),
        set("5", r#"{"offset_ms":"0","uncertainty_ms":0,"steps":[]}"#),
        r#"{"verb":"get","development_epoch":"5"}"#.to_owned(),
        r#"{"verb":"delete"}"#.to_owned(),
        "not json".to_owned(),
    ] {
        let r = call(&h, &bad);
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{bad}");
    }
    assert!(h.slot.script().is_none(), "the clock is unchanged");
    assert_eq!(got(&h), serde_json::json!({"script": null}));
}

/// Condition (iv)(a) (nv-stx3) and nv-stx's "dropped at epoch end, never carried over": a script set in epoch 3 reads
/// `null` once the node leaves development, and stays gone when development returns at epoch 4 (or even 3 again: it
/// was dropped at the first read outside its epoch).
#[test]
fn tclk_c_a_script_set_in_an_epoch_is_gone_after_the_epoch_ends() {
    let h = Host::new(dev(3));
    assert_eq!(call(&h, &set("3", SCRIPT)).status, 200);
    h.set_state(Some(NodeState {
        mode: NodeMode::Disabling,
        epoch: DevelopmentEpoch::new(3).unwrap(),
    }));
    assert_eq!(got(&h), serde_json::json!({"script": null}));
    assert!(h.slot.script().is_none());
    h.set_state(dev(3));
    assert_eq!(got(&h), serde_json::json!({"script": null}));
    let h = Host::new(dev(3));
    assert_eq!(call(&h, &set("3", SCRIPT)).status, 200);
    h.set_state(dev(4));
    assert!(h.slot.script().is_none());
    assert_eq!(got(&h), serde_json::json!({"script": null}));
}

fn token() -> InstanceToken {
    InstanceToken::from_wire(&(1u8..=32).collect::<Vec<_>>()).unwrap()
}

fn send(
    s: &mut Session<'_, Host>,
    role: HandlerRole,
    origin: &DispatchOrigin,
    rid: [u8; 16],
    body: &str,
) -> DispatchResponse {
    let mut rq = agent_request(body);
    rq.request_id = rid.to_vec();
    let mut out = Vec::new();
    for p in split_dispatch(&rid, role, origin, &rq.encode_to_vec()) {
        match s.on_packet(&encode_packet(p).unwrap()) {
            Next::Answer(a) => out.extend(a),
            other => panic!("{other:?}"),
        }
    }
    let mut enc = Vec::new();
    for b in &out {
        let ScBody::ProductDispatchResult(r) = b else {
            panic!("not a result: {b:?}")
        };
        enc.extend_from_slice(&r.fragment);
    }
    decode_response(&enc).unwrap()
}

/// Through the whole session: DENY a provider origin naming the operation (`AUZ_DENIED` by the allowlist) and the
/// Authorization role (`ERR_UNSUPPORTED`), the clock unchanged; ALLOW the agent's host origin under the metadata role.
#[test]
fn tclk_c_the_session_admits_the_operation_for_the_agent_alone() {
    let launch = SccLaunch::new(token(), [0xd1; 32]);
    let host_ = Host::new(dev(6));
    let mut s = Session::new(&launch, &host_);
    assert!(matches!(
        s.on_packet(&encode_packet(ScBody::Hello(Hello::current())).unwrap()),
        Next::Answer(_)
    ));
    let host = DispatchOrigin {
        from: Some(OriginFrom::Host(HostOrigin {})),
    };
    let cp023 = DispatchOrigin {
        from: Some(OriginFrom::Provider(ProviderOrigin {
            provider_code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: vec![0xc2; 32],
            route_operation: String::new(),
        })),
    };
    let set6 = set("6", SCRIPT);
    let r = send(&mut s, HandlerRole::Metadata, &cp023, [0x91; 16], &set6);
    assert_eq!(detail_code(&r), "AUZ_DENIED");
    let r = send(&mut s, HandlerRole::Authorization, &host, [0x92; 16], &set6);
    assert_eq!(detail_code(&r), "ERR_UNSUPPORTED");
    assert!(host_.slot.script().is_none());
    let r = send(&mut s, HandlerRole::Metadata, &host, [0x93; 16], &set6);
    assert_eq!((r.status, body(&r)), (200, held("6")));
    assert!(host_.slot.script().is_some());
}
