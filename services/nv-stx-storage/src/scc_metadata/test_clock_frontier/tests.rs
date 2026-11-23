//! Test-clock slice (a), storage's half (nv-stx3's SCC-op conditions 2 and 6, nv-stx5's condition 6): DENY a foreign
//! origin, role or principal before any metadata call; ALLOW the local agent's own inspect and discard; each answer's
//! body. CP-019's half (one audit row on `discarded`, none otherwise) is `cp-019 time_state` `tclk_a_*`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Mutex;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef, decode_response};
use nv_stx_mgmt_api::scc::{
    DispatchOrigin, Hello, HostOrigin, OriginFrom, ProviderOrigin, encode_packet, split_dispatch,
};
use prost::Message as _;

use super::super::{HandlerRole, MetadataHandler, Next, ScBody, SccLaunch, Session};
use super::*;

/// A store that records every call and answers what it was given.
struct Store {
    calls: Mutex<Vec<String>>,
    inspect: TestClockFrontier,
    discard: Result<FrontierDiscard, ErrorCode>,
}

impl Store {
    fn new(inspect: TestClockFrontier, discard: Result<FrontierDiscard, ErrorCode>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            inspect,
            discard,
        }
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl FrontierStore for Store {
    fn inspect(&self) -> Result<TestClockFrontier, ErrorCode> {
        self.calls.lock().unwrap().push("inspect".into());
        Ok(self.inspect)
    }
    fn discard(&self, expected_generation: u64) -> Result<FrontierDiscard, ErrorCode> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("discard {expected_generation}"));
        self.discard
    }
}

/// The session's handler: this module's [`answer`] over a [`Store`], as the product's `handle` arm calls it.
impl MetadataHandler for Store {
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse {
        let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap();
        answer(self, origin, &id, request)
    }
}

const ID: [u8; 16] = [0x7c; 16];

/// One change that turns the agent's own request into a route's relayed one.
type Mutation = Box<dyn Fn(&mut DispatchRequest)>;

fn agent_request(body: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: ID.to_vec(),
        operation: OP_TEST_CLOCK_FRONTIER.into(),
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

/// ALLOW: the local agent's inspect answers each frontier state, its discard each outcome, and the store is called
/// exactly once with the expected generation.
#[test]
fn tclk_a_allow_the_agents_inspect_and_discard() {
    for (f, want) in [
        (
            TestClockFrontier::Absent,
            serde_json::json!({"frontier": "absent"}),
        ),
        (
            TestClockFrontier::Production,
            serde_json::json!({"frontier": "production"}),
        ),
        (
            TestClockFrontier::TestClock { generation: 7 },
            serde_json::json!({"frontier": "test_clock", "generation": "7"}),
        ),
    ] {
        let s = Store::new(f, Ok(FrontierDiscard::Kept));
        let r = answer(
            &s,
            &Origin::Host,
            &ID,
            &agent_request(r#"{"verb":"inspect"}"#),
        );
        assert_eq!((r.status, body(&r)), (200, want), "{f:?}");
        assert_eq!(s.calls(), ["inspect"]);
    }
    for (d, want) in [
        (FrontierDiscard::Discarded, "discarded"),
        (FrontierDiscard::Kept, "kept"),
        (FrontierDiscard::Absent, "absent"),
    ] {
        let s = Store::new(TestClockFrontier::Absent, Ok(d));
        let r = answer(
            &s,
            &Origin::Host,
            &ID,
            &agent_request(r#"{"verb":"discard","expected_generation":"7"}"#),
        );
        assert_eq!(
            (r.status, body(&r)),
            (200, serde_json::json!({"outcome": want}))
        );
        assert_eq!(s.calls(), ["discard 7"]);
    }
    // a CP-019 refusal (a lost lock race) is its problem document, never an outcome
    let s = Store::new(
        TestClockFrontier::Absent,
        Err(nv_stx_errors::md::MD_CONFLICT),
    );
    let r = answer(
        &s,
        &Origin::Host,
        &ID,
        &agent_request(r#"{"verb":"discard","expected_generation":"7"}"#),
    );
    assert_ne!(r.status, 200);
    assert_eq!(detail_code(&r), "MD_CONFLICT");
}

/// DENY (nv-stx3's condition 2, nv-stx5's condition 6): a provider origin, a dispatch carrying a principal, a listener
/// authority, a session generation, a target chain, an `If-Match`, an idempotency binding or a development epoch (a
/// route's relayed dispatch, never the agent's own) is `AUZ_DENIED` before any metadata call; a malformed body is
/// `ERR_MALFORMED_MESSAGE`, also before any call.
#[test]
fn tclk_a_deny_a_foreign_caller_or_body_before_any_metadata_call() {
    let s = Store::new(TestClockFrontier::Absent, Ok(FrontierDiscard::Discarded));
    let provider = Origin::Provider {
        code: nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    };
    let discard = r#"{"verb":"discard","expected_generation":"7"}"#;
    let denied = |o: &Origin, rq: &DispatchRequest| {
        let r = answer(&s, o, &ID, rq);
        assert_eq!(detail_code(&r), "AUZ_DENIED", "{rq:?}");
    };
    denied(&provider, &agent_request(discard));
    let principal = nv_stx_mgmt_api::dispatch::PrincipalContext {
        principal_id: vec![9; 16],
        kind: 1,
        credential_id: vec![8; 16],
        ..Default::default()
    };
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
        Box::new(|r| r.development_epoch = 2),
        Box::new(|r| r.operation = "metadata.cluster_membership.get".into()),
    ];
    for v in &variants {
        let mut rq = agent_request(discard);
        v(&mut rq);
        denied(&Origin::Host, &rq);
    }
    for bad in [
        r#"{}"#,
        r#"{"verb":"inspect","expected_generation":"7"}"#,
        r#"{"verb":"discard"}"#,
        r#"{"verb":"discard","expected_generation":"0"}"#,
        r#"{"verb":"discard","expected_generation":"07"}"#,
        r#"{"verb":"discard","expected_generation":7}"#,
        r#"{"verb":"discard","expected_generation":"18446744073709551616"}"#,
        r#"{"verb":"delete","expected_generation":"7"}"#,
        r#"{"verb":"inspect","x":1}"#,
        "not json",
    ] {
        let r = answer(&s, &Origin::Host, &ID, &agent_request(bad));
        assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "{bad}");
    }
    assert!(s.calls().is_empty(), "no metadata call: {:?}", s.calls());
}

fn token() -> InstanceToken {
    InstanceToken::from_wire(&(1u8..=32).collect::<Vec<_>>()).unwrap()
}

fn send(
    s: &mut Session<'_, Store>,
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

/// Through the whole session (module docs of `scc_metadata`, "Before any handler"): DENY a provider origin naming the
/// operation (`AUZ_DENIED` by the allowlist) and the Authorization role (`ERR_UNSUPPORTED`), the store never called;
/// ALLOW the agent's host origin under the metadata role.
#[test]
fn tclk_a_the_session_admits_the_operation_for_the_agent_alone() {
    let launch = SccLaunch::new(token(), [0xd1; 32]);
    let store = Store::new(
        TestClockFrontier::TestClock { generation: 4 },
        Ok(FrontierDiscard::Discarded),
    );
    let mut s = Session::new(&launch, &store);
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
    let inspect = r#"{"verb":"inspect"}"#;
    let r = send(&mut s, HandlerRole::Metadata, &cp023, [0x91; 16], inspect);
    assert_eq!(detail_code(&r), "AUZ_DENIED");
    let r = send(
        &mut s,
        HandlerRole::Authorization,
        &host,
        [0x92; 16],
        inspect,
    );
    assert_eq!(detail_code(&r), "ERR_UNSUPPORTED");
    assert!(store.calls().is_empty());
    let r = send(&mut s, HandlerRole::Metadata, &host, [0x93; 16], inspect);
    assert_eq!(
        (r.status, body(&r)),
        (
            200,
            serde_json::json!({"frontier": "test_clock", "generation": "4"})
        )
    );
    assert_eq!(store.calls(), ["inspect"]);
}
