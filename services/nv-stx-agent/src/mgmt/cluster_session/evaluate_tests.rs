//! S4.21 the agent's `internal.auz.evaluate` client over a scripted storage (nv-stx7's extra tests): STALE ->
//! re-resolve -> ALLOW; a double STALE is 401 with one re-resolve and two asks; an answer echoing another request is
//! `ERR_INTERNAL`, never a permit; only an explicit ALLOW permits; the request carries the session's principal and the
//! path's target and nothing else.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::sync::Mutex;

use nv_stx_auth::authz_evaluate::{Unavailable, decode_request, encode_result};
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{Assurance, Restriction};
use nv_stx_mgmt_api::dispatch::DispatchResponse;
use nv_stx_mgmt_api::scc::ProviderOrigin;
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};

use super::super::SccFailure;
use super::*;

const RACKS: &str = "mgmt:namespaces.observability.racks.read";

/// One scripted answer, from the decoded request.
type Script = Box<dyn Fn(&EvaluateRequest) -> Answer + Send + Sync>;
/// The request an answer echoes instead of the one asked (an answer for another request).
type Rewrite = Box<dyn Fn(&EvaluateRequest) -> EvaluateRequest + Send + Sync>;

/// A storage whose n-th evaluate is answered by `script[n]` from the decoded request; it records every request.
struct Scripted {
    script: Vec<Script>,
    seen: Mutex<Vec<(DispatchRequest, EvaluateRequest)>>,
    /// Rewrites the request echoed (an answer for another request).
    echo_of: Option<Rewrite>,
}

impl Scripted {
    fn new(script: Vec<Script>) -> Self {
        Self {
            script,
            seen: Mutex::new(Vec::new()),
            echo_of: None,
        }
    }
    fn asks(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

impl StorageScc for Scripted {
    fn dispatch(
        &self,
        handler: HandlerRole,
        request: &DispatchRequest,
    ) -> Result<DispatchResponse, SccFailure> {
        assert_eq!(handler, HandlerRole::Authorization);
        assert_eq!(request.operation, "internal.auz.evaluate");
        let rq = decode_request(&request.body).unwrap();
        assert_eq!(rq.request_id.as_slice(), request.request_id.as_slice());
        let mut seen = self.seen.lock().unwrap();
        let n = seen.len();
        seen.push((request.clone(), rq.clone()));
        let answer = (self.script[n])(&rq);
        let echoed = self.echo_of.as_ref().map_or_else(|| rq.clone(), |f| f(&rq));
        Ok(DispatchResponse {
            status: 200,
            body: encode_result(&echoed, answer),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }
    fn forward(
        &self,
        _handler: HandlerRole,
        _id: &[u8; 16],
        _encoded: &[u8],
        _origin: ProviderOrigin,
    ) -> Result<DispatchResponse, SccFailure> {
        panic!("the evaluate never forwards")
    }
}

fn session(generation: u64) -> VerifiedClusterSession {
    let c = ClusterId::from_bytes([0x09; 16]).unwrap();
    VerifiedClusterSession {
        session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
        principal_id: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
        principal_kind: PrincipalKind::LocalUser,
        principal_home: PrincipalHome::Tenant(TenantId::from_bytes([0x0E; 16]).unwrap()),
        audience: Audience::ClusterMgmt(c),
        assurance: Assurance::new(2, 3).unwrap(),
        principal_state_generation: PrincipalStateGeneration::new(generation).unwrap(),
        access_expires_at_ms: 2,
        restriction: Restriction::None,
        auth_time_ms: 1,
        absolute_expires_at_ms: 3,
    }
}

fn target() -> PathTarget {
    PathTarget {
        tenant: TenantId::from_bytes([0x0E; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x2A; 16]).unwrap(),
    }
}

fn action() -> ActionId {
    RACKS.parse().unwrap()
}

fn rid() -> RequestId {
    RequestId::from_bytes([0x16; 16]).unwrap()
}

fn allow() -> Script {
    Box::new(|_| Answer::Allow {
        policy_generation: 9,
    })
}
fn stale() -> Script {
    Box::new(|_| Answer::Stale)
}

#[test]
fn s421_stale_then_one_reresolve_then_allow() {
    let scc = Scripted::new(vec![stale(), allow()]);
    let mut reresolves = 0;
    let p = authorize(
        &scc,
        &rid(),
        &session(2),
        || {
            reresolves += 1;
            Ok(session(3))
        },
        &action(),
        target(),
    )
    .unwrap();
    assert_eq!(p.policy_generation(), 9);
    // the permit names the generation the ALLOW answered for: the re-resolved session's
    assert_eq!(p.principal_state_generation(), 3);
    assert_eq!(reresolves, 1);
    let seen = scc.seen.lock().unwrap();
    // the second ask carries the re-resolved session's generation, under another dispatch ID
    assert_eq!(seen[0].1.principal_state_generation.get(), 2);
    assert_eq!(seen[1].1.principal_state_generation.get(), 3);
    assert_ne!(seen[0].0.request_id, seen[1].0.request_id);
}

#[test]
fn s421_a_second_stale_is_401_with_one_reresolve_and_two_asks() {
    let scc = Scripted::new(vec![stale(), stale(), allow()]);
    let mut reresolves = 0;
    let r = authorize(
        &scc,
        &rid(),
        &session(2),
        || {
            reresolves += 1;
            Ok(session(3))
        },
        &action(),
        target(),
    );
    assert_eq!(r, Err(Refused::Code(auz::AUZ_TOKEN_INVALID)));
    assert_eq!((reresolves, scc.asks()), (1, 2));
    // a re-resolve that fails answers its own code, and nothing more is asked
    let scc = Scripted::new(vec![stale(), allow()]);
    let r = authorize(
        &scc,
        &rid(),
        &session(2),
        || Err(auz::AUZ_TOKEN_INVALID),
        &action(),
        target(),
    );
    assert_eq!(r, Err(Refused::Code(auz::AUZ_TOKEN_INVALID)));
    assert_eq!(scc.asks(), 1);
}

#[test]
fn s421_an_answer_echoing_another_request_is_err_internal_never_a_permit() {
    for rewrite in [
        Box::new(|r: &EvaluateRequest| EvaluateRequest {
            principal: PrincipalId::from_bytes([0xA2; 16]).unwrap(),
            ..r.clone()
        }) as Rewrite,
        Box::new(|r: &EvaluateRequest| EvaluateRequest {
            namespace: NamespaceId::from_bytes([0x2B; 16]).unwrap(),
            ..r.clone()
        }),
        Box::new(|r: &EvaluateRequest| EvaluateRequest {
            request_id: [0x99; 16],
            ..r.clone()
        }),
    ] {
        let mut scc = Scripted::new(vec![allow()]);
        scc.echo_of = Some(rewrite);
        let r = authorize(
            &scc,
            &rid(),
            &session(3),
            || panic!("no re-resolve"),
            &action(),
            target(),
        );
        assert_eq!(r, Err(Refused::Code(err::ERR_INTERNAL)));
    }
    // PRESERVE: the same storage echoing faithfully permits
    let scc = Scripted::new(vec![allow()]);
    assert!(
        authorize(
            &scc,
            &rid(),
            &session(3),
            || panic!("no re-resolve"),
            &action(),
            target()
        )
        .is_ok()
    );
}

#[test]
fn s421_only_an_explicit_allow_permits() {
    let cases: Vec<(Answer, Refused)> = vec![
        (Answer::Concealed, Refused::Concealed),
        (
            Answer::Unavailable(Unavailable::Quorum),
            Refused::Code(md::MD_QUORUM_UNAVAILABLE),
        ),
        (
            Answer::Unavailable(Unavailable::Dependency),
            Refused::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE),
        ),
    ];
    for (a, want) in cases {
        let scc = Scripted::new(vec![Box::new(move |_: &EvaluateRequest| a) as Script]);
        let r = authorize(
            &scc,
            &rid(),
            &session(3),
            || panic!("no re-resolve"),
            &action(),
            target(),
        );
        assert_eq!(r, Err(want));
    }
}

/// The request names the session's principal and generation and the path's target, under a derived dispatch ID
/// (nothing else can reach it: `evaluate_once` takes no HTTP request).
#[test]
fn s421_the_request_carries_the_session_and_the_path_only() {
    let scc = Scripted::new(vec![allow()]);
    let other = PathTarget {
        tenant: TenantId::from_bytes([0x0F; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x2C; 16]).unwrap(),
    };
    authorize(
        &scc,
        &rid(),
        &session(3),
        || panic!("no re-resolve"),
        &action(),
        other,
    )
    .unwrap();
    let seen = scc.seen.lock().unwrap();
    let (d, rq) = &seen[0];
    assert_eq!(rq.principal, session(3).principal_id);
    assert_eq!(rq.principal_state_generation.get(), 3);
    assert_eq!((rq.tenant, rq.namespace), (other.tenant, other.namespace));
    assert_eq!(rq.action.as_str(), RACKS);
    assert_eq!(d.request_id, evaluate_id(&rid(), 0).to_vec());
    assert_eq!(d.deadline_unix_ms, DEADLINE_NO_WALL_CLOCK);
    // (S2.7 task 3 slice 3; nv-stx3's SEAM-17 ruling) field 6 never reaches an evaluate, and the wrapper names no chain:
    // the evaluate's target is the body's [tenant, namespace] alone
    assert!(d.path_params.is_empty() && d.target_chain.is_empty());
    assert_ne!(evaluate_id(&rid(), 0), evaluate_id(&rid(), 1));
    assert_ne!(evaluate_id(&rid(), 0), super::super::resolve_id(&rid()));
    assert_ne!(
        super::super::reresolve_id(&rid()),
        super::super::resolve_id(&rid())
    );
}

/// Storage unreachable, refusing, or answering a body that does not decode: 503 `AUZ_DEPENDENCY_UNAVAILABLE`.
#[test]
fn s421_no_answer_or_a_bad_one_is_503() {
    struct Down(u32, Vec<u8>, bool);
    impl StorageScc for Down {
        fn dispatch(
            &self,
            _: HandlerRole,
            _: &DispatchRequest,
        ) -> Result<DispatchResponse, SccFailure> {
            if self.2 {
                return Err(SccFailure::NotSent);
            }
            Ok(DispatchResponse {
                status: self.0,
                body: self.1.clone(),
                etag_revision: None,
                audit_ref: Vec::new(),
            })
        }
        fn forward(
            &self,
            _: HandlerRole,
            _: &[u8; 16],
            _: &[u8],
            _: ProviderOrigin,
        ) -> Result<DispatchResponse, SccFailure> {
            panic!("never forwards")
        }
    }
    for scc in [
        Down(200, vec![0xFF, 0xFF], false),
        Down(503, Vec::new(), false),
        Down(200, Vec::new(), true),
    ] {
        let r = authorize(
            &scc,
            &rid(),
            &session(3),
            || panic!("no re-resolve"),
            &action(),
            target(),
        );
        assert_eq!(r, Err(Refused::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE)));
    }
}
