//! S1.19 B5-09: metadata quorum loss at the cluster session resolve of `agent.mgmt.cluster`, through the real listener
//! and the agent's own `SupervisorStorageScc`, against the parent module's stand-in storage.
//!
//! - **The render** (SEAM-20 OD-ERR-18 interim (b); SEAM-17 §3.8): storage's 503 for CP-019's `MD_QUORUM_UNAVAILABLE`
//!   (kind `quorum_unavailable` on the internal SCC wire) is answered on this management route as `code =
//!   dependency_unavailable` with `detail_code = MD_QUORUM_UNAVAILABLE`, 503, retry `backoff`, never a 401 and never an
//!   `AUZ_*` code (SEAM-14 §6 "Metadata quorum loss").
//! - **Classified by cause** (CT-ERR-09; the SEAM-14 owner's requirement 1): only storage's typed quorum answer is quorum
//!   loss. Storage's other 503s, an answer that does not parse, another status, a timeout, a broken socket and a failed
//!   dial all stay 503 `AUZ_DEPENDENCY_UNAVAILABLE`.
//! - **No oracle** (requirement 3): under quorum loss a valid, a revoked, an unknown and a random token get the same
//!   status, head and body bytes, apart from the request ID each request is given.
//!
//! Every DENY is paired with the ALLOW on the same fixture.

use std::sync::atomic::AtomicBool;

use nv_stx_auth::session::RevokeReason;
use nv_stx_errors::{ErrorCode, auz, md};

use super::*;

/// Storage's own dispatch problem for `code`, as `nv-stx-storage`'s resolve answers a refusal.
fn refused_with(code: ErrorCode) -> Answer {
    Arc::new(move |req: &DispatchRequest| {
        nv_stx_mgmt_api::dispatch::problem_response(
            code,
            &<[u8; 16]>::try_from(req.request_id.as_slice()).unwrap(),
        )
        .unwrap()
    })
}

/// Storage's answer under metadata quorum loss: its 503 for CP-019's `MD_QUORUM_UNAVAILABLE`
/// (`nv-stx-storage` `scc_session::store_refusal`).
fn quorum_lost() -> Answer {
    refused_with(md::MD_QUORUM_UNAVAILABLE)
}

/// Storage resolving `sessions` (each token's hash to its record, its principal Active at generation 3) and every other
/// hash as not found, until `down` is set; from then on every lookup answers quorum loss, whatever the hash.
fn switchable(sessions: Vec<(Vec<u8>, ClusterSessionView)>, down: Arc<AtomicBool>) -> Answer {
    let found: Vec<(Vec<u8>, Vec<u8>)> = sessions
        .into_iter()
        .map(|(hash, rec)| {
            let resolved = ResolvedSession {
                record: rec,
                standing: Some(ClusterStanding {
                    state_generation: PrincipalStateGeneration::new(3).unwrap(),
                    kind: nv_stx_types::principal::PrincipalKind::LocalUser,
                    home: nv_stx_types::principal::PrincipalHome::Tenant(
                        nv_stx_types::id::TenantId::from_bytes(HOME_TENANT).unwrap(),
                    ),
                }),
            };
            (hash, wire::encode_found(&resolved, cluster(9), &served()))
        })
        .collect();
    let miss = wire::encode_not_found(&served());
    let quorum = quorum_lost();
    Arc::new(move |req: &DispatchRequest| {
        if down.load(Ordering::SeqCst) {
            return quorum(req);
        }
        found
            .iter()
            .find(|(hash, _)| req.body == *hash)
            .map_or_else(|| ok(miss.clone()), |(_, body)| ok(body.clone()))
    })
}

/// The problem's `code` and `detail_code`.
fn codes(body: &str) -> (String, String) {
    let p = json(body);
    (
        p["code"].as_str().unwrap_or_default().to_owned(),
        p["detail_code"].as_str().unwrap_or_default().to_owned(),
    )
}

/// One answer with its request ID (the only per-request member) replaced, so two answers compare byte for byte.
fn canonical((status, head, body): (u16, String, String)) -> (u16, String, String) {
    match json(&body)["request_id"].as_str().map(str::to_owned) {
        Some(rid) => (status, head.replace(&rid, "rq"), body.replace(&rid, "rq")),
        None => (status, head, body),
    }
}

/// How the stand-in storage's SCC session fails.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// The dispatch's send fails: the socket broke.
    Broken,
    /// The dispatch is sent and no answer comes: the receive times out (`SO_RCVTIMEO`, `SCC_TIMEOUT` in production).
    Timeout,
}

/// A storage SCC session that opens (its `HelloAck` carries [`LAUNCH`]) and then fails its one dispatch by `fault`.
struct Faulty {
    fault: Fault,
    out: VecDeque<Vec<u8>>,
    sent: bool,
}

impl SccTransport for Faulty {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        match scc::decode_packet(packet).unwrap() {
            ScBody::Hello(_) => {
                let ack = HelloAck {
                    protocol_major: 1,
                    protocol_minor: 0,
                    role: Role::Storage as i32,
                    pid: 4242,
                    instance_token: vec![LAUNCH; 32],
                    loaded_artifact_digest: vec![1; 32],
                    release_version: "1.0.0-test".to_owned(),
                    capabilities: vec![HandlerRole::Authorization.capability()],
                };
                self.out
                    .push_back(scc::encode_packet(ScBody::HelloAck(ack)).unwrap());
                Ok(())
            }
            ScBody::ProductDispatch(_) => match self.fault {
                Fault::Broken => Err(std::io::ErrorKind::BrokenPipe.into()),
                Fault::Timeout => {
                    self.sent = true;
                    Ok(())
                }
            },
            _ => panic!("the agent sent a message storage does not take"),
        }
    }

    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        match self.out.pop_front() {
            Some(p) => Ok(Some(p)),
            None if self.sent => Err(std::io::ErrorKind::TimedOut.into()),
            None => Ok(None),
        }
    }
}

/// A cluster host whose storage SCC is dialled by `dial` (launch [`LAUNCH`]).
fn host_dialing(
    d: &Path,
    last: u8,
    dial: impl Fn() -> std::io::Result<Box<dyn SccTransport + Send>> + Send + Sync + 'static,
) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(d, *node(last).as_bytes()).unwrap(),
    ));
    let scc =
        SupervisorStorageScc::launched(InstanceToken::from_wire(&[LAUNCH; 32]).unwrap(), dial);
    let verifier = ClusterVerifier::with_monotonic(Arc::new(scc), Arc::new(Mono::default()));
    Arc::new(
        ClaimHost::open(j, node(last), 1_762_400_000_000)
            .unwrap()
            .0
            .with_cluster_verifier(Some(Arc::new(verifier))),
    )
}

/// SEAM-20 OD-ERR-18 interim (b) moves exactly one code: over every registered code (the generated registry from
/// `schemas/errors/`), a management problem's `code` is the code's own kind, except `MD_QUORUM_UNAVAILABLE`, which is
/// `dependency_unavailable`; its problem still passes `Problem::check` (status 503 for both kinds).
#[test]
fn b509_the_render_rule_moves_only_metadata_quorum_loss() {
    let mut moved = 0;
    for e in nv_stx_errors::registry::entries() {
        let want = if e.name() == "MD_QUORUM_UNAVAILABLE" {
            moved += 1;
            nv_stx_errors::ErrorKind::DependencyUnavailable
        } else {
            e.kind()
        };
        assert_eq!(local::management_kind(e), want, "{}", e.name());
    }
    assert_eq!(moved, 1, "harness: the registry holds the quorum code once");
    let rid = nv_stx_types::id::RequestId::from_bytes([0x33; 16])
        .unwrap()
        .to_text();
    // `problem_body` renders only a document `Problem::check` accepts (`None` otherwise)
    let (status, body) =
        local::problem_body(md::MD_QUORUM_UNAVAILABLE, None, None, &rid, None).unwrap();
    assert_eq!(status, 503);
    let p: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (p["code"].as_str(), p["detail_code"].as_str()),
        (
            Some("dependency_unavailable"),
            Some("MD_QUORUM_UNAVAILABLE")
        )
    );
}

/// DENY (B5-09; SEAM-20 OD-ERR-18 interim (b); SEAM-14 §6): under metadata quorum loss a valid cluster token is
/// refused at the session resolve with 503 `code = dependency_unavailable`, `detail_code = MD_QUORUM_UNAVAILABLE`
/// (type and title of that kind, retry `backoff`, effect `none`, no `WWW-Authenticate`), after exactly one resolve and
/// before routing, on the PATCH and on a GET of any path alike. ALLOW: the same token against a storage that answers
/// passes the check and reaches the route.
#[test]
fn b509_quorum_loss_is_dependency_unavailable_with_detail_md_quorum_unavailable() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    let d = tmp("b509-quorum");
    let (h, seen) = cluster_host(&d.0, 52, 0, LAUNCH, quorum_lost());
    for (n, (status, head, body)) in [
        patch_as(&h, Some(&bearer)),
        ask_on(
            &h,
            Authority::Cluster,
            &with_auth("GET", "/v1/no-such-route", Some(&bearer)),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(status, 503, "case {n}: {body}");
        assert_eq!(
            codes(&body),
            (
                "dependency_unavailable".to_owned(),
                "MD_QUORUM_UNAVAILABLE".to_owned()
            ),
            "case {n}: {body}"
        );
        let p = json(&body);
        assert_eq!(p["type"], "urn:nv-stx:problem:dependency_unavailable");
        assert_eq!(p["title"], "Dependency unavailable");
        assert_eq!(p["retry"]["class"], "backoff");
        assert_eq!(p["effect"], "none");
        assert!(!head.contains("www-authenticate"), "{head}");
    }
    assert_eq!(seen.dispatches.lock().unwrap().len(), 2, "one resolve each");
    let d = tmp("b509-quorum-ok");
    let (h, _) = cluster_host(&d.0, 53, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_reached_route(status, &body);
}

/// DENY (CT-ERR-09; the SEAM-14 owner's requirement 1: classified by cause, never by count or timing): a dependency
/// outage that is not storage's typed quorum answer stays 503 `AUZ_DEPENDENCY_UNAVAILABLE` (`code =
/// dependency_unavailable`): storage's own `AUZ_DEPENDENCY_UNAVAILABLE`, its `MD_AUTHORITY_UNAVAILABLE`, a 503 that
/// does not parse, a 503 naming the quorum kind without the typed detail code, a 500 carrying the quorum problem, a
/// receive that times out after the dispatch was sent, a broken socket and a dial that fails. ALLOW: the same token
/// against a storage that answers reaches the route.
#[test]
fn b509_a_dependency_outage_or_timeout_stays_auz_dependency_unavailable() {
    let tok = access();
    let bearer = format!("Bearer {}", tok.text());
    let quorum = quorum_lost();
    let on_500: Answer = Arc::new(move |req: &DispatchRequest| DispatchResponse {
        status: 500,
        ..quorum(req)
    });
    let answers: Vec<(&str, Answer)> = vec![
        (
            "storage AUZ_DEPENDENCY_UNAVAILABLE",
            refused_with(auz::AUZ_DEPENDENCY_UNAVAILABLE),
        ),
        (
            "storage MD_AUTHORITY_UNAVAILABLE",
            refused_with(md::MD_AUTHORITY_UNAVAILABLE),
        ),
        (
            "503 unparsed",
            Arc::new(|_: &DispatchRequest| DispatchResponse {
                status: 503,
                body: b"MD_QUORUM_UNAVAILABLE".to_vec(),
                etag_revision: None,
                audit_ref: Vec::new(),
            }),
        ),
        (
            "503 quorum kind, no detail code",
            Arc::new(|_: &DispatchRequest| DispatchResponse {
                status: 503,
                body: br#"{"code":"quorum_unavailable"}"#.to_vec(),
                etag_revision: None,
                audit_ref: Vec::new(),
            }),
        ),
        ("500 quorum problem", on_500),
    ];
    let mut hosts: Vec<(String, Arc<ClaimHost>, TmpDir)> = Vec::new();
    for (i, (what, answer)) in answers.into_iter().enumerate() {
        let d = tmp("b509-outage");
        let (h, _) = cluster_host(&d.0, 60 + u8::try_from(i).unwrap(), 0, LAUNCH, answer);
        hosts.push((what.to_owned(), h, d));
    }
    for (i, fault) in [Fault::Broken, Fault::Timeout].into_iter().enumerate() {
        let d = tmp("b509-fault");
        let h = host_dialing(&d.0, 70 + u8::try_from(i).unwrap(), move || {
            Ok(Box::new(Faulty {
                fault,
                out: VecDeque::new(),
                sent: false,
            }) as Box<dyn SccTransport + Send>)
        });
        hosts.push((format!("{fault:?}"), h, d));
    }
    let d = tmp("b509-nodial");
    let h = host_dialing(&d.0, 72, || {
        Err(std::io::Error::other("no storage behind the socket"))
    });
    hosts.push(("dial failed".to_owned(), h, d));
    for (what, h, _d) in &hosts {
        let (status, head, body) = patch_as(h, Some(&bearer));
        assert_eq!(status, 503, "{what}: {body}");
        assert_eq!(
            codes(&body),
            (
                "dependency_unavailable".to_owned(),
                "AUZ_DEPENDENCY_UNAVAILABLE".to_owned()
            ),
            "{what}: {body}"
        );
        assert!(!head.contains("www-authenticate"), "{what}: {head}");
    }
    let d = tmp("b509-outage-ok");
    let (h, _) = cluster_host(&d.0, 73, 0, LAUNCH, storage_with(&tok, record(&tok, 9), 3));
    let (status, _, body) = patch_as(&h, Some(&bearer));
    assert_reached_route(status, &body);
}

/// DENY, no oracle (the SEAM-14 owner's requirement 3): with the store healthy, a valid token reaches the route, a
/// revoked session's token is 401 `AUZ_SESSION_REVOKED` and an unknown or random token is 401 `AUZ_TOKEN_INVALID`;
/// under quorum loss the same four tokens on the same host get the same status, head and body bytes (request ID aside):
/// the 503 is decided by the store's failure, before anything token-specific. A text that is not a token at all is
/// refused 401 before any lookup, the same with the store up or down (the parse never asks the store). PRESERVE: once
/// the store answers again, the valid token reaches the route.
#[test]
fn b509_quorum_loss_answers_every_token_byte_identically() {
    let (valid, revoked, unknown, random) = (access(), access(), access(), access());
    let mut revoked_rec = record(&revoked, 9);
    revoked_rec.session_id = CredentialId::from_bytes([0x52; 16]).unwrap();
    revoked_rec.state = SessionState::Revoked {
        reason: RevokeReason::Administrative,
    };
    let down = Arc::new(AtomicBool::new(false));
    let d = tmp("b509-oracle");
    let (h, seen) = cluster_host(
        &d.0,
        54,
        0,
        LAUNCH,
        switchable(
            vec![
                (valid.hash().as_bytes().to_vec(), record(&valid, 9)),
                (revoked.hash().as_bytes().to_vec(), revoked_rec),
            ],
            Arc::clone(&down),
        ),
    );
    let bearer = |t: &IssuedToken| format!("Bearer {}", t.text());
    let garbage = "Bearer nvx1a_not-a-token";
    // the store answers: four different outcomes
    let (status, _, body) = patch_as(&h, Some(&bearer(&valid)));
    assert_reached_route(status, &body);
    let (status, _, body) = patch_as(&h, Some(&bearer(&revoked)));
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_SESSION_REVOKED"),
        "{body}"
    );
    for t in [&unknown, &random] {
        let (status, _, body) = patch_as(&h, Some(&bearer(t)));
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{body}"
        );
    }
    let garbage_up = canonical(patch_as(&h, Some(garbage)));
    assert_eq!(garbage_up.0, 401);
    // quorum loss: one answer for every token
    down.store(true, Ordering::SeqCst);
    let before = seen.dispatches.lock().unwrap().len();
    let answers: Vec<(u16, String, String)> = [&valid, &revoked, &unknown, &random]
        .into_iter()
        .map(|t| canonical(patch_as(&h, Some(&bearer(t)))))
        .collect();
    assert_eq!(answers[0].0, 503, "{}", answers[0].2);
    assert_eq!(
        codes(&answers[0].2),
        (
            "dependency_unavailable".to_owned(),
            "MD_QUORUM_UNAVAILABLE".to_owned()
        )
    );
    for (n, a) in answers.iter().enumerate().skip(1) {
        assert_eq!(a, &answers[0], "token {n}");
    }
    assert_eq!(
        seen.dispatches.lock().unwrap().len(),
        before + 4,
        "one resolve each"
    );
    let garbage_down = canonical(patch_as(&h, Some(garbage)));
    assert_eq!(garbage_down, garbage_up, "the parse never asks the store");
    assert_eq!(
        seen.dispatches.lock().unwrap().len(),
        before + 4,
        "no lookup for a text that is not a token"
    );
    // PRESERVE: the store answers again
    down.store(false, Ordering::SeqCst);
    let (status, _, body) = patch_as(&h, Some(&bearer(&valid)));
    assert_reached_route(status, &body);
}
