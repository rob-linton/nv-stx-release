//! S4.7 (XO ruling (d)): the namespace identity mappings through `Pipeline::answer`, SigV4-signed by the independent
//! client signer, over a real session with an EXEC pool whose storage answers an `IdentityMapping` dispatch as
//! `nv-stx-storage` does (`exec/identity_mapping.rs` over CP-019's `identity_admin`): a put stores and answers its row,
//! a SID already mapped to another subject is `AUZ_SID_IN_USE`, an unmapped subject is `ERR_CONCEALED_NOT_FOUND`, a
//! delete answers no row, a list answers its page in subject order.

use std::collections::BTreeMap;
use std::sync::Mutex;

use nv_stx_rpc::proto::{self, exec as px};
use nv_stx_s3::adapter::IdentitySubject;
use nv_stx_types::id::GroupId;
use prost::Message as _;

use super::*;

/// Every EXEC REQUEST envelope storage received, in order.
type Seen = Arc<Mutex<Vec<proto::Envelope>>>;

/// `S-1-5-21-1-2-3-1013` in its MS-DTYP binary form, written out by hand (revision 1, five sub-authorities, authority
/// 5 big-endian, each sub-authority little-endian): the independent oracle for the lb's `Sid` conversion.
const SID_1013: [u8; 28] = [
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xF5, 0x03, 0, 0,
];
/// `S-1-5-32-544` likewise.
const SID_544: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0];

/// The time storage's clock stamps every put with.
const STAMP_MS: u64 = 1_762_905_600_123;

fn principal_subject() -> IdentitySubject {
    IdentitySubject::Principal(PrincipalId::from_bytes(OTHER).unwrap())
}

fn group_subject(n: u8) -> IdentitySubject {
    IdentitySubject::Group(GroupId::from_bytes([n; 16]).unwrap())
}

/// The fixture world whose namespace read answers OWNER as the namespace owner.
fn owned_world() -> Double {
    let mut d = world();
    d.namespace_owner = Some(Some(OWNER));
    d
}

/// A subject's query value (`:` percent-encoded, as an SDK sends it).
fn q(s: &IdentitySubject) -> String {
    s.to_text().replace(':', "%3A")
}

fn completed(kind: px::outcome::Kind) -> Vec<u8> {
    proto::ResponseEnvelope {
        status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(proto::response_envelope::Body::Completed(px::Completed {
            outcome: Some(px::Outcome { kind: Some(kind) }),
            audit: Some(px::AuditEvidence {
                required: false,
                persisted: Vec::new(),
            }),
        })),
    }
    .encode_to_vec()
}

fn failed(code: nv_stx_errors::ErrorCode) -> Vec<u8> {
    proto::ResponseEnvelope {
        status: nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
        error: Some(NvStxError::builder(code).build().to_status().into()),
        required: None,
        body: None,
    }
    .encode_to_vec()
}

/// Storage's answer to one `IdentityMapping` target over `rows` (keyed by (kind, subject), so in CP-019's key order).
fn identity_answer(
    rows: &Mutex<BTreeMap<(u32, Vec<u8>), px::IdentityMappingEntry>>,
    t: &px::IdentityMappingTarget,
) -> Vec<u8> {
    let mut rows = rows.lock().unwrap();
    let key = (t.subject_kind, t.subject.clone());
    let done = |mappings, truncated, commit: bool| {
        completed(px::outcome::Kind::IdentityMapping(
            px::IdentityMappingDone {
                mappings,
                truncated,
                commit_id: if commit { vec![0x7E; 16] } else { Vec::new() },
            },
        ))
    };
    match t.op {
        px::IDENTITY_MAPPING_OP_PUT => {
            if rows.iter().any(|(k, r)| *k != key && r.sid == t.sid) {
                return failed(auz::AUZ_SID_IN_USE);
            }
            let generation = rows.get(&key).map_or(1, |r| r.generation + 1);
            let row = px::IdentityMappingEntry {
                subject_kind: t.subject_kind,
                subject: t.subject.clone(),
                sid: t.sid.clone(),
                valid_from_ms: STAMP_MS,
                valid_until_ms: 0,
                admin: OWNER.to_vec(),
                generation,
            };
            rows.insert(key, row.clone());
            done(vec![row], false, true)
        }
        px::IDENTITY_MAPPING_OP_GET => match rows.get(&key) {
            Some(r) => done(vec![r.clone()], false, false),
            None => failed(err::ERR_CONCEALED_NOT_FOUND),
        },
        px::IDENTITY_MAPPING_OP_DELETE => match rows.remove(&key) {
            Some(_) => done(Vec::new(), false, true),
            None => failed(err::ERR_CONCEALED_NOT_FOUND),
        },
        px::IDENTITY_MAPPING_OP_LIST => {
            let after = (t.subject_kind != 0).then(|| key.clone());
            let page: Vec<_> = rows
                .iter()
                .filter(|(k, _)| after.as_ref().is_none_or(|a| *k > a))
                .map(|(_, r)| r.clone())
                .collect();
            let n = usize::try_from(t.max_keys).unwrap();
            let truncated = page.len() > n;
            done(page.into_iter().take(n).collect(), truncated, false)
        }
        _ => failed(err::ERR_MALFORMED_MESSAGE),
    }
}

/// The `IdentityMapping` target of an EXEC `Dispatch` envelope, if it is one.
fn identity_target(e: &proto::Envelope) -> Option<px::IdentityMappingTarget> {
    match &e.body {
        Some(proto::envelope::Body::Dispatch(x)) => match x.target.as_ref()?.kind.as_ref()? {
            px::target_identity::Kind::IdentityMapping(t) => Some(t.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// [`Script::meta`] answering the EXEC service as storage does: `ReserveCredits` gets SEAM-08's golden grant, an
/// `IdentityMapping` `Dispatch` [`identity_answer`]; any other EXEC request goes to `inner` (when given) or is refused
/// `ERR_UNSUPPORTED`. Every EXEC request is recorded in `seen`; META requests go to the double.
fn identity_script(
    s: &StorageId,
    d: &Arc<Double>,
    seen: Seen,
    inner: Option<crate::session::tests::acceptor::Responder>,
) -> Script {
    let d = Arc::clone(d);
    let rows = Arc::new(Mutex::new(BTreeMap::new()));
    let mut sc = Script::meta(s, Vec::new());
    sc.policy_state = true;
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, n| {
            let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
            if e.service != nv_stx_rpc::exec::service::EXEC {
                d.record_envelope(&m.request_id, &m.trace);
                return d.respond(m.method, &m.namespace, &m.body);
            }
            let answer = match (&e.body, identity_target(&e)) {
                (_, Some(t)) => identity_answer(&rows, &t),
                (Some(proto::envelope::Body::ReserveCredits(_)), _) if inner.is_none() => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                _ => match inner.as_ref() {
                    Some(inner) => inner(m, n),
                    None => failed(err::ERR_UNSUPPORTED),
                },
            };
            seen.lock().unwrap().push(e);
            answer
        },
    ));
    sc
}

/// Each request `(rid, head)` answered in order on one pipeline over one session whose storage answers as `sc` does,
/// and the bytes written on the connection.
fn run(
    tag: &str,
    d: Arc<Double>,
    sc: impl FnOnce(&StorageId) -> Script,
    reqs: Vec<(RequestId, Vec<u8>)>,
) -> (Vec<Answer>, Vec<u8>) {
    let (c, storage) = case(tag);
    let sc = sc(&storage);
    let ((a, written), held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
            for (rid, head) in reqs {
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        &head,
                        Root::unsampled(rid),
                        deadline,
                        false,
                        &mut conn,
                    ))
                    .await,
                );
            }
            (out, conn.into_inner().1)
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    drop(d);
    (a, written)
}

fn put(akid: &str, secret: &str, s: &IdentitySubject, sid: &str) -> Vec<u8> {
    signed_query_at(
        "PUT",
        NAME,
        "/",
        &format!("x-nv-stx-identity-mapping={}&x-nv-stx-sid={sid}", q(s)),
        &[("content-length", "0")],
        akid,
        secret,
        0,
    )
}

fn get(akid: &str, secret: &str, s: &IdentitySubject) -> Vec<u8> {
    signed_query_at(
        "GET",
        NAME,
        "/",
        &format!("x-nv-stx-identity-mapping={}", q(s)),
        &[],
        akid,
        secret,
        0,
    )
}

fn delete(akid: &str, secret: &str, s: &IdentitySubject) -> Vec<u8> {
    signed_query_at(
        "DELETE",
        NAME,
        "/",
        &format!("x-nv-stx-identity-mapping={}", q(s)),
        &[],
        akid,
        secret,
        0,
    )
}

fn list(akid: &str, secret: &str, query: &str) -> Vec<u8> {
    signed_query_at(
        "GET",
        NAME,
        "/",
        &format!("x-nv-stx-identity-mappings{query}"),
        &[],
        akid,
        secret,
        0,
    )
}

fn body(a: &Answer) -> &str {
    core::str::from_utf8(&a.response.body).unwrap()
}

#[track_caller]
fn served(a: &Answer, status: u16, op: S3OperationId, what: &str) {
    assert_eq!(
        (a.response.status, a.stage, a.op),
        (status, Stage::Served, Some(op)),
        "ALLOW {what}: got {:?} {}",
        a.code.name(),
        s3_code(a)
    );
}

/// (a) ALLOW and (b) DENY, one session. The namespace owner sets a principal's mapping and a group's, shows one, lists
/// a page of one (truncated) and the rest, and deletes one; each is answered with CP-021's document (200, `no-store`;
/// the delete 204) holding the SID's canonical text rendered back from the stored binary form, and reached storage as
/// `ReserveCredits` then one `Dispatch` that passes the receiver's `validate_dispatch` as an `IdentityMapping` target
/// with op 63-66 big-endian, the subject's kind and ID, and (a put) the SID's MS-DTYP bytes equal to the hand-written
/// oracle. Storage's refusals render through SEAM-20: a SID mapped to another subject is 409, a get of the deleted
/// mapping the concealed 404 `NoSuchKey`.
/// DENY: another member of the namespace (not its owner) is 403 `AccessDenied` at `Stage::Authz` for a put, a get, a
/// list and a delete, and so is the owner's restricted key; a malformed SID is 400 at `Stage::Parse`. None of them sent
/// any EXEC request, and every META call of the run is a read.
#[test]
fn identity_mappings_are_set_shown_listed_and_deleted_by_the_namespace_owner_only() {
    let d = Arc::new(owned_world());
    let seen: Seen = Arc::default();
    let p = principal_subject();
    let g = group_subject(0x6B);
    let g2 = group_subject(0x6C);
    let rids: Vec<RequestId> = (0..13).map(|_| mint()).collect();
    let reqs = vec![
        (
            rids[0],
            put(OTHER_KEY, OTHER_SECRET, &p, "S-1-5-21-1-2-3-1013"),
        ),
        (rids[1], put(OWNER_KEY, SECRET, &p, "S-1-5-21-1-2-3-1013")),
        (rids[2], put(OWNER_KEY, SECRET, &g, "S-1-5-32-544")),
        (rids[3], put(OWNER_KEY, SECRET, &g2, "S-1-5-21-1-2-3-1013")),
        (rids[4], get(OWNER_KEY, SECRET, &p)),
        (rids[5], get(OTHER_KEY, OTHER_SECRET, &p)),
        (rids[6], list(OWNER_KEY, SECRET, "&max-keys=1")),
        (rids[7], list(OTHER_KEY, OTHER_SECRET, "")),
        (rids[8], delete(OWNER_KEY, SECRET, &p)),
        (rids[9], get(OWNER_KEY, SECRET, &p)),
        (rids[10], delete(OTHER_KEY, OTHER_SECRET, &g)),
        (rids[11], put(OWNER_KEY, SECRET, &g2, "S-1-5-021")),
        (rids[12], put(GET_ONLY_KEY, SECRET, &g2, "S-1-5-32-545")),
    ];
    let sc_d = Arc::clone(&d);
    let sc_seen = Arc::clone(&seen);
    let (a, _) = run(
        "p-idmap-e2e",
        Arc::clone(&d),
        move |s| identity_script(s, &sc_d, sc_seen, None),
        reqs,
    );
    // ALLOW: the owner's put, document and headers
    served(
        &a[1],
        200,
        S3OperationId::PutIdentityMapping,
        "the owner's put",
    );
    assert_eq!(a[1].response.header("cache-control"), Some("no-store"));
    let admin = PrincipalId::from_bytes(OWNER).unwrap().to_text();
    assert_eq!(
        body(&a[1]),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><IdentityMapping><Subject>{}</Subject><Sid>S-1-5-21-1-2-3-1013</Sid>\
             <ValidFrom>2025-11-12T00:00:00.123Z</ValidFrom><Admin>{admin}</Admin><Generation>1</Generation></IdentityMapping>",
            p.to_text()
        )
    );
    served(
        &a[2],
        200,
        S3OperationId::PutIdentityMapping,
        "the owner's group put",
    );
    assert!(body(&a[2]).contains("<Sid>S-1-5-32-544</Sid>"));
    // a SID mapped to another subject: storage's AUZ_SID_IN_USE, 409 through SEAM-20
    assert_eq!(
        (a[3].response.status, a[3].stage),
        (409, Stage::Relay),
        "a SID in use: {}",
        s3_code(&a[3])
    );
    served(
        &a[4],
        200,
        S3OperationId::GetIdentityMapping,
        "the owner's get",
    );
    assert_eq!(
        body(&a[4]),
        body(&a[1]),
        "the get shows what the put stored"
    );
    served(
        &a[6],
        200,
        S3OperationId::ListIdentityMappings,
        "the owner's list",
    );
    let page = body(&a[6]);
    assert!(
        page.contains("<IsTruncated>true</IsTruncated><MaxKeys>1</MaxKeys>")
            && page.matches("<IdentityMapping>").count() == 1
            && page.contains(&format!("<NextStartAfter>{}</NextStartAfter>", p.to_text())),
        "{page}"
    );
    served(
        &a[8],
        204,
        S3OperationId::DeleteIdentityMapping,
        "the owner's delete",
    );
    assert!(a[8].response.body.is_empty());
    // the deleted mapping is the concealed not-found
    assert_refused(&a[9], 404, "NoSuchKey", "a get of the deleted mapping");
    // DENY: a member who is not the owner, each operation; the owner's restricted key
    for (i, what) in [
        (0, "a non-owner's put"),
        (5, "a non-owner's get"),
        (7, "a non-owner's list"),
        (10, "a non-owner's delete"),
        (12, "the owner's restricted key"),
    ] {
        assert_refused(&a[i], 403, "AccessDenied", what);
        assert_eq!(
            (a[i].stage, a[i].code),
            (Stage::Authz, auz::AUZ_DENIED.into()),
            "{what}"
        );
    }
    assert_refused(&a[11], 400, "InvalidArgument", "a non-canonical SID");
    assert_eq!(a[11].stage, Stage::Parse);
    // storage saw the owner's seven requests, each its reservation and one IdentityMapping Dispatch
    let seen = seen.lock().unwrap();
    let of = |rid: &RequestId| {
        seen.iter()
            .filter(|e| {
                e.ids
                    .as_ref()
                    .is_some_and(|i| i.request_id == rid.as_bytes())
            })
            .collect::<Vec<_>>()
    };
    let principal_kind = (px::SUBJECT_KIND_PRINCIPAL, OTHER.to_vec());
    let group_kind = (px::SUBJECT_KIND_GROUP, vec![0x6B; 16]);
    for (i, op, target_op, subject, sid) in [
        (
            1,
            63u16,
            px::IDENTITY_MAPPING_OP_PUT,
            Some(&principal_kind),
            &SID_1013[..],
        ),
        (
            2,
            63,
            px::IDENTITY_MAPPING_OP_PUT,
            Some(&group_kind),
            &SID_544[..],
        ),
        (
            4,
            64,
            px::IDENTITY_MAPPING_OP_GET,
            Some(&principal_kind),
            &[][..],
        ),
        (6, 66, px::IDENTITY_MAPPING_OP_LIST, None, &[][..]),
        (
            8,
            65,
            px::IDENTITY_MAPPING_OP_DELETE,
            Some(&principal_kind),
            &[][..],
        ),
        (
            9,
            64,
            px::IDENTITY_MAPPING_OP_GET,
            Some(&principal_kind),
            &[][..],
        ),
    ] {
        let mine = of(&rids[i]);
        assert_eq!(
            mine.iter().map(|e| e.method).collect::<Vec<_>>(),
            vec![
                nv_stx_rpc::exec::method::RESERVE_CREDITS,
                nv_stx_rpc::exec::method::DISPATCH
            ],
            "request {i}: its reservation and one Dispatch"
        );
        let dispatch = mine[1];
        let Some(proto::envelope::Body::Dispatch(x)) = &dispatch.body else {
            panic!("request {i}: a Dispatch");
        };
        assert_eq!(
            nv_stx_rpc::exec::validate_dispatch(
                x,
                dispatch.ids.as_ref().unwrap(),
                dispatch.scope.as_ref().unwrap()
            ),
            Ok(nv_stx_rpc::exec::TargetKind::IdentityMapping),
            "request {i}: the receiver's structural rules"
        );
        assert_eq!(x.op, op.to_be_bytes().to_vec(), "request {i}: op {op}");
        assert_eq!(dispatch.scope.as_ref().unwrap().namespace, A.to_vec());
        assert!(!x.capability.is_empty() && x.capability_id.len() == 16);
        let t = identity_target(dispatch).unwrap();
        assert_eq!(t.op, target_op, "request {i}");
        match subject {
            Some((kind, id)) => assert_eq!((t.subject_kind, &t.subject), (*kind, id)),
            None => assert!(t.subject_kind == 0 && t.subject.is_empty()),
        }
        assert_eq!(t.sid.as_slice(), sid, "request {i}: the SID's binary form");
        assert_eq!(t.max_keys, if op == 66 { 1 } else { 0 });
    }
    // the SID-in-use put reached storage (storage refuses it); nothing else did
    assert_eq!(of(&rids[3]).len(), 2);
    for i in [0, 5, 7, 10, 11, 12] {
        assert!(of(&rids[i]).is_empty(), "request {i}: no EXEC request");
    }
    assert_eq!(seen.len(), 14, "no other EXEC request reached storage");
    drop(seen);
    assert!(
        d.seen
            .lock()
            .unwrap()
            .iter()
            .all(|(m, _)| matches!(*m, double::LOOKUP_CREDENTIAL | double::READ_POLICY_STATE)),
        "every META call is a read: the mappings' writes went over EXEC only"
    );
}

/// (c) DENY: a principal of another namespace (the owner's own key that exists only in namespace B) and a key no
/// namespace here knows (as another tenant's is) are refused on A's endpoint exactly as an unknown key, 403
/// `InvalidAccessKeyId` at authentication, for each operation: nothing is decided, read past the credential lookup, or
/// dispatched. PRESERVE on the same session: the namespace owner's own list is served.
#[test]
fn identity_mappings_of_another_namespace_or_tenant_are_refused_and_concealed() {
    let d = Arc::new(owned_world());
    let seen: Seen = Arc::default();
    let p = principal_subject();
    let mut reqs = Vec::new();
    for (akid, secret) in [(FOREIGN_KEY, SECRET), (UNKNOWN_KEY, SECRET)] {
        reqs.push((mint(), put(akid, secret, &p, "S-1-5-32-544")));
        reqs.push((mint(), get(akid, secret, &p)));
        reqs.push((mint(), delete(akid, secret, &p)));
        reqs.push((mint(), list(akid, secret, "")));
    }
    reqs.push((mint(), list(OWNER_KEY, SECRET, "")));
    let sc_d = Arc::clone(&d);
    let sc_seen = Arc::clone(&seen);
    let (a, _) = run(
        "p-idmap-foreign",
        Arc::clone(&d),
        move |s| identity_script(s, &sc_d, sc_seen, None),
        reqs,
    );
    for (i, x) in a[..8].iter().enumerate() {
        let what = format!("request {i} of a foreign key");
        assert_refused(x, 403, "InvalidAccessKeyId", &what);
        assert_eq!(x.code, auz::AUZ_CREDENTIAL_UNKNOWN, "{what}");
    }
    served(
        &a[8],
        200,
        S3OperationId::ListIdentityMappings,
        "the owner's list",
    );
    assert_eq!(
        body(&a[8]),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListIdentityMappingsResult><IsTruncated>false</IsTruncated>\
         <MaxKeys>256</MaxKeys></ListIdentityMappingsResult>"
    );
    // only the owner's list reached storage; no foreign request was decided (no policy read is theirs)
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "the owner's reservation and Dispatch only");
    drop(seen);
    let reads = d
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| *m == double::READ_POLICY_STATE)
        .count();
    assert_eq!(reads, 1, "one policy read, the owner's");
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope carries the endpoint's namespace"
    );
}

/// (d) PRESERVE: the read path still resolves after a mapping is set. The owner's PutIdentityMapping is served, then
/// the namespace's policy generation (every `NsPolicy` stripe) advances, as CP-019's mapping write bumps them; the
/// owner's GetObject and HeadObject that follow are decided against the new generation and served 200 (the GET with
/// the stored bytes). DENY on the same session: a non-owner's PutIdentityMapping is still 403.
#[test]
fn reads_still_resolve_after_an_identity_mapping_advances_the_namespace_policy() {
    let mut w = owned_world().serving_plan();
    // read #0 is the put's; every later read answers the advanced generation
    w.tweaks = (0..8)
        .map(|i| {
            (
                i,
                double::Tweak::PolicyGeneration(if i == 0 { 4 } else { 5 }),
            )
        })
        .collect();
    let d = Arc::new(w);
    let seen: Seen = Arc::default();
    let p = principal_subject();
    let reqs = vec![
        (mint(), put(OWNER_KEY, SECRET, &p, "S-1-5-32-544")),
        (mint(), signed("GET", "/own/k", &[])),
        (mint(), signed("HEAD", "/own/k", &[])),
        (mint(), put(OTHER_KEY, OTHER_SECRET, &p, "S-1-5-32-545")),
    ];
    let sc_d = Arc::clone(&d);
    let sc_seen = Arc::clone(&seen);
    let (a, written) = run(
        "p-idmap-read",
        Arc::clone(&d),
        move |s| {
            let get = get_serving_script(s, &sc_d);
            let inner = get.responder.clone();
            let mut sc = identity_script(s, &sc_d, sc_seen, inner);
            sc.reserve_inline = get.reserve_inline;
            sc.events = get.events;
            sc
        },
        reqs,
    );
    served(
        &a[0],
        200,
        S3OperationId::PutIdentityMapping,
        "the owner's put",
    );
    assert_eq!(
        (a[1].response.status, a[1].stage),
        (200, Stage::Served),
        "PRESERVE GetObject after the mapping: {:?} {}",
        a[1].code.name(),
        s3_code(&a[1])
    );
    assert!(
        holds(&written, SERVED_BYTES),
        "the GET streamed the stored bytes"
    );
    assert_eq!(
        a[2].response.status,
        200,
        "PRESERVE HeadObject after the mapping: {:?} {}",
        a[2].code.name(),
        s3_code(&a[2])
    );
    assert_refused(&a[3], 403, "AccessDenied", "a non-owner's put");
    // the GET was decided against the advanced generation: its EXEC envelope carries it
    let seen = seen.lock().unwrap();
    let read = seen
        .iter()
        .find(|e| {
            matches!(&e.body, Some(proto::envelope::Body::Dispatch(x))
                if matches!(x.target.as_ref().and_then(|t| t.kind.as_ref()), Some(px::target_identity::Kind::Read(_))))
        })
        .expect("the GET reached storage");
    assert_eq!(read.scope.as_ref().unwrap().policy_generation, 5);
}
