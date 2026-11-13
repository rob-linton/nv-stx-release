//! S4.7 (WP-D3-07): a bucket folder's security descriptor through `Pipeline::answer`, SigV4-signed by the independent
//! client signer, over a real session with an EXEC pool whose storage answers a `FolderSecurity` dispatch as
//! `nv-stx-storage` does (`exec/folder_security.rs` over CP-019's `folder_admin`): a put stores the descriptor and
//! answers its generations, a get answers the stored bytes, a delete answers 204, an absent record (or bucket) is
//! `ERR_CONCEALED_NOT_FOUND`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use nv_stx_rpc::proto::{self, exec as px};
use prost::Message as _;

use super::*;

/// Every EXEC REQUEST envelope storage received, in order.
type Seen = Arc<Mutex<Vec<proto::Envelope>>>;

/// A self-relative descriptor with an owner (`S-1-5-32-544`) and nothing else, written by hand (SEAM-14 §3.14 "Binary
/// form (0.23)": revision 1, control `SE_SELF_RELATIVE`, owner at offset 20): the independent oracle.
const SD_OWNER: [u8; 36] = [
    1, 0, 0x00, 0x80, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // header
    1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0, // S-1-5-32-544
];
/// The same with owner and group (`S-1-5-32-545` at offset 36).
const SD_OWNER_GROUP: [u8; 52] = [
    1, 0, 0x00, 0x80, 20, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // header
    1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0, // S-1-5-32-544
    1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x21, 0x02, 0, 0, // S-1-5-32-545
];

/// The fixture world whose namespace read answers OWNER as the namespace owner.
fn owned_world() -> Double {
    let mut d = world();
    d.namespace_owner = Some(Some(OWNER));
    d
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

/// One stored folder: (descriptor bytes, descriptor generation, guard generation).
type Rows = Mutex<BTreeMap<(Vec<u8>, Vec<u8>), (Vec<u8>, u64, u64)>>;

/// Storage's answer to one `FolderSecurity` target over `rows`, keyed by (bucket name, exact prefix); only bucket
/// `own` exists (another name is the concealed not-found, as CP-019 answers it).
fn folder_answer(rows: &Rows, t: &px::FolderSecurityTarget) -> Vec<u8> {
    if t.bucket != b"own" {
        return failed(err::ERR_CONCEALED_NOT_FOUND);
    }
    let mut rows = rows.lock().unwrap();
    let key = (t.bucket.clone(), t.prefix.clone());
    let done = |descriptor: Vec<u8>, dg, gg, commit: bool| {
        completed(px::outcome::Kind::FolderSecurity(px::FolderSecurityDone {
            descriptor,
            descriptor_generation: dg,
            guard_generation: gg,
            commit_id: if commit { vec![0x7E; 16] } else { Vec::new() },
        }))
    };
    match t.op {
        px::FOLDER_SECURITY_OP_PUT => {
            let (dg, gg) = rows.get(&key).map_or((1, 1), |r| (r.1 + 1, r.2 + 1));
            rows.insert(key, (t.descriptor.clone(), dg, gg));
            done(Vec::new(), dg, gg, true)
        }
        px::FOLDER_SECURITY_OP_GET => match rows.get(&key) {
            Some(r) => done(r.0.clone(), r.1, r.2, false),
            None => failed(err::ERR_CONCEALED_NOT_FOUND),
        },
        px::FOLDER_SECURITY_OP_DELETE => match rows.remove(&key) {
            Some(_) => done(Vec::new(), 0, 0, true),
            None => failed(err::ERR_CONCEALED_NOT_FOUND),
        },
        _ => failed(err::ERR_MALFORMED_MESSAGE),
    }
}

/// The `FolderSecurity` target of an EXEC `Dispatch` envelope, if it is one.
fn folder_target(e: &proto::Envelope) -> Option<px::FolderSecurityTarget> {
    match &e.body {
        Some(proto::envelope::Body::Dispatch(x)) => match x.target.as_ref()?.kind.as_ref()? {
            px::target_identity::Kind::FolderSecurity(t) => Some(t.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// [`Script::meta`] answering the EXEC service as storage does: `ReserveCredits` gets SEAM-08's golden grant, a
/// `FolderSecurity` `Dispatch` [`folder_answer`]; any other EXEC request is refused `ERR_UNSUPPORTED`. Every EXEC
/// request is recorded in `seen`; META requests go to the double.
fn folder_script(s: &StorageId, d: &Arc<Double>, seen: Seen) -> Script {
    let d = Arc::clone(d);
    let rows: Arc<Rows> = Arc::default();
    let mut sc = Script::meta(s, Vec::new());
    sc.policy_state = true;
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, _| {
            let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
            if e.service != nv_stx_rpc::exec::service::EXEC {
                d.record_envelope(&m.request_id, &m.trace);
                return d.respond(m.method, &m.namespace, &m.body);
            }
            let answer = match (&e.body, folder_target(&e)) {
                (_, Some(t)) => folder_answer(&rows, &t),
                (Some(proto::envelope::Body::ReserveCredits(_)), _) => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                _ => failed(err::ERR_UNSUPPORTED),
            };
            seen.lock().unwrap().push(e);
            answer
        },
    ));
    sc
}

/// One request: its signed head and its body bytes.
type Req = (Vec<u8>, Vec<u8>);

/// Each request `(rid, (head, body))` answered in order on one pipeline over one session whose storage answers as
/// [`folder_script`] does.
fn run(tag: &str, d: Arc<Double>, seen: Seen, reqs: Vec<(RequestId, Req)>) -> Vec<Answer> {
    let (c, storage) = case(tag);
    let sc = folder_script(&storage, &d, seen);
    let (a, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            for (rid, (head, body)) in reqs {
                let mut conn = tokio::io::join(&body[..], Vec::new());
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
            out
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    drop(d);
    a
}

/// A prefix's query value (`/` percent-encoded, as an SDK sends it).
fn q(prefix: &str) -> String {
    prefix.replace('/', "%2F")
}

fn put(akid: &str, secret: &str, bucket: &str, prefix: &str, sd: &[u8]) -> Req {
    let len = sd.len().to_string();
    let head = signed_query_at(
        "PUT",
        NAME,
        &format!("/{bucket}"),
        &format!("x-nv-stx-folder-security={}", q(prefix)),
        &[("content-length", len.as_str())],
        akid,
        secret,
        0,
    );
    (head, sd.to_vec())
}

fn bodiless(method: &'static str, akid: &str, secret: &str, bucket: &str, prefix: &str) -> Req {
    let head = signed_query_at(
        method,
        NAME,
        &format!("/{bucket}"),
        &format!("x-nv-stx-folder-security={}", q(prefix)),
        &[],
        akid,
        secret,
        0,
    );
    (head, Vec::new())
}

fn get(akid: &str, secret: &str, bucket: &str, prefix: &str) -> Req {
    bodiless("GET", akid, secret, bucket, prefix)
}

fn delete(akid: &str, secret: &str, bucket: &str, prefix: &str) -> Req {
    bodiless("DELETE", akid, secret, bucket, prefix)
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

#[track_caller]
fn generations(a: &Answer) -> (Option<&str>, Option<&str>) {
    (
        a.response.header("x-nv-stx-descriptor-generation"),
        a.response.header("x-nv-stx-guard-generation"),
    )
}

/// (a) ALLOW and (b) DENY, one session. The namespace owner puts a descriptor on `a/` and another on `a` (two
/// records), shows `a/` (the stored bytes, `application/octet-stream`, `no-store`, both generations), replaces `a/`
/// (generations 2), deletes it (204) and then finds it gone (the concealed 404 `NoSuchKey`); a bucket the namespace
/// does not hold is the same 404. Each reached storage as `ReserveCredits` then one `Dispatch` that passes the
/// receiver's `validate_dispatch` as a `FolderSecurity` target, op 69-71 big-endian, the bucket name, the prefix
/// byte-exact and (a put) the descriptor's canonical bytes, equal to the hand-written oracle.
/// DENY: another member of the namespace (not its owner) is 403 `AccessDenied` at `Stage::Authz` for a put, a get and
/// a delete, and so is the owner's restricted key; an unsupported descriptor is 400 `AUZ_DESCRIPTOR_UNSUPPORTED`, and
/// a declared length past 60 KiB is the same 400 at `Stage::Parse`. None of them sent any EXEC request, and every META
/// call of the run is a read.
#[test]
fn folder_security_is_put_shown_replaced_and_deleted_by_the_namespace_owner_only() {
    let d = Arc::new(owned_world());
    let seen: Seen = Arc::default();
    let mut unsupported = SD_OWNER.to_vec();
    unsupported[0] = 2; // revision 2: refused, never rewritten
    let oversize_head = signed_query_at(
        "PUT",
        NAME,
        "/own",
        "x-nv-stx-folder-security=a%2F",
        &[("content-length", "61441")],
        OWNER_KEY,
        SECRET,
        0,
    );
    let rids: Vec<RequestId> = (0..14).map(|_| mint()).collect();
    let reqs = vec![
        (
            rids[0],
            put(OTHER_KEY, OTHER_SECRET, "own", "a/", &SD_OWNER),
        ),
        (rids[1], put(OWNER_KEY, SECRET, "own", "a/", &SD_OWNER)),
        (rids[2], put(OWNER_KEY, SECRET, "own", "a", &SD_OWNER_GROUP)),
        (rids[3], get(OWNER_KEY, SECRET, "own", "a/")),
        (rids[4], get(OTHER_KEY, OTHER_SECRET, "own", "a/")),
        (
            rids[5],
            put(OWNER_KEY, SECRET, "own", "a/", &SD_OWNER_GROUP),
        ),
        (rids[6], delete(OTHER_KEY, OTHER_SECRET, "own", "a/")),
        (rids[7], delete(OWNER_KEY, SECRET, "own", "a/")),
        (rids[8], get(OWNER_KEY, SECRET, "own", "a/")),
        (rids[9], get(OWNER_KEY, SECRET, "own", "a")),
        (rids[10], put(OWNER_KEY, SECRET, "own", "b/", &unsupported)),
        (rids[11], (oversize_head, Vec::new())),
        (rids[12], put(GET_ONLY_KEY, SECRET, "own", "b/", &SD_OWNER)),
        (rids[13], get(OWNER_KEY, SECRET, "elsewhere", "a/")),
    ];
    let a = run("p-folder-e2e", Arc::clone(&d), Arc::clone(&seen), reqs);
    // ALLOW: the owner's puts, their generations and headers
    served(
        &a[1],
        200,
        S3OperationId::PutFolderSecurity,
        "the owner's put",
    );
    assert_eq!(a[1].response.header("cache-control"), Some("no-store"));
    assert_eq!(generations(&a[1]), (Some("1"), Some("1")));
    assert!(a[1].response.body.is_empty());
    served(
        &a[2],
        200,
        S3OperationId::PutFolderSecurity,
        "the owner's put of `a`",
    );
    assert_eq!(
        generations(&a[2]),
        (Some("1"), Some("1")),
        "`a` is another record"
    );
    served(
        &a[3],
        200,
        S3OperationId::GetFolderSecurity,
        "the owner's get",
    );
    assert_eq!(
        a[3].response.body,
        SD_OWNER.to_vec(),
        "the get shows what the put stored"
    );
    assert_eq!(
        a[3].response.header("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(a[3].response.header("cache-control"), Some("no-store"));
    served(
        &a[5],
        200,
        S3OperationId::PutFolderSecurity,
        "the owner's replace",
    );
    assert_eq!(generations(&a[5]), (Some("2"), Some("2")));
    served(
        &a[7],
        204,
        S3OperationId::DeleteFolderSecurity,
        "the owner's delete",
    );
    assert!(a[7].response.body.is_empty());
    assert_refused(&a[8], 404, "NoSuchKey", "a get of the deleted record");
    served(
        &a[9],
        200,
        S3OperationId::GetFolderSecurity,
        "the get of `a`",
    );
    assert_eq!(
        a[9].response.body,
        SD_OWNER_GROUP.to_vec(),
        "`a` kept its own descriptor"
    );
    assert_refused(
        &a[13],
        404,
        "NoSuchKey",
        "a bucket the namespace does not hold",
    );
    // DENY: a member who is not the owner, each operation; the owner's restricted key
    for (i, what) in [
        (0, "a non-owner's put"),
        (4, "a non-owner's get"),
        (6, "a non-owner's delete"),
        (12, "the owner's restricted key"),
    ] {
        assert_refused(&a[i], 403, "AccessDenied", what);
        assert_eq!(
            (a[i].stage, a[i].code),
            (Stage::Authz, auz::AUZ_DENIED.into()),
            "{what}"
        );
    }
    // DENY: an unsupported descriptor, after the decision and before anything is minted; a declared length past the
    // bound before any lookup
    assert_eq!(a[10].response.status, 400, "{}", s3_code(&a[10]));
    assert_eq!(a[10].code, auz::AUZ_DESCRIPTOR_UNSUPPORTED);
    assert_eq!(a[11].response.status, 400, "{}", s3_code(&a[11]));
    assert_eq!(
        (a[11].stage, a[11].code),
        (Stage::Parse, auz::AUZ_DESCRIPTOR_UNSUPPORTED.into())
    );
    // storage saw the owner's eight served requests, each its reservation and one FolderSecurity Dispatch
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
    for (i, op, target_op, bucket, prefix, sd) in [
        (
            1,
            69u16,
            px::FOLDER_SECURITY_OP_PUT,
            "own",
            "a/",
            &SD_OWNER[..],
        ),
        (
            2,
            69,
            px::FOLDER_SECURITY_OP_PUT,
            "own",
            "a",
            &SD_OWNER_GROUP[..],
        ),
        (3, 70, px::FOLDER_SECURITY_OP_GET, "own", "a/", &[][..]),
        (
            5,
            69,
            px::FOLDER_SECURITY_OP_PUT,
            "own",
            "a/",
            &SD_OWNER_GROUP[..],
        ),
        (7, 71, px::FOLDER_SECURITY_OP_DELETE, "own", "a/", &[][..]),
        (8, 70, px::FOLDER_SECURITY_OP_GET, "own", "a/", &[][..]),
        (9, 70, px::FOLDER_SECURITY_OP_GET, "own", "a", &[][..]),
        (
            13,
            70,
            px::FOLDER_SECURITY_OP_GET,
            "elsewhere",
            "a/",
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
            Ok(nv_stx_rpc::exec::TargetKind::FolderSecurity),
            "request {i}: the receiver's structural rules"
        );
        assert_eq!(x.op, op.to_be_bytes().to_vec(), "request {i}: op {op}");
        assert_eq!(dispatch.scope.as_ref().unwrap().namespace, A.to_vec());
        assert!(!x.capability.is_empty() && x.capability_id.len() == 16);
        let t = folder_target(dispatch).unwrap();
        assert_eq!(t.op, target_op, "request {i}");
        assert_eq!(t.bucket, bucket.as_bytes(), "request {i}: the bucket name");
        assert_eq!(
            t.prefix,
            prefix.as_bytes(),
            "request {i}: the prefix, byte-exact"
        );
        assert_eq!(
            t.descriptor.as_slice(),
            sd,
            "request {i}: the canonical bytes"
        );
    }
    for i in [0, 4, 6, 10, 11, 12] {
        assert!(of(&rids[i]).is_empty(), "request {i}: no EXEC request");
    }
    assert_eq!(seen.len(), 16, "no other EXEC request reached storage");
    drop(seen);
    assert!(
        d.seen
            .lock()
            .unwrap()
            .iter()
            .all(|(m, _)| matches!(*m, double::LOOKUP_CREDENTIAL | double::READ_POLICY_STATE)),
        "every META call is a read: the folder writes went over EXEC only"
    );
}

/// (c) DENY: a principal of another namespace (the owner's own key that exists only in namespace B) and a key no
/// namespace here knows are refused on A's endpoint exactly as an unknown key, 403 `InvalidAccessKeyId` at
/// authentication, for each operation: nothing is decided, read past the credential lookup, or dispatched. PRESERVE on
/// the same session: the namespace owner's get of a record never put is the concealed 404.
#[test]
fn folder_security_of_another_namespace_or_tenant_is_refused_and_concealed() {
    let d = Arc::new(owned_world());
    let seen: Seen = Arc::default();
    let mut reqs = Vec::new();
    for (akid, secret) in [(FOREIGN_KEY, SECRET), (UNKNOWN_KEY, SECRET)] {
        reqs.push((mint(), put(akid, secret, "own", "a/", &SD_OWNER)));
        reqs.push((mint(), get(akid, secret, "own", "a/")));
        reqs.push((mint(), delete(akid, secret, "own", "a/")));
    }
    reqs.push((mint(), get(OWNER_KEY, SECRET, "own", "a/")));
    let a = run("p-folder-foreign", Arc::clone(&d), Arc::clone(&seen), reqs);
    for (i, x) in a[..6].iter().enumerate() {
        let what = format!("request {i} of a foreign key");
        assert_refused(x, 403, "InvalidAccessKeyId", &what);
        assert_eq!(x.code, auz::AUZ_CREDENTIAL_UNKNOWN, "{what}");
    }
    assert_refused(
        &a[6],
        404,
        "NoSuchKey",
        "the owner's get of an absent record",
    );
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

/// The three layers' 60 KiB descriptor bounds are one number: CP-021's declared-length refusal, the rpc target's and
/// MD's decode bound (the XO's ruling; SEAM-14's 64 KiB is the docs PR's to settle). And the lb's codec gate refuses
/// what SEAM-14 refuses and keeps the bytes it accepts.
#[test]
fn folder_security_descriptor_bounds_agree_and_the_codec_gate_holds() {
    assert_eq!(nv_stx_cp_021_s3::folder::DESCRIPTOR_BODY_MAX, 61_440);
    assert_eq!(
        usize::try_from(nv_stx_cp_021_s3::folder::DESCRIPTOR_BODY_MAX).unwrap(),
        px::FOLDER_SECURITY_DESCRIPTOR_MAX
    );
    assert_eq!(
        px::FOLDER_SECURITY_DESCRIPTOR_MAX,
        nv_stx_metadata::records::folder_security::MAX_DESCRIPTOR_BYTES
    );
    // PRESERVE: a supported descriptor's canonical bytes are its own
    assert_eq!(
        super::folder_security::canonical(&SD_OWNER).unwrap(),
        SD_OWNER.to_vec()
    );
    // DENY: a trailing byte, an unsupported control bit, empty
    let mut trailing = SD_OWNER.to_vec();
    trailing.push(0);
    let mut control = SD_OWNER.to_vec();
    control[3] |= 0x01;
    for bytes in [trailing, control, Vec::new()] {
        let e = super::folder_security::canonical(&bytes).unwrap_err();
        assert_eq!(e.error().code(), auz::AUZ_DESCRIPTOR_UNSUPPORTED);
    }
}
