//! S4.6 tagging slice 2: PutObjectTagging and DeleteObjectTagging through the pipeline, over a real session with an
//! EXEC pool whose storage answers a `Metadata` dispatch as `nv-stx-storage` does (`exec/serve.rs` `tag_write`).

use std::sync::Mutex;

use nv_stx_rpc::proto::{self, exec as px};
use prost::Message as _;

use super::*;

/// Every `Metadata` target storage received, in order.
type Seen = Arc<Mutex<Vec<px::MetadataTarget>>>;

/// [`Script::meta`] answering the EXEC service: `ReserveCredits` gets SEAM-08's golden grant, a `Metadata` dispatch
/// is recorded and answered `Committed` for its generation (no ETag, no version, storage's own commit), and any other
/// EXEC request is refused `ERR_UNSUPPORTED`. META requests go to the double.
fn tag_script(s: &StorageId, d: &Arc<Double>, seen: Seen) -> Script {
    let d = Arc::clone(d);
    let mut sc = Script::meta(s, Vec::new());
    sc.policy_state = true;
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, _| {
            let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
            if e.service != nv_stx_rpc::exec::service::EXEC {
                d.record_envelope(&m.request_id, &m.trace);
                return d.respond(m.method, &m.namespace, &m.body);
            }
            let target = match &e.body {
                Some(proto::envelope::Body::Dispatch(x)) => {
                    x.target.as_ref().and_then(|t| t.kind.clone())
                }
                _ => None,
            };
            match (&e.body, target) {
                (Some(proto::envelope::Body::ReserveCredits(_)), _) => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                (_, Some(px::target_identity::Kind::Metadata(t))) => {
                    let generation = t.generation.clone();
                    seen.lock().unwrap().push(t);
                    proto::ResponseEnvelope {
                        status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                        error: None,
                        required: None,
                        body: Some(proto::response_envelope::Body::Completed(px::Completed {
                            outcome: Some(px::Outcome {
                                kind: Some(px::outcome::Kind::Committed(px::CommittedOutcome {
                                    internal_generation: generation,
                                    public_version_id: Vec::new(),
                                    etag: Vec::new(),
                                    commit_id: vec![0x7E; 16],
                                    delete_marker: false,
                                })),
                            }),
                            audit: Some(px::AuditEvidence {
                                required: false,
                                persisted: Vec::new(),
                            }),
                        })),
                    }
                    .encode_to_vec()
                }
                _ => proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
                    error: Some(
                        NvStxError::builder(err::ERR_UNSUPPORTED)
                            .build()
                            .to_status()
                            .into(),
                    ),
                    required: None,
                    body: None,
                }
                .encode_to_vec(),
            }
        },
    ));
    sc
}

const DOC: &[u8] = b"<Tagging xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><TagSet>\
<Tag><Key>env</Key><Value>prod</Value></Tag><Tag><Key>app</Key><Value>a&amp;b</Value></Tag></TagSet></Tagging>";

/// A signed tag write of `/own/k`: a PUT with `body` when `body` is `Some`, else a DELETE.
fn tag_head(akid: &str, secret: &str, query: &str, body: Option<&[u8]>) -> Vec<u8> {
    match body {
        Some(b) => {
            let len = b.len().to_string();
            signed_query_at(
                "PUT",
                NAME,
                "/own/k",
                query,
                &[("content-length", len.as_str())],
                akid,
                secret,
                0,
            )
        }
        None => signed_query_at("DELETE", NAME, "/own/k", query, &[], akid, secret, 0),
    }
}

/// Runs each `(head, body)` through one pipeline with an EXEC pool over one real session, in order.
fn run(
    tag: &str,
    reqs: Vec<(Vec<u8>, Vec<u8>)>,
) -> (Vec<Answer>, Vec<px::MetadataTarget>, Arc<Double>) {
    let d = Arc::new(world().serving_plan());
    let seen: Seen = Arc::default();
    let (c, storage) = case(tag);
    let sc = tag_script(&storage, &d, Arc::clone(&seen));
    let (answers, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            for (head, body) in &reqs {
                let mut conn = tokio::io::join(&body[..], Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        head,
                        Root::unsampled(mint()),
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
    let seen = seen.lock().unwrap().clone();
    (answers, seen, d)
}

/// L1 (fail closed): a tag write is decided only from a fresh ReadPolicyState, never from a cached answer whose policy
/// may since have been revoked. DENY: neither tag write is cacheable. PRESERVE: a GetObject still is.
#[test]
fn a_tag_write_is_never_decided_from_the_policy_cache() {
    assert!(!crate::pipeline::authz::policy_cacheable(
        S3OperationId::PutObjectTagging
    ));
    assert!(!crate::pipeline::authz::policy_cacheable(
        S3OperationId::DeleteObjectTagging
    ));
    assert!(crate::pipeline::authz::policy_cacheable(
        S3OperationId::GetObject
    ));
}

/// ALLOW (the owner): PutObjectTagging is `200` and DeleteObjectTagging `204`, each one `Metadata` dispatch of the
/// resolved current version: the PUT carries the document's set sorted by key with entities decoded, the DELETE
/// none; each under its own operation (27, 28) as the Dispatch op.
#[test]
fn ct_s3_50_the_owner_puts_and_deletes_the_current_versions_tags() {
    let (a, seen, d) = run(
        "p-tagw-owner",
        vec![
            (
                tag_head(OWNER_KEY, SECRET, "tagging", Some(DOC)),
                DOC.to_vec(),
            ),
            (tag_head(OWNER_KEY, SECRET, "tagging", None), Vec::new()),
        ],
    );
    for (x, (status, op)) in a.iter().zip([
        (200, S3OperationId::PutObjectTagging),
        (204, S3OperationId::DeleteObjectTagging),
    ]) {
        assert_eq!(
            (x.response.status, x.stage, x.op),
            (status, Stage::Served, Some(op)),
            "PRESERVE the owner's {op:?}: got {:?} {}",
            x.code.name(),
            s3_code(x)
        );
        assert!(x.response.body.is_empty(), "{op:?}: no body");
    }
    assert_eq!(seen.len(), 2, "one Metadata dispatch each");
    assert_eq!(seen[0].op, px::METADATA_OP_PUT_TAGGING);
    assert_eq!(
        seen[0]
            .tags
            .iter()
            .map(|t| (t.key.as_slice(), t.value.as_slice()))
            .collect::<Vec<_>>(),
        vec![(&b"app"[..], &b"a&b"[..]), (&b"env"[..], &b"prod"[..])]
    );
    assert_eq!(seen[1].op, px::METADATA_OP_DELETE_TAGGING);
    assert!(seen[1].tags.is_empty());
    for t in &seen {
        assert_eq!(t.key, b"k");
        assert_eq!(t.generation.len(), 16, "the resolved generation");
    }
    assert_eq!(seen[0].generation, seen[1].generation);
    assert_eq!(resolve_calls(&d), 2, "one ResolveRead each");
    assert_eq!(
        (
            authz::action_of(S3OperationId::PutObjectTagging),
            authz::action_of(S3OperationId::DeleteObjectTagging)
        ),
        (Some("s3:PutObjectTagging"), Some("s3:DeleteObjectTagging"))
    );
}

/// DENY, none of them dispatched: a principal that does not own the bucket (`403`), the owner's key restricted to
/// `s3:GetObject` (`403`), a version's PutObjectTagging and DeleteObjectTagging (`501` at parse, no META call), a
/// document outside the shape (`400 MalformedXML`) and eleven tags (`400`, `S3_TAG_INVALID`), both refused before the key
/// is resolved. PRESERVE on the same session: the owner's PutObjectTagging still dispatches.
#[test]
fn ct_s3_50_a_tag_write_is_refused_for_another_principal_a_version_or_a_bad_document() {
    let malformed: &[u8] = b"<Tagging><TagSet><Tag><Key>k</Key></Tag></TagSet></Tagging>";
    let eleven: Vec<u8> = {
        let mut b = b"<Tagging><TagSet>".to_vec();
        for i in 0..11 {
            b.extend_from_slice(format!("<Tag><Key>k{i:02}</Key><Value></Value></Tag>").as_bytes());
        }
        b.extend_from_slice(b"</TagSet></Tagging>");
        b
    };
    let (a, seen, d) = run(
        "p-tagw-deny",
        vec![
            (
                tag_head(OTHER_KEY, OTHER_SECRET, "tagging", Some(DOC)),
                DOC.to_vec(),
            ),
            (tag_head(GET_ONLY_KEY, SECRET, "tagging", None), Vec::new()),
            (
                tag_head(OWNER_KEY, SECRET, "tagging&versionId=1abc", Some(DOC)),
                DOC.to_vec(),
            ),
            (
                tag_head(OWNER_KEY, SECRET, "tagging&versionId=1abc", None),
                Vec::new(),
            ),
            (
                tag_head(OWNER_KEY, SECRET, "tagging", Some(malformed)),
                malformed.to_vec(),
            ),
            (
                tag_head(OWNER_KEY, SECRET, "tagging", Some(&eleven)),
                eleven.clone(),
            ),
            (
                tag_head(OWNER_KEY, SECRET, "tagging", Some(DOC)),
                DOC.to_vec(),
            ),
        ],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner's PutObjectTagging");
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "a GetObject-only key's DeleteObjectTagging",
    );
    for (x, what) in [
        (&a[2], "a version's PutObjectTagging"),
        (&a[3], "a version's DeleteObjectTagging"),
    ] {
        assert_refused(x, 501, "NotImplemented", what);
        assert_eq!(x.stage, Stage::Parse, "{what}");
    }
    assert_refused(&a[4], 400, "MalformedXML", "a Tag without a Value");
    // S3_TAG_INVALID renders as its kind's default, InvalidArgument (schemas/errors/s3.v1.toml has no s3 override)
    assert_refused(&a[5], 400, "InvalidArgument", "eleven tags");
    assert_eq!(a[5].code, nv_stx_errors::s3::S3_TAG_INVALID);
    assert_eq!(
        resolve_calls(&d),
        1,
        "only the PRESERVE request resolved: every refusal came before ResolveRead"
    );
    assert_eq!(
        (a[6].response.status, a[6].op),
        (200, Some(S3OperationId::PutObjectTagging)),
        "PRESERVE the owner, got {:?}",
        a[6].code.name()
    );
    assert_eq!(seen.len(), 1, "only the owner's write was dispatched");
}
