//! The lb's C2 META client (WP-D0-16 P5-3d-1), both halves, on a real storage session against the in-process acceptor
//! (`session/acceptor.rs`). Independent oracles: the acceptor decodes the lb's requests with nv-stx-rpc's prost mirror
//! and checks them with `validate_meta_envelope` from the receiver's side; it answers with SEAM-08's golden `exec.v1`
//! META responses, or with an `ErrorStatus` encoded by nv-stx-errors; and the expected values are SEAM-03's golden
//! `md-lb-adapter` bodies (both laid by `tools/fixture-ref/`), never the lb's own encoder.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_locks::time::MonotonicClock;
use nv_stx_metadata::lb_adapter::wire;
use nv_stx_rpc::features::Feature;
use nv_stx_s3::sigv4::{
    AccessKeyId, EndpointBindingRef, SigV4Date, SigningKeyProvider as _, SigningRegion,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::EndpointBinding;
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::{NamespaceId, TypedId};

use super::*;
use crate::session::Held;
use crate::session::tests::acceptor::{Answer, Report, Script, code_for, golden_exec};
use crate::session::tests::{case, with_streams};
use crate::signing::{CredentialLookup, LbSigningKeyProvider};

/// One SEAM-03 golden `md-lb-adapter` case's bytes (`schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex`).
pub(crate) fn md_golden(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex");
    let t = std::fs::read_to_string(&p).expect("harness: the golden md-lb-adapter cases");
    let mut current: Option<&str> = None;
    let mut hex = String::new();
    for line in t.lines() {
        if let Some(n) = line.strip_prefix("# name: ") {
            if current == Some(name) {
                break;
            }
            current = Some(n.trim());
            hex.clear();
        } else if current == Some(name) && !line.starts_with('#') {
            hex.push_str(line.trim());
        }
    }
    assert!(
        current == Some(name) && !hex.is_empty(),
        "harness: no golden md-lb-adapter case {name}"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// An envelope scope on namespace `ns` (the other values are the caller's: plan §6 Q1; any non-zero value passes the
/// structural rules).
pub(crate) fn scope(ns: [u8; 16]) -> proto::EnvelopeScope {
    proto::EnvelopeScope {
        tenant: vec![0x11; 16],
        namespace: ns.to_vec(),
        profile_id: vec![0x33; 16],
        profile_version: 1,
        policy_generation: 4,
        namespace_epoch: 2,
        storage_format_version: 1,
    }
}

fn header(ns: [u8; 16], request_last: u8) -> MetaHeader {
    let mut id = [0x44; 16];
    id[15] = request_last;
    MetaHeader {
        request_id: TypedId::from_bytes(id).expect("id"),
        scope: scope(ns),
        deadline: Deadline::after(std::time::Instant::now(), std::time::Duration::from_secs(5)),
        trace: [0xAA; 32],
        config_generation: NonZeroU64::new(7).expect("generation"),
    }
}

/// The namespace of the golden credential answer (its `ctx: 22`).
const NS: [u8; 16] = [0x22; 16];

fn ns() -> NamespaceId {
    NamespaceId::from_bytes(NS).expect("ns")
}

/// The endpoint's scope as [`header`] binds it: tenant `[0x11; 16]`, namespace [`NS`].
fn ep() -> NamespaceScope {
    NamespaceScope {
        tenant: TypedId::from_bytes([0x11; 16]).expect("tenant"),
        namespace: ns(),
    }
}

/// A qualified instant at the start of the epoch: before every golden answer's `not_after_ms`.
fn qnow() -> nv_stx_locks::time::QualifiedNow {
    use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
    QualifiedNow::new(
        UnixMillis::from_millis(0),
        UnixMillis::from_millis(1),
        nv_stx_types::generation::TimePolicyGeneration::new(1).expect("gen"),
        TimeEvidenceId::new(1).expect("evidence"),
        nv_stx_types::id::NodeId::from_bytes([0x5A; 16]).expect("node"),
    )
    .expect("interval")
}

fn same_answer(a: &CredentialAnswer, b: &CredentialAnswer) -> bool {
    a.k_signing.expose() == b.k_signing.expose()
        && a.credential == b.credential
        && a.principal == b.principal
        && a.namespace_id == b.namespace_id
        && a.restriction == b.restriction
        && a.not_after_ms == b.not_after_ms
        // (SEAM-03 0.32) the principal's facts travel too
        && a.principal_kind == b.principal_kind
        && a.principal_home == b.principal_home
        && a.membership == b.membership
        // (SEAM-03 0.32 §12 D13) and the generation that fences them
        && a.principal_mirror_generation == b.principal_mirror_generation
}

fn golden_lookup() -> LookupCredential {
    wire::decode_lookup_credential(&md_golden("lookup-credential")).expect("golden request")
}

/// Runs `body` with a META client on a session served by `script`.
fn with_meta<T>(
    tag: &str,
    script: impl FnOnce(&crate::session::tests::acceptor::StorageId) -> Script,
    body: impl AsyncFnOnce(MetaClient) -> T,
) -> (T, Held, Report) {
    let (c, storage) = case(tag);
    let s = script(&storage);
    with_streams(&c, storage, s, async |client| {
        body(MetaClient::new(client)).await
    })
}

#[test]
fn preserve_lookup_credential_round_trip_yields_the_grant() {
    let (got, held, r) = with_meta(
        "m-lookup",
        |s| Script::meta(s, vec![Answer::Golden("meta-response-credential-answer")]),
        async |m| {
            m.lookup_credential(&header(NS, 1), &golden_lookup(), &ep())
                .await
        },
    );
    let answer = got.expect("the grant");
    let want = wire::decode_credential_answer(&md_golden("credential-answer-restricted"), &ns())
        .expect("golden answer");
    assert!(
        same_answer(&answer, &want),
        "the answer is the golden answer, field for field"
    );
    // (§13 L-13) an absolute value, not only a comparison of two decodes: the golden's field 10 is 2^32 + 1, so a
    // 32-bit narrowing in the decoder (which same_answer cannot see) reads 1 here
    assert_eq!(answer.principal_mirror_generation.get(), (1u64 << 32) + 1);
    assert_eq!(held, Held::Stopped);
    // the request as storage saw it: method 4, one REQUEST with END_STREAM, valid on the receiver's side, the SEAM-03
    // golden body byte for byte, and the caller's header values
    assert_eq!(r.meta.len(), 1);
    let m = &r.meta[0];
    assert_eq!((m.method, m.end_stream, m.refused), (4, true, None));
    assert_eq!(m.body, md_golden("lookup-credential"));
    let h = header(NS, 1);
    assert_eq!(m.request_id, h.request_id.as_bytes().to_vec());
    assert_eq!(m.namespace, NS.to_vec());
    // the forwarded budget (#652 review MED-1): what is left of the 5 s deadline after the 5 % hop reserve (at most
    // 250 ms), so at most 4,750 ms and well above 4 s
    assert!(
        (4_000..=4_750).contains(&m.budget_ms),
        "forwarded budget {}",
        m.budget_ms
    );
    assert_eq!((m.trace.clone(), m.config_generation), (vec![0xAA; 32], 7));
    assert_eq!(
        m.required,
        Some(FeatureSet::EMPTY.with(Feature::CORE_V1)),
        "a LookupCredential relies on core.v1 only"
    );
}

#[test]
fn deny_a_scope_namespace_other_than_the_endpoints() {
    // DENY: the envelope would bind another namespace than the endpoint's: refused, nothing sent. PRESERVE: the same
    // session then serves the call with the endpoint's namespace (the round trip above is the full PRESERVE).
    let (got, _, r) = with_meta(
        "m-scope",
        |s| Script::meta(s, vec![Answer::Golden("meta-response-credential-answer")]),
        async |m| {
            let deny = m
                .lookup_credential(&header([0x23; 16], 1), &golden_lookup(), &ep())
                .await;
            let ok = m
                .lookup_credential(&header(NS, 2), &golden_lookup(), &ep())
                .await;
            (deny.err(), ok.is_ok())
        },
    );
    assert!(
        matches!(
            got.0,
            Some(MetaError::Refused {
                status: RpcStatus::NamespaceMismatch,
                ..
            })
        ),
        "{:?}",
        got.0
    );
    assert!(got.1);
    assert_eq!(r.meta.len(), 1, "only the endpoint-scoped request was sent");
}

#[test]
fn the_async_front_fills_the_cache_and_the_sync_provider_answers_from_it() {
    // signing.rs's CredentialFetch through the META client: grant_for performs the one C2 read, and CP-021's synchronous
    // signing_key is then answered from the cache with zero synchronous lookups.
    struct NoLookup(AtomicUsize);
    impl CredentialLookup for NoLookup {
        fn lookup(&self, _: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(NvStxError::builder(auz::AUZ_DEPENDENCY_UNAVAILABLE).build())
        }
    }
    struct Clock;
    impl MonotonicClock for Clock {
        fn boottime_ns(&self) -> u64 {
            1
        }
    }
    let g = golden_lookup();
    let endpoint = EndpointBindingRef {
        binding: EndpointBinding {
            endpoint: g.endpoint,
            generation: EndpointGeneration::new(g.endpoint_generation.get()).expect("gen"),
        },
        scope: NamespaceScope {
            tenant: TypedId::from_bytes([0x11; 16]).expect("tenant"),
            namespace: ns(),
        },
    };
    let akid = AccessKeyId::new(&g.access_key_id).expect("akid");
    let date = SigV4Date::new(g.date).expect("date");
    let region = SigningRegion::new(g.region.as_bytes()).expect("region");
    let sync = Arc::new(NoLookup(AtomicUsize::new(0)));
    let provider = Arc::new(LbSigningKeyProvider::new(Arc::clone(&sync), Clock));
    let p2 = Arc::clone(&provider);
    let (got, _, r) = with_meta(
        "m-front",
        |s| Script::meta(s, vec![Answer::Golden("meta-response-credential-answer")]),
        async move |m| {
            let h = header(NS, 3);
            let f = MetaCredentialFetch {
                client: &m,
                header: &h,
            };
            let front = p2
                .grant_for(&f, &endpoint, &akid, date, &region, &qnow())
                .await;
            let sync_answer = p2.signing_key(&endpoint, &akid, date, &region);
            (
                front.map(|g| *g.grant.k_signing),
                sync_answer.map(|g| *g.k_signing),
            )
        },
    );
    let want = wire::decode_credential_answer(&md_golden("credential-answer-restricted"), &ns())
        .expect("golden answer");
    assert_eq!(got.0.as_ref().ok(), Some(want.k_signing.expose()));
    assert_eq!(
        got.1.as_ref().ok(),
        Some(want.k_signing.expose()),
        "the sync path hit the cache"
    );
    assert_eq!(
        sync.0.load(Ordering::SeqCst),
        0,
        "no synchronous lookup ran"
    );
    assert_eq!(r.meta.len(), 1, "one C2 read");
    assert_eq!(r.meta[0].body, md_golden("lookup-credential"));
}

impl<T: CredentialLookup> CredentialLookup for Arc<T> {
    fn lookup(&self, req: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
        (**self).lookup(req)
    }
}

#[test]
fn preserve_read_policy_state_and_resolve_read_answers_decode() {
    let rps = wire::decode_read_policy_state(&md_golden("read-policy-state")).expect("golden rps");
    let rr = wire::decode_resolve_read(&md_golden("resolve-read")).expect("golden rr");
    let mut rr_header = header(NS, 2);
    rr_header.scope.tenant = rr.ctx.scope.tenant.as_bytes().to_vec();
    rr_header.scope.namespace = rr.ctx.scope.namespace.as_bytes().to_vec();
    let (rps2, rr2, hdr2) = (rps.clone(), rr.clone(), rr_header.clone());
    let (got, held, r) = with_meta(
        "m-policy",
        |s| {
            let mut sc = Script::meta(
                s,
                vec![
                    Answer::Golden("meta-response-policy-state-answer"),
                    Answer::Golden("meta-response-lb-read-plan"),
                ],
            );
            sc.policy_state = true;
            sc
        },
        async move |m| {
            let a = m.read_policy_state(&header(NS, 1), &rps2).await;
            let b = m.resolve_read(&hdr2, &rr2).await;
            (a, b)
        },
    );
    let want_policy = wire::decode_policy_state_answer(&md_golden("policy-state-answer"), &rps)
        .expect("golden policy answer");
    let want_plan = wire::decode_lb_read_plan(&md_golden("lb-read-plan"), rr.window_pages)
        .expect("golden plan");
    assert_eq!(got.0, Ok(want_policy));
    assert_eq!(got.1, Ok(want_plan));
    assert_eq!(held, Held::Stopped);
    assert_eq!(r.meta.len(), 2);
    assert_eq!((r.meta[0].method, r.meta[0].refused), (8, None));
    assert_eq!(r.meta[0].body, md_golden("read-policy-state"));
    assert!(
        r.meta[0]
            .required
            .is_some_and(|f| f.contains(Feature::META_POLICY_STATE)),
        "method 8 declares bit 15"
    );
    assert_eq!((r.meta[1].method, r.meta[1].refused), (1, None));
    assert_eq!(r.meta[1].body, md_golden("resolve-read"));
}

#[test]
fn deny_a_resolve_read_scope_other_than_its_verified_contexts() {
    // DENY, each alone: the envelope would bind another namespace, or another tenant, than the verified context the
    // ResolveRead carries (INV-RPC-01): refused, nothing sent. PRESERVE: the context's own scope is sent and answered.
    let rr = wire::decode_resolve_read(&md_golden("resolve-read")).expect("golden rr");
    let mut own = header(NS, 1);
    own.scope.tenant = rr.ctx.scope.tenant.as_bytes().to_vec();
    own.scope.namespace = rr.ctx.scope.namespace.as_bytes().to_vec();
    let mut other_ns = own.clone();
    other_ns.scope.namespace[0] ^= 1;
    let mut other_tenant = own.clone();
    other_tenant.scope.tenant[0] ^= 1;
    let (got, held, r) = with_meta(
        "m-rr-scope",
        |s| Script::meta(s, vec![Answer::Golden("meta-response-lb-read-plan")]),
        async move |m| {
            let a = m.resolve_read(&other_ns, &rr).await.err();
            let b = m.resolve_read(&other_tenant, &rr).await.err();
            let c = m.resolve_read(&own, &rr).await.is_ok();
            (a, b, c)
        },
    );
    for e in [got.0, got.1] {
        assert!(
            matches!(
                e,
                Some(MetaError::Refused {
                    status: RpcStatus::NamespaceMismatch,
                    ..
                })
            ),
            "{e:?}"
        );
    }
    assert!(got.2, "the verified context's own scope is served");
    assert_eq!(
        r.meta.len(),
        1,
        "only the correctly scoped request was sent"
    );
    assert_eq!(held, Held::Stopped);
}

/// A ListObjects request on the golden ResolveRead's verified context, and the header that binds its namespace.
fn list_request(max_keys: u16) -> (ListObjects, MetaHeader) {
    let rr = wire::decode_resolve_read(&md_golden("resolve-read")).expect("golden rr");
    let mut h = header(NS, 3);
    h.scope.tenant = rr.ctx.scope.tenant.as_bytes().to_vec();
    h.scope.namespace = rr.ctx.scope.namespace.as_bytes().to_vec();
    let req = ListObjects {
        ctx: rr.ctx,
        bucket: rr.bucket,
        prefix: b"photos/".to_vec(),
        delimiter: b"/".to_vec(),
        start_after: Vec::new(),
        continuation: None,
        max_keys,
        encoding_url: false,
        versions: None,
    };
    (req, h)
}

/// An OK META response carrying `answer` (SEAM-03's encoder, nv-stx-rpc's prost mirror), leaked for the acceptor.
fn list_response(answer: &ListObjectsAnswer) -> &'static [u8] {
    let body = wire::encode_list_objects_answer(answer).expect("an answer in shape");
    let r = proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(proto::response_envelope::Body::ListObjectsAnswer(body)),
    };
    Box::leak(r.encode_to_vec().into_boxed_slice())
}

fn two_item_page() -> ListObjectsAnswer {
    ListObjectsAnswer {
        entries: vec![nv_stx_metadata::lb_adapter::ListEntry {
            key: b"photos/a.jpg".to_vec(),
            logical_length: 5,
            etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
            last_modified_ms: 1_000,
            version: None,
        }],
        common_prefixes: vec![b"photos/2026/".to_vec()],
        is_truncated: true,
        next_continuation: Some(vec![0x5A; 120]),
    }
}

#[test]
fn preserve_list_objects_sends_method_10_and_decodes_the_page() {
    // PRESERVE: the request goes out as C2 method 10 with SEAM-03's body bytes, and storage's page (with its opaque
    // continuation token) comes back decoded and unchanged.
    let (req, h) = list_request(2);
    let want = two_item_page();
    let answer = list_response(&want);
    let req2 = req.clone();
    let (got, held, r) = with_meta(
        "m-list",
        |s| Script::meta(s, vec![Answer::Envelope(answer)]),
        async move |m| m.list_objects(&h, &req2).await,
    );
    assert_eq!(got, Ok(want));
    assert_eq!(held, Held::Stopped);
    assert_eq!(r.meta.len(), 1);
    assert_eq!((r.meta[0].method, r.meta[0].refused), (10, None));
    assert_eq!(
        r.meta[0].body,
        wire::encode_list_objects(&req).expect("request")
    );
}

#[test]
fn deny_a_list_page_beyond_max_keys_or_a_foreign_scope() {
    // DENY, each alone: (a) the envelope would bind another namespace than the verified context's (INV-RPC-01):
    // refused, nothing sent; (b) storage answers more items than max-keys asked for: refused as malformed, never
    // rendered. PRESERVE: the same page against max-keys 2 is served (the PRESERVE test above).
    let (req, own) = list_request(1);
    let mut other_ns = own.clone();
    other_ns.scope.namespace[0] ^= 1;
    let answer = list_response(&two_item_page());
    let (got, held, r) = with_meta(
        "m-list-deny",
        |s| Script::meta(s, vec![Answer::Envelope(answer)]),
        async move |m| {
            let a = m.list_objects(&other_ns, &req).await.err();
            let b = m.list_objects(&own, &req).await.err();
            (a, b)
        },
    );
    assert!(
        matches!(
            got.0,
            Some(MetaError::Refused {
                status: RpcStatus::NamespaceMismatch,
                ..
            })
        ),
        "{:?}",
        got.0
    );
    assert!(
        matches!(got.1, Some(MetaError::Malformed { .. })),
        "{:?}",
        got.1
    );
    assert_eq!(
        r.meta.len(),
        1,
        "only the correctly scoped request was sent"
    );
    assert_eq!(held, Held::Stopped);
}

#[test]
fn a_signature_failure_refetch_goes_over_c2_and_carries_the_peers_code() {
    // "No recency oracle" (SEAM-14 §3.8): after a signature failure on a cached grant, refetch_with makes a fresh C2 read
    // through the META client (DENY: storage now answers AUZ_CREDENTIAL_REVOKED, which reaches the signing path
    // unchanged and evicts the cached grant); PRESERVE: the first read through grant_for filled the cache.
    struct Clock;
    impl MonotonicClock for Clock {
        fn boottime_ns(&self) -> u64 {
            1
        }
    }
    struct NoLookup;
    impl CredentialLookup for NoLookup {
        fn lookup(&self, _: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
            Err(NvStxError::builder(auz::AUZ_DEPENDENCY_UNAVAILABLE).build())
        }
    }
    let g = golden_lookup();
    let endpoint = EndpointBindingRef {
        binding: EndpointBinding {
            endpoint: g.endpoint,
            generation: EndpointGeneration::new(g.endpoint_generation.get()).expect("gen"),
        },
        scope: NamespaceScope {
            tenant: TypedId::from_bytes([0x11; 16]).expect("tenant"),
            namespace: ns(),
        },
    };
    let akid = AccessKeyId::new(&g.access_key_id).expect("akid");
    let date = SigV4Date::new(g.date).expect("date");
    let region = SigningRegion::new(g.region.as_bytes()).expect("region");
    let provider = Arc::new(LbSigningKeyProvider::new(NoLookup, Clock));
    let p2 = Arc::clone(&provider);
    let (got, _, r) = with_meta(
        "m-refetch",
        |s| {
            Script::meta(
                s,
                vec![
                    Answer::Golden("meta-response-credential-answer"),
                    Answer::Code(auz::AUZ_CREDENTIAL_REVOKED),
                ],
            )
        },
        async move |m| {
            let h = header(NS, 4);
            let f = MetaCredentialFetch {
                client: &m,
                header: &h,
            };
            let first = p2
                .grant_for(&f, &endpoint, &akid, date, &region, &qnow())
                .await
                .is_ok();
            let cached = p2.counters().0;
            let refetch = p2
                .refetch_with(
                    &f,
                    &endpoint,
                    &akid,
                    date,
                    &region,
                    std::time::Duration::from_secs(5),
                )
                .await
                .err()
                .map(|e| e.0.code());
            (first, cached, refetch, p2.counters().0)
        },
    );
    assert_eq!(got, (true, 1, Some(auz::AUZ_CREDENTIAL_REVOKED), 0));
    assert_eq!(
        r.meta.len(),
        2,
        "the refetch was a fresh C2 read, not the cache"
    );
}

#[test]
fn deny_read_policy_state_without_bit_15_is_never_sent() {
    // DENY: storage did not offer bit 15, so the call is refused here (REQUIRED_FEATURE_UNKNOWN, SEAM-08 §3.28) and
    // no REQUEST reaches storage. PRESERVE: with bit 15 the same call is sent and answered (the test above), and here
    // the session still serves a LookupCredential.
    let rps = wire::decode_read_policy_state(&md_golden("read-policy-state")).expect("golden rps");
    let (got, _, r) = with_meta(
        "m-nobit15",
        |s| Script::meta(s, vec![Answer::Golden("meta-response-credential-answer")]),
        async move |m| {
            assert!(
                !m.session().features().contains(Feature::META_POLICY_STATE),
                "harness: bit 15 offered"
            );
            let deny = m.read_policy_state(&header(NS, 1), &rps).await;
            let ok = m
                .lookup_credential(&header(NS, 2), &golden_lookup(), &ep())
                .await;
            (deny.err(), ok.is_ok())
        },
    );
    assert_eq!(
        got.0,
        Some(MetaError::Refused {
            status: RpcStatus::RequiredFeatureUnknown,
            rule: "RequiredFeatureUnknown"
        })
    );
    assert!(got.1);
    assert_eq!(r.meta.len(), 1);
    assert_eq!(
        r.meta[0].method, 4,
        "the ReadPolicyState never reached storage"
    );
}

/// One lookup answered with `answer`; its error.
fn lookup_answered(tag: &str, answer: Answer) -> (Option<MetaError>, Held) {
    let (got, held, _) = with_meta(
        tag,
        move |s| Script::meta(s, vec![answer]),
        async |m| {
            m.lookup_credential(&header(NS, 1), &golden_lookup(), &ep())
                .await
                .err()
        },
    );
    (got, held)
}

#[test]
fn deny_answers_outside_the_carriage_rules() {
    // Each alone, from SEAM-08's golden META responses; the PRESERVE is the golden OK answer above.
    let cases: &[(&str, Answer, &str)] = &[
        // another method's body member (method 1's LbReadPlan answering method 4)
        (
            "m-other",
            Answer::Golden("meta-response-lb-read-plan"),
            "BodyMismatch",
        ),
        // a body one byte over its carriage bound
        (
            "m-bound",
            Answer::Golden("meta-response-credential-16385"),
            "Length",
        ),
        // an empty body
        (
            "m-empty",
            Answer::Golden("meta-response-empty-body"),
            "Length",
        ),
        // a non-OK answer that also carries a body
        (
            "m-errbody",
            Answer::Golden("meta-response-error-with-body"),
            "Unexpected",
        ),
        // a unary call's RESPONSE without END_STREAM
        (
            "m-noend",
            Answer::NoEnd("meta-response-credential-answer"),
            "a META RESPONSE without END_STREAM",
        ),
    ];
    for (tag, answer, rule) in cases {
        let (got, held) = lookup_answered(tag, *answer);
        assert_eq!(got, Some(MetaError::Malformed { rule }), "{tag}");
        assert_eq!(
            held,
            Held::Stopped,
            "{tag}: a refused answer is the call's, not the session's"
        );
    }
}

#[test]
fn deny_a_non_ok_answer_surfaces_its_code_unchanged() {
    // nv-stx-errors' encoding of AUZ_CREDENTIAL_UNKNOWN, and SEAM-08's golden error answer (its code read here with
    // prost, not through the lb's client)
    let (got, _) = lookup_answered("m-unknown", Answer::Code(auz::AUZ_CREDENTIAL_UNKNOWN));
    match got {
        Some(MetaError::Peer { status, error }) => {
            assert_eq!(error.code, auz::AUZ_CREDENTIAL_UNKNOWN);
            assert_eq!(status, Some(RpcStatus::Failed));
        }
        other => panic!("{other:?}"),
    }
    let golden = proto::ResponseEnvelope::decode(golden_exec("meta-response-error").as_slice())
        .expect("golden error");
    let want = ErrorCode::from_wire(golden.error.as_ref().expect("status").code).expect("code");
    let (got, _) = lookup_answered("m-golden-err", Answer::Golden("meta-response-error"));
    match got {
        Some(MetaError::Peer { status, error }) => {
            assert_eq!(error.code, want);
            assert_eq!(status, RpcStatus::from_wire(golden.status));
        }
        other => panic!("{other:?}"),
    }
    // the signing path's code is the peer's, unchanged
    let e = MetaError::Peer {
        status: Some(RpcStatus::Failed),
        error: Box::new(nv_stx_errors::map::rpc::decode_status(
            &NvStxError::builder(auz::AUZ_CREDENTIAL_REVOKED)
                .build()
                .to_status(),
            0,
            Call::Read,
        )),
    };
    assert_eq!(e.credential_code(), auz::AUZ_CREDENTIAL_REVOKED);
}

#[test]
fn deny_an_answer_on_a_stream_the_lb_did_not_open() {
    // storage answers on a stream id above any the lb used: the lb's machine refuses it (PROTOCOL_VIOLATION, SEAM-08
    // §3.6 rule 9), the session ends with the lb's SESSION_ERROR, and the open call fails
    let (got, held, r) = with_meta(
        "m-foreign",
        |s| {
            Script::meta(
                s,
                vec![Answer::ForeignStream("meta-response-credential-answer")],
            )
        },
        async |m| {
            m.lookup_credential(&header(NS, 1), &golden_lookup(), &ep())
                .await
                .err()
        },
    );
    assert_eq!(got, Some(MetaError::Lost(Ending::Lost)));
    assert!(
        matches!(
            held,
            Held::Lost(crate::session::SessionError::Protocol {
                status: RpcStatus::ProtocolViolation,
                ..
            })
        ),
        "{held:?}"
    );
    assert_eq!(
        r.lb_session_error.map(|(s, _)| s),
        Some(RpcStatus::ProtocolViolation.to_wire())
    );
}

#[test]
fn sixteen_concurrent_streams_each_get_their_own_answer() {
    // storage holds all 16 requests, then answers them latest first, each with the code its own request id selects:
    // every call must get the answer of its own stream
    let (got, held, r) = with_meta(
        "m-sixteen",
        |s| {
            let mut sc = Script::meta(s, vec![Answer::CodeOfRequest]);
            sc.batch = 16;
            sc
        },
        async |m| {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..16u8 {
                let m = m.clone();
                set.spawn(async move {
                    let e = m
                        .lookup_credential(&header(NS, i), &golden_lookup(), &ep())
                        .await
                        .err();
                    (i, e)
                });
            }
            let mut out = Vec::new();
            while let Some(x) = set.join_next().await {
                out.push(x.expect("task"));
            }
            out
        },
    );
    assert_eq!(got.len(), 16);
    for (i, e) in got {
        let mut id = [0x44; 16];
        id[15] = i;
        match e {
            Some(MetaError::Peer { error, .. }) => {
                assert_eq!(error.code, code_for(&id), "stream of request {i}")
            }
            other => panic!("request {i}: {other:?}"),
        }
    }
    let mut streams: Vec<u64> = r.meta.iter().map(|m| m.stream).collect();
    streams.sort_unstable();
    streams.dedup();
    assert_eq!(streams.len(), 16, "16 streams on one session");
    assert_eq!(held, Held::Stopped);
}

#[test]
fn a_full_stream_table_refuses_the_next_call_and_the_open_ones_complete() {
    // max_streams 4 (storage's offer; the agreed value is the smaller). DENY: with 4 calls open, a fifth is refused
    // RESOURCE_EXHAUSTED and never sent (SEAM-08 INV-RPC-16: no eviction). PRESERVE: the 4 then complete with their own
    // answers, and once they have, a sixth call is served.
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (got, held, r) = with_meta(
        "m-full",
        move |s| {
            let mut sc = Script::meta(s, vec![Answer::CodeOfRequest]);
            sc.max_streams = 4;
            sc.batch = 4;
            sc.release = Some(release_rx);
            sc
        },
        async move |m| {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..4u8 {
                let m = m.clone();
                set.spawn(async move {
                    (
                        i,
                        m.lookup_credential(&header(NS, i), &golden_lookup(), &ep())
                            .await
                            .err(),
                    )
                });
            }
            // let the four REQUESTs go out (storage holds them until released)
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let fifth = m
                .lookup_credential(&header(NS, 4), &golden_lookup(), &ep())
                .await
                .err();
            release_tx.send(()).expect("release");
            let mut four = Vec::new();
            while let Some(x) = set.join_next().await {
                four.push(x.expect("task"));
            }
            let sixth = m
                .lookup_credential(&header(NS, 5), &golden_lookup(), &ep())
                .await
                .err();
            (fifth, four, sixth)
        },
    );
    let (fifth, four, sixth) = got;
    assert!(
        matches!(
            fifth,
            Some(MetaError::Refused {
                status: RpcStatus::ResourceExhausted,
                ..
            })
        ),
        "{fifth:?}"
    );
    assert_eq!(
        r.at_release,
        Some(4),
        "harness: storage held exactly the four open calls"
    );
    assert_eq!(four.len(), 4);
    for (i, e) in four {
        let mut id = [0x44; 16];
        id[15] = i;
        assert!(
            matches!(&e, Some(MetaError::Peer { error, .. }) if error.code == code_for(&id)),
            "open call {i} completed with its own answer: {e:?}"
        );
    }
    let mut id = [0x44; 16];
    id[15] = 5;
    assert!(
        matches!(&sixth, Some(MetaError::Peer { error, .. }) if error.code == code_for(&id)),
        "{sixth:?}"
    );
    let sent: Vec<u8> = r.meta.iter().map(|m| m.request_id[15]).collect();
    assert!(
        !sent.contains(&4),
        "the refused fifth call never reached storage: {sent:?}"
    );
    assert_eq!(sent.len(), 5);
    assert_eq!(held, Held::Stopped);
}

#[test]
fn storages_goaway_fails_the_unprocessed_call_and_refuses_new_ones() {
    // Storage holds the first call (accepted, never answered), then answers the second with a GOAWAY whose mark is the
    // first stream. DENY: the second call fails as unprocessed (SEAM-08 §3.6 rule 11: safe to reselect, never reported
    // as an answer), and a third is refused locally (no new stream after a GOAWAY). PRESERVE: the accepted first call
    // is not failed by the GOAWAY; it is still waiting when the lb stops.
    let (got, held, r) = with_meta(
        "m-goaway",
        |s| Script::meta(s, vec![Answer::Never, Answer::GoAway]),
        async |m| {
            let m1 = m.clone();
            let first = tokio::spawn(async move {
                m1.lookup_credential(&header(NS, 1), &golden_lookup(), &ep())
                    .await
                    .err()
            });
            // the first REQUEST goes out before the second
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let second = m
                .lookup_credential(&header(NS, 2), &golden_lookup(), &ep())
                .await
                .err();
            let third = m
                .lookup_credential(&header(NS, 3), &golden_lookup(), &ep())
                .await
                .err();
            let first_waiting = !first.is_finished();
            (first_waiting, second, third)
        },
    );
    assert!(got.0, "the accepted call is not failed by the GOAWAY");
    assert_eq!(got.1, Some(MetaError::Lost(Ending::Unprocessed)));
    assert!(
        matches!(
            got.2,
            Some(MetaError::Refused {
                status: RpcStatus::Draining,
                ..
            })
        ),
        "{:?}",
        got.2
    );
    assert_eq!(r.meta.len(), 2, "the third call never reached storage");
    assert_eq!(held, Held::Stopped);
}

#[test]
fn session_loss_fails_every_open_call() {
    // storage holds three calls, then closes: each fails as lost, and the session task ends Lost (exit 75)
    let (got, held, r) = with_meta(
        "m-loss",
        |s| {
            let mut sc = Script::meta(s, vec![Answer::Close]);
            sc.batch = 3;
            sc
        },
        async |m| {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..3u8 {
                let m = m.clone();
                set.spawn(async move {
                    m.lookup_credential(&header(NS, i), &golden_lookup(), &ep())
                        .await
                        .err()
                });
            }
            let mut out = Vec::new();
            while let Some(x) = set.join_next().await {
                out.push(x.expect("task"));
            }
            out
        },
    );
    assert_eq!(r.meta.len(), 3);
    assert_eq!(got, vec![Some(MetaError::Lost(Ending::Lost)); 3]);
    match held {
        Held::Lost(e) => assert_eq!(e.exit_code(), 75, "{e:?}"),
        Held::Stopped => panic!("the session was lost"),
    }
}

#[test]
fn the_credential_answer_never_renders_its_key() {
    // SEAM-08 INV-RPC-19: neither the decoded answer, the stream frame nor an error shows key bytes
    let a = wire::decode_credential_answer(&md_golden("credential-answer-restricted"), &ns())
        .expect("golden answer");
    let key_hex: String = a
        .k_signing
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let rendered = format!(
        "{a:?} {:?}",
        crate::session::streams::Inbound::Response {
            body: golden_exec("meta-response-credential-answer").into(),
            end: true
        }
    );
    // the key as hex, and as the decimal list a `{:?}` of its bytes (or of a buffer holding them) would print
    let key_list = format!("{:?}", a.k_signing.expose());
    let key_list = key_list.trim_start_matches('[').trim_end_matches(']');
    assert!(
        golden_exec("meta-response-credential-answer")
            .windows(32)
            .any(|w| w == a.k_signing.expose().as_slice()),
        "harness: the golden response does not hold the key, so this test proves nothing"
    );
    assert!(!rendered.contains(&key_hex), "{rendered}");
    assert!(!rendered.contains(key_list), "{rendered}");
}

#[test]
fn deny_no_answer_within_the_budget_is_a_timeout() {
    // DENY: storage never answers: the call ends at its own budget_ms (300 ms), on the lb's clock, as a timeout.
    // PRESERVE: the session is unaffected and the next call (budget 5 s) is answered.
    let (got, held, _) = with_meta(
        "m-budget",
        |s| {
            Script::meta(
                s,
                vec![
                    Answer::Never,
                    Answer::Golden("meta-response-credential-answer"),
                ],
            )
        },
        async |m| {
            let mut short = header(NS, 1);
            short.deadline = Deadline::after(
                std::time::Instant::now(),
                std::time::Duration::from_millis(300),
            );
            let t = std::time::Instant::now();
            let deny = m
                .lookup_credential(&short, &golden_lookup(), &ep())
                .await
                .err();
            let took = t.elapsed();
            let ok = m
                .lookup_credential(&header(NS, 2), &golden_lookup(), &ep())
                .await
                .is_ok();
            (deny, took, ok)
        },
    );
    assert_eq!(got.0, Some(MetaError::Timeout));
    assert!(
        got.1 >= std::time::Duration::from_millis(280) && got.1 < std::time::Duration::from_secs(3),
        "{:?}",
        got.1
    );
    assert!(got.2);
    assert_eq!(held, Held::Stopped);
}

// ---- P5-3d-2: #652's review items (plan §9) ------------------------------------------------------------------------

/// #652 review MED-1. DENY: a META call whose stream open never completes (a session task that never runs) ends as a
/// timeout within its forwarded budget, because the one deadline covers the open, the send and the answer. PRESERVE:
/// the full round trip above (`preserve_lookup_credential_round_trip_yields_the_grant`) is answered within it.
#[test]
fn deny_a_meta_open_that_waits_past_the_budget_times_out_within_it() {
    let (client, _queue) = crate::session::streams::Client::stalled(
        nv_stx_rpc::features::FeatureSet::EMPTY.with(Feature::CORE_V1),
    );
    let m = MetaClient::new(client);
    let mut h = header(NS, 1);
    h.deadline = Deadline::after(
        std::time::Instant::now(),
        std::time::Duration::from_millis(300),
    );
    let t = std::time::Instant::now();
    let got = crate::session::tests::rt().block_on(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            m.lookup_credential(&h, &golden_lookup(), &ep()),
        )
        .await
    });
    let took = t.elapsed();
    assert_eq!(
        got.expect("the call ends by its own deadline, never by the test's cap")
            .err(),
        Some(MetaError::Timeout)
    );
    assert!(took < std::time::Duration::from_millis(1_500), "{took:?}");
}

/// #652 review nv-stx7 MED, PRESERVE: with `max_streams` 2, three calls in a row time out (storage answers each late,
/// after the lb's forwarded budget but within its own), and each late answer releases its slot, so the next call is
/// served on the same session. DENY: see `deny_a_stream_storage_never_ends_ends_the_session`.
#[test]
fn preserve_max_streams_plus_one_timed_out_calls_then_a_served_call() {
    let late: crate::session::tests::acceptor::Responder = Arc::new(|_, n| {
        if n < 3 {
            std::thread::sleep(std::time::Duration::from_millis(350));
        }
        golden_exec("meta-response-credential-answer")
    });
    let (got, held, r) = with_meta(
        "m-slots",
        move |s| {
            let mut sc = Script::meta(s, vec![]);
            sc.max_streams = 2;
            sc.responder = Some(late);
            sc
        },
        async |m| {
            let mut timed_out = 0;
            for i in 0..3u8 {
                let mut h = header(NS, i + 1);
                h.deadline = Deadline::after(
                    std::time::Instant::now(),
                    std::time::Duration::from_millis(300),
                );
                if matches!(
                    m.lookup_credential(&h, &golden_lookup(), &ep()).await,
                    Err(MetaError::Timeout)
                ) {
                    timed_out += 1;
                }
            }
            // the late answers arrive (the last about 1.1 s in); each releases its slot
            tokio::time::sleep(std::time::Duration::from_millis(900)).await;
            let served = m
                .lookup_credential(&header(NS, 9), &golden_lookup(), &ep())
                .await;
            (timed_out, served.map(|_| ()))
        },
    );
    assert_eq!(got.0, 3, "max_streams + 1 calls timed out");
    assert_eq!(got.1, Ok(()), "the next call is served: no slot was kept");
    assert_eq!(held, Held::Stopped);
    assert_eq!(r.meta.len(), 4);
}

/// #652 review nv-stx7 MED, DENY: storage never ends a stream the lb stopped waiting for. The slot is never kept
/// silently while PING keeps the session alive: the session ends (`DEADLINE_EXCEEDED`) at the budget plus the grace.
/// PRESERVE: the call before it, answered, is served (and the timed-out call's own error is a timeout).
#[test]
fn deny_a_stream_storage_never_ends_ends_the_session() {
    let (got, held, _) = with_meta(
        "m-overdue",
        |s| {
            Script::meta(
                s,
                vec![
                    Answer::Golden("meta-response-credential-answer"),
                    Answer::Never,
                ],
            )
        },
        async |m| {
            let ok = m
                .lookup_credential(&header(NS, 1), &golden_lookup(), &ep())
                .await
                .is_ok();
            let mut h = header(NS, 2);
            h.deadline = Deadline::after(
                std::time::Instant::now(),
                std::time::Duration::from_millis(200),
            );
            let timeout = m.lookup_credential(&h, &golden_lookup(), &ep()).await;
            // well past the budget and the grace: the session task must have ended on its own
            tokio::time::sleep(crate::session::streams::ANSWER_GRACE * 3).await;
            (ok, timeout.err())
        },
    );
    assert!(got.0);
    assert_eq!(got.1, Some(MetaError::Timeout));
    assert!(
        matches!(
            held,
            Held::Lost(crate::session::SessionError::Protocol {
                status: RpcStatus::DeadlineExceeded,
                ..
            })
        ),
        "{held:?}"
    );
}

/// #652 review LOW-3. DENY: the envelope would bind the endpoint's namespace under another tenant: refused, nothing
/// sent. PRESERVE: the endpoint's own tenant is sent and answered.
#[test]
fn deny_a_scope_tenant_other_than_the_endpoints() {
    let (got, _, r) = with_meta(
        "m-tenant",
        |s| Script::meta(s, vec![Answer::Golden("meta-response-credential-answer")]),
        async |m| {
            let mut other = header(NS, 1);
            other.scope.tenant = vec![0x12; 16];
            let deny = m.lookup_credential(&other, &golden_lookup(), &ep()).await;
            let ok = m
                .lookup_credential(&header(NS, 2), &golden_lookup(), &ep())
                .await;
            (deny.err(), ok.is_ok())
        },
    );
    assert!(
        matches!(
            got.0,
            Some(MetaError::Refused {
                status: RpcStatus::NamespaceMismatch,
                ..
            })
        ),
        "{:?}",
        got.0
    );
    assert!(got.1);
    assert_eq!(r.meta.len(), 1, "only the endpoint-scoped request was sent");
}

/// #652 review LOW-2: each local refusal maps to its own code, never one retryable 503: load is 503
/// `AUZ_DEPENDENCY_UNAVAILABLE`, a budget too short to forward `ERR_DEADLINE_TOO_SHORT`, the lb's own defects
/// `ERR_INTERNAL`.
#[test]
fn local_refusals_map_to_their_own_codes() {
    let r = |status| MetaError::Refused { status, rule: "t" };
    for (status, want) in [
        (
            RpcStatus::ResourceExhausted,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        ),
        (RpcStatus::Draining, auz::AUZ_DEPENDENCY_UNAVAILABLE),
        (RpcStatus::DeadlineExceeded, err::ERR_DEADLINE_TOO_SHORT),
        (RpcStatus::ProtocolViolation, err::ERR_INTERNAL),
        (RpcStatus::NamespaceMismatch, err::ERR_INTERNAL),
    ] {
        assert_eq!(r(status).credential_code(), want, "{status:?}");
        assert_eq!(r(status).policy_code(), want, "{status:?}");
    }
    assert_eq!(
        MetaError::Timeout.policy_code(),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    // fix round 3 (SEAM-14 owner review LOW-1): an answer outside its shape is CP-019's failure,
    // AUZ_DEPENDENCY_UNAVAILABLE, on both paths; never AUZ_PROVIDER_UNAVAILABLE (an external authentication provider)
    assert_eq!(
        MetaError::Malformed { rule: "t" }.policy_code(),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    assert_eq!(
        MetaError::Malformed { rule: "t" }.credential_code(),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
}

/// P5-3d-2 plan D7.6. DENY: a `ReadPolicyState` answered with a code outside SEAM-03 §3.16's set (here a credential
/// code) is `ERR_INTERNAL`, never passed through. PRESERVE: a code in the set (`MD_GUARD_KEY_UNKNOWN`) passes unchanged.
#[test]
fn policy_code_passes_only_the_closed_set() {
    let rps = wire::decode_read_policy_state(&md_golden("read-policy-state")).expect("golden rps");
    let (got, _, _) = with_meta(
        "m-policy-code",
        |s| {
            let mut sc = Script::meta(
                s,
                vec![
                    Answer::Code(md::MD_GUARD_KEY_UNKNOWN),
                    Answer::Code(auz::AUZ_CREDENTIAL_UNKNOWN),
                ],
            );
            sc.policy_state = true;
            sc
        },
        async move |m| {
            let a = m.read_policy_state(&header(NS, 1), &rps).await.err();
            let b = m.read_policy_state(&header(NS, 2), &rps).await.err();
            (a.map(|e| e.policy_code()), b.map(|e| e.policy_code()))
        },
    );
    assert_eq!(got.0, Some(md::MD_GUARD_KEY_UNKNOWN));
    assert_eq!(got.1, Some(err::ERR_INTERNAL));
}

/// b1 warp at concurrency 2 (lane nv-stx5): storage shed a `ReadPolicyState` with `ERR_RESERVE_EXHAUSTED` and the client
/// got 500. The overload refusal, and CP-019's TiKV-unavailable codes (pilot review HIGH-1), pass through `policy_code`
/// and the list path that delegates to it, so they render a retryable 503; an answer outside the contract is still
/// `ERR_INTERNAL`. S1.14 recovery matrix (#951): right after a TiKV or storage kill, a DELETE's ResolveRead got
/// CP-019's `MD_CONFLICT` (a TiKV `KeyError`, §3.7a) and the client got 500. It passes too, also through
/// `resolve_code`, the GET and DELETE path, so it renders `SlowDown` 503.
#[test]
fn an_overload_refusal_passes_as_itself_not_internal() {
    let rps = wire::decode_read_policy_state(&md_golden("read-policy-state")).expect("golden rps");
    let (got, _, _) = with_meta(
        "m-policy-overload",
        |s| {
            let mut sc = Script::meta(
                s,
                vec![
                    Answer::Code(err::ERR_RESERVE_EXHAUSTED),
                    Answer::Code(md::MD_QUORUM_UNAVAILABLE),
                    Answer::Code(md::MD_AUTHORITY_UNAVAILABLE),
                    Answer::Code(md::MD_CONFLICT),
                    Answer::Code(auz::AUZ_CREDENTIAL_UNKNOWN),
                ],
            );
            sc.policy_state = true;
            sc
        },
        async move |m| {
            let mut passed = Vec::new();
            for n in 1..=4 {
                let e = m.read_policy_state(&header(NS, n), &rps).await.err();
                passed.push(e.map(|e| (e.policy_code(), e.list_code(), e.resolve_code())));
            }
            let outside = m.read_policy_state(&header(NS, 5), &rps).await.err();
            (passed, outside.map(|e| e.policy_code()))
        },
    );
    for (got, want) in got.0.into_iter().zip([
        err::ERR_RESERVE_EXHAUSTED,
        md::MD_QUORUM_UNAVAILABLE,
        md::MD_AUTHORITY_UNAVAILABLE,
        md::MD_CONFLICT,
    ]) {
        assert_eq!(got, Some((want, want, want)), "{:?}", want.name());
    }
    assert_eq!(got.1, Some(err::ERR_INTERNAL));
}

/// Fix round 3b (SEAM-14 owner condition 2), kept by fix round 3e: the live META path tells a foreign-namespace
/// `CredentialAnswer` (answered as an unknown key, with the rate-limited alarm) from any other unusable answer (503) by
/// matching the decoder's reject. This pins that the decoder still refuses it with that exact rule, so the unknown-key
/// answer and the alarm cannot silently turn back into a 503 with no alarm. DENY: the golden answer decoded for another
/// endpoint namespace is refused with [`super::FOREIGN_NAMESPACE_REJECT`]. PRESERVE: the same bytes for the endpoint's
/// own namespace decode.
#[test]
fn a_foreign_namespace_answer_is_rejected_by_its_namespace_rule() {
    let bytes = md_golden("credential-answer-restricted");
    let mut other = NS;
    other[0] ^= 0x01;
    let other = NamespaceId::from_bytes(other).expect("another namespace");
    let e = wire::decode_credential_answer(&bytes, &other)
        .expect_err("DENY: another namespace's answer is refused");
    assert_eq!(
        e.why,
        super::FOREIGN_NAMESPACE_REJECT,
        "the rule the lb's error log matches on"
    );
    wire::decode_credential_answer(&bytes, &ns())
        .expect("PRESERVE: the endpoint's own namespace decodes");
}

/// Fix round 3e on the live META path (the SEAM-14 owner's revised ruling on G2). Over a real session, through
/// `MetaCredentialFetch` and the provider's `grant_for`: DENY: storage answers an endpoint of namespace `OTHER` with the
/// golden answer of namespace `NS`; SEAM-03's decoder refuses it, and the request is answered `AUZ_CREDENTIAL_UNKNOWN`
/// with an `ErrorStatus` equal field for field to the next request's, where storage answers the same endpoint's lookup
/// `AUZ_CREDENTIAL_UNKNOWN` itself (a real unknown key); nothing is cached, and the alarm counted it on the META path
/// only. PRESERVE: on the same session the endpoint of namespace `NS` is granted. Mutant MF17 (a 503 at the site) turns
/// the DENY red.
#[test]
fn a_foreign_namespace_meta_answer_answers_as_an_unknown_key() {
    struct Clock;
    impl MonotonicClock for Clock {
        fn boottime_ns(&self) -> u64 {
            1
        }
    }
    struct NoLookup;
    impl CredentialLookup for NoLookup {
        fn lookup(&self, _: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
            Err(NvStxError::builder(auz::AUZ_DEPENDENCY_UNAVAILABLE).build())
        }
    }
    let mut other = NS;
    other[0] ^= 0x01;
    let g = golden_lookup();
    let endpoint_of = |n: [u8; 16]| EndpointBindingRef {
        binding: EndpointBinding {
            endpoint: g.endpoint,
            generation: EndpointGeneration::new(g.endpoint_generation.get()).expect("gen"),
        },
        scope: NamespaceScope {
            tenant: TypedId::from_bytes([0x11; 16]).expect("tenant"),
            namespace: NamespaceId::from_bytes(n).expect("ns"),
        },
    };
    let (foreign_ep, own_ep) = (endpoint_of(other), endpoint_of(NS));
    let akid = AccessKeyId::new(&g.access_key_id).expect("akid");
    let date = SigV4Date::new(g.date).expect("date");
    let region = SigningRegion::new(g.region.as_bytes()).expect("region");
    let provider = Arc::new(LbSigningKeyProvider::new(NoLookup, Clock));
    let p2 = Arc::clone(&provider);
    let (got, _, r) = with_meta(
        "m-ans-foreign",
        |s| {
            Script::meta(
                s,
                vec![
                    Answer::Golden("meta-response-credential-answer"),
                    Answer::Code(auz::AUZ_CREDENTIAL_UNKNOWN),
                    Answer::Golden("meta-response-credential-answer"),
                ],
            )
        },
        async move |m| {
            let ask = async |ns: [u8; 16], last: u8, ep: &EndpointBindingRef| {
                let h = header(ns, last);
                let f = MetaCredentialFetch {
                    client: &m,
                    header: &h,
                };
                p2.grant_for(&f, ep, &akid, date, &region, &qnow()).await
            };
            let foreign = ask(other, 1, &foreign_ep)
                .await
                .err()
                .map(|e| e.0.to_status());
            let cached = p2.counters().0;
            let unknown = ask(other, 2, &foreign_ep)
                .await
                .err()
                .map(|e| e.0.to_status());
            let own = ask(NS, 3, &own_ep).await.is_ok();
            (foreign, cached, unknown, own)
        },
    );
    let (foreign, cached, unknown, own) = got;
    let foreign = foreign.expect("DENY: refused");
    assert_eq!(
        ErrorCode::from_wire(foreign.code),
        Some(auz::AUZ_CREDENTIAL_UNKNOWN),
        "DENY: an unknown key's code, never a 503"
    );
    assert_eq!(
        Some(foreign),
        unknown,
        "the same ErrorStatus as storage's own unknown-key answer"
    );
    assert_eq!(cached, 0, "nothing of the foreign answer is cached");
    assert_eq!(
        provider.alarm_occurrences(crate::signing::AlarmPath::Meta),
        1
    );
    assert_eq!(
        provider.alarm_occurrences(crate::signing::AlarmPath::Cache),
        0,
        "the decoder refused it first; the cache check never saw it"
    );
    assert!(own, "PRESERVE: the endpoint's own namespace is granted");
    assert_eq!(r.meta.len(), 3, "one C2 read per request, no refetch");
    assert_eq!(
        MetaError::ForeignNamespace {
            rule: super::FOREIGN_NAMESPACE_REJECT
        }
        .credential_code(),
        auz::AUZ_CREDENTIAL_UNKNOWN
    );
}

/// Fix round 3f, F9 (nv-stx's LOW-1 at ef3ea68a): restores the pin round 3e lost, that only the namespace refusal is
/// classified as foreign. Over a real session, through `MetaCredentialFetch` and the provider's `grant_for`, one fixture
/// (one access key of namespace `NS`, its endpoint, one provider), storage played by the front end's double.
/// DENY: the double answers the endpoint's OWN namespace with a 31-byte `k_signing` (`short_key`, outside its SEAM-03
/// shape); SEAM-03's decoder refuses it on a rule other than the namespace one, and the request is answered 503
/// `AUZ_DEPENDENCY_UNAVAILABLE`, never `AUZ_CREDENTIAL_UNKNOWN`; the alarm counters stay at 0 on both paths, and nothing
/// is cached. PRESERVE on the same fixture: the next answer names another namespace, and it still gets the unknown key's
/// answer and is counted on the META path; the answer after that is healthy and granted. Mutant MF21 (every decode
/// refusal classified as foreign) turns the DENY red.
#[cfg(feature = "provider-cp-021")]
#[test]
fn a_malformed_own_namespace_meta_answer_stays_a_503_with_no_alarm() {
    use crate::pipeline::double::{Cred, CredState, Double};
    use crate::session::tests::acceptor::MetaSeen;
    use crate::signing::AlarmPath;
    struct Clock;
    impl MonotonicClock for Clock {
        fn boottime_ns(&self) -> u64 {
            1
        }
    }
    struct NoLookup;
    impl CredentialLookup for NoLookup {
        fn lookup(&self, _: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
            Err(NvStxError::builder(auz::AUZ_DEPENDENCY_UNAVAILABLE).build())
        }
    }
    let g = golden_lookup();
    let akid_text = String::from_utf8(g.access_key_id.clone()).expect("ascii akid");
    let mut other = NS;
    other[0] ^= 0x01;
    let double = |short_key: bool, answer_namespace: Option<[u8; 16]>| {
        let mut d = Double::new(
            vec![Cred {
                akid: akid_text.clone(),
                secret: "f9-secret".into(),
                principal: [0x66; 16],
                namespace: NS,
                state: CredState::Active,
            }],
            Vec::new(),
        );
        d.short_key = short_key;
        d.answer_namespace = answer_namespace;
        d
    };
    // request 0: a short key in the endpoint's own namespace; 1: another namespace; 2: healthy
    let peers = Arc::new([
        double(true, None),
        double(false, Some(other)),
        double(false, None),
    ]);
    let own_ep = EndpointBindingRef {
        binding: EndpointBinding {
            endpoint: g.endpoint,
            generation: EndpointGeneration::new(g.endpoint_generation.get()).expect("gen"),
        },
        scope: ep(),
    };
    let akid = AccessKeyId::new(&g.access_key_id).expect("akid");
    let date = SigV4Date::new(g.date).expect("date");
    let region = SigningRegion::new(g.region.as_bytes()).expect("region");
    let provider = Arc::new(LbSigningKeyProvider::new(NoLookup, Clock));
    let p2 = Arc::clone(&provider);
    let (got, _, r) = with_meta(
        "m-ans-short",
        |s| {
            let mut sc = Script::meta(s, Vec::new());
            sc.responder = Some(Arc::new(move |seen: &MetaSeen, n: usize| {
                peers[n.min(2)].respond(seen.method, &seen.namespace, &seen.body)
            }));
            sc
        },
        async move |m| {
            let ask = async |last: u8| {
                let h = header(NS, last);
                let f = MetaCredentialFetch {
                    client: &m,
                    header: &h,
                };
                p2.grant_for(&f, &own_ep, &akid, date, &region, &qnow())
                    .await
            };
            let short = ask(1).await.err().map(|e| e.0.to_status());
            let after_short = (
                p2.alarm_occurrences(AlarmPath::Meta),
                p2.alarm_occurrences(AlarmPath::Cache),
                p2.counters().0,
            );
            let foreign = ask(2).await.err().map(|e| e.0.to_status());
            let healthy = ask(3).await.is_ok();
            (short, after_short, foreign, healthy)
        },
    );
    let (short, after_short, foreign, healthy) = got;
    let short = short.expect("DENY: refused");
    assert_eq!(
        ErrorCode::from_wire(short.code),
        Some(auz::AUZ_DEPENDENCY_UNAVAILABLE),
        "DENY: a malformed answer in the endpoint's own namespace is 503 AUZ_DEPENDENCY_UNAVAILABLE"
    );
    assert_ne!(
        ErrorCode::from_wire(short.code),
        Some(auz::AUZ_CREDENTIAL_UNKNOWN),
        "DENY: never the unknown key's answer"
    );
    assert_eq!(
        after_short,
        (0, 0, 0),
        "DENY: no alarm on either path, and nothing cached"
    );
    let foreign = foreign.expect("PRESERVE: the foreign answer is refused");
    assert_eq!(
        ErrorCode::from_wire(foreign.code),
        Some(auz::AUZ_CREDENTIAL_UNKNOWN),
        "PRESERVE: a foreign answer still answers as an unknown key"
    );
    assert_eq!(
        provider.alarm_occurrences(AlarmPath::Meta),
        1,
        "PRESERVE: counted on the META path"
    );
    assert_eq!(provider.alarm_occurrences(AlarmPath::Cache), 0);
    assert!(healthy, "PRESERVE: a healthy answer is granted");
    assert_eq!(r.meta.len(), 3, "one C2 read per request");
}

/// The META client takes its sessions in turn: storage answers META one call at a time per session, so one session
/// for every call queued each request's lookups behind every other's (1 MiB PUT c32 on b1: 215 ms of authorization).
/// No session is none.
#[test]
fn meta_calls_take_the_sessions_in_turn() {
    let features = nv_stx_rpc::features::FeatureSet::EMPTY.with(Feature::CORE_V1);
    let (a, _ga) = Client::stalled(features);
    let (b, _gb) = Client::stalled(features);
    let (c, _gc) = Client::stalled(features);
    let all = [a.clone(), b.clone(), c.clone()];
    let m = MetaClient::over(vec![a, b, c]).expect("three sessions");
    let picked: Vec<Client> = (0..7).map(|_| m.session()).collect();
    for (i, p) in picked.iter().enumerate() {
        let want = all.get(i % 3).expect("in range");
        assert!(p.same(want), "call {i} on session {}", i % 3);
    }
    assert!(
        MetaClient::over(Vec::new()).is_none(),
        "no session, no client"
    );
    // a lost session's place takes its re-established successor, seen through every clone of the client (the
    // pipeline's); there is no place 3 of three
    let (d, _gd) = Client::stalled(features);
    let pipeline = m.clone();
    assert!(m.replace(1, d.clone()));
    assert!(!m.replace(3, d.clone()), "no place 3");
    let now: Vec<Client> = (0..3).map(|_| pipeline.session()).collect();
    assert_eq!(
        now.iter().filter(|s| s.same(&d)).count(),
        1,
        "the new session takes one place"
    );
    assert!(
        !now.iter().any(|s| s.same(&all[1])),
        "the lost session is never picked again"
    );
}

/// #830 review MED-2: a place marked lost is passed over until it is replaced, so the gap's META calls go to the live
/// sessions; when every place is lost a call still gets a session (its failure is the 503 the request then deserves).
#[test]
fn a_lost_meta_place_is_passed_over_until_replaced() {
    let features = nv_stx_rpc::features::FeatureSet::EMPTY.with(Feature::CORE_V1);
    let (a, _ga) = Client::stalled(features);
    let (b, _gb) = Client::stalled(features);
    let (c, _gc) = Client::stalled(features);
    let m = MetaClient::over(vec![a.clone(), b.clone(), c.clone()]).expect("three sessions");
    let pipeline = m.clone();
    assert!(m.mark_lost(1));
    assert!(!m.mark_lost(3), "no place 3");
    let gap: Vec<Client> = (0..9).map(|_| pipeline.session()).collect();
    assert!(
        !gap.iter().any(|s| s.same(&b)),
        "the lost place is never picked while others are live"
    );
    assert!(gap.iter().any(|s| s.same(&a)) && gap.iter().any(|s| s.same(&c)));
    // replaced: the new session takes its turns again
    let (d, _gd) = Client::stalled(features);
    assert!(m.replace(1, d.clone()));
    let after: Vec<Client> = (0..3).map(|_| pipeline.session()).collect();
    assert_eq!(after.iter().filter(|s| s.same(&d)).count(), 1);
    // every place lost: a call still gets one of them
    for i in 0..3 {
        assert!(m.mark_lost(i));
    }
    let s = pipeline.session();
    assert!(s.same(&a) || s.same(&d) || s.same(&c));
}

/// D503: a place only suspect (its session runs, another session of its node ended) is passed over like a lost one
/// while another place is live, but is preferred to an ended place when every place is lost; `mark_live` clears a
/// suspect place and never an ended one.
#[test]
fn d503_a_suspect_place_is_passed_over_but_preferred_to_an_ended_one() {
    let features = nv_stx_rpc::features::FeatureSet::EMPTY.with(Feature::CORE_V1);
    let (a, _ga) = Client::stalled(features);
    let (b, _gb) = Client::stalled(features);
    let m = MetaClient::over_targets(vec![(0, a.clone()), (1, b.clone())]).expect("two");
    assert!(m.mark_suspect(1));
    assert!(
        (0..4).all(|_| m.session().same(&a)),
        "suspect B passed over"
    );
    // every place lost: the running (suspect) one, never the ended one
    assert!(m.mark_lost(0));
    assert!(
        (0..4).all(|_| m.session().same(&b)),
        "suspect B before ended A"
    );
    // node B formed a session again: B is live; ended A is not cleared by it
    assert!(m.mark_live(1));
    assert!(!m.mark_live(0), "an ended place waits for its replacement");
    assert!((0..4).all(|_| m.session().same(&b)));
}

/// S6.23 M5a (lb owner MED-1): META calls (ListObjects, ResolveRead, the membership read) go only to the places whose
/// node the membership routes, Joining included (C1: an absent record routes all); a re-established place takes its new
/// node's route; when the record routes no place, every place serves (the membership read is never starved).
#[test]
#[cfg(feature = "provider-cp-021")]
fn s623_m5a_meta_calls_follow_the_membership_and_fall_back_to_all_when_none_is_routed() {
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
    let features = nv_stx_rpc::features::FeatureSet::EMPTY.with(Feature::CORE_V1);
    let (a, _ga) = Client::stalled(features);
    let (b, _gb) = Client::stalled(features);
    let view = Arc::new(crate::membership::MembershipView::default());
    let m = MetaClient::over_targets(vec![(0, a.clone()), (1, b.clone())])
        .expect("two")
        .with_membership(Some(Arc::clone(&view)), vec![[1; 16], [2; 16]]);
    let apply = |members: &[(u8, MemberState)]| {
        let members = members
            .iter()
            .map(|(n, state)| Member {
                node: vec![*n; 16],
                state: *state as i32,
                instance_generation: 1,
                protocol: 1,
                windowless_acks: false,
                pending_buckets: Vec::new(),
                pending_all: false,
                fenced_at_generation: u64::from(*state == MemberState::Fenced),
            })
            .collect();
        view.apply(
            Ok(Some(ClusterMembership {
                cluster_epoch: 1,
                protocol_floor: 1,
                created_on_empty: false,
                members,
            })),
            std::time::Instant::now(),
        );
    };
    let reached = |m: &MetaClient| {
        let got: Vec<Client> = (0..4).map(|_| m.session()).collect();
        (
            got.iter().any(|s| s.same(&a)),
            got.iter().any(|s| s.same(&b)),
        )
    };
    view.apply(Ok(None), std::time::Instant::now());
    assert_eq!(reached(&m), (true, true), "C1: an absent record routes all");
    // DENY: node 2 Fenced, its place takes no META call; Joining node 1 is routed
    apply(&[(1, MemberState::Joining), (2, MemberState::Fenced)]);
    assert_eq!(reached(&m), (true, false), "never the fenced node");
    // place 1 re-established on node 3, which the record names Active: routed again
    apply(&[
        (1, MemberState::Joining),
        (2, MemberState::Fenced),
        (3, MemberState::Active),
    ]);
    assert!(m.set_node(1, [3; 16]));
    assert!(!m.set_node(2, [3; 16]), "no place 2");
    assert_eq!(reached(&m), (true, true), "the new node's route");
    // ALLOW: the record routes no place: every place serves, never a starved membership read
    apply(&[(9, MemberState::Active)]);
    assert_eq!(reached(&m), (true, true), "none routed: all");
    // no membership (every product start): no filter
    let plain = MetaClient::over_targets(vec![(0, a.clone()), (1, b.clone())]).expect("two");
    assert!(!plain.set_node(0, [1; 16]));
    assert_eq!(reached(&plain), (true, true));
}

/// D503 ALLOW (S5.6 3a: `LookupCredential` and `ReadPolicyState` landing on the down node's session were refused 503
/// `AUZ_DEPENDENCY_UNAVAILABLE`). The first place in turn is node B's session, whose node is down (every open lost
/// before any answer, nothing marked); the call is sent once more on node A's live session, at `route_attempt` 2, and
/// answers the grant.
#[test]
fn d503_a_meta_call_lost_on_a_down_node_is_retried_once_on_the_live_node() {
    let (c, storage) = case("m-d503-retry");
    let s = Script::meta(
        &storage,
        vec![Answer::Golden("meta-response-credential-answer")],
    );
    let ((got, dead_opens), _, r) = with_streams(&c, storage, s, async |client| {
        let (dead, n) = Client::lost(client.features());
        let m = MetaClient::over_targets(vec![(1, dead), (0, client)]).expect("two places");
        let got = m
            .lookup_credential(&header(NS, 1), &golden_lookup(), &ep())
            .await;
        (got, n.load(Ordering::SeqCst))
    });
    assert!(got.is_ok(), "{got:?}");
    assert_eq!(dead_opens, 1, "node B's session was tried once");
    assert_eq!(r.meta.len(), 1, "node A answered the one retry");
    let e = proto::Envelope::decode(r.meta[0].envelope.as_slice()).expect("an Envelope");
    assert_eq!(e.ids.map(|i| i.route_attempt), Some(2));
}

/// D503 DENY: the retry is bounded and goes to another node only. With every node failing, a call is sent exactly
/// twice (the first place, then one place of another node) and answers `Lost`, which the signing path maps to 503
/// `AUZ_DEPENDENCY_UNAVAILABLE` as before; a second place of the failed node is never the retry. On a single node there
/// is no other node, so there is no retry at all.
#[test]
fn d503_a_lost_meta_call_is_retried_at_most_once_and_only_on_another_node() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let features = nv_stx_rpc::features::FeatureSet::EMPTY.with(Feature::CORE_V1);
        let (b1, nb1) = Client::lost(features);
        let (b2, nb2) = Client::lost(features);
        let (a1, na1) = Client::lost(features);
        let m = MetaClient::over_targets(vec![(1, b1), (1, b2), (0, a1)]).expect("three");
        let got = m
            .lookup_credential(&header(NS, 1), &golden_lookup(), &ep())
            .await;
        assert_eq!(got.as_ref().err(), Some(&MetaError::Lost(Ending::Lost)));
        assert_eq!(
            got.err().map(|e| e.credential_code()),
            Some(auz::AUZ_DEPENDENCY_UNAVAILABLE),
            "today's code"
        );
        // the drains count asynchronously: let them run
        tokio::task::yield_now().await;
        let opens = [nb1, nb2, na1].map(|n| n.load(Ordering::SeqCst));
        assert_eq!(
            opens,
            [1, 0, 1],
            "B's first place, then node A's; never B's second"
        );
        // a single node: no other node, no retry
        let (s1, ns1) = Client::lost(features);
        let (s2, ns2) = Client::lost(features);
        let m = MetaClient::over_targets(vec![(0, s1), (0, s2)]).expect("two");
        let got = m
            .lookup_credential(&header(NS, 2), &golden_lookup(), &ep())
            .await;
        assert_eq!(got.err(), Some(MetaError::Lost(Ending::Lost)));
        tokio::task::yield_now().await;
        assert_eq!([ns1, ns2].map(|n| n.load(Ordering::SeqCst)), [1, 0]);
    });
}

// ---- S4.21 5b-2b: OwnMeterProducer (method 15) on a real session ----------------------------------------------------

/// An unscoped header (the infrastructure read's).
#[cfg(feature = "provider-cp-021")]
fn infra(request_last: u8) -> InfraHeader {
    let mut id = [0x46; 16];
    id[15] = request_last;
    InfraHeader {
        request_id: TypedId::from_bytes(id).expect("id"),
        deadline: Deadline::after(std::time::Instant::now(), std::time::Duration::from_secs(5)),
        trace: [0xAA; 32],
        config_generation: NonZeroU64::new(7).expect("generation"),
    }
}

/// The OK `ResponseEnvelope` answering method 15 with `a`, encoded by SEAM-03's encoder and nv-stx-rpc's prost mirror.
#[cfg(feature = "provider-cp-021")]
fn own_answer_envelope(a: &OwnMeterProducerAnswer) -> &'static [u8] {
    use prost::Message as _;
    let e = proto::ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(proto::response_envelope::Body::OwnMeterProducerAnswer(
            wire::encode_own_meter_producer_answer(a),
        )),
    };
    Box::leak(e.encode_to_vec().into_boxed_slice())
}

/// The calls of one case: the client's `own_meter_producer`, then the asker's source (`MetaSource`) over the same
/// client, on a session whose lb offers bit 14 and whose storage offers it when `storage_meter`; with what the
/// acceptor saw.
#[cfg(feature = "provider-cp-021")]
#[allow(clippy::type_complexity)]
fn own_producer_calls(
    tag: &str,
    storage_meter: bool,
    answers: Vec<Answer>,
) -> (
    (
        Result<OwnMeterProducerAnswer, MetaError>,
        Result<OwnMeterProducerAnswer, crate::pipeline::metering::own::AskError>,
    ),
    Report,
) {
    use crate::pipeline::metering::own::{MetaSource, ProducerSource as _};
    let (mut c, storage) = case(tag);
    c.inputs = c.inputs.with_meter_checkpoint();
    let mut s = Script::meta(&storage, answers);
    s.meter_checkpoint = storage_meter;
    let (got, _, r) = with_streams(&c, storage, s, async |client| {
        let m = MetaClient::new(client);
        let direct = m.own_meter_producer(&infra(1)).await;
        let source = MetaSource {
            meta: m.clone(),
            config_generation: NonZeroU64::new(7).expect("generation"),
        };
        (direct, source.ask().await)
    });
    (got, r)
}

/// ALLOW (S4.21 5b-2b): with bit 14 negotiated, method 15 goes out with no `EnvelopeScope` (the acceptor's own
/// `validate_meta_envelope`, whose unscoped rule refuses a present scope, passes it), an empty body and bit 14 declared
/// required; storage's answer decodes to the producer, through the client and through the asker's source alike.
#[cfg(feature = "provider-cp-021")]
#[test]
fn s421_own_meter_producer_goes_out_unscoped_on_bit_14_and_decodes() {
    let a = OwnMeterProducerAnswer {
        producer_id: nv_stx_types::id::ProducerId::from_bytes([0x5E; 16]).expect("id"),
        producer_index: 3,
        assignment_generation: NonZeroU64::new(2).expect("generation"),
    };
    let e = own_answer_envelope(&a);
    let ((direct, asked), r) = own_producer_calls(
        "m-own-ok",
        true,
        vec![Answer::Envelope(e), Answer::Envelope(e)],
    );
    assert_eq!(direct, Ok(a));
    assert_eq!(asked, Ok(a));
    assert_eq!(r.meta.len(), 2);
    for seen in &r.meta {
        use prost::Message as _;
        assert_eq!(seen.method, 15);
        assert_eq!(seen.refused, None, "the acceptor's validate_meta_envelope");
        let env = proto::Envelope::decode(seen.envelope.as_slice()).expect("an Envelope");
        assert!(env.scope.is_none(), "no EnvelopeScope");
        assert!(
            seen.required
                .is_some_and(|q| q.contains(Feature::META_METER_CHECKPOINT)),
            "bit 14 declared required"
        );
        assert_eq!(seen.config_generation, 7);
    }
}

/// DENY (S4.21 5b-2b): storage did not offer bit 14, so method 15 is refused here and never sent; the asker's source
/// reads it as "not available on this session" (asked again at the backoff cap).
#[cfg(feature = "provider-cp-021")]
#[test]
fn s421_own_meter_producer_without_bit_14_is_never_sent() {
    use crate::pipeline::metering::own::AskError;
    let ((direct, asked), r) = own_producer_calls("m-own-nobit14", false, Vec::new());
    assert_eq!(
        direct,
        Err(MetaError::Refused {
            status: RpcStatus::RequiredFeatureUnknown,
            rule: OWN_PRODUCER_UNNEGOTIATED,
        })
    );
    assert!(matches!(asked, Err(AskError::Unavailable(_))), "{asked:?}");
    assert!(r.meta.is_empty(), "nothing reached storage");
}

/// (S4.21 5b-2b) Storage's refusals reach the asker classified: `ERR_FEATURE_DISABLED` (a storage without the
/// producer registry, the bed's) is "not available on this session", `BIL_EVIDENCE_REJECTED` (not assigned yet) is
/// asked again, and the client hands back the peer's code unchanged.
#[cfg(feature = "provider-cp-021")]
#[test]
fn s421_own_meter_producer_refusals_are_classified() {
    use crate::pipeline::metering::own::AskError;
    let ((direct, asked), _) = own_producer_calls(
        "m-own-disabled",
        true,
        vec![
            Answer::Code(err::ERR_FEATURE_DISABLED),
            Answer::Code(err::ERR_FEATURE_DISABLED),
        ],
    );
    assert!(
        matches!(&direct, Err(MetaError::Peer { error, .. }) if error.code == err::ERR_FEATURE_DISABLED),
        "{direct:?}"
    );
    assert!(matches!(asked, Err(AskError::Unavailable(_))), "{asked:?}");
    let ((direct, asked), _) = own_producer_calls(
        "m-own-rejected",
        true,
        vec![
            Answer::Code(nv_stx_errors::bil::BIL_EVIDENCE_REJECTED),
            Answer::Code(nv_stx_errors::bil::BIL_EVIDENCE_REJECTED),
        ],
    );
    assert!(
        matches!(&direct, Err(MetaError::Peer { error, .. }) if error.code == nv_stx_errors::bil::BIL_EVIDENCE_REJECTED),
        "{direct:?}"
    );
    assert_eq!(asked, Err(AskError::NotAssigned));
}
