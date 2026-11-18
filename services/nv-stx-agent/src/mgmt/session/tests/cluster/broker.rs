//! S4.2 (XO ruling A, 17 November 2026): the CP-019 broker rows (`POST /v1/search`, `GET B/metadata-indexes`,
//! `GET B/version-counts`) are cluster `ProductDispatch(Metadata)`, served by the agent itself on `agent.mgmt.cluster`
//! from the verified cluster session ([`crate::mgmt::broker_dispatch`]), through the real listener (`respond` on a
//! duplex, [`Authority::Cluster`]) and the real cluster session check against the parent module's stand-in storage.
//!
//! The broker is a double ([`member_broker`]) that models CP-019's admission: it answers only a forwarded principal
//! that is a member of the forwarded `(tenant, namespace)`, and the concealed 404 to everyone else. CP-019's own
//! membership check is proved in `cp-019-tikv-metadata` (`lb_adapter_search_tests`, `lb_adapter_indexes_tests`,
//! `lb_adapter_counts`); here the DENY and ALLOW pairs prove that the agent forwards the cluster session's own principal
//! and the named scope, so a member gets 200, a non-member and another tenant's member the concealed 404, and that a
//! node-authority call on `agent.mgmt` is refused 421 before any broker call.

use nv_stx_metadata::broker::{BrokerAnswer, BrokerRequest};
use nv_stx_types::id::{NamespaceId, TenantId};

use super::*;
use crate::mgmt::search::BrokerClient;

/// The tenant and namespace the requests name (as before the move: the node-path tests' IDs).
const TENANT: [u8; 16] = [0x11; 16];
const NAMESPACE: [u8; 16] = [0x22; 16];
/// Another namespace of [`TENANT`]: the non-member's own.
const SIBLING: [u8; 16] = [0x55; 16];
/// Another tenant and its namespace: the foreign principal's own.
const OTHER_TENANT: [u8; 16] = [0x33; 16];
const OTHER_NAMESPACE: [u8; 16] = [0x44; 16];
/// The member of `(TENANT, NAMESPACE)` ([`record`]'s principal).
const MEMBER: [u8; 16] = [0xa1; 16];
/// A principal of [`TENANT`] that is a member of [`SIBLING`] only.
const NON_MEMBER: [u8; 16] = [0xb1; 16];
/// A principal of [`OTHER_TENANT`], a member of [`OTHER_NAMESPACE`] only.
const FOREIGN: [u8; 16] = [0xc1; 16];
/// The memberships the double admits: `(principal, tenant, namespace)`.
const MEMBERSHIPS: [([u8; 16], [u8; 16], [u8; 16]); 3] = [
    (MEMBER, TENANT, NAMESPACE),
    (NON_MEMBER, TENANT, SIBLING),
    (FOREIGN, OTHER_TENANT, OTHER_NAMESPACE),
];

/// A request on `agent.mgmt.cluster`.
fn ask(h: &Arc<ClaimHost>, request: &[u8]) -> (u16, String, String) {
    ask_on(h, Authority::Cluster, request)
}

/// Stand-in storage resolving each `(token, principal, home tenant)` as an `Active` session of cluster 9 (as
/// [`storage_with`], one session per token), and every other hash as not found.
fn storage_of(sessions: &[(&IssuedToken, [u8; 16], [u8; 16])]) -> Answer {
    let found: Vec<(Vec<u8>, Vec<u8>)> = sessions
        .iter()
        .map(|(tok, principal, home)| {
            let mut rec = record(tok, 9);
            rec.principal_id = PrincipalId::from_bytes(*principal).unwrap();
            let resolved = ResolvedSession {
                record: rec,
                standing: Some(ClusterStanding {
                    state_generation: PrincipalStateGeneration::new(3).unwrap(),
                    kind: nv_stx_types::principal::PrincipalKind::LocalUser,
                    home: nv_stx_types::principal::PrincipalHome::Tenant(
                        TenantId::from_bytes(*home).unwrap(),
                    ),
                }),
            };
            (
                tok.hash().as_bytes().to_vec(),
                wire::encode_found(&resolved, cluster(9), &served()),
            )
        })
        .collect();
    let miss = wire::encode_not_found(&served());
    Arc::new(move |req: &DispatchRequest| {
        found
            .iter()
            .find(|(hash, _)| req.body == *hash)
            .map_or_else(|| ok(miss.clone()), |(_, body)| ok(body.clone()))
    })
}

/// The broker double: it records each request and answers `answer` to a principal that is a member of the request's
/// `(tenant, namespace)` ([`MEMBERSHIPS`]), and the concealed 404 to any other, as CP-019's admission does.
fn member_broker(answer: BrokerAnswer) -> (Arc<dyn BrokerClient>, Arc<Mutex<Vec<BrokerRequest>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let broker = crate::mgmt::search::fn_broker(move |b| {
        let r = nv_stx_metadata::broker::decode_request(b).unwrap();
        let member = MEMBERSHIPS.iter().any(|(p, t, n)| {
            (
                r.principal.as_bytes(),
                r.scope.tenant.as_bytes(),
                r.scope.namespace.as_bytes(),
            ) == (p, t, n)
        });
        log.lock().unwrap().push(r);
        let a = if member {
            answer.clone()
        } else {
            BrokerAnswer::Refused(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND)
        };
        Ok(nv_stx_metadata::broker::encode_answer(&a).unwrap())
    });
    (broker, seen)
}

/// The access tokens (text) of the three cluster sessions.
struct Tokens {
    member: String,
    non_member: String,
    foreign: String,
}

/// A cluster host whose stand-in storage resolves the three sessions of [`Tokens`] and whose broker client is `broker`
/// (`None`: none attached).
fn broker_host(dir: &Path, broker: Option<Arc<dyn BrokerClient>>) -> (Arc<ClaimHost>, Tokens) {
    let (m, n, f) = (access(), access(), access());
    let (h, _) = cluster_host(
        dir,
        41,
        0,
        LAUNCH,
        storage_of(&[
            (&m, MEMBER, TENANT),
            (&n, NON_MEMBER, TENANT),
            (&f, FOREIGN, OTHER_TENANT),
        ]),
    );
    let h = Arc::new(Arc::try_unwrap(h).ok().unwrap().with_broker(broker));
    let tokens = Tokens {
        member: m.text().to_owned(),
        non_member: n.text().to_owned(),
        foreign: f.text().to_owned(),
    };
    (h, tokens)
}

/// A cluster host whose broker double answers `answer` to members, the member's access token, and the double's record.
fn search_host(
    dir: &Path,
    answer: BrokerAnswer,
) -> (Arc<ClaimHost>, Arc<Mutex<Vec<BrokerRequest>>>, String) {
    let (broker, seen) = member_broker(answer);
    let (h, t) = broker_host(dir, Some(broker));
    (h, seen, t.member)
}

/// `POST /v1/search` as `bearer` with `body`.
fn search_request(bearer: Option<&str>, body: &str) -> Vec<u8> {
    let auth = bearer.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "POST {} HTTP/1.1\r\nhost: node\r\n{auth}content-length: {}\r\n\r\n{body}",
        nv_stx_mgmt_api::search::SEARCH_PATH,
        body.len()
    )
    .into_bytes()
}

/// A search body naming `tenant` and `namespace`.
fn search_body_in(tenant: [u8; 16], namespace: [u8; 16]) -> String {
    let t = TenantId::from_bytes(tenant).unwrap().to_text();
    let n = NamespaceId::from_bytes(namespace).unwrap().to_text();
    format!(
        r#"{{"tenant_id":"{t}","namespace_id":"{n}","bucket":"photos","key_prefix":"a/","page_size":2}}"#
    )
}

fn search_body() -> String {
    search_body_in(TENANT, NAMESPACE)
}

/// The bucket ID text the index-list tests name.
fn bucket_text() -> String {
    nv_stx_types::id::BucketId::from_bytes([0x42; 16])
        .unwrap()
        .to_text()
}

/// `GET /v1/namespaces/{ns}/buckets/{bk}/metadata-indexes?tenant_id=…` for `tenant`, `namespace` and [`bucket_text`].
fn indexes_target_in(tenant: [u8; 16], namespace: [u8; 16]) -> String {
    let t = TenantId::from_bytes(tenant).unwrap().to_text();
    let n = NamespaceId::from_bytes(namespace).unwrap().to_text();
    nv_stx_mgmt_api::indexes::indexes_target(&n, &bucket_text(), &t)
}

/// [`indexes_target_in`] for [`TENANT`] and [`NAMESPACE`].
fn indexes_target() -> String {
    indexes_target_in(TENANT, NAMESPACE)
}

/// S4.2 C2: `GET /v1/namespaces/{ns}/buckets/{bk}/version-counts?tenant_id=…` for `tenant`, `namespace` and
/// [`bucket_text`].
fn counts_target_in(tenant: [u8; 16], namespace: [u8; 16]) -> String {
    indexes_target_in(tenant, namespace).replace("/metadata-indexes?", "/version-counts?")
}

/// [`counts_target_in`] for [`TENANT`] and [`NAMESPACE`].
fn counts_target() -> String {
    counts_target_in(TENANT, NAMESPACE)
}

/// A problem document without its per-request members.
fn strip(b: &str) -> serde_json::Value {
    let mut v = json(b);
    v.as_object_mut().unwrap().remove("request_id");
    v.as_object_mut().unwrap().remove("instance");
    v
}

/// One cluster case of [`members_only`]: who, its access token, its principal, the tenant and namespace it names, and
/// the status it gets.
type Case<'a> = (&'a str, &'a str, [u8; 16], [u8; 16], [u8; 16], u16);

/// The deny and allow pairs of one broker row, each through the real cluster dispatch path. `request(token, tenant,
/// namespace)` is the row's request naming that scope; `answer` the double's answer to a member.
///
/// - ALLOW: the namespace's member gets 200, and so does the other tenant's member in its own namespace (the double
///   answers per principal and scope, so the DENY halves below are the membership check and nothing else).
/// - DENY: a non-member of the namespace (a member of a sibling namespace of the same tenant), the other tenant's member
///   (naming this tenant, or its own tenant with this namespace), and the member naming the other tenant's namespace
///   each get the concealed 404, the same document an unknown route gets.
/// - Every broker call carries the cluster session's own principal and the scope the request named.
/// - DENY: on `agent.mgmt` (node authority) the restricted claim session and the node administrator are refused 421
///   `MGT_AUTHORITY_MISMATCH` (SEAM-17 INV-MGT-03), and the cluster member's token is no node session (401); none of
///   them reaches the broker.
fn members_only(
    tag: &str,
    answer: BrokerAnswer,
    request: impl Fn(&str, [u8; 16], [u8; 16]) -> Vec<u8>,
) {
    let d = tmp(tag);
    let (broker, seen) = member_broker(answer);
    let (h, t) = broker_host(&d.0, Some(broker));
    let (_, _, unknown) = ask(
        &h,
        &with_auth(
            "GET",
            "/v1/no-such-route",
            Some(&format!("Bearer {}", t.member)),
        ),
    );
    let cases: [Case<'_>; 6] = [
        ("member", &t.member, MEMBER, TENANT, NAMESPACE, 200),
        (
            "foreign in its own",
            &t.foreign,
            FOREIGN,
            OTHER_TENANT,
            OTHER_NAMESPACE,
            200,
        ),
        (
            "non-member",
            &t.non_member,
            NON_MEMBER,
            TENANT,
            NAMESPACE,
            404,
        ),
        ("foreign", &t.foreign, FOREIGN, TENANT, NAMESPACE, 404),
        (
            "foreign under its tenant",
            &t.foreign,
            FOREIGN,
            OTHER_TENANT,
            NAMESPACE,
            404,
        ),
        (
            "member in the foreign",
            &t.member,
            MEMBER,
            OTHER_TENANT,
            OTHER_NAMESPACE,
            404,
        ),
    ];
    let calls = cases.len();
    for (n, (who, token, principal, tenant, namespace, want)) in cases.into_iter().enumerate() {
        let (status, _, body) = ask(&h, &request(token, tenant, namespace));
        assert_eq!(status, want, "{tag} {who}: {body}");
        if want == 404 {
            assert_eq!(strip(&body), strip(&unknown), "{tag} {who}: concealed");
        }
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), n + 1, "{tag} {who}: one broker call each");
        let r = &seen[n];
        assert_eq!(
            (
                r.principal.as_bytes(),
                r.scope.tenant.as_bytes(),
                r.scope.namespace.as_bytes()
            ),
            (&principal, &tenant, &namespace),
            "{tag} {who}"
        );
    }
    let restricted = claim(&h, "admin");
    let admin = login(&h, "admin");
    for (who, token) in [
        ("the restricted claim session", &restricted),
        ("the node administrator", &admin),
    ] {
        let (status, _, body) = ask_on(&h, Authority::Node, &request(token, TENANT, NAMESPACE));
        assert_eq!(
            (status, detail(&body).as_str()),
            (421, "MGT_AUTHORITY_MISMATCH"),
            "{tag} {who}: {body}"
        );
    }
    let (status, _, body) = ask_on(&h, Authority::Node, &request(&t.member, TENANT, NAMESPACE));
    assert_eq!(status, 401, "{tag} the cluster token on agent.mgmt: {body}");
    assert_eq!(
        seen.lock().unwrap().len(),
        calls,
        "{tag}: node authority reached the broker"
    );
}

#[test]
fn search_admits_only_namespace_members_and_refuses_node_authority() {
    use nv_stx_metadata::broker::SearchPage;
    members_only(
        "broker-search",
        BrokerAnswer::Page(SearchPage::default()),
        |t, tn, ns| search_request(Some(t), &search_body_in(tn, ns)),
    );
}

#[test]
fn index_list_admits_only_namespace_members_and_refuses_node_authority() {
    members_only("broker-indexes", ready_list(), |t, tn, ns| {
        with_auth(
            "GET",
            &indexes_target_in(tn, ns),
            Some(&format!("Bearer {t}")),
        )
    });
}

#[test]
fn version_counts_admit_only_namespace_members_and_refuse_node_authority() {
    members_only("broker-counts", counts_of(0x42), |t, tn, ns| {
        with_auth(
            "GET",
            &counts_target_in(tn, ns),
            Some(&format!("Bearer {t}")),
        )
    });
}

#[test]
fn search_forwards_the_session_principal_and_renders_the_page() {
    use nv_stx_metadata::broker::{BrokerOp, SearchHit, SearchPage};
    let d = tmp("search-allow");
    let (h, seen, token) = search_host(
        &d.0,
        BrokerAnswer::Page(SearchPage {
            hits: vec![SearchHit {
                key: b"a/1".to_vec(),
                logical_length: 4000,
                etag: b"\"e1\"".to_vec(),
                last_modified_ms: 1_762_000_000_123,
            }],
            next: Some(vec![0xab, 0x01]),
            ..SearchPage::default()
        }),
    );
    // ALLOW: the member's cluster session; its principal, never a body field, goes to the broker
    let (status, _, body) = ask(&h, &search_request(Some(&token), &search_body()));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        r#"{"hits":[{"key":"a/1","size_bytes":"4000","etag":"\"e1\"","last_modified_ms":1762000000123}],"next_cursor":"ab01"}"#
    );
    let seen = seen.lock().unwrap();
    let [r] = seen.as_slice() else {
        panic!("one broker call: {seen:?}")
    };
    assert_eq!(r.principal.as_bytes(), &MEMBER);
    assert_eq!(r.scope.namespace.as_bytes(), &NAMESPACE);
    let BrokerOp::Search(s) = &r.op else {
        panic!("not a search: {r:?}")
    };
    assert_eq!(
        (s.key_prefix.as_slice(), s.page_size.get()),
        (b"a/".as_slice(), 2)
    );
    assert_eq!(s.bucket.as_str(), "photos");
}

#[test]
fn search_forwards_the_content_type_and_renders_the_index_watermark() {
    use nv_stx_metadata::broker::{BrokerOp, SearchPage, Watermark};
    let d = tmp("search-ct");
    let (h, seen, token) = search_host(
        &d.0,
        BrokerAnswer::Page(SearchPage {
            hits: vec![],
            next: None,
            watermark: Some(Watermark {
                snapshot_ts: 42,
                frontier: vec![3, 0],
            }),
            ..SearchPage::default()
        }),
    );
    let body = search_body().replace(
        r#""page_size":2"#,
        r#""page_size":2,"content_type":"text/plain""#,
    );
    let (status, _, out) = ask(&h, &search_request(Some(&token), &body));
    assert_eq!(status, 200, "{out}");
    assert_eq!(
        out,
        r#"{"hits":[],"next_cursor":null,"watermark":{"snapshot_ts":"42","frontier":["3","0"]}}"#
    );
    {
        let seen = seen.lock().unwrap();
        let [r] = seen.as_slice() else {
            panic!("one broker call: {seen:?}")
        };
        let BrokerOp::Search(s) = &r.op else {
            panic!("not a search: {r:?}")
        };
        assert_eq!(s.content_type.as_deref(), Some("text/plain"));
    }
    // an empty content type is a malformed body, refused before the broker
    let empty = search_body().replace(r#""page_size":2"#, r#""page_size":2,"content_type":"""#);
    let (status, _, _) = ask(&h, &search_request(Some(&token), &empty));
    assert_eq!(status, 400);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// S4.2 (h): `size {min, max}` reaches the broker as its `size_range` and the page's index watermark is rendered; a
/// bound that is not canonical decimal, neither bound, min above max and an unknown member are 400 before the broker.
/// A page without the watermark a size search needs is a broker fault (503).
#[test]
fn search_forwards_the_size_range_and_renders_the_index_watermark() {
    use nv_stx_metadata::broker::{BrokerOp, SearchPage, SizeRange, Watermark};
    let d = tmp("search-size");
    let (h, seen, token) = search_host(
        &d.0,
        BrokerAnswer::Page(SearchPage {
            watermark: Some(Watermark {
                snapshot_ts: 7,
                frontier: vec![1],
            }),
            ..SearchPage::default()
        }),
    );
    let sized = |size: &str| {
        search_body().replace(
            r#""page_size":2"#,
            &format!(r#""page_size":2,"size":{size}"#),
        )
    };
    let (status, _, out) = ask(
        &h,
        &search_request(
            Some(&token),
            &sized(r#"{"min":"1048576","max":"18446744073709551615"}"#),
        ),
    );
    assert_eq!(status, 200, "{out}");
    assert_eq!(
        out,
        r#"{"hits":[],"next_cursor":null,"watermark":{"snapshot_ts":"7","frontier":["1"]}}"#
    );
    let (status, _, out) = ask(&h, &search_request(Some(&token), &sized(r#"{"max":"0"}"#)));
    assert_eq!(status, 200, "{out}");
    {
        let seen = seen.lock().unwrap();
        let BrokerOp::Search(s) = &seen[0].op else {
            panic!("not a search")
        };
        assert_eq!(
            s.size_range,
            Some(SizeRange {
                min: Some(1_048_576),
                max: Some(u64::MAX)
            })
        );
        assert!(s.content_type.is_none());
        let BrokerOp::Search(s) = &seen[1].op else {
            panic!("not a search")
        };
        assert_eq!(
            s.size_range,
            Some(SizeRange {
                min: None,
                max: Some(0)
            })
        );
    }
    // DENY: malformed bounds, neither bound, min above max: 400, never a broker call
    for bad in [
        r#"{}"#,
        r#"{"min":"01"}"#,
        r#"{"min":"-1"}"#,
        r#"{"max":"18446744073709551616"}"#,
        r#"{"min":5}"#,
        r#"{"min":"9","max":"8"}"#,
        r#"{"min":"1","lo":"1"}"#,
    ] {
        let (status, _, body) = ask(&h, &search_request(Some(&token), &sized(bad)));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
    // a page without a watermark answers a size search wrongly: 503, never forwarded
    let d2 = tmp("search-size-nowm");
    let (h2, _, token2) = search_host(&d2.0, BrokerAnswer::Page(SearchPage::default()));
    let (status, _, body) = ask(
        &h2,
        &search_request(Some(&token2), &sized(r#"{"min":"1"}"#)),
    );
    assert_eq!(status, 503, "{body}");
}

#[test]
fn search_forwards_want_count_and_facets_and_renders_them() {
    use nv_stx_metadata::broker::{BrokerOp, CountResult, FacetResult, FacetValue, SearchPage};
    let counted = BrokerAnswer::Page(SearchPage {
        count: Some(CountResult {
            value: 3,
            exact: true,
        }),
        facets: vec![FacetResult {
            field: "content_type".into(),
            values: vec![FacetValue {
                value: b"image/jpeg".to_vec(),
                count: 3,
            }],
            exact: true,
        }],
        ..SearchPage::default()
    });
    let d = tmp("search-count");
    let (h, seen, token) = search_host(&d.0, counted.clone());
    let asking = search_body().replace(
        r#""page_size":2"#,
        r#""page_size":2,"want_count":true,"facets":["content_type"]"#,
    );
    let (status, _, body) = ask(&h, &search_request(Some(&token), &asking));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        r#"{"hits":[],"next_cursor":null,"count":{"value":3,"exact":true},"facets":[{"field":"content_type","values":[{"value":"image/jpeg","count":3}],"exact":true}]}"#
    );
    {
        let seen = seen.lock().unwrap();
        let BrokerOp::Search(s) = &seen[0].op else {
            panic!("not a search")
        };
        assert!(s.want_count);
        assert_eq!(s.facets, ["content_type"]);
    }
    // DENY: the same answer to a request that asked for neither is a broker fault (503), never forwarded
    let (status, _, body) = ask(&h, &search_request(Some(&token), &search_body()));
    assert_eq!(status, 503, "{body}");
    // DENY: five facets, a facet named twice: 400 before the broker
    for bad in [
        r#""facets":["a","b","c","d","e"]"#,
        r#""facets":["content_type","content_type"]"#,
    ] {
        let b = search_body().replace(r#""page_size":2"#, &format!(r#""page_size":2,{bad}"#));
        let (status, _, body) = ask(&h, &search_request(Some(&token), &b));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[test]
fn search_refuses_before_the_broker_and_passes_its_concealed_404_through() {
    let d = tmp("search-deny");
    let (h, seen, token) = search_host(
        &d.0,
        BrokerAnswer::Refused(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
    );
    // DENY: no cluster session 401; a malformed body 400; none reaches the broker (node authority: members_only)
    let (status, _, _) = ask(&h, &search_request(None, &search_body()));
    assert_eq!(status, 401);
    for bad in [
        search_body().replace(r#""page_size":2"#, r#""page_size":0"#),
        search_body().replace(r#""page_size":2"#, r#""page_size":1001"#),
        search_body().replace(r#""page_size":2"#, r#""cursor":"ABC""#),
        search_body().replace(r#""bucket":"photos""#, r#""bucket":"Not_A_Bucket""#),
        search_body().replace('{', r#"{"principal":"x","#),
        r#"{"bucket":"photos"}"#.to_owned(),
    ] {
        let (status, _, body) = ask(&h, &search_request(Some(&token), &bad));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "no broker call before the checks"
    );
    // the broker's concealed refusal is the same 404 an unknown route gets
    let (status, _, body) = ask(&h, &search_request(Some(&token), &search_body()));
    let (unknown, _, unknown_body) = ask(
        &h,
        &with_auth("GET", "/v1/no-such-route", Some(&format!("Bearer {token}"))),
    );
    assert_eq!((status, unknown), (404, 404), "{body}");
    assert_eq!(strip(&body), strip(&unknown_body));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn search_without_a_reachable_broker_is_503() {
    // no broker attached
    let d = tmp("search-none");
    let (h, t) = broker_host(&d.0, None);
    let (status, _, body) = ask(&h, &search_request(Some(&t.member), &search_body()));
    assert_eq!(status, 503, "{body}");
    // a broker socket nobody serves
    let d2 = tmp("search-gone");
    let (h2, t2) = broker_host(
        &d2.0,
        Some(Arc::new(crate::mgmt::search::UnixBrokerClient::under(
            &d2.0,
        ))),
    );
    let (status, _, body) = ask(&h2, &search_request(Some(&t2.member), &search_body()));
    assert_eq!(status, 503, "{body}");
}

fn ready_list() -> nv_stx_metadata::broker::BrokerAnswer {
    use nv_stx_metadata::broker::{IndexList, IndexStatus, Watermark};
    BrokerAnswer::Indexes(IndexList {
        indexes: vec![IndexStatus {
            field: "content_type".to_owned(),
            state: nv_stx_metadata::records::index::IndexState::Ready,
            definition_generation: core::num::NonZeroU64::new(2).unwrap(),
            required: false,
            watermark: Some(Watermark {
                snapshot_ts: 77,
                frontier: vec![5, 0],
            }),
        }],
    })
}

#[test]
fn index_list_forwards_the_session_principal_and_renders_the_list() {
    use nv_stx_metadata::broker::BrokerOp;
    let d = tmp("indexes-allow");
    let (h, seen, token) = search_host(&d.0, ready_list());
    let bearer = format!("Bearer {token}");
    // ALLOW: the member's cluster session; its principal, never a path or query word, goes to the broker
    let (status, _, body) = ask(&h, &with_auth("GET", &indexes_target(), Some(&bearer)));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        r#"{"indexes":[{"field":"content_type","state":"ready","definition_generation":"2","required":false,"watermark":{"snapshot_ts":"77","frontier":["5","0"]}}]}"#
    );
    let seen = seen.lock().unwrap();
    let [r] = seen.as_slice() else {
        panic!("one broker call: {seen:?}")
    };
    assert_eq!(r.principal.as_bytes(), &MEMBER);
    assert_eq!(
        (r.scope.tenant.as_bytes(), r.scope.namespace.as_bytes()),
        (&TENANT, &NAMESPACE)
    );
    let BrokerOp::ListIndexes(l) = &r.op else {
        panic!("not a list of indexes: {r:?}")
    };
    assert_eq!(l.bucket.as_bytes(), &[0x42; 16]);
}

#[test]
fn index_list_refuses_before_the_broker_and_passes_its_concealed_404_through() {
    let d = tmp("indexes-deny");
    let (h, seen, token) = search_host(
        &d.0,
        BrokerAnswer::Refused(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
    );
    let bearer = format!("Bearer {token}");
    let target = indexes_target();
    // DENY: no cluster session 401; a malformed ID or query 400; none reaches the broker (node authority:
    // members_only)
    let (status, _, _) = ask(&h, &with_auth("GET", &target, None));
    assert_eq!(status, 401);
    let (path, query) = target.split_once('?').unwrap();
    let bk = bucket_text();
    let ns = path.split('/').nth(3).unwrap().to_owned();
    for bad in [
        path.to_owned(),
        format!("{path}?{query}&{query}"),
        format!("{path}?{query}&namespace_id={ns}"),
        format!("{path}?tenant_id=tn_nope"),
        format!("{path}?{query}&"),
        format!(
            "{path}?TENANT_ID={}",
            query.trim_start_matches("tenant_id=")
        ),
        target.replace(&bk, "photos"),
        target.replace(&bk, &ns),
        target.replace(&ns, &bk),
    ] {
        let (status, _, body) = ask(&h, &with_auth("GET", &bad, Some(&bearer)));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "no broker call before the checks"
    );
    let (status, _, body) = ask(&h, &with_auth("GET", &target, Some(&bearer)));
    // the broker's concealed refusal is the same 404 an unknown route gets
    let (unknown, _, unknown_body) = ask(&h, &with_auth("GET", "/v1/no-such-route", Some(&bearer)));
    assert_eq!((status, unknown), (404, 404), "{body}");
    assert_eq!(strip(&body), strip(&unknown_body));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn index_list_answers_503_without_a_broker_or_for_an_answer_of_the_wrong_kind() {
    use nv_stx_metadata::broker::SearchPage;
    // a broker that answers a search page to a list of indexes: never shown, never an empty list
    let d = tmp("indexes-kind");
    let (h, seen, token) = search_host(&d.0, BrokerAnswer::Page(SearchPage::default()));
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", &indexes_target(), Some(&format!("Bearer {token}"))),
    );
    assert_eq!(status, 503, "{body}");
    assert_eq!(seen.lock().unwrap().len(), 1);
    // no broker attached
    let d2 = tmp("indexes-none");
    let (h2, t2) = broker_host(&d2.0, None);
    let (status, _, body) = ask(
        &h2,
        &with_auth(
            "GET",
            &indexes_target(),
            Some(&format!("Bearer {}", t2.member)),
        ),
    );
    assert_eq!(status, 503, "{body}");
}

fn counts_of(bucket: u8) -> nv_stx_metadata::broker::BrokerAnswer {
    nv_stx_metadata::broker::BrokerAnswer::Counts(nv_stx_metadata::broker::VersionCounts {
        bucket: nv_stx_types::id::BucketId::from_bytes([bucket; 16]).unwrap(),
        snapshot_ts: 77,
        versions: 12,
        delete_markers: 3,
    })
}

#[test]
fn version_counts_forward_the_session_principal_and_render_the_counts() {
    use nv_stx_metadata::broker::BrokerOp;
    let d = tmp("counts-allow");
    let (h, seen, token) = search_host(&d.0, counts_of(0x42));
    let bearer = format!("Bearer {token}");
    assert_eq!(
        counts_target(),
        nv_stx_mgmt_api::version_counts::version_counts_target(
            indexes_target().split('/').nth(3).unwrap(),
            &bucket_text(),
            indexes_target().rsplit_once("tenant_id=").unwrap().1,
        )
    );
    // ALLOW: the member's cluster session; its principal, never a path or query word, goes to the broker
    let (status, _, body) = ask(&h, &with_auth("GET", &counts_target(), Some(&bearer)));
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        format!(
            r#"{{"bucket_id":"{}","snapshot_ts":"77","versions":"12","delete_markers":"3"}}"#,
            bucket_text()
        )
    );
    let seen = seen.lock().unwrap();
    let [r] = seen.as_slice() else {
        panic!("one broker call: {seen:?}")
    };
    assert_eq!(r.principal.as_bytes(), &MEMBER);
    assert_eq!(
        (r.scope.tenant.as_bytes(), r.scope.namespace.as_bytes()),
        (&TENANT, &NAMESPACE)
    );
    let BrokerOp::CountVersions(c) = &r.op else {
        panic!("not a version count: {r:?}")
    };
    assert_eq!(c.bucket.as_bytes(), &[0x42; 16]);
}

/// B5-09, the render gap (SEAM-20 OD-ERR-18 interim (b); SEAM-17 §3.8): CP-019's `MD_QUORUM_UNAVAILABLE`, passed through
/// by the version-count route as the broker answered it, renders on this management route as 503 `code =
/// dependency_unavailable`, `detail_code = MD_QUORUM_UNAVAILABLE` (that kind's type and title), never `code =
/// quorum_unavailable`. PRESERVE: CP-019's other unavailable code keeps its own kind (`authority_unavailable`), so the
/// rule moves only quorum loss, and the member's count is still served.
#[test]
fn b509_version_counts_quorum_loss_renders_dependency_unavailable_with_md_quorum_unavailable() {
    use nv_stx_errors::md;
    for (n, (answer, code, detail_code)) in [
        (
            BrokerAnswer::Refused(md::MD_QUORUM_UNAVAILABLE),
            "dependency_unavailable",
            "MD_QUORUM_UNAVAILABLE",
        ),
        (
            BrokerAnswer::Refused(md::MD_AUTHORITY_UNAVAILABLE),
            "authority_unavailable",
            "MD_AUTHORITY_UNAVAILABLE",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let d = tmp("b509-counts");
        let (h, seen, token) = search_host(&d.0, answer);
        let bearer = format!("Bearer {token}");
        let (status, _, body) = ask(&h, &with_auth("GET", &counts_target(), Some(&bearer)));
        let p = json(&body);
        assert_eq!(status, 503, "case {n}: {body}");
        assert_eq!(
            (p["code"].as_str(), p["detail_code"].as_str()),
            (Some(code), Some(detail_code)),
            "case {n}: {body}"
        );
        assert_eq!(
            p["type"].as_str(),
            Some(format!("urn:nv-stx:problem:{code}").as_str())
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "case {n}: one broker call");
    }
    let d = tmp("b509-counts-ok");
    let (h, _, token) = search_host(&d.0, counts_of(0x42));
    let (status, _, body) = ask(
        &h,
        &with_auth("GET", &counts_target(), Some(&format!("Bearer {token}"))),
    );
    assert_eq!(status, 200, "{body}");
}

#[test]
fn version_counts_refuse_before_the_broker_and_pass_its_concealed_404_through() {
    let d = tmp("counts-deny");
    let (h, seen, token) = search_host(
        &d.0,
        BrokerAnswer::Refused(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND),
    );
    let bearer = format!("Bearer {token}");
    let target = counts_target();
    // DENY: no cluster session 401; a malformed ID or query 400; none reaches the broker (node authority:
    // members_only)
    let (status, _, _) = ask(&h, &with_auth("GET", &target, None));
    assert_eq!(status, 401);
    let (path, query) = target.split_once('?').unwrap();
    let bk = bucket_text();
    for bad in [
        path.to_owned(),
        format!("{path}?{query}&{query}"),
        format!("{path}?tenant_id=tn_nope"),
        target.replace(&bk, "photos"),
    ] {
        let (status, _, body) = ask(&h, &with_auth("GET", &bad, Some(&bearer)));
        assert_eq!(status, 400, "{bad}: {body}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "no broker call before the checks"
    );
    // the broker's concealed refusal is the same 404 an unknown route gets
    let (status, _, body) = ask(&h, &with_auth("GET", &target, Some(&bearer)));
    let (unknown, _, unknown_body) = ask(&h, &with_auth("GET", "/v1/no-such-route", Some(&bearer)));
    assert_eq!((status, unknown), (404, 404), "{body}");
    assert_eq!(strip(&body), strip(&unknown_body));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn version_counts_answer_503_without_a_broker_or_for_an_answer_of_the_wrong_kind() {
    use nv_stx_metadata::broker::SearchPage;
    let ask_counts = |h: &Arc<ClaimHost>, token: &str| {
        ask(
            h,
            &with_auth("GET", &counts_target(), Some(&format!("Bearer {token}"))),
        )
    };
    // a search page, an index list, or counts of another bucket: never shown, never a zero count
    for (name, wrong) in [
        ("counts-page", BrokerAnswer::Page(SearchPage::default())),
        ("counts-list", ready_list()),
        ("counts-other", counts_of(0x43)),
    ] {
        let d = tmp(name);
        let (h, seen, token) = search_host(&d.0, wrong);
        let (status, _, body) = ask_counts(&h, &token);
        assert_eq!(status, 503, "{name}: {body}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
    // a store that cannot protect the read: the broker's own 503 passes through
    let d = tmp("counts-nogc");
    let (h, _, token) = search_host(
        &d.0,
        BrokerAnswer::Refused(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE),
    );
    let (status, _, body) = ask_counts(&h, &token);
    assert_eq!(status, 503, "{body}");
    // no broker attached
    let d2 = tmp("counts-none");
    let (h2, t2) = broker_host(&d2.0, None);
    let (status, _, body) = ask_counts(&h2, &t2.member);
    assert_eq!(status, 503, "{body}");
}

/// S4.2 (XO MAJOR, 17 November 2026): storage down, on the cluster path (XO ruling A). The agent's real broker client, attached as the product start
/// attaches it (`UnixBrokerClient::under(runtime_dir)`), finds no `mdbroker/broker.sock` under the runtime directory:
/// the version count is 503 `ERR_DEPENDENCY_UNAVAILABLE`, never a zero count (fail closed). Storage's side of the
/// socket, served by the product META host, is `storage`'s `the_product_meta_host_serves_a_version_count_over_the_broker_socket`.
#[test]
fn version_counts_answer_503_when_storage_is_down() {
    let d = tmp("counts-storage-down");
    let run = tmp("counts-storage-down-run");
    let (h, t) = broker_host(
        &d.0,
        Some(Arc::new(crate::mgmt::search::UnixBrokerClient::under(
            &run.0,
        ))),
    );
    assert!(!run.0.join("mdbroker/broker.sock").exists());
    let (status, _, body) = ask(
        &h,
        &with_auth(
            "GET",
            &counts_target(),
            Some(&format!("Bearer {}", t.member)),
        ),
    );
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("ERR_DEPENDENCY_UNAVAILABLE"), "{body}");
}
