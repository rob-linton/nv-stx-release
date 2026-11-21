//! CT-S3-49 (SEAM-07 §3.9 "Protocol adapter", 0.6): the `S3ProtocolAdapter` trait as CP-021 implements it. Every
//! refusal is paired with the legitimate request it differs from (DENY ⇄ PRESERVE on one fixture).
//!
//! Oracles, none of them the code under test:
//! - the AWS S3 chunked-upload example (`common::s3_chunked_example`, its published chunk signatures) and nv-stx4's
//!   independent client signer (`nv_stx_scenarios::sigv4`, #347);
//! - RFC 9110's `tchar` and field-value sets, written here as literals;
//! - SEAM-07 §3.23 codes and statuses, reached through SEAM-20's `map::s3` (C2a) and the registry templates.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{EXAMPLE_SECRET, EXAMPLE_TIME_MS, Owned, k_signing, now, s3_chunked_example, sha256};
use nv_stx_cp_021_s3::adapter::{Cp021Adapter, render_user_metadata};
use nv_stx_errors::map::s3::{S3Resource, to_s3_entry};
use nv_stx_errors::registry::{CodeStatus, entries, lookup};
use nv_stx_errors::{Effect, ErrorCode, NvStxError, ReconcileRef, adm, auz, dep, err, md, net, s3};
use nv_stx_s3::adapter::{
    BodyValidator, ConnectionContext, EndpointStateView, ErrorTarget, ParsedParts, ParsedRequest,
    ProtocolAdapter, S3Error, S3ProtocolAdapter, S3Response,
};
use nv_stx_s3::op::{
    Addressing, AuthForm, BodyPlan, OperationArgs, PayloadMode, S3OperationId, SourceAddr,
    TransportFacts, VerifiedRequestEvidence,
};
use nv_stx_s3::sigv4::{
    AccessKeyId, EndpointBindingRef, SigV4Date, SigningKeyError, SigningKeyGrant,
    SigningKeyProvider, SigningRegion,
};
use nv_stx_scenarios::sigv4::{
    Credentials, Payload, Request, Signed, SigningParams, UriMode, sign,
};
use nv_stx_types::context::EndpointBinding;
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
use nv_stx_types::id::{CredentialId, EndpointId, NamespaceId, PrincipalId, RequestId, TenantId};
use nv_stx_types::{ArtifactDigest, CredentialRef, NamespaceScope, PublicVersionSelector};
use zeroize::Zeroizing;

const AKID: &str = "AKIAIOSFODNN7EXAMPLE";
const DATE: &str = "20130524T000000Z";
const MIN: i64 = 60_000;

// ---------------------------------------------------------------- fixtures

fn id16(last: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = last;
    b
}

fn endpoint_ref() -> EndpointBindingRef {
    EndpointBindingRef {
        binding: EndpointBinding {
            endpoint: EndpointId::from_bytes(id16(3)).unwrap(),
            generation: EndpointGeneration::new(1).unwrap(),
        },
        scope: NamespaceScope {
            tenant: TenantId::from_bytes(id16(1)).unwrap(),
            namespace: NamespaceId::from_bytes(id16(2)).unwrap(),
        },
    }
}

fn request_id() -> RequestId {
    RequestId::from_bytes(id16(9)).unwrap()
}

fn credential(generation: u64) -> CredentialRef {
    CredentialRef {
        id: CredentialId::from_bytes(id16(4)).unwrap(),
        generation: CredentialGeneration::new(generation).unwrap(),
    }
}

fn principal() -> PrincipalId {
    PrincipalId::from_bytes(id16(5)).unwrap()
}

fn adapter() -> Cp021Adapter {
    Cp021Adapter::new(ArtifactDigest([7u8; 32]), NonZeroU64::new(3).unwrap())
}

/// A `SigningKeyProvider` that derives kSigning independently (`common::k_signing`) and counts its calls. Its grant
/// names the asked endpoint's namespace and credential `id16(4)`, unless a variant says otherwise.
struct Keys {
    calls: AtomicUsize,
    generation: u64,
    /// A namespace other than the endpoint's (a grant answered for another namespace).
    namespace: Option<NamespaceId>,
    /// A credential other than `credential(..)` (the access key now resolves to another credential).
    credential_id: Option<CredentialId>,
    /// A principal other than `principal()` under the same credential and generation (impossible by contract).
    principal: Option<PrincipalId>,
    /// The grant's `not_after_ms` (default: never expires).
    not_after_ms: u64,
    /// A refusal instead of a grant (the provider's registered code).
    refuse: Option<ErrorCode>,
}

impl Keys {
    fn expiring_at(not_after_ms: u64) -> Self {
        Self {
            not_after_ms,
            ..Self::new()
        }
    }
    fn refusing(code: ErrorCode) -> Self {
        Self {
            refuse: Some(code),
            ..Self::new()
        }
    }
    fn new() -> Self {
        Self::at(1)
    }
    fn at(generation: u64) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            generation,
            namespace: None,
            credential_id: None,
            principal: None,
            not_after_ms: u64::MAX,
            refuse: None,
        }
    }
    fn foreign_namespace() -> Self {
        Self {
            namespace: Some(NamespaceId::from_bytes(id16(12)).unwrap()),
            ..Self::new()
        }
    }
    /// Another namespace and a changed generation at once: the binding refusal must win over the guard change.
    fn foreign_namespace_rotated() -> Self {
        Self {
            namespace: Some(NamespaceId::from_bytes(id16(12)).unwrap()),
            ..Self::at(2)
        }
    }
    fn other_principal() -> Self {
        Self {
            principal: Some(PrincipalId::from_bytes(id16(15)).unwrap()),
            ..Self::new()
        }
    }
    fn other_credential() -> Self {
        Self {
            credential_id: Some(CredentialId::from_bytes(id16(14)).unwrap()),
            ..Self::new()
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl SigningKeyProvider for Keys {
    fn signing_key(
        &self,
        endpoint: &EndpointBindingRef,
        _akid: &AccessKeyId,
        date: SigV4Date,
        region: &SigningRegion,
    ) -> Result<SigningKeyGrant, SigningKeyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(code) = self.refuse {
            return Err(SigningKeyError(raise(code)));
        }
        let date = std::str::from_utf8(date.as_bytes()).unwrap();
        let mut credential = credential(self.generation);
        if let Some(id) = self.credential_id {
            credential.id = id;
        }
        Ok(SigningKeyGrant {
            k_signing: Zeroizing::new(k_signing(EXAMPLE_SECRET, date, region.as_str(), "s3")),
            credential,
            principal: self.principal.unwrap_or_else(principal),
            namespace_id: self.namespace.unwrap_or(endpoint.scope.namespace),
            restriction: None,
            not_after_ms: self.not_after_ms,
        })
    }
}

/// The connection facts the lb supplies.
struct Conn {
    sni: Vec<u8>,
    alias: Vec<u8>,
    region: SigningRegion,
    state: EndpointStateView,
}

impl Conn {
    fn new(sni: &str, alias: &str) -> Self {
        Self {
            sni: sni.as_bytes().to_vec(),
            alias: alias.as_bytes().to_vec(),
            region: SigningRegion::new(b"us-east-1").unwrap(),
            state: EndpointStateView::Active,
        }
    }
    fn example() -> Self {
        Self::new("s3.amazonaws.com", "s3.amazonaws.com")
    }
    fn ctx(&self) -> ConnectionContext<'_> {
        ConnectionContext {
            sni_host: &self.sni,
            endpoint_alias: &self.alias,
            endpoint: endpoint_ref(),
            signing_region: &self.region,
            state: self.state,
            transport: TransportFacts { resumed: false },
            source: SourceAddr::V4([192, 0, 2, 1], 50_000),
            request_id: request_id(),
        }
    }
}

/// The request head as it goes on the wire, ending with the empty line.
fn wire(req: &Owned) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&req.method);
    b.push(b' ');
    b.extend_from_slice(&req.path);
    if !req.query.is_empty() {
        b.push(b'?');
        b.extend_from_slice(&req.query);
    }
    b.extend_from_slice(b" HTTP/1.1\r\n");
    for (n, v) in &req.headers {
        b.extend_from_slice(n);
        b.extend_from_slice(b": ");
        b.extend_from_slice(v);
        b.extend_from_slice(b"\r\n");
    }
    b.extend_from_slice(b"\r\n");
    b
}

/// Sign with #347 (the independent client signer) and return the request as sent, plus the signing result.
#[allow(clippy::too_many_arguments)]
fn signed_with(
    method: &'static str,
    host: &str,
    path: &str,
    query: &str,
    extra: &[(&str, &str)],
    payload: Payload,
    service: &str,
    region: &str,
) -> (Owned, Signed) {
    let mut headers: Vec<(String, String)> = vec![("host".into(), host.into())];
    headers.extend(
        extra
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned())),
    );
    let req = Request {
        method,
        path,
        query,
        headers: &headers,
        payload,
    };
    let params = SigningParams {
        region,
        service,
        amz_date: DATE,
        uri_mode: UriMode::S3,
        content_sha256_header: true,
        omit_session_token: false,
    };
    let s = sign(&req, &params, &Credentials::new(AKID, EXAMPLE_SECRET)).unwrap();
    let wire_path = s.canonical_request.split('\n').nth(1).unwrap().to_owned();
    let mut all: Vec<(Vec<u8>, Vec<u8>)> = headers
        .iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();
    all.extend(
        s.added_headers
            .iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())),
    );
    all.push((
        b"Authorization".to_vec(),
        s.authorization_header.clone().into_bytes(),
    ));
    let owned = Owned {
        method: method.as_bytes().to_vec(),
        path: wire_path.into_bytes(),
        query: query.as_bytes().to_vec(),
        headers: all,
    };
    (owned, s)
}

fn signed(method: &'static str, host: &str, path: &str, extra: &[(&str, &str)]) -> Owned {
    signed_with(
        method,
        host,
        path,
        "",
        extra,
        Payload::Unsigned,
        "s3",
        "us-east-1",
    )
    .0
}

/// A head with a well-formed `Authorization` whose signature is not checked: for the steps `parse_head` runs before
/// any lookup.
fn unverified(method: &str, host: &str, path: &str, query: &str, extra: &[(&str, &str)]) -> Owned {
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"Host".to_vec(), host.as_bytes().to_vec()),
        (b"x-amz-date".to_vec(), DATE.as_bytes().to_vec()),
        (
            b"x-amz-content-sha256".to_vec(),
            b"UNSIGNED-PAYLOAD".to_vec(),
        ),
        (
            b"Authorization".to_vec(),
            format!(
                "AWS4-HMAC-SHA256 Credential={AKID}/20130524/us-east-1/s3/aws4_request, \
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={}",
                "0".repeat(64)
            )
            .into_bytes(),
        ),
    ];
    headers.extend(
        extra
            .iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())),
    );
    Owned {
        method: method.as_bytes().to_vec(),
        path: path.as_bytes().to_vec(),
        query: query.as_bytes().to_vec(),
        headers,
    }
}

fn parse<'a>(conn: &Conn, head: &'a [u8]) -> Result<ParsedRequest<'a>, S3Error> {
    adapter().parse_head(&conn.ctx(), head)
}

/// The registered code name an error carries.
fn code(e: &S3Error) -> &'static str {
    e.code_name()
}

/// Render `e` for a GET of an object and return (status, `<Code>`).
fn rendered(e: &S3Error) -> (u16, String) {
    let r = adapter().render_error(
        e,
        ErrorTarget {
            head_only: false,
            op: Some(S3OperationId::GetObject),
            version_selected: false,
        },
        &request_id(),
    );
    (r.status, element(&r, "Code"))
}

fn body_text(r: &S3Response) -> String {
    String::from_utf8(r.body.clone()).unwrap()
}

/// The text of `<name>…</name>` in the body; empty for `<name/>`.
fn element(r: &S3Response, name: &str) -> String {
    let b = body_text(r);
    if b.contains(&format!("<{name}/>")) {
        return String::new();
    }
    let open = format!("<{name}>");
    let start = b.find(&open).map(|i| i + open.len()).unwrap();
    let end = b[start..].find(&format!("</{name}>")).unwrap() + start;
    b[start..end].to_owned()
}

/// The registry's own effect rules: an unknown default effect needs a `ReconcileRef` (INV-ERR-13).
fn raise(code: ErrorCode) -> NvStxError {
    let b = NvStxError::builder(code);
    if lookup(code).unwrap().effect() == Effect::Unknown {
        b.reconcile(ReconcileRef::Commit { commit_id: 1 }).build()
    } else {
        b.build()
    }
}

/// XML text escaping by the XML 1.0 predefined entities, written here independently of the renderer.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// An evidence value for `normalize` and `body_validator` tests whose subject is not `verify`.
fn evidence(payload: PayloadMode) -> VerifiedRequestEvidence {
    let ep = endpoint_ref();
    VerifiedRequestEvidence {
        adapter_digest: ArtifactDigest([7u8; 32]),
        adapter_instance_generation: NonZeroU64::new(3).unwrap(),
        endpoint: ep.binding.endpoint,
        endpoint_generation: ep.binding.generation,
        tenant: ep.scope.tenant,
        namespace: ep.scope.namespace,
        credential: credential(1).id,
        credential_generation: credential(1).generation,
        principal: principal(),
        auth_form: AuthForm::Header,
        payload,
        signed_headers: vec!["host".into()],
        request_time_ms: EXAMPLE_TIME_MS as u64,
        sni_host: "s3.amazonaws.com".into(),
        authority: "s3.amazonaws.com".into(),
        addressing: Addressing::Path,
        transport: TransportFacts { resumed: false },
        source: SourceAddr::V4([192, 0, 2, 1], 50_000),
    }
}

const STREAMING: PayloadMode = PayloadMode::Streaming {
    chunk_signed: true,
    trailer: false,
};

/// The S3 chunked example's published chunks: (data length, chunk signature).
const EXAMPLE_CHUNKS: [(usize, &str); 3] = [
    (
        65_536,
        "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
    ),
    (
        1_024,
        "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
    ),
    (
        0,
        "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
    ),
];

/// The example's aws-chunked body (66,824 wire bytes, 66,560 decoded `a`s).
fn example_body() -> Vec<u8> {
    let mut body = Vec::new();
    for (len, sig) in EXAMPLE_CHUNKS {
        body.extend_from_slice(format!("{len:x};chunk-signature={sig}\r\n").as_bytes());
        body.extend(std::iter::repeat_n(b'a', len));
        body.extend_from_slice(b"\r\n");
    }
    body
}

/// The example head with one header replaced.
fn example_with(name: &str, value: &str) -> Owned {
    let mut req = s3_chunked_example();
    req.set(name, value);
    req
}

/// What a body run produced.
#[derive(Debug)]
struct Drained {
    consumed: usize,
    decoded: Vec<u8>,
}

/// Feed `wire` through the validator in reads of `piece` bytes into slots of `slot` bytes, the way the lb will.
fn drain(
    v: &mut Box<dyn BodyValidator>,
    wire: &[u8],
    piece: usize,
    slot: usize,
) -> Result<Drained, S3Error> {
    let mut consumed = 0;
    let mut decoded = Vec::new();
    let mut out = vec![0u8; slot];
    for read in wire.chunks(piece) {
        let mut rest = read;
        loop {
            let fed = v.feed(rest, &mut out)?;
            decoded.extend_from_slice(&out[..fed.produced]);
            consumed += fed.consumed;
            rest = &rest[fed.consumed..];
            if fed.consumed == 0 && fed.produced == 0 {
                break;
            }
            if rest.is_empty() {
                break;
            }
        }
    }
    Ok(Drained { consumed, decoded })
}

/// The example's verified evidence and its parsed head, through the trait.
fn example_validator(req: &Owned, keys: &Keys) -> Result<Box<dyn BodyValidator>, S3Error> {
    let head = wire(req);
    let conn = Conn::example();
    let parsed = parse(&conn, &head)?;
    adapter().body_validator(&parsed, &evidence(STREAMING), keys)
}

// ---------------------------------------------------------------- the example through the trait

/// PRESERVE: the AWS chunked example, and a header-signed request at the same time, verify through
/// `parse_head` → `precheck_time` → `verify` into evidence carrying the example's fields; one grant lookup each.
/// DENY: the same example with one signature hex digit flipped is `403 SignatureDoesNotMatch`.
#[test]
fn ct_s3_49_the_chunked_example_verifies_and_a_flipped_signature_does_not() {
    let a = adapter();
    let conn = Conn::example();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let keys = Keys::new();
    let head = wire(&s3_chunked_example());
    let parsed = a.parse_head(&conn.ctx(), &head).unwrap();
    assert_eq!(parsed.op(), S3OperationId::PutObject);
    assert_eq!(parsed.bucket(), Some(&b"examplebucket"[..]));
    assert_eq!(parsed.key(), Some(&b"chunkObject.txt"[..]));
    assert_eq!(parsed.addressing(), Addressing::Path);
    assert_eq!(parsed.head_len(), head.len());
    a.precheck_time(&parsed, &t).unwrap();
    assert_eq!(
        keys.calls(),
        0,
        "parse_head and precheck_time look nothing up"
    );
    let ev = a.verify(&parsed, &conn.ctx(), &keys, &t).unwrap();
    assert_eq!(keys.calls(), 1);
    let ep = endpoint_ref();
    assert_eq!(ev.adapter_digest, ArtifactDigest([7u8; 32]));
    assert_eq!(ev.adapter_instance_generation.get(), 3);
    assert_eq!(
        (ev.endpoint, ev.endpoint_generation),
        (ep.binding.endpoint, ep.binding.generation)
    );
    assert_eq!(
        (ev.tenant, ev.namespace),
        (ep.scope.tenant, ep.scope.namespace)
    );
    assert_eq!(
        (ev.credential, ev.credential_generation, ev.principal),
        (credential(1).id, credential(1).generation, principal())
    );
    assert_eq!(ev.auth_form, AuthForm::Header);
    assert_eq!(ev.payload, STREAMING);
    assert_eq!(
        ev.signed_headers,
        [
            "content-encoding",
            "content-length",
            "host",
            "x-amz-content-sha256",
            "x-amz-date",
            "x-amz-decoded-content-length",
            "x-amz-storage-class"
        ]
    );
    assert_eq!(ev.request_time_ms, EXAMPLE_TIME_MS as u64);
    assert_eq!(ev.sni_host, "s3.amazonaws.com");
    assert_eq!(ev.authority, "s3.amazonaws.com");
    assert_eq!(ev.addressing, Addressing::Path);
    assert_eq!(ev.source, SourceAddr::V4([192, 0, 2, 1], 50_000));
    // the header-signed variant at the example's time
    let plain = wire(&signed(
        "PUT",
        "s3.amazonaws.com",
        "/bucket/key",
        &[("content-length", "0")],
    ));
    let p = a.parse_head(&conn.ctx(), &plain).unwrap();
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    assert_eq!(ev.payload, PayloadMode::Unsigned);
    // DENY: one signature digit flipped
    let mut bad = s3_chunked_example();
    let auth = String::from_utf8(bad.get("Authorization").unwrap().to_vec()).unwrap();
    let flipped = auth.replacen("Signature=4f23", "Signature=5f23", 1);
    assert_ne!(auth, flipped);
    bad.set("Authorization", &flipped);
    let head = wire(&bad);
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let e = a.verify(&p, &conn.ctx(), &keys, &t).unwrap_err();
    assert_eq!(code(&e), "S3_SIGNATURE_MISMATCH");
    assert_eq!(rendered(&e), (403, "SignatureDoesNotMatch".into()));
}

/// SEAM-07 INV-S3-03 and §3.5 step 8 ("after SigV4"). DENY: a correctly signed example whose grant names another
/// namespace is `AUZ_NAMESPACE_MISMATCH` (`403 AccessDenied`); the same grant with a flipped signature is
/// `SignatureDoesNotMatch`, so the namespace answer needs a valid signature. PRESERVE: the endpoint's own namespace
/// verifies.
#[test]
fn ct_s3_49_namespace_binding_is_checked_after_the_signature() {
    let a = adapter();
    let conn = Conn::example();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let head = wire(&s3_chunked_example());
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let foreign = Keys::foreign_namespace();
    let e = a.verify(&p, &conn.ctx(), &foreign, &t).unwrap_err();
    assert_eq!(code(&e), "AUZ_NAMESPACE_MISMATCH");
    assert_eq!(rendered(&e), (403, "AccessDenied".into()));
    let mut bad = s3_chunked_example();
    let auth = String::from_utf8(bad.get("Authorization").unwrap().to_vec()).unwrap();
    bad.set(
        "Authorization",
        &auth.replacen("Signature=4f23", "Signature=5f23", 1),
    );
    let bad_head = wire(&bad);
    let bp = a.parse_head(&conn.ctx(), &bad_head).unwrap();
    let e = a.verify(&bp, &conn.ctx(), &foreign, &t).unwrap_err();
    assert_eq!(code(&e), "S3_SIGNATURE_MISMATCH");
    let ev = a.verify(&p, &conn.ctx(), &Keys::new(), &t).unwrap();
    assert_eq!(ev.namespace, endpoint_ref().scope.namespace);
}

/// The parts of `p` again, with the scope's access key, date and region replaced where given: a `ParsedRequest` whose
/// classified scope disagrees with its own `Authorization` header (no `parse_head` produces one).
fn rescoped<'a>(
    p: &ParsedRequest<'a>,
    akid: Option<&str>,
    date: Option<&[u8; 8]>,
    region: Option<&str>,
) -> ParsedRequest<'a> {
    ParsedRequest::new(ParsedParts {
        head_len: p.head_len(),
        method: p.method(),
        raw_path: p.raw_path(),
        raw_query: p.raw_query(),
        headers: p.headers().to_vec(),
        authority: p.authority(),
        framing: p.framing(),
        expect_continue: p.expect_continue(),
        keep_alive: p.keep_alive(),
        op: p.op(),
        bucket: p.bucket().map(<[u8]>::to_vec),
        key: p.key().map(<[u8]>::to_vec),
        addressing: p.addressing(),
        access_key_id: akid.map_or_else(
            || p.access_key_id().clone(),
            |a| AccessKeyId::new(a.as_bytes()).unwrap(),
        ),
        date: date.map_or_else(|| p.date(), |d| SigV4Date::new(*d).unwrap()),
        region: region.map_or_else(
            || p.region().clone(),
            |r| SigningRegion::new(r.as_bytes()).unwrap(),
        ),
        request_id: *p.request_id(),
    })
}

/// P5-3d-2 (#673 SECURITY low-2; SEAM-07 INV-S3-02): `verify` checks the access key, date and region of the
/// `Authorization` it parses against the scope `parse_head` classified, before any lookup, so a grant is never fetched
/// for one key and checked against another's header. DENY: each of the three disagreeing is `ERR_INTERNAL` (500) with
/// zero lookups. PRESERVE: the rebuilt request with the same scope verifies, with one lookup.
#[test]
fn ct_s3_49_verify_refuses_a_scope_other_than_the_authorizations() {
    let a = adapter();
    let conn = Conn::example();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let head = wire(&s3_chunked_example());
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    for (what, q) in [
        (
            "access key",
            rescoped(&p, Some("AKIAOTHERKEY0000000"), None, None),
        ),
        ("date", rescoped(&p, None, Some(b"20130525"), None)),
        ("region", rescoped(&p, None, None, Some("eu-west-1"))),
    ] {
        let keys = Keys::new();
        let e = a.verify(&q, &conn.ctx(), &keys, &t).unwrap_err();
        assert_eq!(code(&e), "ERR_INTERNAL", "DENY: {what}");
        assert_eq!(rendered(&e).0, 500, "DENY: {what}");
        assert_eq!(keys.calls(), 0, "DENY: no lookup for a disagreeing {what}");
    }
    let keys = Keys::new();
    let same = rescoped(&p, None, None, None);
    assert!(
        a.verify(&same, &conn.ctx(), &keys, &t).is_ok(),
        "PRESERVE: the same scope verifies"
    );
    assert_eq!(keys.calls(), 1);
}

/// SEAM-14 §3.8 binding check 3 (`not_after_ms`, a validity bound, decided at the head; SEAM-07 §3.9 "Time"). DENY: a
/// grant whose `not_after_ms` is at or before the protective side of the qualified interval (`QualifiedNow.upper`) is
/// never used; it is answered like a revoked credential, which renders exactly as an unknown one. PRESERVE: a grant
/// valid past `upper` verifies.
#[test]
fn ct_s3_49_an_expired_grant_is_refused_on_the_protective_side() {
    let a = adapter();
    let conn = Conn::example();
    let head = wire(&s3_chunked_example());
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let t0 = EXAMPLE_TIME_MS as u64;
    let narrow = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    // a wide interval: lower is before not_after, upper after it, so only the protective side refuses
    let wide = now(EXAMPLE_TIME_MS - 1_000, EXAMPLE_TIME_MS + 1_000);
    for (what, not_after, t) in [
        ("at upper", t0, &narrow),
        ("before upper", t0 - 1, &narrow),
        ("between lower and upper", t0 + 500, &wide),
    ] {
        let keys = Keys::expiring_at(not_after);
        let e = a.verify(&p, &conn.ctx(), &keys, t).unwrap_err();
        assert_eq!(code(&e), "AUZ_CREDENTIAL_REVOKED", "{what}");
        let unknown = S3Error::new(raise(auz::AUZ_CREDENTIAL_UNKNOWN));
        assert_eq!(rendered(&e), (403, "InvalidAccessKeyId".into()), "{what}");
        // the whole response, byte for byte, under one target and one request ID: an expired grant is not
        // distinguishable from an unknown key in any status, header or body byte
        let target = ErrorTarget::for_request(&p);
        let rid = RequestId::from_bytes(id16(7)).unwrap();
        let whole = |err: &S3Error| {
            let r = a.render_error(err, target, &rid);
            let headers: Vec<(&str, String)> =
                r.headers.iter().map(|(n, v)| (*n, v.clone())).collect();
            (r.status, headers, body_text(&r))
        };
        assert_eq!(whole(&e), whole(&unknown), "{what}");
    }
    let ok = Keys::expiring_at(t0 + 1);
    assert!(a.verify(&p, &conn.ctx(), &ok, &narrow).is_ok());
    let ok = Keys::expiring_at(t0 + 1_001);
    assert!(a.verify(&p, &conn.ctx(), &ok, &wide).is_ok());
}

/// INV-ERR-07 through `verify`: a provider refusing with `AUZ_CREDENTIAL_UNKNOWN` and one refusing with
/// `AUZ_CREDENTIAL_REVOKED` give byte-identical responses apart from `<RequestId>`, with one lookup each. PRESERVE: the
/// same request with a granting provider verifies.
#[test]
fn ct_s3_49_unknown_and_revoked_refusals_through_verify_render_alike() {
    let a = adapter();
    let conn = Conn::example();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let head = wire(&s3_chunked_example());
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let target = ErrorTarget::for_request(&p);
    let mut docs = Vec::new();
    for (code_name, last) in [
        (auz::AUZ_CREDENTIAL_UNKNOWN, 10u8),
        (auz::AUZ_CREDENTIAL_REVOKED, 11u8),
    ] {
        let keys = Keys::refusing(code_name);
        let e = a.verify(&p, &conn.ctx(), &keys, &t).unwrap_err();
        assert_eq!(keys.calls(), 1);
        let r = a.render_error(&e, target, &RequestId::from_bytes(id16(last)).unwrap());
        let rid = element(&r, "RequestId");
        let headers: Vec<(&str, String)> = r
            .headers
            .iter()
            .map(|(n, v)| (*n, v.replace(&rid, "")))
            .collect();
        docs.push((r.status, headers, body_text(&r).replace(&rid, "")));
    }
    assert_eq!(docs[0], docs[1]);
    assert_eq!(docs[0].0, 403);
    assert!(a.verify(&p, &conn.ctx(), &Keys::new(), &t).is_ok());
}

// ---------------------------------------------------------------- parse_head order (D4)

/// DENY: Host ≠ SNI is `421`, before anything else is read. PRESERVE: equal hosts parse.
#[test]
fn ct_s3_49_host_must_equal_sni() {
    let conn = Conn::new("ep.example", "ep.example");
    let other = wire(&unverified("GET", "other.example", "/bk1/k", "", &[]));
    let e = parse(&conn, &other).unwrap_err();
    assert_eq!(code(&e), "NET_MISDIRECTED");
    assert_eq!(rendered(&e), (421, "MisdirectedRequest".into()));
    // a port on Host does not count, case does not count
    let ok = wire(&unverified("GET", "EP.example:443", "/bk1/k", "", &[]));
    assert_eq!(parse(&conn, &ok).unwrap().op(), S3OperationId::GetObject);
}

/// Pins the interim of SEAM-07 §3.5 step 4 (owner ruling Q-f, 5 November 2026): virtual-hosted addressing is answered
/// `501 S3_OPERATION_UNSUPPORTED` until P5-3d-2 serves it, and is never classified from the path. DENY:
/// `mybucket.<alias>` + `/a/b` is refused and never becomes bucket `a`, key `b`. PRESERVE: the same path on the alias
/// itself is path-style bucket `a`, key `b`.
#[test]
fn ct_s3_49_virtual_hosted_is_501_until_p5_3d_2_and_never_classified() {
    let vhost = Conn::new("mybucket.ep", "ep");
    for method in ["GET", "PUT", "HEAD", "DELETE"] {
        let head = wire(&unverified(method, "mybucket.ep", "/a/b", "", &[]));
        let e = parse(&vhost, &head).unwrap_err();
        assert_eq!(code(&e), "S3_OPERATION_UNSUPPORTED", "{method}");
        assert_eq!(rendered(&e), (501, "NotImplemented".into()));
    }
    let path = Conn::new("ep", "ep");
    let head = wire(&unverified("GET", "ep", "/a/b", "", &[]));
    let p = parse(&path, &head).unwrap();
    assert_eq!(p.addressing(), Addressing::Path);
    assert_eq!((p.bucket(), p.key()), (Some(&b"a"[..]), Some(&b"b"[..])));
}

/// DENY (owner condition 4): a Host that is neither the alias nor `<label>.<alias>` with a single dot-free label is
/// `421`. PRESERVE: Host equal to the alias parses.
#[test]
fn ct_s3_49_host_neither_alias_nor_one_label_under_it_is_421() {
    for host in ["x.mybucket.ep", "other.example", "ep.other", ".ep", "xep"] {
        let conn = Conn::new(host, "ep");
        let head = wire(&unverified("GET", host, "/a/b", "", &[]));
        let e = parse(&conn, &head).unwrap_err();
        assert_eq!(code(&e), "NET_MISDIRECTED", "{host}");
        assert_eq!(rendered(&e).0, 421);
    }
    let conn = Conn::new("ep", "ep");
    let head = wire(&unverified("GET", "ep", "/a/b", "", &[]));
    assert!(parse(&conn, &head).is_ok());
}

/// DENY: a `Suspended` endpoint is `403 AccessDenied`; `Pending` and `Retired` are `421` (§3.5 step 5). PRESERVE:
/// `Active` parses.
#[test]
fn ct_s3_49_endpoint_state_is_checked_per_request() {
    let head = wire(&unverified("GET", "ep", "/bk1/k", "", &[]));
    let mut conn = Conn::new("ep", "ep");
    for (state, name, status) in [
        (
            EndpointStateView::Suspended,
            "S3_ENDPOINT_SUSPENDED",
            (403, "AccessDenied"),
        ),
        (
            EndpointStateView::Pending,
            "NET_MISDIRECTED",
            (421, "MisdirectedRequest"),
        ),
        (
            EndpointStateView::Retired,
            "NET_MISDIRECTED",
            (421, "MisdirectedRequest"),
        ),
    ] {
        conn.state = state;
        let e = parse(&conn, &head).unwrap_err();
        assert_eq!(code(&e), name, "{state:?}");
        assert_eq!(rendered(&e), (status.0, status.1.into()), "{state:?}");
    }
    conn.state = EndpointStateView::Active;
    assert!(parse(&conn, &head).is_ok());
}

/// DENY: presigned query authentication without `Authorization` is `501`, not the anonymous `403` (presigned is
/// checked first). PRESERVE: the header-signed request parses.
#[test]
fn ct_s3_49_presigned_is_501_not_403() {
    let conn = Conn::new("ep", "ep");
    let mut req = unverified(
        "GET",
        "ep",
        "/bk1/k",
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=a%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
         &X-Amz-Signature=00",
        &[],
    );
    req.remove("Authorization");
    let head = wire(&req);
    let e = parse(&conn, &head).unwrap_err();
    assert_eq!(code(&e), "S3_PRESIGNED_NOT_IMPLEMENTED");
    assert_eq!(rendered(&e), (501, "NotImplemented".into()));
    let ok = wire(&signed("GET", "ep", "/bk1/k", &[]));
    assert!(parse(&conn, &ok).is_ok());
}

/// DENY: no `Authorization` is `403 AccessDenied` (OD-S3-07). PRESERVE: the signed request parses.
#[test]
fn ct_s3_49_anonymous_is_403() {
    let conn = Conn::new("ep", "ep");
    let mut anon = signed("GET", "ep", "/bk1/k", &[]);
    anon.remove("Authorization");
    let e = parse(&conn, &wire(&anon)).unwrap_err();
    assert_eq!(code(&e), "S3_ANONYMOUS_REJECTED");
    assert_eq!(rendered(&e), (403, "AccessDenied".into()));
    assert!(parse(&conn, &wire(&signed("GET", "ep", "/bk1/k", &[]))).is_ok());
}

/// CT-S3-47 through the trait (INV-S3-25). DENY: an unsigned `x-nv-stx-*` header is `400 InvalidRequest` at
/// `parse_head`, which takes no key provider. PRESERVE: the same header signed parses and verifies.
#[test]
fn ct_s3_49_unsigned_authority_header_is_refused_before_any_lookup() {
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let keys = Keys::new();
    let mut unsigned = signed("GET", "ep", "/bk1/k", &[]);
    unsigned
        .headers
        .push((b"x-nv-stx-processing-state".to_vec(), b"1".to_vec()));
    let e = parse(&conn, &wire(&unsigned)).unwrap_err();
    assert_eq!(code(&e), "S3_AUTHORITY_HEADER_UNSIGNED");
    assert_eq!(rendered(&e), (400, "InvalidRequest".into()));
    let ok = wire(&signed(
        "GET",
        "ep",
        "/bk1/k",
        &[("x-nv-stx-processing-state", "1")],
    ));
    let p = a.parse_head(&conn.ctx(), &ok).unwrap();
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    assert!(
        ev.signed_headers
            .iter()
            .any(|h| h == "x-nv-stx-processing-state")
    );
    assert_eq!(keys.calls(), 1);
}

/// DENY: a credential-scope region other than the endpoint's, a service other than `s3`, and a scope date other than
/// the `x-amz-date` day are `400 AuthorizationHeaderMalformed` at `parse_head`, before any lookup: the same code
/// `verify_header` gives. PRESERVE: matching scope parses.
#[test]
fn ct_s3_49_scope_is_checked_before_the_lookup() {
    use nv_stx_cp_021_s3::sigv4::SigV4Error;
    let conn = Conn::new("ep", "ep");
    let wrong_region = signed_with(
        "GET",
        "ep",
        "/bk1/k",
        "",
        &[],
        Payload::Unsigned,
        "s3",
        "eu-west-1",
    )
    .0;
    let wrong_service = signed_with(
        "GET",
        "ep",
        "/bk1/k",
        "",
        &[],
        Payload::Unsigned,
        "iam",
        "us-east-1",
    )
    .0;
    let mut wrong_day = signed("GET", "ep", "/bk1/k", &[]);
    wrong_day.set("x-amz-date", "20130525T000000Z");
    for (what, req) in [
        ("region", wrong_region),
        ("service", wrong_service),
        ("date", wrong_day),
    ] {
        let e = parse(&conn, &wire(&req)).unwrap_err();
        assert_eq!(code(&e), "S3_AUTH_HEADER_MALFORMED", "{what}");
        assert_eq!(SigV4Error::AuthHeaderMalformed.code_name(), Some(code(&e)));
        assert_eq!(
            rendered(&e),
            (400, "AuthorizationHeaderMalformed".into()),
            "{what}"
        );
    }
    assert!(parse(&conn, &wire(&signed("GET", "ep", "/bk1/k", &[]))).is_ok());
}

/// DENY: the ±15 min bound before the lookup: 16 min either way is refused, and 14 min fails on the protective side
/// of a wide qualified interval. PRESERVE: 14 min with a narrow interval passes.
#[test]
fn ct_s3_49_precheck_time_applies_the_skew_on_both_sides() {
    let a = adapter();
    let conn = Conn::example();
    let head = wire(&s3_chunked_example());
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let t0 = EXAMPLE_TIME_MS;
    for (lower, upper) in [
        (t0 + 16 * MIN, t0 + 16 * MIN),
        (t0 - 16 * MIN, t0 - 16 * MIN),
    ] {
        let e = a.precheck_time(&p, &now(lower, upper)).unwrap_err();
        assert_eq!(code(&e), "S3_REQUEST_TIME_SKEWED");
        assert_eq!(rendered(&e), (403, "RequestTimeTooSkewed".into()));
    }
    // a wide interval: the request is 14 min after its lower bound but the interval's upper bound is 30 min later
    let wide = now(t0 - 14 * MIN, t0 + 16 * MIN);
    assert_eq!(
        code(&a.precheck_time(&p, &wide).unwrap_err()),
        "S3_REQUEST_TIME_SKEWED"
    );
    let wide = now(t0 - 16 * MIN, t0 + 14 * MIN);
    assert_eq!(
        code(&a.precheck_time(&p, &wide).unwrap_err()),
        "S3_REQUEST_TIME_SKEWED"
    );
    for narrow in [t0 + 14 * MIN, t0 - 14 * MIN] {
        a.precheck_time(&p, &now(narrow, narrow)).unwrap();
    }
}

// ---------------------------------------------------------------- normalize (D7) and operations

/// XO ruling R2 (SEAM-07 §3.19): a key DELETE's success is `204` with the request id, no body and no version header.
#[test]
fn ct_s3_49_a_delete_success_is_204_with_only_the_request_id() {
    let r = adapter().render_success(
        nv_stx_s3::adapter::SuccessOutcome::DeleteObject,
        &request_id(),
    );
    assert_eq!(r.status, 204);
    assert!(r.body.is_empty());
    assert_eq!(
        r.header("x-amz-request-id"),
        Some(request_id().to_text().as_str())
    );
    assert_eq!(r.header("x-amz-version-id"), None);
    assert_eq!(r.header("content-type"), None);
}

/// XO ruling R2. PRESERVE: a key `DeleteObject` normalizes to the current version with no arguments and no body, and
/// `GetObject` to the current version with no range. DENY: a conditional DELETE is `501` (never an unconditional
/// delete). `HeadObject` normalizes too (its own test below).
#[test]
fn ct_s3_49_delete_object_and_get_object_normalize() {
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let del = wire(&unverified("DELETE", "ep", "/bk1/k", "", &[]));
    let p = a.parse_head(&conn.ctx(), &del).unwrap();
    assert_eq!(p.op(), S3OperationId::DeleteObject);
    let op = a.normalize(&p, &evidence(PayloadMode::Unsigned)).unwrap();
    assert_eq!(op.op, S3OperationId::DeleteObject);
    assert_eq!(op.version, PublicVersionSelector::Current);
    assert_eq!(op.body, BodyPlan::None);
    assert_eq!(op.args, OperationArgs::DeleteObject);
    let conditional = wire(&unverified(
        "DELETE",
        "ep",
        "/bk1/k",
        "",
        &[("if-match", "\"e\"")],
    ));
    let p = a.parse_head(&conn.ctx(), &conditional).unwrap();
    let e = a
        .normalize(&p, &evidence(PayloadMode::Unsigned))
        .unwrap_err();
    assert_eq!(rendered(&e).0, 501);
    let head = wire(&unverified("HEAD", "ep", "/bk1/k", "", &[]));
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let op = a.normalize(&p, &evidence(PayloadMode::Unsigned)).unwrap();
    assert_eq!(op.op, S3OperationId::HeadObject);
    let get = wire(&unverified("GET", "ep", "/bk1/k", "", &[]));
    let p = a.parse_head(&conn.ctx(), &get).unwrap();
    let op = a.normalize(&p, &evidence(PayloadMode::Unsigned)).unwrap();
    assert_eq!(op.op, S3OperationId::GetObject);
    assert_eq!(op.request_id, request_id());
    assert_eq!(op.bucket, "bk1");
    assert_eq!(op.key.as_bytes(), b"k");
    assert_eq!(op.version, PublicVersionSelector::Current);
    assert_eq!(op.body, BodyPlan::None);
    assert!(matches!(op.args, OperationArgs::GetObject(g) if g.range.is_none()));
    // the control-body path is a provided method: 501 until an operation overrides it
    let e = a
        .normalize_control(&p, &evidence(PayloadMode::Unsigned), b"<x/>")
        .unwrap_err();
    assert_eq!(code(&e), "S3_OPERATION_UNSUPPORTED");
}

/// HeadObject normalizes to a GET's arguments (SEAM-07 §3.9 `HeadObject(GetArgs)`). DENY: a ranged HEAD is `501`
/// (never answered as the whole object). PRESERVE: a GET keeps its range for the lb to resolve, and an unsatisfiable
/// one renders `416 InvalidRange` (§3.11).
/// Pilot multipart (row L). PRESERVE: Create, UploadPart (its part number and length, a relayed body), Complete and
/// Abort normalize. DENY: a malformed `uploadId` is `404 NoSuchUpload` (never 501), a `partNumber` of 0, 10,001 or with a
/// leading zero is `400`, and a Create or Abort with a body is `501`.
#[test]
fn ct_s3_49_multipart_steps_normalize() {
    const UP: &str = "uploadId=up_0123456789abcdefghjkmnpqrs";
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let ev = evidence(PayloadMode::Unsigned);
    let norm = |method: &str, query: &str, headers: &[(&str, &str)]| {
        let w = wire(&unverified(method, "ep", "/bk1/k", query, headers));
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        a.normalize(&p, &ev)
    };
    let op = norm("POST", "uploads", &[]).unwrap();
    assert_eq!(op.args, OperationArgs::CreateMultipartUpload);
    assert_eq!(op.body, BodyPlan::None);
    let op = norm(
        "PUT",
        &format!("partNumber=7&{UP}"),
        &[("Content-Length", "5")],
    )
    .unwrap();
    assert!(matches!(
        op.args,
        OperationArgs::UploadPart(p) if p.part_number == 7 && p.content_length == 5
    ));
    assert_eq!(op.body, BodyPlan::Relay { declared_length: 5 });
    let op = norm("POST", UP, &[("Content-Length", "100")]).unwrap();
    assert_eq!(op.args, OperationArgs::CompleteMultipartUpload);
    let op = norm("DELETE", UP, &[]).unwrap();
    assert_eq!(op.args, OperationArgs::AbortMultipartUpload);
    // DENY
    let e = norm("DELETE", "uploadId=u1", &[]).unwrap_err();
    assert_eq!(code(&e), "ERR_CONCEALED_NOT_FOUND");
    for n in ["0", "10001", "07"] {
        let e = norm(
            "PUT",
            &format!("partNumber={n}&{UP}"),
            &[("Content-Length", "5")],
        )
        .unwrap_err();
        assert_eq!(code(&e), "S3_URI_INVALID", "partNumber={n}");
    }
    let e = norm("POST", "uploads", &[("Content-Length", "3")]).unwrap_err();
    assert_eq!(rendered(&e).0, 501);
    let e = norm("DELETE", UP, &[("Content-Length", "3")]).unwrap_err();
    assert_eq!(rendered(&e).0, 501);
    // S4.6 (SEAM-07 INV-S3-22, §3.17): the GOVERNANCE bypass header acts only on a DELETE naming a version. PRESERVE:
    // accepted there. DENY: on a key DELETE and on an Abort it can do nothing, so `501`, never ignored
    const BYPASS: (&str, &str) = ("x-amz-bypass-governance-retention", "true");
    let op = norm("DELETE", "versionId=null", &[BYPASS]).unwrap();
    assert_eq!(op.args, OperationArgs::DeleteObject);
    assert_eq!(op.version, PublicVersionSelector::Null);
    for query in ["", UP] {
        let e = norm("DELETE", query, &[BYPASS]).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{query:?}");
    }
}

/// CreateMultipartUpload's `x-amz-checksum-algorithm` (a stock aws-cli 2.31.35 `aws s3 cp` over 8 MiB sends
/// `CRC64NVME`; botocore 1.43.62 sends `CRC32`). PRESERVE: each served algorithm normalizes and is the one
/// `create_checksum_algorithm` hands the lb; no header is none. DENY: SHA1 (not served), an unknown value and the
/// header twice are `501` (SEAM-07 INV-S3-22: refused, never ignored).
#[test]
fn ct_s3_49_create_multipart_takes_a_served_checksum_algorithm() {
    use nv_stx_cp_021_s3::adapter::create_checksum_algorithm;
    use nv_stx_cp_021_s3::checksum::Algorithm;
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let ev = evidence(PayloadMode::Unsigned);
    let create = |headers: &[(&str, &str)]| {
        let w = wire(&unverified("POST", "ep", "/bk1/k", "uploads", headers));
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        (
            a.normalize(&p, &ev).map(|o| o.args),
            create_checksum_algorithm(&p),
        )
    };
    for (v, alg) in [
        ("CRC64NVME", Algorithm::Crc64Nvme),
        ("CRC32", Algorithm::Crc32),
        ("CRC32C", Algorithm::Crc32c),
        ("SHA256", Algorithm::Sha256),
    ] {
        let (op, got) = create(&[("x-amz-checksum-algorithm", v)]);
        assert_eq!(op.unwrap(), OperationArgs::CreateMultipartUpload, "{v}");
        assert_eq!(got.unwrap(), Some(alg), "{v}");
    }
    assert_eq!(create(&[]).1.unwrap(), None);
    for headers in [
        &[("x-amz-checksum-algorithm", "SHA1")][..],
        &[("x-amz-checksum-algorithm", "MD5")],
        &[
            ("x-amz-checksum-algorithm", "CRC32"),
            ("x-amz-checksum-algorithm", "CRC32"),
        ],
    ] {
        let e = create(headers).0.unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{headers:?}");
        assert_eq!(rendered(&e).0, 501);
    }
}

#[test]
fn ct_s3_49_head_object_normalizes_and_a_ranged_head_is_501() {
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let head = wire(&unverified("HEAD", "ep", "/bk1/k", "", &[]));
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let op = a.normalize(&p, &evidence(PayloadMode::Unsigned)).unwrap();
    assert_eq!(op.op, S3OperationId::HeadObject);
    assert!(matches!(op.args, OperationArgs::HeadObject(g) if g.range.is_none()));
    assert_eq!(op.body, BodyPlan::None);
    let ranged = wire(&unverified(
        "HEAD",
        "ep",
        "/bk1/k",
        "",
        &[("Range", "bytes=0-9")],
    ));
    let p = a.parse_head(&conn.ctx(), &ranged).unwrap();
    let e = a
        .normalize(&p, &evidence(PayloadMode::Unsigned))
        .unwrap_err();
    assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED");
    assert_eq!(rendered(&e), (501, "NotImplemented".into()));
    let get = wire(&unverified(
        "GET",
        "ep",
        "/bk1/k",
        "",
        &[("Range", "bytes=0-9")],
    ));
    let p = a.parse_head(&conn.ctx(), &get).unwrap();
    let op = a.normalize(&p, &evidence(PayloadMode::Unsigned)).unwrap();
    assert!(matches!(
        op.args,
        OperationArgs::GetObject(g) if g.range == Some(nv_stx_s3::op::RangeSpec::FromTo(0, 9))
    ));
    let e = lookup(nv_stx_errors::dm::DM_RANGE_INVALID).unwrap();
    let m = to_s3_entry(e, S3Resource::Object);
    assert_eq!((m.code, m.http), ("InvalidRange", 416));
}

/// SEAM-07 §3.11 `If-Match` on GET and HEAD (RFC 9110 §13.1.1 grammar, plus bare tags leniently): carried in
/// `conditions` for the lb to check. DENY: a value that cannot be read, a repeated header, the other three
/// preconditions and a PUT's If-Match stay 501, so a precondition is never dropped (a PUT's `If-None-Match: *` is
/// served: the next test).
#[test]
fn ct_s3_49_if_match_is_carried_on_get_and_head_and_never_dropped() {
    use nv_stx_s3::op::IfMatch;
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let norm = |method: &str, extra: &[(&str, &str)]| {
        let head = wire(&unverified(method, "ep", "/bk1/k", "", extra));
        let p = a.parse_head(&conn.ctx(), &head).unwrap();
        a.normalize(&p, &evidence(PayloadMode::Unsigned))
    };
    let tags = |t: &[&str]| {
        Some(IfMatch::Tags(
            t.iter().map(|t| t.as_bytes().to_vec()).collect(),
        ))
    };
    for (v, want) in [
        ("\"abc\"", tags(&["abc"])),
        ("*", Some(IfMatch::Any)),
        ("\"a\", W/\"b\" ,c", tags(&["a", "W/\"b\"", "c"])),
        (
            "0123456789abcdef0123456789abcdef",
            tags(&["0123456789abcdef0123456789abcdef"]),
        ),
    ] {
        for m in ["GET", "HEAD"] {
            let op = norm(m, &[("If-Match", v)]).unwrap();
            assert_eq!(op.conditions.if_match, want, "{m} If-Match: {v}");
        }
    }
    assert_eq!(norm("GET", &[]).unwrap().conditions.if_match, None);
    for v in [
        "",
        "\"abc",
        "\"\"",
        "W/abc",
        "\"a\"b\"",
        "a b",
        "\"a\",,\"b\"",
    ] {
        let e = norm("GET", &[("If-Match", v)]).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "If-Match: {v:?}");
    }
    let e = norm("GET", &[("If-Match", "\"a\""), ("If-Match", "\"b\"")]).unwrap_err();
    assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "a repeated If-Match");
    for (n, v) in [
        ("If-None-Match", "\"a\""),
        ("If-Modified-Since", "Thu, 01 Dec 1994 16:00:00 GMT"),
        ("If-Unmodified-Since", "Thu, 01 Dec 1994 16:00:00 GMT"),
    ] {
        let e = norm("GET", &[(n, v)]).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{n}");
    }
    let e = norm("PUT", &[("Content-Length", "0"), ("If-Match", "\"a\"")]).unwrap_err();
    assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "a PUT's If-Match");
}

/// SEAM-07 §3.11 `If-None-Match: *` on a whole PutObject and on CompleteMultipartUpload: carried in
/// `conditions.if_none_match_any` for storage's G3 (an existing key is `412`, an absent one writes). DENY: an entity
/// tag, a list, `*` beside another precondition, `*` on UploadPart or GET, and every other conditional form on a PUT
/// or a Complete stay 501, never dropped. PRESERVE: the same PUT and Complete without it carry no condition.
#[test]
fn ct_s3_49_if_none_match_star_is_carried_on_put_and_complete() {
    const UP: &str = "uploadId=up_0123456789abcdefghjkmnpqrs";
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let norm = |method: &str, query: &str, extra: &[(&str, &str)]| {
        let head = wire(&unverified(method, "ep", "/bk1/k", query, extra));
        let p = a.parse_head(&conn.ctx(), &head).unwrap();
        a.normalize(&p, &evidence(PayloadMode::Unsigned))
    };
    let len = ("Content-Length", "5");
    let complete_len = ("Content-Length", "100");
    // PRESERVE
    for v in ["*", " * "] {
        let op = norm("PUT", "", &[len, ("If-None-Match", v)]).unwrap();
        assert!(matches!(op.args, OperationArgs::PutObject(_)), "{v:?}");
        assert!(op.conditions.if_none_match_any, "PUT If-None-Match: {v:?}");
        assert_eq!(op.conditions.if_match, None);
    }
    let op = norm("PUT", "", &[len, ("if-none-match", "*")]).unwrap();
    assert!(
        op.conditions.if_none_match_any,
        "header names are case-insensitive"
    );
    assert!(
        !norm("PUT", "", &[len])
            .unwrap()
            .conditions
            .if_none_match_any
    );
    let op = norm("POST", UP, &[complete_len, ("If-None-Match", "*")]).unwrap();
    assert_eq!(op.args, OperationArgs::CompleteMultipartUpload);
    assert!(op.conditions.if_none_match_any, "Complete If-None-Match: *");
    assert!(
        !norm("POST", UP, &[complete_len])
            .unwrap()
            .conditions
            .if_none_match_any
    );
    // DENY: every other form stays 501
    let date = "Thu, 01 Dec 1994 16:00:00 GMT";
    for (method, query, extra) in [
        ("PUT", "", vec![len, ("If-None-Match", "\"a\"")]),
        ("PUT", "", vec![len, ("If-None-Match", "*, \"a\"")]),
        ("PUT", "", vec![len, ("If-None-Match", "\"*\"")]),
        (
            "PUT",
            "",
            vec![len, ("If-None-Match", "*"), ("If-Match", "\"a\"")],
        ),
        (
            "PUT",
            "",
            vec![len, ("If-None-Match", "*"), ("If-Modified-Since", date)],
        ),
        ("PUT", "", vec![len, ("If-Unmodified-Since", date)]),
        ("POST", UP, vec![complete_len, ("If-None-Match", "\"a\"")]),
        ("POST", UP, vec![complete_len, ("If-Match", "\"a\"")]),
        (
            "POST",
            UP,
            vec![
                complete_len,
                ("If-None-Match", "*"),
                ("If-Unmodified-Since", date),
            ],
        ),
        ("GET", "", vec![("If-None-Match", "*")]),
    ] {
        let e = norm(method, query, &extra).unwrap_err();
        assert_eq!(
            code(&e),
            "S3_HEADER_UNSUPPORTED",
            "{method} {query} {extra:?}"
        );
    }
    let part = format!("partNumber=1&{UP}");
    let e = norm("PUT", &part, &[len, ("If-None-Match", "*")]).unwrap_err();
    assert_eq!(
        code(&e),
        "S3_HEADER_UNSUPPORTED",
        "UploadPart If-None-Match: *"
    );
}

/// The OD-MD-33 interim (D7). DENY: each header alone, `Content-Encoding: gzip`, and `aws-chunked,gzip` are
/// `501 NotImplemented` (`S3_HEADER_UNSUPPORTED`). PRESERVE: the same PUT without them normalizes, and `aws-chunked`
/// alone with the STREAMING payload normalizes to its decoded length. (A whole PutObject's signed
/// `x-amz-checksum-sha256` is served since q143: `ct_s3_49_put_checksum_sha256_*`.)
#[test]
fn ct_s3_49_od_md_33_headers_are_501_until_stored() {
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let base = [("Content-Length", "5")];
    let ok = wire(&unverified("PUT", "ep", "/bk1/k", "", &base));
    let p = a.parse_head(&conn.ctx(), &ok).unwrap();
    let op = a.normalize(&p, &evidence(PayloadMode::Unsigned)).unwrap();
    assert_eq!(op.op, S3OperationId::PutObject);
    assert_eq!(op.body, BodyPlan::Relay { declared_length: 5 });
    for (name, value) in [
        ("x-amz-checksum-crc32", "AAAAAA=="),
        ("x-amz-checksum-crc32c", "AAAAAA=="),
        ("x-amz-checksum-crc64nvme", "AAAAAAAAAAA="),
        ("x-amz-checksum-sha1", "AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        ("x-amz-sdk-checksum-algorithm", "CRC32"),
        ("x-amz-sdk-checksum-algorithm", "SHA256"),
        ("Cache-Control", "no-cache"),
        ("Content-Disposition", "inline"),
        ("Content-Language", "en"),
        ("Expires", "Thu, 01 Dec 1994 16:00:00 GMT"),
        ("Content-Encoding", "gzip"),
        ("Content-Encoding", "aws-chunked,gzip"),
        ("Content-Encoding", "aws-chunked, identity"),
    ] {
        let head = wire(&unverified(
            "PUT",
            "ep",
            "/bk1/k",
            "",
            &[base[0], (name, value)],
        ));
        let p = a.parse_head(&conn.ctx(), &head).unwrap();
        let e = a
            .normalize(&p, &evidence(PayloadMode::Unsigned))
            .unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{name}: {value}");
        assert_eq!(rendered(&e), (501, "NotImplemented".into()));
    }
    // aws-chunked alone, STREAMING: the example normalizes to its decoded length (with `x-amz-storage-class:
    // STANDARD`: the published example's REDUCED_REDUNDANCY is a 400, see ct_s3_49_storage_class_other_than_standard)
    let head = wire(&example_with("x-amz-storage-class", "STANDARD"));
    let p = a.parse_head(&Conn::example().ctx(), &head).unwrap();
    let op = a.normalize(&p, &evidence(STREAMING)).unwrap();
    assert_eq!(
        op.body,
        BodyPlan::Relay {
            declared_length: 66_560
        }
    );
    match op.args {
        OperationArgs::PutObject(put) => assert_eq!(put.content_length, 66_560),
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------- §3.10 headers this version does not serve

/// `normalize` of a `method` request on `/bk1/k` carrying `extra`.
fn normalized(
    method: &str,
    extra: &[(&str, &str)],
) -> Result<nv_stx_s3::op::NormalizedOperation, S3Error> {
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let mut headers = vec![("Content-Length", "5")];
    headers.extend_from_slice(extra);
    if method == "GET" {
        headers.remove(0);
    }
    let head = wire(&unverified(method, "ep", "/bk1/k", "", &headers));
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    a.normalize(&p, &evidence(PayloadMode::Unsigned))
}

/// DENY each of `headers` on `method` with `code` rendered as (`status`, `s3`), and PRESERVE the same request without it.
fn refused_each(method: &str, headers: &[(&str, &str)], code_name: &str, status: u16, s3: &str) {
    for &(name, value) in headers {
        let e = normalized(method, &[(name, value)]).unwrap_err();
        assert_eq!(code(&e), code_name, "{method} {name}: {value}");
        assert_eq!(
            rendered(&e),
            (status, s3.into()),
            "{method} {name}: {value}"
        );
    }
    assert!(normalized(method, &[]).is_ok(), "{method} without them");
}

/// SEAM-07 §3.10 L1105 (no false SSE claim, until FF-023). DENY: SSE-S3, SSE-KMS and SSE-C headers on a PUT are
/// `501 NotImplemented`. PRESERVE: the PUT without them.
#[test]
fn ct_s3_49_server_side_encryption_is_501() {
    refused_each(
        "PUT",
        &[
            ("x-amz-server-side-encryption", "AES256"),
            ("x-amz-server-side-encryption", "aws:kms"),
            ("x-amz-server-side-encryption-aws-kms-key-id", "k1"),
            ("x-amz-server-side-encryption-context", "e30="),
            ("x-amz-server-side-encryption-bucket-key-enabled", "true"),
            ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
            ("x-amz-server-side-encryption-customer-key", "a2V5"),
            ("x-amz-server-side-encryption-customer-key-MD5", "bWQ1"),
        ],
        "S3_HEADER_UNSUPPORTED",
        501,
        "NotImplemented",
    );
}

/// SEAM-07 §3.10 L1105 on a GET. DENY: the SSE-C headers on a GET are `501`. PRESERVE: the GET without them.
#[test]
fn ct_s3_49_sse_c_on_get_is_501() {
    refused_each(
        "GET",
        &[
            ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
            ("x-amz-server-side-encryption-customer-key", "a2V5"),
            ("x-amz-server-side-encryption-customer-key-MD5", "bWQ1"),
        ],
        "S3_HEADER_UNSUPPORTED",
        501,
        "NotImplemented",
    );
}

/// SEAM-07 §3.10 L1103-L1104 (OD-S3-08). DENY: `x-amz-grant-*` and an `x-amz-acl` other than `private` are `501`.
/// PRESERVE: `x-amz-acl: private`, which matches the actual semantics.
#[test]
fn ct_s3_49_grants_and_acls_other_than_private_are_501() {
    refused_each(
        "PUT",
        &[
            ("x-amz-grant-read", "id=1"),
            ("x-amz-grant-full-control", "id=1"),
            ("x-amz-acl", "public-read"),
            ("x-amz-acl", "bucket-owner-full-control"),
            ("x-amz-acl", "PRIVATE"),
        ],
        "S3_HEADER_UNSUPPORTED",
        501,
        "NotImplemented",
    );
    assert!(normalized("PUT", &[("x-amz-acl", "private")]).is_ok());
}

/// SEAM-07 §3.10 L1098 (§3.17): the 0.3 operation model carries no Object Lock field. DENY: each lock header on a PUT
/// is `501`, never stored without its retention. PRESERVE: the PUT without them.
#[test]
fn ct_s3_49_object_lock_headers_are_501_until_modelled() {
    refused_each(
        "PUT",
        &[
            ("x-amz-object-lock-mode", "GOVERNANCE"),
            (
                "x-amz-object-lock-retain-until-date",
                "2030-01-01T00:00:00Z",
            ),
            ("x-amz-object-lock-legal-hold", "ON"),
        ],
        "S3_HEADER_UNSUPPORTED",
        501,
        "NotImplemented",
    );
}

/// S4.6 (SEAM-07 §3.10 L1097, OD-S3-25; replaces the 501 this test held while no tag set was modelled). ALLOW:
/// `x-amz-tagging` on a PUT normalizes (the lb carries the set as `PutTarget` field 7). DENY: a set outside S3's
/// bounds (eleven tags, a 129-character key, a repeated key, a malformed escape) is `S3_TAG_INVALID`, `400` with the
/// kind's default `InvalidArgument` until §3.23 lists `InvalidTag`; never truncated, never 501.
#[test]
fn ct_s3_49_tagging_is_served_on_put_within_s3s_bounds() {
    for ok in ["a=b", "k1=v1&k2=v2", "Project=Blue+Sky&empty="] {
        assert!(normalized("PUT", &[("x-amz-tagging", ok)]).is_ok(), "{ok}");
    }
    let eleven: Vec<String> = (0..11).map(|i| format!("k{i:02}=v")).collect();
    let eleven = eleven.join("&");
    let k129 = format!("{}=v", "k".repeat(129));
    refused_each(
        "PUT",
        &[
            ("x-amz-tagging", eleven.as_str()),
            ("x-amz-tagging", k129.as_str()),
            ("x-amz-tagging", "a=1&a=2"),
            ("x-amz-tagging", "k=%zz"),
        ],
        "S3_TAG_INVALID",
        400,
        "InvalidArgument",
    );
}

/// SEAM-07 §3.10 L1076-L1078 (`fields.rejected[]`). DENY: `x-amz-website-redirect-location` and `x-amz-mfa` on a PUT
/// are `501`. PRESERVE: the PUT without them.
#[test]
fn ct_s3_49_rejected_fields_are_501() {
    refused_each(
        "PUT",
        &[
            ("x-amz-website-redirect-location", "/other"),
            ("x-amz-mfa", "SERIAL 123456"),
        ],
        "S3_HEADER_UNSUPPORTED",
        501,
        "NotImplemented",
    );
}

/// SEAM-07 §3.10 L1102: an expected-owner header must be compared with the bucket owner (mismatch `403`), which only
/// P5-3d-2 supplies. DENY: on a PUT and on a GET it is `501` until then, never ignored. PRESERVE: both without it.
#[test]
fn ct_s3_49_expected_bucket_owner_is_501_until_p5_3d_2() {
    for method in ["PUT", "GET"] {
        refused_each(
            method,
            &[
                ("x-amz-expected-bucket-owner", "123456789012"),
                ("x-amz-source-expected-bucket-owner", "123456789012"),
            ],
            "S3_HEADER_UNSUPPORTED",
            501,
            "NotImplemented",
        );
    }
}

/// SEAM-07 §3.20 "Before qualification" and INV-S3-33. DENY: `x-amz-rdma-token` or `x-amz-rdma-reply` on a PUT or a
/// GET is `501 S3_CUOBJECT_NOT_QUALIFIED`, never a silent HTTPS body. PRESERVE: the same requests without them.
#[test]
fn ct_s3_49_cuobject_headers_are_501_before_qualification() {
    for method in ["PUT", "GET"] {
        refused_each(
            method,
            &[("x-amz-rdma-token", "dG9rZW4="), ("x-amz-rdma-reply", "1")],
            "S3_CUOBJECT_NOT_QUALIFIED",
            501,
            "NotImplemented",
        );
    }
}

/// `normalize` of a `method` request on `/bk1/k` whose `extra` headers are all signed (an `x-nv-stx-*` header must be,
/// INV-S3-25, or `parse_head` refuses it first).
fn normalized_signed(
    method: &'static str,
    extra: &[(&str, &str)],
) -> Result<nv_stx_s3::op::NormalizedOperation, S3Error> {
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let mut headers = Vec::new();
    if method == "PUT" {
        headers.push(("content-length", "5"));
    }
    headers.extend_from_slice(extra);
    let head = wire(&signed(method, "ep", "/bk1/k", &headers));
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    a.normalize(&p, &evidence(PayloadMode::Unsigned))
}

/// SEAM-07 §3.19: the 0.3 operation model has no field to carry the processing-state opt-in to the kernel. DENY: a
/// signed `x-nv-stx-processing-state` on a GET is `501`, never dropped. PRESERVE: the same signed GET without it. (The
/// writer-lock token, refused on a PUT here until S4.6 slice 3, is carried on a whole PutObject since: the next test.)
#[test]
fn ct_s3_49_signed_processing_state_on_a_get_is_501() {
    let (method, name, value) = ("GET", "x-nv-stx-processing-state", "include");
    let e = normalized_signed(method, &[(name, value)]).unwrap_err();
    assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{method} {name}");
    assert_eq!(
        rendered(&e),
        (501, "NotImplemented".into()),
        "{method} {name}"
    );
    assert!(
        normalized_signed(method, &[]).is_ok(),
        "{method} without {name}"
    );
}

/// S4.6 slice 3 and S5.12 step 2b (SEAM-07 §3.17 L1315, SEAM-06 §3.8 step 1, §3.9 "Multipart on a held object").
/// ALLOW: a signed `x-nv-stx-lock-token` on a whole PutObject, a CreateMultipartUpload, an UploadPart and a
/// CompleteMultipartUpload classifies as that operation, normalizes, and `put_lock_token` hands the lb its text.
/// PRESERVE: each without one carries none. DENY: on those four, the token unsigned is `400 InvalidRequest`
/// (`S3_AUTHORITY_HEADER_UNSIGNED`) at `parse_head` (INV-S3-25), and two tokens are `400 InvalidArgument`
/// (`LK_TOKEN_INVALID`) at `normalize` (INV-LK-17). DENY: the signed token on every other mutation is
/// `501 NotImplemented` (`S3_HEADER_UNSUPPORTED`) until it is served there, never ignored (INV-S3-22):
/// AbortMultipartUpload and DeleteObject through `normalize`; CopyObject, UploadPartCopy, PutObjectTagging and
/// DeleteObjectTagging through their head checks. Each DENY is paired with the same request without the token.
#[test]
fn ct_s3_49_a_signed_lock_token_is_carried_on_a_whole_put_and_the_multipart_steps() {
    use nv_stx_cp_021_s3::adapter::{
        copy_object_args, delete_object_tagging_args, put_lock_token, put_object_tagging_args,
        upload_part_copy_args,
    };
    const UP: &str = "uploadId=up_0123456789abcdefghjkmnpqrs";
    const TOKEN: (&str, &str) = ("x-nv-stx-lock-token", "opaque-token");
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let ev = evidence(PayloadMode::Unsigned);
    let signed_req = |method: &'static str, query: &str, extra: &[(&str, &str)]| {
        signed_with(
            method,
            "ep",
            "/bk1/k",
            query,
            extra,
            Payload::Unsigned,
            "s3",
            "us-east-1",
        )
        .0
    };
    let head = |method: &'static str, query: &str, extra: &[(&str, &str)]| {
        wire(&signed_req(method, query, extra))
    };
    let without = |extra: &[(&'static str, &'static str)]| -> Vec<(&'static str, &'static str)> {
        extra.iter().copied().filter(|h| *h != TOKEN).collect()
    };
    let part = format!("partNumber=7&{UP}");
    type Headers<'h> = &'h [(&'static str, &'static str)];
    let served: [(&'static str, &str, Headers<'_>, S3OperationId); 4] = [
        (
            "PUT",
            "",
            &[("content-length", "5"), TOKEN],
            S3OperationId::PutObject,
        ),
        (
            "POST",
            "uploads",
            &[TOKEN],
            S3OperationId::CreateMultipartUpload,
        ),
        (
            "PUT",
            part.as_str(),
            &[("content-length", "5"), TOKEN],
            S3OperationId::UploadPart,
        ),
        (
            "POST",
            UP,
            &[("content-length", "100"), TOKEN],
            S3OperationId::CompleteMultipartUpload,
        ),
    ];
    for (method, query, extra, op) in served {
        // ALLOW
        let w = head(method, query, extra);
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        assert_eq!(p.op(), op);
        assert!(a.normalize(&p, &ev).is_ok(), "{op:?} with the token");
        assert_eq!(
            put_lock_token(&p).unwrap().as_deref(),
            Some("opaque-token"),
            "{op:?}"
        );
        // PRESERVE
        let w = head(method, query, &without(extra));
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        assert!(a.normalize(&p, &ev).is_ok(), "{op:?} without the token");
        assert_eq!(put_lock_token(&p).unwrap(), None, "{op:?}");
        // DENY: the token unsigned
        let mut unsigned = signed_req(method, query, &without(extra));
        unsigned
            .headers
            .push((TOKEN.0.as_bytes().to_vec(), TOKEN.1.as_bytes().to_vec()));
        let e = a.parse_head(&conn.ctx(), &wire(&unsigned)).unwrap_err();
        assert_eq!(code(&e), "S3_AUTHORITY_HEADER_UNSIGNED", "{op:?}");
        assert_eq!(rendered(&e), (400, "InvalidRequest".into()), "{op:?}");
        // DENY: two tokens
        let mut two = extra.to_vec();
        two.push(TOKEN);
        let w = head(method, query, &two);
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        let e = a.normalize(&p, &ev).unwrap_err();
        assert_eq!(code(&e), "LK_TOKEN_INVALID", "{op:?}");
        assert_eq!(rendered(&e), (400, "InvalidArgument".into()), "{op:?}");
    }
    // DENY through normalize
    let normalized_ops: [(&'static str, &str, Headers<'_>, S3OperationId); 2] = [
        ("DELETE", UP, &[TOKEN], S3OperationId::AbortMultipartUpload),
        ("DELETE", "", &[TOKEN], S3OperationId::DeleteObject),
    ];
    for (method, query, extra, op) in normalized_ops {
        let w = head(method, query, extra);
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        assert_eq!(p.op(), op);
        let e = a.normalize(&p, &ev).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{op:?}");
        assert_eq!(rendered(&e), (501, "NotImplemented".into()), "{op:?}");
        let w = head(method, query, &without(extra));
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        assert!(a.normalize(&p, &ev).is_ok(), "{op:?} without the token");
    }
    // DENY through the head checks of the operations the lb answers without normalizing
    type Check = fn(&ParsedRequest<'_>) -> Result<(), S3Error>;
    let copy: Check = |p| copy_object_args(p).map(drop);
    let part_copy: Check = |p| upload_part_copy_args(p).map(drop);
    let put_tags: Check = |p| put_object_tagging_args(p).map(drop);
    let delete_tags: Check = delete_object_tagging_args;
    let checked: [(&'static str, &str, Headers<'_>, S3OperationId, Check); 4] = [
        (
            "PUT",
            "",
            &[
                ("content-length", "0"),
                ("x-amz-copy-source", "/bk1/src"),
                TOKEN,
            ],
            S3OperationId::CopyObject,
            copy,
        ),
        (
            "PUT",
            part.as_str(),
            &[
                ("content-length", "0"),
                ("x-amz-copy-source", "/bk1/src"),
                TOKEN,
            ],
            S3OperationId::UploadPartCopy,
            part_copy,
        ),
        (
            "PUT",
            "tagging",
            &[("content-length", "64"), TOKEN],
            S3OperationId::PutObjectTagging,
            put_tags,
        ),
        (
            "DELETE",
            "tagging",
            &[TOKEN],
            S3OperationId::DeleteObjectTagging,
            delete_tags,
        ),
    ];
    for (method, query, extra, op, check) in checked {
        let w = head(method, query, extra);
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        assert_eq!(p.op(), op);
        let e = check(&p).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{op:?}");
        assert_eq!(rendered(&e), (501, "NotImplemented".into()), "{op:?}");
        let w = head(method, query, &without(extra));
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        assert!(check(&p).is_ok(), "{op:?} without the token");
    }
}

/// S1.23 P3b-2 S2 (XO ruling, 10 November 2026: retention and legal hold are refused in a product until SEAM-06
/// `TrustedClock`; storage has no Object Lock exec path). DENY: on a signed PutObject each Object Lock header (mode,
/// retain-until-date, legal hold), whatever its value (`OFF` and a past date included) and in any header-name case, is
/// `501 NotImplemented` `S3_HEADER_UNSUPPORTED`, never stored without its retention. PRESERVE: the same signed PUT
/// without them normalizes.
#[test]
fn put_object_lock_headers_are_refused_until_trusted_time() {
    for (name, value) in [
        ("x-amz-object-lock-mode", "GOVERNANCE"),
        ("x-amz-object-lock-mode", "COMPLIANCE"),
        ("X-Amz-Object-Lock-Mode", "GOVERNANCE"),
        (
            "x-amz-object-lock-retain-until-date",
            "2030-01-01T00:00:00Z",
        ),
        (
            "x-amz-object-lock-retain-until-date",
            "2000-01-01T00:00:00Z",
        ),
        ("x-amz-object-lock-legal-hold", "ON"),
        ("x-amz-object-lock-legal-hold", "OFF"),
    ] {
        let e = normalized_signed("PUT", &[(name, value)]).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{name}: {value}");
        assert_eq!(
            rendered(&e),
            (501, "NotImplemented".into()),
            "{name}: {value}"
        );
    }
    assert!(normalized_signed("PUT", &[]).is_ok(), "PUT without them");
}

/// SEAM-07 §3.10 L1101. DENY: an `x-amz-storage-class` other than `STANDARD` (the published example's
/// `REDUCED_REDUNDANCY` included) is `400 InvalidStorageClass`. PRESERVE: `STANDARD`, and no header.
#[test]
fn ct_s3_49_storage_class_other_than_standard_is_400() {
    refused_each(
        "PUT",
        &[
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-storage-class", "GLACIER"),
            ("x-amz-storage-class", "standard"),
        ],
        "S3_STORAGE_CLASS_INVALID",
        400,
        "InvalidStorageClass",
    );
    assert!(normalized("PUT", &[("x-amz-storage-class", "STANDARD")]).is_ok());
    assert!(
        normalized(
            "PUT",
            &[
                ("x-amz-storage-class", "STANDARD"),
                ("x-amz-acl", "private")
            ]
        )
        .is_ok()
    );
}

/// SEAM-07 §3.23 "Other §3.10 headers in 0.6": a PutObject carrying several refused headers gets one code by
/// precedence, never by header order: cuObject, then a named-header 501, then the storage class, then the
/// user-metadata checks. DENY: each pair, in both orders, gives the expected code, so a wrongly ranked order-free
/// implementation fails as well as a wire-order one. PRESERVE: the PUT without either header, and `STANDARD` with
/// `private`.
#[test]
fn ct_s3_49_put_refusal_does_not_depend_on_header_order() {
    // a user-metadata entry with an empty name: refused by the metadata checks alone (step 4)
    let bad_meta = ("x-amz-meta-", "v");
    let e = normalized("PUT", &[bad_meta]).unwrap_err();
    assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "the step-4 header alone");
    for (first, second, code_name, status, s3_code) in [
        (
            ("If-Match", "\"e\""),
            ("x-amz-rdma-token", "dG9rZW4="),
            "S3_CUOBJECT_NOT_QUALIFIED",
            501,
            "NotImplemented",
        ),
        (
            ("Cache-Control", "no-cache"),
            ("x-amz-rdma-reply", "1"),
            "S3_CUOBJECT_NOT_QUALIFIED",
            501,
            "NotImplemented",
        ),
        (
            ("x-amz-storage-class", "GLACIER"),
            ("x-amz-server-side-encryption", "AES256"),
            "S3_HEADER_UNSUPPORTED",
            501,
            "NotImplemented",
        ),
        (
            ("x-amz-storage-class", "GLACIER"),
            bad_meta,
            "S3_STORAGE_CLASS_INVALID",
            400,
            "InvalidStorageClass",
        ),
    ] {
        for (what, headers) in [("in order", [first, second]), ("reversed", [second, first])] {
            let e = normalized("PUT", &headers).unwrap_err();
            assert_eq!(code(&e), code_name, "{}+{} {what}", first.0, second.0);
            assert_eq!(
                rendered(&e),
                (status, s3_code.into()),
                "{}+{} {what}",
                first.0,
                second.0
            );
        }
    }
    assert!(normalized("PUT", &[]).is_ok());
    assert!(
        normalized(
            "PUT",
            &[
                ("x-amz-acl", "private"),
                ("x-amz-storage-class", "STANDARD")
            ]
        )
        .is_ok()
    );
}

/// SEAM-07 §3.10 L1196 and the §3.23 OD-MD-33 interim. PRESERVE: `x-amz-checksum-mode: ENABLED` on GetObject is
/// accepted and normalizes exactly like the GET without it (no checksum is returned, which is true because none is
/// stored). DENY, the coupling that makes the no-op true: a PutObject carrying a checksum header other than a signed
/// `x-amz-checksum-sha256` is `501`, and that one (q143) is validated, never stored (it has no field in `PutArgs`), so
/// no object stores one; unsigned it is refused before any body byte.
#[test]
fn ct_s3_49_checksum_mode_on_get_is_a_noop_while_puts_carry_no_checksum() {
    let plain = normalized("GET", &[]).unwrap();
    let with = normalized("GET", &[("x-amz-checksum-mode", "ENABLED")]).unwrap();
    assert_eq!(with.op, S3OperationId::GetObject);
    assert_eq!(
        (&with.op, &with.bucket, &with.key, &with.args, &with.body),
        (
            &plain.op,
            &plain.bucket,
            &plain.key,
            &plain.args,
            &plain.body
        )
    );
    for (name, value) in [
        ("x-amz-checksum-crc32", "AAAAAA=="),
        ("x-amz-checksum-crc32c", "AAAAAA=="),
    ] {
        let e = normalized("PUT", &[(name, value)]).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{name}");
        assert_eq!(rendered(&e), (501, "NotImplemented".into()), "{name}");
    }
    let e = normalized("PUT", &[("x-amz-checksum-sha256", EMPTY_SHA256_B64)]).unwrap_err();
    assert_eq!(
        code(&e),
        "S3_SIGNATURE_MISMATCH",
        "an unsigned x-amz-checksum-sha256"
    );
    assert_eq!(rendered(&e), (403, "SignatureDoesNotMatch".into()));
    let put = normalized_signed("PUT", &[("x-amz-checksum-sha256", EMPTY_SHA256_B64)]).unwrap();
    let plain = normalized_signed("PUT", &[]).unwrap();
    assert!(matches!(put.args, OperationArgs::PutObject(_)));
    assert_eq!(
        put.args, plain.args,
        "a signed x-amz-checksum-sha256 adds nothing to what a PutObject carries (validated, not stored)"
    );
}

/// SHA-256 of the empty string, base64 (Python `hashlib`, independent of the crate).
const EMPTY_SHA256_B64: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

// ---------------------------------------------------------------- the body validator (D5)

/// PRESERVE: the example's body decodes into the caller's slots in any read and slot size, `consumed` is the exact
/// wire length, and `finish` reports the decoded length and its SHA-256. DENY: wire bytes after the declared
/// `Content-Length` (a pipelined next request) are never consumed.
#[test]
fn ct_s3_49_the_example_body_decodes_and_nothing_past_it_is_consumed() {
    let keys = Keys::new();
    let body = example_body();
    assert_eq!(body.len(), 66_824);
    let want = vec![b'a'; 66_560];
    for (piece, slot) in [(body.len(), 1 << 20), (4_096, 1_000), (1, 7), (97, 65_536)] {
        let mut v = example_validator(&s3_chunked_example(), &keys).unwrap();
        let d = drain(&mut v, &body, piece, slot).unwrap();
        assert_eq!(d.consumed, body.len(), "piece {piece} slot {slot}");
        assert_eq!(d.decoded, want);
        let fin = v.finish().unwrap();
        assert_eq!(fin.decoded_length, 66_560);
        assert_eq!(fin.received_digest.as_sha256(), Some(&sha256(&want)));
    }
    // DENY M7: a pipelined request after the body is left for the next parse
    let mut pipelined = body.clone();
    pipelined.extend_from_slice(b"GET /bk1/k HTTP/1.1\r\nHost: s3.amazonaws.com\r\n\r\n");
    let mut v = example_validator(&s3_chunked_example(), &keys).unwrap();
    let fed = v.feed(&pipelined, &mut vec![0u8; 1 << 20]).unwrap();
    assert_eq!(fed.consumed, body.len());
    let fed = v.feed(&pipelined[body.len()..], &mut [0u8; 64]).unwrap();
    assert_eq!((fed.consumed, fed.produced), (0, 0));
    assert_eq!(v.finish().unwrap().decoded_length, 66_560);
}

/// DENY: malformed aws-chunked framing is `400 InvalidRequest` (`S3_CHUNK_FRAMING_INVALID`): a bad size line, a missing
/// CRLF, bytes after the final chunk inside the declared length, a chunk overrunning the decoded length, and a chunk
/// signature that is not 64 lowercase hex (upper case, 63 characters). PRESERVE: the well-framed body decodes.
#[test]
fn ct_s3_49_malformed_chunk_framing_is_invalid_request() {
    let keys = Keys::new();
    let body = example_body();
    let text = String::from_utf8(body.clone()).unwrap();
    let sig0 = EXAMPLE_CHUNKS[0].1;
    let cases: Vec<(&str, Owned, Vec<u8>)> = vec![
        (
            "bad size",
            s3_chunked_example(),
            text.replacen("10000;", "1000z;", 1).into_bytes(),
        ),
        (
            "missing CRLF",
            s3_chunked_example(),
            text.replacen("a\r\n400;", "aQQ400;", 1).into_bytes(),
        ),
        ("trailing bytes", example_with("Content-Length", "66828"), {
            let mut b = body.clone();
            b.extend_from_slice(b"junk");
            b
        }),
        (
            "overrun",
            example_with("x-amz-decoded-content-length", "66559"),
            body.clone(),
        ),
        (
            "upper-case signature",
            s3_chunked_example(),
            text.replacen(sig0, &sig0.to_uppercase(), 1).into_bytes(),
        ),
        (
            "63-character signature",
            example_with("Content-Length", "66823"),
            text.replacen(sig0, &sig0[..63], 1).into_bytes(),
        ),
    ];
    for (what, req, wire_body) in cases {
        let mut v = example_validator(&req, &keys).unwrap();
        let e = drain(&mut v, &wire_body, 4_096, 65_536).unwrap_err();
        assert_eq!(code(&e), "S3_CHUNK_FRAMING_INVALID", "{what}");
        assert_eq!(rendered(&e), (400, "InvalidRequest".into()), "{what}");
    }
    let mut v = example_validator(&s3_chunked_example(), &keys).unwrap();
    drain(&mut v, &body, 4_096, 65_536).unwrap();
    v.finish().unwrap();
}

/// DENY: a flipped data byte is `403 SignatureDoesNotMatch` (its chunk signature fails); a body one byte short is
/// `400 IncompleteBody`; a decoded total under `x-amz-decoded-content-length` is `400 IncompleteBody`; a signed
/// single-shot body whose SHA-256 differs is `400 XAmzContentSHA256Mismatch`. PRESERVE: the unaltered bodies pass.
#[test]
fn ct_s3_49_body_signatures_lengths_and_digests_are_enforced() {
    let keys = Keys::new();
    let body = example_body();
    // a flipped data byte inside the first chunk
    let mut flipped = body.clone();
    flipped[200] = b'b';
    let mut v = example_validator(&s3_chunked_example(), &keys).unwrap();
    let e = drain(&mut v, &flipped, 4_096, 65_536).unwrap_err();
    assert_eq!(code(&e), "S3_CHUNK_SIGNATURE_MISMATCH");
    assert_eq!(rendered(&e), (403, "SignatureDoesNotMatch".into()));
    // one byte short: the input ends, finish refuses
    let mut v = example_validator(&s3_chunked_example(), &keys).unwrap();
    drain(&mut v, &body[..body.len() - 1], 4_096, 65_536).unwrap();
    let e = v.finish().unwrap_err();
    assert_eq!(code(&e), "S3_INCOMPLETE_BODY");
    assert_eq!(rendered(&e), (400, "IncompleteBody".into()));
    // the final chunk arrives while declared decoded bytes are still owed
    let mut v = example_validator(
        &example_with("x-amz-decoded-content-length", "66561"),
        &keys,
    )
    .unwrap();
    let e = drain(&mut v, &body, 4_096, 65_536).unwrap_err();
    assert_eq!(code(&e), "S3_INCOMPLETE_BODY");
    // the paired positive of all three
    let mut v = example_validator(&s3_chunked_example(), &keys).unwrap();
    drain(&mut v, &body, 4_096, 65_536).unwrap();
    v.finish().unwrap();

    // a signed single-shot payload
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let hex = common::hex(&sha256(b"hello"));
    let (req, _) = signed_with(
        "PUT",
        "ep",
        "/bk1/k",
        "",
        &[("content-length", "5")],
        Payload::Sha256Hex(hex),
        "s3",
        "us-east-1",
    );
    let head = wire(&req);
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    let mut v = a.body_validator(&p, &ev, &keys).unwrap();
    let d = drain(&mut v, b"hellp", 5, 64).unwrap();
    assert_eq!(d.consumed, 5);
    let e = v.finish().unwrap_err();
    assert_eq!(code(&e), "S3_CONTENT_SHA256_MISMATCH");
    assert_eq!(rendered(&e), (400, "XAmzContentSHA256Mismatch".into()));
    let mut v = a.body_validator(&p, &ev, &keys).unwrap();
    let d = drain(&mut v, b"hello", 2, 3).unwrap();
    assert_eq!(d.decoded, b"hello");
    let fin = v.finish().unwrap();
    assert_eq!(
        (fin.decoded_length, fin.received_digest.as_sha256()),
        (5, Some(&sha256(b"hello")))
    );
}

/// SEAM-14 §3.12 / §6 (rev7, nv-stx7 MED-1). `body_validator` fetches the grant again. A changed credential
/// generation is a guard change after the decision. DENY: `AUZ_POLICY_CHANGED`, rendered `503 ServiceUnavailable`
/// (refresh and retry), never a 403 that sends a client with the right secret looking for a secret problem.
/// PRESERVE: the same generation builds the validator.
#[test]
fn ct_s3_49_body_validator_refuses_a_changed_grant() {
    let rotated = Keys::at(2);
    let Err(e) = example_validator(&s3_chunked_example(), &rotated) else {
        panic!("a changed grant built a validator");
    };
    assert_eq!(code(&e), "AUZ_POLICY_CHANGED");
    assert_eq!(rendered(&e), (503, "ServiceUnavailable".into()));
    assert_eq!(rotated.calls(), 1);
    let same = Keys::new();
    assert!(example_validator(&s3_chunked_example(), &same).is_ok());
    assert_eq!(same.calls(), 1);
}

/// DENY:
/// - a re-fetched grant naming another credential, or another principal under the same credential and generation,
///   is `AUZ_POLICY_CHANGED` (503);
/// - one for another namespace is `AUZ_NAMESPACE_MISMATCH` (binding check 2, `403 AccessDenied`);
/// - another namespace together with a changed generation is still `AUZ_NAMESPACE_MISMATCH`: the binding check runs
///   first, so a foreign grant never reads as a retryable change.
///
/// PRESERVE: the evidence's own credential, principal and namespace build the validator.
#[test]
fn ct_s3_49_body_validator_refuses_another_credential_principal_or_namespace() {
    for (what, keys, code_name, status, s3_code) in [
        (
            "another credential",
            Keys::other_credential(),
            "AUZ_POLICY_CHANGED",
            503,
            "ServiceUnavailable",
        ),
        (
            "another principal",
            Keys::other_principal(),
            "AUZ_POLICY_CHANGED",
            503,
            "ServiceUnavailable",
        ),
        (
            "another namespace",
            Keys::foreign_namespace(),
            "AUZ_NAMESPACE_MISMATCH",
            403,
            "AccessDenied",
        ),
        (
            "another namespace and a new generation",
            Keys::foreign_namespace_rotated(),
            "AUZ_NAMESPACE_MISMATCH",
            403,
            "AccessDenied",
        ),
    ] {
        let Err(e) = example_validator(&s3_chunked_example(), &keys) else {
            panic!("{what}: a validator was built");
        };
        assert_eq!(code(&e), code_name, "{what}");
        assert_eq!(rendered(&e), (status, s3_code.into()), "{what}");
        assert_eq!(keys.calls(), 1, "{what}");
    }
    assert!(example_validator(&s3_chunked_example(), &Keys::new()).is_ok());
}

/// rev7, nv-stx7 LOW-4a. DENY: a refusal on the re-fetch (the provider's `AUZ_DEPENDENCY_UNAVAILABLE`) passes
/// through unchanged, and no validator is built. PRESERVE: the same request with a granting provider builds one.
#[test]
fn ct_s3_49_body_validator_passes_a_refetch_refusal_through() {
    let refusing = Keys::refusing(auz::AUZ_DEPENDENCY_UNAVAILABLE);
    let Err(e) = example_validator(&s3_chunked_example(), &refusing) else {
        panic!("a refused re-fetch built a validator");
    };
    assert_eq!(code(&e), "AUZ_DEPENDENCY_UNAVAILABLE");
    assert_eq!(refusing.calls(), 1);
    assert!(example_validator(&s3_chunked_example(), &Keys::new()).is_ok());
}

// ---------------------------------------------------------------- Q7: stored user metadata on GET (D6)

/// RFC 9110 §5.6.2 `tchar`, written as a literal (the oracle).
const TCHAR: &[u8] =
    b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// RFC 9110 §5.5 `field-vchar` (VCHAR 0x21-0x7E, obs-text 0x80-0xFF).
fn field_vchar(b: u8) -> bool {
    (0x21..=0x7E).contains(&b) || b >= 0x80
}

/// DENY: a non-token name and values carrying LF, 0x01, NUL and CR are omitted, and `x-amz-missing-meta: 5` says so.
/// PRESERVE: a token name with a VCHAR/SP value renders byte-exact with no `x-amz-missing-meta`. Every single byte is
/// also checked against the RFC sets above, inside a name and inside a value.
#[test]
fn ct_s3_49_stored_metadata_renders_only_valid_fields() {
    let stored: [(&[u8], &[u8]); 6] = [
        (b"bad name", b"v"),
        (b"lf", b"a\nb"),
        (b"soh", b"a\x01b"),
        (b"nul", b"a\x00b"),
        (b"cr", b"a\rb"),
        (b"Good-Name", b"some value \x80!"),
    ];
    let mut out = Vec::new();
    assert_eq!(render_user_metadata(&stored, &mut out), 5);
    assert_eq!(
        out,
        vec![
            (
                b"x-amz-meta-Good-Name".to_vec(),
                b"some value \x80!".to_vec()
            ),
            (b"x-amz-missing-meta".to_vec(), b"5".to_vec()),
        ]
    );
    let mut out = Vec::new();
    assert_eq!(render_user_metadata(&[(b"name", b"v a l")], &mut out), 0);
    assert_eq!(out, vec![(b"x-amz-meta-name".to_vec(), b"v a l".to_vec())]);
    // every byte, as a name and inside a value, against the literal RFC sets
    for b in 0u8..=255 {
        let mut out = Vec::new();
        let name = [b'n', b];
        let missing = render_user_metadata(&[(&name, b"v")], &mut out);
        assert_eq!(missing == 0, TCHAR.contains(&b), "name byte {b:#04x}");
        let value = [b'a', b, b'z'];
        let mut out = Vec::new();
        let missing = render_user_metadata(&[(b"n", &value)], &mut out);
        let ok = field_vchar(b) || b == b' ' || b == b'\t';
        assert_eq!(missing == 0, ok, "value byte {b:#04x}");
    }
    // leading or trailing whitespace is not a field-value
    for v in [&b" a"[..], b"a ", b"\ta", b"a\t"] {
        let mut out = Vec::new();
        assert_eq!(render_user_metadata(&[(b"n", v)], &mut out), 1, "{v:?}");
    }
    // an empty value is a field-value
    let mut out = Vec::new();
    assert_eq!(render_user_metadata(&[(b"n", b"")], &mut out), 0);
}

// ---------------------------------------------------------------- render_error (D8)

/// `Retry-After` per SEAM-20 §3.20 (M2), both halves. `Always` without a hint sends `1` (no `lock_conflict` code is
/// registered, so `OperationAborted` cannot be raised yet; `SlowDown` carries the same `Always` rule); a `WhenHintKnown`
/// 503 with a 2,500 ms hint sends `3` and without one sends nothing; a `Never` code with a hint sends nothing.
#[test]
fn ct_s3_49_retry_after_follows_the_mapping_rule() {
    let a = adapter();
    let t = ErrorTarget {
        head_only: false,
        op: Some(S3OperationId::GetObject),
        version_selected: false,
    };
    let render = |e: NvStxError| a.render_error(&S3Error::new(e), t, &request_id());
    let r = render(raise(adm::ADM_RATE_LIMITED));
    assert_eq!((r.status, element(&r, "Code")), (503, "SlowDown".into()));
    assert_eq!(r.header("Retry-After"), Some("1"));
    let r = render(
        NvStxError::builder(adm::ADM_RATE_LIMITED)
            .retry_after(2_500)
            .build(),
    );
    assert_eq!(r.header("Retry-After"), Some("3"));
    let r = render(
        NvStxError::builder(dep::DEP_NOT_READY)
            .retry_after(2_500)
            .build(),
    );
    assert_eq!(
        (r.status, element(&r, "Code")),
        (503, "ServiceUnavailable".into())
    );
    assert_eq!(r.header("Retry-After"), Some("3"));
    let r = render(raise(dep::DEP_NOT_READY));
    assert_eq!(r.status, 503);
    assert_eq!(r.header("Retry-After"), None);
    let r = render(
        NvStxError::builder(s3::S3_SIGNATURE_MISMATCH)
            .retry_after(2_500)
            .build(),
    );
    assert_eq!(r.status, 403);
    assert_eq!(r.header("Retry-After"), None);
}

/// `x-nv-stx-error-code` (SEAM-07 §3.22), both halves. PRESERVE: a commit that still conflicts after its bounded
/// retries renders `503 SlowDown` with `Retry-After` and names `IO_PUBLISH_CONFLICT`, on a HEAD too (the status and
/// headers alone). DENY: a code outside the exposed list names nothing, whether it is another `SlowDown`, a
/// credential refusal or an `InternalError`.
#[test]
fn ct_s3_49_error_code_header_names_only_exposed_codes() {
    let a = adapter();
    let at = |head_only| ErrorTarget {
        head_only,
        op: Some(S3OperationId::PutObject),
        version_selected: false,
    };
    let render =
        |e: ErrorCode, head| a.render_error(&S3Error::new(raise(e)), at(head), &request_id());
    let r = render(nv_stx_errors::io::IO_PUBLISH_CONFLICT, false);
    assert_eq!((r.status, element(&r, "Code")), (503, "SlowDown".into()));
    assert_eq!(r.header("x-nv-stx-error-code"), Some("IO_PUBLISH_CONFLICT"));
    assert_eq!(r.header("Retry-After"), Some("1"));
    let r = render(nv_stx_errors::io::IO_PUBLISH_CONFLICT, true);
    assert_eq!(r.status, 503);
    assert_eq!(r.header("x-nv-stx-error-code"), Some("IO_PUBLISH_CONFLICT"));
    // PRESERVE (S2.7 step B): a put.admit gate's veto renders 403 AccessDenied and names EXT_HOOK_DENIED, on a HEAD
    // too; the plugin's own reason never reaches the response
    let r = render(nv_stx_errors::ext::EXT_HOOK_DENIED, false);
    assert_eq!(
        (r.status, element(&r, "Code")),
        (403, "AccessDenied".into())
    );
    assert_eq!(r.header("x-nv-stx-error-code"), Some("EXT_HOOK_DENIED"));
    assert_eq!(r.header("Retry-After"), None);
    let r = render(nv_stx_errors::ext::EXT_HOOK_DENIED, true);
    assert_eq!(r.status, 403);
    assert_eq!(r.header("x-nv-stx-error-code"), Some("EXT_HOOK_DENIED"));
    // DENY: an authorization denial with the same 403 stays unnamed (the other gate codes:
    // ct_s3_49_put_admit_gate_outcomes_name_their_code)
    for other in [
        auz::AUZ_DENIED,
        adm::ADM_RATE_LIMITED,
        auz::AUZ_CREDENTIAL_UNKNOWN,
        md::MD_AMBIGUOUS_COMMIT,
        err::ERR_INTERNAL,
    ] {
        let r = render(other, false);
        assert_eq!(r.header("x-nv-stx-error-code"), None, "{other:?}");
    }
}

/// The put.admit gate outcomes on the wire (WP-D1-07 bed finding, XO 9 November 2026), through the lb's real render:
/// each status and S3 code is SEAM-20's for its kind, and the header names the code. `EXT_HOOK_DENIED` (a veto) is
/// `403 AccessDenied`; `EXT_WORKER_CRASHED` is `403 AccessDenied` too (`gate_indeterminate` never fails open) but
/// names itself, so a client can tell it is no veto; `EXT_PROVIDER_UNAVAILABLE` is `503 ServiceUnavailable`, retryable.
/// On a HEAD the status and header alone. DENY: `EXT_HOOK_TIMEOUT`, not in the exposed list, still names nothing.
#[test]
fn ct_s3_49_put_admit_gate_outcomes_name_their_code() {
    let a = adapter();
    let at = |head_only| ErrorTarget {
        head_only,
        op: Some(S3OperationId::PutObject),
        version_selected: false,
    };
    let render =
        |e: ErrorCode, head| a.render_error(&S3Error::new(raise(e)), at(head), &request_id());
    for (code, status, s3, name) in [
        (
            nv_stx_errors::ext::EXT_HOOK_DENIED,
            403,
            "AccessDenied",
            "EXT_HOOK_DENIED",
        ),
        (
            nv_stx_errors::ext::EXT_WORKER_CRASHED,
            403,
            "AccessDenied",
            "EXT_WORKER_CRASHED",
        ),
        (
            nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE,
            503,
            "ServiceUnavailable",
            "EXT_PROVIDER_UNAVAILABLE",
        ),
    ] {
        let r = render(code, false);
        assert_eq!(
            (r.status, element(&r, "Code")),
            (status, s3.into()),
            "{name}"
        );
        assert_eq!(r.header("x-nv-stx-error-code"), Some(name));
        let r = render(code, true);
        assert_eq!(r.status, status, "{name} HEAD");
        assert_eq!(r.header("x-nv-stx-error-code"), Some(name), "{name} HEAD");
    }
    let r = render(nv_stx_errors::ext::EXT_HOOK_TIMEOUT, false);
    assert_eq!(
        (r.status, element(&r, "Code")),
        (403, "AccessDenied".into())
    );
    assert_eq!(r.header("x-nv-stx-error-code"), None);
}

/// DENY: a `500` reveals nothing: `MD_KEY_MALFORMED` and `MD_AMBIGUOUS_COMMIT` (templates other than "Internal
/// error.") render exactly `InternalError`, "Internal error." and the request ID, with no code name. PRESERVE: a
/// `Bucket`-scoped `not_found` renders `NoSuchBucket`.
#[test]
fn ct_s3_49_internal_errors_render_nothing_but_the_request_id() {
    let a = adapter();
    let rid = request_id();
    let want = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>InternalError</Code><Message>Internal error.</Message>\
         <Resource/><RequestId>{}</RequestId><HostId/></Error>",
        rid.to_text()
    );
    for c in [md::MD_KEY_MALFORMED, md::MD_AMBIGUOUS_COMMIT] {
        let entry = lookup(c).unwrap();
        assert_ne!(entry.message(), "Internal error.", "{}", entry.name());
        let r = a.render_error(
            &S3Error::new(raise(c)),
            ErrorTarget {
                head_only: false,
                op: Some(S3OperationId::PutObject),
                version_selected: false,
            },
            &rid,
        );
        assert_eq!(r.status, 500);
        assert_eq!(body_text(&r), want);
        assert!(!body_text(&r).contains(entry.name()));
        assert!(r.headers.iter().all(|(_, v)| !v.contains(entry.name())));
    }
    let r = a.render_error(
        &S3Error::new(raise(err::ERR_CONCEALED_NOT_FOUND)),
        ErrorTarget {
            head_only: false,
            op: Some(S3OperationId::HeadBucket),
            version_selected: false,
        },
        &rid,
    );
    assert_eq!(r.status, 404);
    assert_eq!(element(&r, "Code"), "NoSuchBucket");
}

/// PRESERVE (the oracle for nv-stx7's SEAM-14 template-parity PR): an unknown and a revoked access key render
/// byte-identical documents apart from `<RequestId>` (INV-ERR-07: pre-authentication errors never reveal whether a
/// credential exists).
#[test]
fn ct_s3_49_unknown_and_revoked_keys_render_alike() {
    let a = adapter();
    let t = ErrorTarget {
        head_only: false,
        op: Some(S3OperationId::GetObject),
        version_selected: false,
    };
    let unknown = a.render_error(
        &S3Error::new(raise(auz::AUZ_CREDENTIAL_UNKNOWN)),
        t,
        &RequestId::from_bytes(id16(10)).unwrap(),
    );
    let revoked = a.render_error(
        &S3Error::new(raise(auz::AUZ_CREDENTIAL_REVOKED)),
        t,
        &RequestId::from_bytes(id16(11)).unwrap(),
    );
    assert_eq!(unknown.status, revoked.status);
    let strip = |r: &S3Response| body_text(r).replace(&element(r, "RequestId"), "");
    assert_eq!(strip(&unknown), strip(&revoked));
    assert_eq!(element(&unknown, "Code"), "InvalidAccessKeyId");
}

/// PRESERVE: `<Message>` is the registered code's own template (`CodeEntry::message()`) for every active code whose
/// S3 mapping is not a 500, byte for byte after XML escaping.
#[test]
fn ct_s3_49_message_is_the_registry_template() {
    let a = adapter();
    let t = ErrorTarget {
        head_only: false,
        op: Some(S3OperationId::GetObject),
        version_selected: false,
    };
    let mut checked = 0;
    for e in entries().filter(|e| e.status() == CodeStatus::Active) {
        if to_s3_entry(e, S3Resource::Object).http == 500 {
            continue;
        }
        let r = a.render_error(&S3Error::new(raise(e.code())), t, &request_id());
        assert_eq!(
            element(&r, "Message"),
            xml_escape(e.message()),
            "{}",
            e.name()
        );
        checked += 1;
    }
    assert!(checked > 200, "only {checked} codes checked");
}

/// DENY: a GetObject `not_found` without `versionId` is `NoSuchKey`, never `NoSuchVersion`. PRESERVE: with `versionId`
/// it is `NoSuchVersion`. The operation → resource map covers the other families too.
#[test]
fn ct_s3_49_version_selected_picks_no_such_version() {
    let a = adapter();
    let render = |op: S3OperationId, version_selected: bool| {
        let r = a.render_error(
            &S3Error::new(raise(err::ERR_CONCEALED_NOT_FOUND)),
            ErrorTarget {
                head_only: false,
                op: Some(op),
                version_selected,
            },
            &request_id(),
        );
        (r.status, element(&r, "Code"))
    };
    assert_eq!(
        render(S3OperationId::GetObject, false),
        (404, "NoSuchKey".into())
    );
    assert_eq!(
        render(S3OperationId::GetObject, true),
        (404, "NoSuchVersion".into())
    );
    // S4.6 slice 3c: a DELETE may name a version too; without one it is still about the key
    assert_eq!(
        render(S3OperationId::DeleteObject, true),
        (404, "NoSuchVersion".into())
    );
    assert_eq!(
        render(S3OperationId::DeleteObject, false),
        (404, "NoSuchKey".into())
    );
    assert_eq!(
        render(S3OperationId::HeadBucket, false),
        (404, "NoSuchBucket".into())
    );
    assert_eq!(
        render(S3OperationId::UploadPart, false),
        (404, "NoSuchUpload".into())
    );
    assert_eq!(
        render(S3OperationId::GetObjectLockConfiguration, false),
        (404, "ObjectLockConfigurationNotFoundError".into())
    );
    assert_eq!(
        render(S3OperationId::GetObjectRetention, false),
        (404, "NoSuchObjectLockConfiguration".into())
    );
    // ListBuckets names no resource: a not_found there is a defect, never a 404 or a success
    assert_eq!(
        render(S3OperationId::ListBuckets, false),
        (500, "InternalError".into())
    );
    let unparsed = a.render_error(
        &S3Error::new(raise(err::ERR_CONCEALED_NOT_FOUND)),
        ErrorTarget::unparsed(false),
        &request_id(),
    );
    assert_eq!(unparsed.status, 500);
}

/// Pins the interim of SEAM-07 §3.22 (owner ruling Q-g, 5 November 2026): until P5-3d-2 supplies the bucket-existence
/// fact, an absent bucket on an object operation renders the operation's resource, `NoSuchKey`. P5-3d-2 flips this
/// test to OD-S3-22's default, `404 NoSuchBucket`.
#[test]
fn ct_s3_49_missing_bucket_on_an_object_get_is_no_such_key_until_p5_3d_2() {
    let r = adapter().render_error(
        &S3Error::new(raise(err::ERR_CONCEALED_NOT_FOUND)),
        ErrorTarget {
            head_only: false,
            op: Some(S3OperationId::GetObject),
            version_selected: false,
        },
        &request_id(),
    );
    assert_eq!((r.status, element(&r, "Code")), (404, "NoSuchKey".into()));
}

/// DENY: a HEAD error has no body (SEAM-20 §3.20, CT-ERR-04). PRESERVE: the GET error carries the §3.22 document,
/// `x-amz-request-id` equal to `<RequestId>` in the canonical `rq_` form, and no `x-amz-id-2` (no member secret yet).
#[test]
fn ct_s3_49_head_errors_have_no_body() {
    let a = adapter();
    let e = S3Error::new(raise(net::NET_MISDIRECTED));
    let rid = request_id();
    let head = a.render_error(&e, ErrorTarget::unparsed(true), &rid);
    assert_eq!(head.status, 421);
    assert!(head.body.is_empty());
    assert_eq!(
        head.header("x-amz-request-id"),
        Some(rid.to_text().as_str())
    );
    assert_eq!(head.header("Content-Type"), None);
    let get = a.render_error(&e, ErrorTarget::unparsed(false), &rid);
    assert_eq!(get.status, 421);
    let text = rid.to_text();
    assert!(text.starts_with("rq_") && text.len() == 29, "{text}");
    assert_eq!(get.header("x-amz-request-id"), Some(text.as_str()));
    assert_eq!(element(&get, "RequestId"), text);
    assert_eq!(get.header("x-amz-id-2"), None);
    assert_eq!(element(&get, "HostId"), "");
    assert_eq!(element(&get, "Resource"), "");
    assert_eq!(get.header("Content-Type"), Some("application/xml"));
    assert!(body_text(&get).starts_with(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>MisdirectedRequest</Code>"
    ));
}

// ---------------------------------------------------------------- redaction (INV-S3-39)

/// DENY: `{:?}` of a parsed request and of an error never shows the path, a header value or the access key ID.
/// PRESERVE: it shows the shapes (the operation, the registered code name).
#[test]
fn ct_s3_49_debug_shows_shapes_only() {
    let conn = Conn::new("ep", "ep");
    let mut req = unverified(
        "PUT",
        "ep",
        "/zebrabucket/secret-key-qx7",
        "",
        &[("Content-Length", "1"), ("x-amz-meta-tag", "VALUE-QX9")],
    );
    let auth = String::from_utf8(req.get("Authorization").unwrap().to_vec()).unwrap();
    req.set("Authorization", &auth.replace(AKID, "AKIDDISTINCTIVE77"));
    let head = wire(&req);
    let p = parse(&conn, &head).unwrap();
    assert_eq!(p.access_key_id().as_str(), "AKIDDISTINCTIVE77");
    let mut misdirected = req.clone();
    misdirected.set("Host", "other");
    let head2 = wire(&misdirected);
    let e = parse(&conn, &head2).unwrap_err();
    let shown = format!("{p:?} {e:?} {:?}", conn.ctx());
    for secret in [
        "zebrabucket",
        "secret-key-qx7",
        "VALUE-QX9",
        "AKIDDISTINCTIVE77",
        "192, 0, 2",
    ] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
    assert!(shown.contains("PutObject"), "{shown}");
    assert!(shown.contains("NET_MISDIRECTED"), "{shown}");
}

// ---------------------------------------------------------------- aws-chunked trailers (SEAM-07 §3.6.1)

// The signed-trailer vectors are pinned from `python3 -I tools/fixture-ref/s3_trailer_ref.py --print`: a Python
// standard-library SigV4 signer sharing no code with CP-021 or #347 (it reproduces the AWS chunked example's published
// seed and chunk signatures). The payload is `hello world`; its CRC32 `DUoRhQ==`, CRC32C `yZRlqg==` (a bitwise CRC-32C
// checked against the catalogue value E3069283) and SHA-256 come from Python's zlib, that CRC and hashlib.
const TR_SEED: &str = "104eb457859df5918819fbad341ed73c8b5d1c0b037d13b8f4d3631767291ea9";
const TR_CHUNKS: [&str; 2] = [
    "b3a3ca9fa8c38c3436388413380eb0b66b32a7b3aa35e31a7bdb8eaffe5ba870",
    "c0eff85b47fef23dd18346965c106f4bce6d34f0c20ed6c00e818c7df70537f0",
];
const TR_GOOD_CRC32: &str = "DUoRhQ==";
const TR_GOOD_SIG: &str = "8e7c2a7a04fa246196f139148331d10d0cd6b1478fdb6b36d06163f86a62bf4f";
/// A wrong CRC32 with a valid trailer signature over it.
const TR_BAD_CRC32: &str = "AAAAAA==";
const TR_BAD_SIG: &str = "68ce1394fbac449aec5682469325a92f91aa31fbd96afb7ba1b4d7880a54e24f";
const HELLO_CRC32C: &str = "yZRlqg==";
const HELLO_SHA256_B64: &str = "uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek=";
const HELLO_SHA256_HEX: &str = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

const SIGNED_TRAILER: PayloadMode = PayloadMode::Streaming {
    chunk_signed: true,
    trailer: true,
};
const UNSIGNED_TRAILER: PayloadMode = PayloadMode::Streaming {
    chunk_signed: false,
    trailer: true,
};

/// The oracle's `STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER` PutObject head, as signed.
fn signed_trailer_request() -> Owned {
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = [
        ("content-encoding", "aws-chunked"),
        ("content-length", "304"),
        ("host", "s3.amazonaws.com"),
        (
            "x-amz-content-sha256",
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
        ),
        ("x-amz-date", DATE),
        ("x-amz-decoded-content-length", "11"),
        ("x-amz-trailer", "x-amz-checksum-crc32"),
    ]
    .iter()
    .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
    .collect();
    headers.push((
        b"Authorization".to_vec(),
        format!(
            "AWS4-HMAC-SHA256 Credential={AKID}/20130524/us-east-1/s3/aws4_request, SignedHeaders=content-encoding;\
             content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer, \
             Signature={TR_SEED}"
        )
        .into_bytes(),
    ));
    Owned {
        method: b"PUT".to_vec(),
        path: b"/examplebucket/trailer.txt".to_vec(),
        query: Vec::new(),
        headers,
    }
}

/// The signed-trailer body: `hello world` in one chunk, the final chunk, the checksum line and the trailer signature.
fn signed_trailer_body(chunks: [&str; 2], value: &str, trailer_sig: &str) -> Vec<u8> {
    format!(
        "b;chunk-signature={}\r\nhello world\r\n0;chunk-signature={}\r\nx-amz-checksum-crc32:{value}\r\n\
         x-amz-trailer-signature:{trailer_sig}\r\n\r\n",
        chunks[0], chunks[1]
    )
    .into_bytes()
}

/// A `STREAMING-UNSIGNED-PAYLOAD-TRAILER` head signed by #347 with a `Content-Length` (the form of the SDKs that send
/// one; botocore sends `Transfer-Encoding: chunked` instead, see `botocore_trailer_request`), or, with a query, an
/// UploadPart, declaring `alg`'s trailer, with `extra` headers.
fn unsigned_trailer_request(
    query: &str,
    alg: &str,
    body_len: usize,
    extra: &[(&str, &str)],
) -> Owned {
    let len = body_len.to_string();
    let trailer = format!("x-amz-checksum-{}", alg.to_ascii_lowercase());
    let mut headers = vec![
        ("content-encoding", "aws-chunked"),
        ("content-length", len.as_str()),
        ("x-amz-decoded-content-length", "11"),
        ("x-amz-trailer", trailer.as_str()),
        ("x-amz-sdk-checksum-algorithm", alg),
    ];
    headers.extend_from_slice(extra);
    signed_with(
        "PUT",
        "s3.amazonaws.com",
        "/examplebucket/u.txt",
        query,
        &headers,
        Payload::Sha256Hex("STREAMING-UNSIGNED-PAYLOAD-TRAILER".into()),
        "s3",
        "us-east-1",
    )
    .0
}

/// botocore's unsigned trailer body for `hello world` with trailer line `name:value`.
fn unsigned_trailer_body(name: &str, value: &str) -> Vec<u8> {
    format!("b\r\nhello world\r\n0\r\n{name}:{value}\r\n\r\n").into_bytes()
}

/// `req` through `parse_head` → `verify` → `body_validator`, the lb's order; returns the evidence and the validator.
fn trailer_validator(req: &Owned) -> (VerifiedRequestEvidence, Box<dyn BodyValidator>) {
    let a = adapter();
    let conn = Conn::example();
    let keys = Keys::new();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let head = wire(req);
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    let v = a.body_validator(&p, &ev, &keys).unwrap();
    (ev, v)
}

/// Run `body` through a fresh validator of `req`: `Ok(decoded)` only when `finish` grants the final validation.
fn run_trailer(req: &Owned, body: &[u8], piece: usize) -> Result<Vec<u8>, S3Error> {
    let (_, mut v) = trailer_validator(req);
    let d = drain(&mut v, body, piece, 7)?;
    assert_eq!(d.consumed, body.len());
    let fin = v.finish()?;
    assert_eq!(fin.decoded_length, d.decoded.len() as u64);
    assert_eq!(
        fin.received_digest.as_sha256().map(|d| hex(d)).as_deref(),
        Some(HELLO_SHA256_HEX)
    );
    Ok(d.decoded)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `req` through `parse_head` → `verify` → `body_validator_crc32c` (SEAM-08 bit 18), the lb's order.
fn crc_validator(req: &Owned) -> Result<Box<dyn BodyValidator>, S3Error> {
    let a = adapter();
    let conn = Conn::example();
    let keys = Keys::new();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let head = wire(req);
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    a.body_validator_crc32c(&p, &ev, &keys)
}

/// SEAM-08 §3.14 rule 14, bit 18, CP-021's half (nv-stx8 condition 3). The CRC-32C oracles are a bitwise Python
/// CRC-32C (reflected 0x82F63B78), not crc_fast: "hello" 0x9A71BB4C, "hello world" 0xC99465AA.
/// PRESERVE: `UNSIGNED-PAYLOAD` "hello" and `STREAMING-UNSIGNED-PAYLOAD-TRAILER` "hello world" with a CRC32C trailer
/// finish with the CRC-32C of the decoded bytes and no SHA-256, and their trailer and framing checks still run (a wrong
/// trailer value is still `BadDigest`). DENY: a signed single-shot payload and an unsigned trailer naming SHA-256 get no
/// CRC-32C validator (`ERR_INTERNAL`: the lb asks only for eligible requests); a signed payload with a wrong hash is
/// still refused by its SHA-256 validator.
#[test]
fn ct_s3_49_the_crc32c_validator_serves_only_unsigned_payloads() {
    let unsigned = signed_with(
        "PUT",
        "s3.amazonaws.com",
        "/examplebucket/u.txt",
        "",
        &[("content-length", "5")],
        Payload::Unsigned,
        "s3",
        "us-east-1",
    )
    .0;
    let mut v = crc_validator(&unsigned).unwrap();
    let d = drain(&mut v, b"hello", 2, 3).unwrap();
    assert_eq!(d.decoded, b"hello");
    let fin = v.finish().unwrap();
    assert_eq!(fin.decoded_length, 5);
    assert_eq!(fin.received_digest.as_crc32c(), Some(0x9A71_BB4C));
    assert_eq!(fin.received_digest.as_sha256(), None);

    let body = unsigned_trailer_body("x-amz-checksum-crc32c", HELLO_CRC32C);
    let req = unsigned_trailer_request("", "CRC32C", body.len(), &[]);
    for piece in [body.len(), 1, 5] {
        let mut v = crc_validator(&req).unwrap();
        let d = drain(&mut v, &body, piece, 7).unwrap();
        assert_eq!(d.decoded, b"hello world");
        let fin = v.finish().unwrap();
        assert_eq!(
            fin.received_digest.as_crc32c(),
            Some(0xC994_65AA),
            "piece {piece}"
        );
        assert!(
            fin.checksum.is_some(),
            "the trailer checksum is still matched"
        );
    }
    // the trailer is still compared under the CRC-32C validator
    let bad = unsigned_trailer_body("x-amz-checksum-crc32c", "AAAAAA==");
    let mut v = crc_validator(&req).unwrap();
    let e = drain(&mut v, &bad, bad.len(), 7)
        .err()
        .or_else(|| v.finish().err())
        .expect("a wrong trailer value is refused");
    assert_eq!(code(&e), "S3_CHECKSUM_MISMATCH");
    assert_eq!(rendered(&e), (400, "BadDigest".into()));

    // DENY: an unsigned trailer naming SHA-256 keeps the SHA-256 digest
    let sha_body = unsigned_trailer_body("x-amz-checksum-sha256", HELLO_SHA256_B64);
    let sha_req = unsigned_trailer_request("", "SHA256", sha_body.len(), &[]);
    assert_eq!(
        code(&crc_validator(&sha_req).err().unwrap()),
        "ERR_INTERNAL"
    );
    // DENY: a signed single-shot payload keeps SHA-256, and its wrong hash is still refused
    let signed = signed_with(
        "PUT",
        "s3.amazonaws.com",
        "/examplebucket/u.txt",
        "",
        &[("content-length", "5")],
        Payload::Sha256Hex(HELLO_SHA256_HEX_OF_HELLO.into()),
        "s3",
        "us-east-1",
    )
    .0;
    assert_eq!(code(&crc_validator(&signed).err().unwrap()), "ERR_INTERNAL");
    let a = adapter();
    let conn = Conn::example();
    let keys = Keys::new();
    let head = wire(&signed);
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let ev = a
        .verify(
            &p,
            &conn.ctx(),
            &keys,
            &now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS),
        )
        .unwrap();
    let mut v = a.body_validator(&p, &ev, &keys).unwrap();
    drain(&mut v, b"hellp", 5, 64).unwrap();
    assert_eq!(code(&v.finish().unwrap_err()), "S3_CONTENT_SHA256_MISMATCH");
}

/// FIPS 180-2-style known answer: SHA-256("hello"), lowercase hex (Python hashlib).
const HELLO_SHA256_HEX_OF_HELLO: &str =
    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

// ---------------------------------------------------------------- q143: x-amz-checksum-sha256 on PutObject

/// SHA-256("hello") and SHA-256("hellp"), standard base64 (Python `hashlib` + `base64`, independent of the crate).
const HELLO_B64: &str = "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=";
const HELLP_B64: &str = "/ddYXgjE4q/XHcq9tGNsidVXo/QtueIEDIu9FwiqTOc=";

/// A whole PutObject of a 5-byte body on the example endpoint, signed with `payload`, every `extra` header signed.
fn sha_put(payload: Payload, extra: &[(&str, &str)]) -> Owned {
    sha_req("", payload, extra)
}

/// [`sha_put`] with a query (an UploadPart's `partNumber` and `uploadId`).
fn sha_req(query: &str, payload: Payload, extra: &[(&str, &str)]) -> Owned {
    let mut headers = vec![("content-length", "5")];
    headers.extend_from_slice(extra);
    signed_with(
        "PUT",
        "s3.amazonaws.com",
        "/examplebucket/u.txt",
        query,
        &headers,
        payload,
        "s3",
        "us-east-1",
    )
    .0
}

/// `req` through the lb's order, `parse_head` → `verify` → `normalize` → `body_validator` → `body` in 2-byte reads →
/// `finish`: the final validation (the permit's content), or the first refusal with the step that made it. A refusal
/// at `normalize` or `body_validator` comes before any body byte.
fn sha_put_through(
    req: &Owned,
    body: &[u8],
) -> Result<nv_stx_s3::adapter::FinalValidation, (&'static str, S3Error)> {
    let a = adapter();
    let conn = Conn::example();
    let keys = Keys::new();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let head = wire(req);
    let p = a
        .parse_head(&conn.ctx(), &head)
        .map_err(|e| ("parse_head", e))?;
    let ev = a
        .verify(&p, &conn.ctx(), &keys, &t)
        .map_err(|e| ("verify", e))?;
    a.normalize(&p, &ev).map_err(|e| ("normalize", e))?;
    let mut v = a
        .body_validator(&p, &ev, &keys)
        .map_err(|e| ("body_validator", e))?;
    let d = drain(&mut v, body, 2, 3).map_err(|e| ("feed", e))?;
    assert_eq!(d.consumed, body.len());
    v.finish().map_err(|e| ("finish", e))
}

/// `req` through `parse_head` → `verify` → `body_validator` alone (no `normalize`): the validator's own re-check.
fn sha_validator(req: &Owned) -> Result<Box<dyn BodyValidator>, S3Error> {
    let a = adapter();
    let conn = Conn::example();
    let keys = Keys::new();
    let head = wire(req);
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let ev = a
        .verify(
            &p,
            &conn.ctx(),
            &keys,
            &now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS),
        )
        .unwrap();
    a.body_validator(&p, &ev, &keys)
}

/// q143 (a), (b): SEAM-07 INV-S3-20 and SEAM-03 OD-MD-33 (a). ALLOW: a signed `x-amz-checksum-sha256` matching the
/// body of an `UNSIGNED-PAYLOAD` PutObject is accepted; the permit digest is the SHA-256 the validator computed (the
/// value the header names), with no client checksum carried (validated, not stored); and no CRC-32C validator is
/// built for it (`ERR_INTERNAL`: a signed header makes the request not CRC-eligible, so the lb asks for SHA-256).
/// DENY: a body whose SHA-256 differs is `400 BadDigest` (`S3_CHECKSUM_MISMATCH`) at `finish`, so no final validation,
/// no permit, nothing published. PRESERVE: the same PutObject without the header still gets the CRC-32C validator.
#[test]
fn ct_s3_49_put_checksum_sha256_is_compared_under_the_sha256_validator() {
    let req = sha_put(Payload::Unsigned, &[("x-amz-checksum-sha256", HELLO_B64)]);
    let fin = sha_put_through(&req, b"hello").unwrap();
    assert_eq!(fin.decoded_length, 5);
    assert_eq!(fin.received_digest.as_sha256(), Some(&sha256(b"hello")));
    assert_eq!(
        common::hex(fin.received_digest.as_sha256().unwrap()),
        HELLO_SHA256_HEX_OF_HELLO,
        "the permit digest is the header's value (independent oracle)"
    );
    assert_eq!(fin.received_digest.as_crc32c(), None);
    assert!(fin.checksum.is_none(), "validated, not stored");
    assert_eq!(code(&crc_validator(&req).err().unwrap()), "ERR_INTERNAL");
    // PRESERVE: without the header, the CRC-32C validator still serves the same PUT
    let plain = sha_put(Payload::Unsigned, &[]);
    assert!(crc_validator(&plain).is_ok());
    // DENY (b)
    let (step, e) = sha_put_through(&req, b"hellp").unwrap_err();
    assert_eq!((step, code(&e)), ("finish", "S3_CHECKSUM_MISMATCH"));
    assert_eq!(rendered(&e), (400, "BadDigest".into()));
}

/// q143 (c): DENY: an `x-amz-checksum-sha256` that is not standard base64 of exactly 32 bytes (bad base64, 31 bytes,
/// 33 bytes, unpadded) or is sent twice is `400 InvalidDigest` (`S3_DIGEST_MALFORMED`) at `normalize`, before any body
/// byte, and the validator refuses it the same way. PRESERVE: the well-formed value is accepted (previous test).
#[test]
fn ct_s3_49_put_checksum_sha256_malformed_is_invalid_digest() {
    let cases: [(&str, Vec<(&str, &str)>); 5] = [
        ("bad base64", vec![("x-amz-checksum-sha256", "not base64!")]),
        (
            "31 bytes",
            vec![(
                "x-amz-checksum-sha256",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ==",
            )],
        ),
        (
            "33 bytes",
            vec![(
                "x-amz-checksum-sha256",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB",
            )],
        ),
        (
            "unpadded",
            vec![("x-amz-checksum-sha256", HELLO_B64.trim_end_matches('='))],
        ),
        (
            "two headers",
            vec![
                ("x-amz-checksum-sha256", HELLO_B64),
                ("x-amz-checksum-sha256", HELLO_B64),
            ],
        ),
    ];
    for (what, extra) in cases {
        let req = sha_put(Payload::Unsigned, &extra);
        let (step, e) = sha_put_through(&req, b"hello").unwrap_err();
        assert_eq!(
            (step, code(&e)),
            ("normalize", "S3_DIGEST_MALFORMED"),
            "{what}"
        );
        assert_eq!(rendered(&e), (400, "InvalidDigest".into()), "{what}");
        let e = sha_validator(&req).err().unwrap();
        assert_eq!(code(&e), "S3_DIGEST_MALFORMED", "{what}: the validator");
    }
}

/// q143 (d), the deny half: SEAM-07 INV-S3-02. An `x-amz-checksum-sha256` outside SignedHeaders is refused before any
/// body byte (`403 SignatureDoesNotMatch`, SigV4 `SignedHeaderMissing`, as an unsigned copy source is), at
/// `normalize`, and the validator refuses it the same way; a matching value does not help. ALLOW: the same request
/// with the header signed is accepted (the previous tests).
#[test]
fn ct_s3_49_put_checksum_sha256_unsigned_is_403() {
    let mut req = sha_put(Payload::Unsigned, &[]);
    req.headers.push((
        b"x-amz-checksum-sha256".to_vec(),
        HELLO_B64.as_bytes().to_vec(),
    ));
    let (step, e) = sha_put_through(&req, b"hello").unwrap_err();
    assert_eq!((step, code(&e)), ("normalize", "S3_SIGNATURE_MISMATCH"));
    assert_eq!(rendered(&e), (403, "SignatureDoesNotMatch".into()));
    assert_eq!(
        code(&sha_validator(&req).err().unwrap()),
        "S3_SIGNATURE_MISMATCH"
    );
    // the allow half, on the same body and value
    let signed = sha_put(Payload::Unsigned, &[("x-amz-checksum-sha256", HELLO_B64)]);
    assert!(sha_put_through(&signed, b"hello").is_ok());
}

/// q143 (e): a signed payload (`x-amz-content-sha256` the body's hex SHA-256) with a signed `x-amz-checksum-sha256`
/// compares both. ALLOW: both matching is accepted with the SHA-256 permit digest. DENY: a header naming another
/// digest is `400 BadDigest`, though the signed payload hash matches; a body matching neither is refused by the signed
/// payload hash first (`400 XAmzContentSHA256Mismatch`).
#[test]
fn ct_s3_49_put_checksum_sha256_with_a_signed_payload_compares_both() {
    let payload = || Payload::Sha256Hex(HELLO_SHA256_HEX_OF_HELLO.into());
    let ok = sha_put(payload(), &[("x-amz-checksum-sha256", HELLO_B64)]);
    let fin = sha_put_through(&ok, b"hello").unwrap();
    assert_eq!(fin.received_digest.as_sha256(), Some(&sha256(b"hello")));
    let bad = sha_put(payload(), &[("x-amz-checksum-sha256", HELLP_B64)]);
    let (step, e) = sha_put_through(&bad, b"hello").unwrap_err();
    assert_eq!((step, code(&e)), ("finish", "S3_CHECKSUM_MISMATCH"));
    assert_eq!(rendered(&e), (400, "BadDigest".into()));
    let (step, e) = sha_put_through(&ok, b"hellp").unwrap_err();
    assert_eq!((step, code(&e)), ("finish", "S3_CONTENT_SHA256_MISMATCH"));
}

/// q143 (f), (g): SEAM-07 INV-S3-22. DENY, still `501 NotImplemented` (`S3_HEADER_UNSUPPORTED`), each signed and
/// before any body byte: the header on UploadPart, CreateMultipartUpload, CopyObject and UploadPartCopy; another
/// algorithm's header (`x-amz-checksum-crc32`) on PutObject; the header on an aws-chunked
/// `STREAMING-UNSIGNED-PAYLOAD-TRAILER` PutObject; `x-amz-sdk-checksum-algorithm: CRC32` beside the header. ALLOW:
/// `x-amz-sdk-checksum-algorithm: SHA256` beside the header. PRESERVE: each refused request without the header.
#[test]
fn ct_s3_49_put_checksum_sha256_is_served_on_put_object_only() {
    use nv_stx_cp_021_s3::adapter::{copy_object_args, upload_part_copy_args};
    const SUM: (&str, &str) = ("x-amz-checksum-sha256", HELLO_B64);
    let not_implemented = |what: &str, r: Result<_, (&'static str, S3Error)>| {
        let (step, e) = r.err().unwrap_or_else(|| panic!("{what}: accepted"));
        assert_eq!(
            (step, code(&e)),
            ("normalize", "S3_HEADER_UNSUPPORTED"),
            "{what}"
        );
        assert_eq!(rendered(&e), (501, "NotImplemented".into()), "{what}");
    };
    // UploadPart
    let part = "partNumber=7&uploadId=up_0123456789abcdefghjkmnpqrs";
    not_implemented(
        "UploadPart",
        sha_put_through(&sha_req(part, Payload::Unsigned, &[SUM]), b"hello"),
    );
    let w = wire(&sha_req(part, Payload::Unsigned, &[]));
    let a = adapter();
    let conn = Conn::example();
    let keys = Keys::new();
    let t = now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS);
    let p = a.parse_head(&conn.ctx(), &w).unwrap();
    assert_eq!(p.op(), S3OperationId::UploadPart);
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    assert!(
        a.normalize(&p, &ev).is_ok(),
        "UploadPart without the header"
    );
    // the validator refuses an UploadPart's header too, should one reach it
    let w = wire(&sha_req(part, Payload::Unsigned, &[SUM]));
    let p = a.parse_head(&conn.ctx(), &w).unwrap();
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    assert_eq!(
        code(&a.body_validator(&p, &ev, &keys).err().unwrap()),
        "S3_HEADER_UNSUPPORTED"
    );
    // CreateMultipartUpload
    let create = |extra: &[(&str, &str)]| {
        signed_with(
            "POST",
            "s3.amazonaws.com",
            "/examplebucket/u.txt",
            "uploads",
            extra,
            Payload::Unsigned,
            "s3",
            "us-east-1",
        )
        .0
    };
    let w = wire(&create(&[SUM]));
    let p = a.parse_head(&conn.ctx(), &w).unwrap();
    assert_eq!(p.op(), S3OperationId::CreateMultipartUpload);
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    let e = a.normalize(&p, &ev).unwrap_err();
    assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "CreateMultipartUpload");
    let w = wire(&create(&[]));
    let p = a.parse_head(&conn.ctx(), &w).unwrap();
    let ev = a.verify(&p, &conn.ctx(), &keys, &t).unwrap();
    assert!(
        a.normalize(&p, &ev).is_ok(),
        "CreateMultipartUpload without"
    );
    // CopyObject and UploadPartCopy, through their head checks
    type Check = fn(&ParsedRequest<'_>) -> Result<(), S3Error>;
    let copy: Check = |p| copy_object_args(p).map(drop);
    let part_copy: Check = |p| upload_part_copy_args(p).map(drop);
    for (what, query, check) in [
        ("CopyObject", "", copy),
        ("UploadPartCopy", part, part_copy),
    ] {
        let req = |extra: &[(&str, &str)]| {
            let mut headers = vec![
                ("content-length", "0"),
                ("x-amz-copy-source", "/examplebucket/src"),
            ];
            headers.extend_from_slice(extra);
            wire(
                &signed_with(
                    "PUT",
                    "s3.amazonaws.com",
                    "/examplebucket/u.txt",
                    query,
                    &headers,
                    Payload::Unsigned,
                    "s3",
                    "us-east-1",
                )
                .0,
            )
        };
        let w = req(&[SUM]);
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        let e = check(&p).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{what}");
        assert_eq!(rendered(&e), (501, "NotImplemented".into()), "{what}");
        let w = req(&[]);
        let p = a.parse_head(&conn.ctx(), &w).unwrap();
        assert!(check(&p).is_ok(), "{what} without the header");
    }
    // another algorithm's header on a whole PutObject
    not_implemented(
        "x-amz-checksum-crc32",
        sha_put_through(
            &sha_put(Payload::Unsigned, &[("x-amz-checksum-crc32", "NhCmhg==")]),
            b"hello",
        ),
    );
    // the header form on an aws-chunked trailer PutObject; PRESERVE: the trailer request without it
    let body = unsigned_trailer_body("x-amz-checksum-crc32c", HELLO_CRC32C);
    let streaming = unsigned_trailer_request(
        "",
        "CRC32C",
        body.len(),
        &[("x-amz-checksum-sha256", HELLO_SHA256_B64)],
    );
    not_implemented(
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
        sha_put_through(&streaming, &body),
    );
    assert_eq!(
        code(&sha_validator(&streaming).err().unwrap()),
        "S3_HEADER_UNSUPPORTED",
        "the validator re-checks the aws-chunked form"
    );
    let streaming = unsigned_trailer_request("", "CRC32C", body.len(), &[]);
    assert!(sha_put_through(&streaming, &body).is_ok());
    // (g) x-amz-sdk-checksum-algorithm beside the header
    let sdk = |alg: &'static str| {
        sha_put(
            Payload::Unsigned,
            &[SUM, ("x-amz-sdk-checksum-algorithm", alg)],
        )
    };
    let fin = sha_put_through(&sdk("SHA256"), b"hello").unwrap();
    assert_eq!(fin.received_digest.as_sha256(), Some(&sha256(b"hello")));
    not_implemented(
        "x-amz-sdk-checksum-algorithm: CRC32",
        sha_put_through(&sdk("CRC32"), b"hello"),
    );
}

/// SEAM-07 §3.6.1 and INV-S3-20, the signed trailer mode (deny + allow on the oracle's fixture). PRESERVE: the oracle's
/// request verifies as `Streaming { chunk_signed, trailer }`, normalizes to its decoded length with `x-amz-trailer`,
/// and its body completes with the decoded bytes, whole and in 1- and 7-byte reads. DENY: a flipped chunk signature
/// and a flipped trailer signature are `403 SignatureDoesNotMatch`; a wrong CRC32 under a valid trailer signature is
/// `400 BadDigest` and no final validation (so no permit, so nothing stored) is ever granted.
#[test]
fn ct_s3_49_the_signed_trailer_verifies_and_a_bad_chunk_or_trailer_signature_or_checksum_does_not()
{
    let req = signed_trailer_request();
    let good = signed_trailer_body(TR_CHUNKS, TR_GOOD_CRC32, TR_GOOD_SIG);
    assert_eq!(good.len(), 304);
    let (ev, _) = trailer_validator(&req);
    assert_eq!(ev.payload, SIGNED_TRAILER);
    let a = adapter();
    let head = wire(&req);
    let p = a.parse_head(&Conn::example().ctx(), &head).unwrap();
    let op = a.normalize(&p, &ev).unwrap();
    assert_eq!(
        op.body,
        BodyPlan::Relay {
            declared_length: 11
        }
    );
    for piece in [good.len(), 1, 7] {
        assert_eq!(run_trailer(&req, &good, piece).unwrap(), b"hello world");
    }
    let flip = |s: &str| {
        let first = if s.starts_with('0') { "1" } else { "0" };
        format!("{first}{}", &s[1..])
    };
    let chunk_flipped = flip(TR_CHUNKS[0]);
    let trailer_flipped = flip(TR_GOOD_SIG);
    for (what, body) in [
        (
            "chunk signature",
            signed_trailer_body([&chunk_flipped, TR_CHUNKS[1]], TR_GOOD_CRC32, TR_GOOD_SIG),
        ),
        (
            "trailer signature",
            signed_trailer_body(TR_CHUNKS, TR_GOOD_CRC32, &trailer_flipped),
        ),
        // the good signature over another value
        (
            "trailer value under the good signature",
            signed_trailer_body(TR_CHUNKS, TR_BAD_CRC32, TR_GOOD_SIG),
        ),
    ] {
        let e = run_trailer(&req, &body, 4_096).unwrap_err();
        assert_eq!(code(&e), "S3_CHUNK_SIGNATURE_MISMATCH", "{what}");
        assert_eq!(
            rendered(&e),
            (403, "SignatureDoesNotMatch".into()),
            "{what}"
        );
    }
    // a correctly signed wrong checksum: BadDigest, and finish never grants the final validation
    let bad = signed_trailer_body(TR_CHUNKS, TR_BAD_CRC32, TR_BAD_SIG);
    let (_, mut v) = trailer_validator(&req);
    let e = drain(&mut v, &bad, 4_096, 7).unwrap_err();
    assert_eq!(code(&e), "S3_CHECKSUM_MISMATCH");
    assert_eq!(rendered(&e), (400, "BadDigest".into()));
    assert_eq!(code(&v.finish().unwrap_err()), "S3_INCOMPLETE_BODY");
    // signed chunks with no trailer signature line (shorter than the signed Content-Length; refused at the blank line)
    let no_signature = format!(
        "b;chunk-signature={}\r\nhello world\r\n0;chunk-signature={}\r\nx-amz-checksum-crc32:{TR_GOOD_CRC32}\r\n\r\n",
        TR_CHUNKS[0], TR_CHUNKS[1]
    );
    let (_, mut v) = trailer_validator(&req);
    let e = drain(&mut v, no_signature.as_bytes(), 4_096, 7).unwrap_err();
    assert_eq!(code(&e), "S3_CHUNK_FRAMING_INVALID");
}

/// SEAM-07 §3.6.1, the stock aws-cli default (`STREAMING-UNSIGNED-PAYLOAD-TRAILER`, botocore's wire form). PRESERVE:
/// CRC32, CRC32C and SHA256 trailers with their `x-amz-sdk-checksum-algorithm` verify, normalize and complete with the
/// decoded bytes. DENY on the same fixture: a wrong value is `400 BadDigest` with no final validation; a trailer line
/// naming another algorithm than `x-amz-trailer`, a chunk extension, and a malformed base64 value are
/// `400 InvalidRequest` framing refusals.
#[test]
fn ct_s3_49_the_unsigned_trailer_checksums_are_compared_and_a_mismatch_is_bad_digest() {
    for (alg, value) in [
        ("CRC32", TR_GOOD_CRC32),
        ("CRC32C", HELLO_CRC32C),
        ("SHA256", HELLO_SHA256_B64),
    ] {
        let name = format!("x-amz-checksum-{}", alg.to_ascii_lowercase());
        let body = unsigned_trailer_body(&name, value);
        let req = unsigned_trailer_request("", alg, body.len(), &[]);
        let (ev, _) = trailer_validator(&req);
        assert_eq!(ev.payload, UNSIGNED_TRAILER, "{alg}");
        let a = adapter();
        let head = wire(&req);
        let p = a.parse_head(&Conn::example().ctx(), &head).unwrap();
        let op = a.normalize(&p, &ev).unwrap();
        assert_eq!(
            op.body,
            BodyPlan::Relay {
                declared_length: 11
            },
            "{alg}"
        );
        for piece in [body.len(), 1, 5] {
            assert_eq!(
                run_trailer(&req, &body, piece).unwrap(),
                b"hello world",
                "{alg}"
            );
        }
        // DENY: the other algorithm's value under this name (same length class for the CRCs)
        let wrong = if alg == "CRC32" {
            HELLO_CRC32C
        } else if alg == "CRC32C" {
            TR_GOOD_CRC32
        } else {
            "AAAAAA=="
        };
        let bad = unsigned_trailer_body(&name, wrong);
        let req = unsigned_trailer_request("", alg, bad.len(), &[]);
        let (_, mut v) = trailer_validator(&req);
        let e = drain(&mut v, &bad, 4_096, 7).unwrap_err();
        assert_eq!(code(&e), "S3_CHECKSUM_MISMATCH", "{alg}");
        assert_eq!(rendered(&e), (400, "BadDigest".into()), "{alg}");
        assert!(
            v.finish().is_err(),
            "{alg}: no final validation after a mismatch"
        );
    }
    for (what, body) in [
        (
            "trailer names another algorithm",
            unsigned_trailer_body("x-amz-checksum-crc32c", HELLO_CRC32C),
        ),
        (
            "chunk extension in unsigned mode",
            format!(
                "b;chunk-signature={}\r\nhello world\r\n0\r\nx-amz-checksum-crc32:{TR_GOOD_CRC32}\r\n\r\n",
                TR_CHUNKS[0]
            )
            .into_bytes(),
        ),
        (
            "non-canonical base64",
            unsigned_trailer_body("x-amz-checksum-crc32", "DUoRhR=="),
        ),
    ] {
        let req = unsigned_trailer_request("", "CRC32", body.len(), &[]);
        let (_, mut v) = trailer_validator(&req);
        let e = drain(&mut v, &body, 4_096, 7).unwrap_err();
        assert_eq!(code(&e), "S3_CHUNK_FRAMING_INVALID", "{what}");
        assert_eq!(rendered(&e), (400, "InvalidRequest".into()), "{what}");
    }
}

/// botocore's exact trailer PUT head (captured from aws-cli 1.46.3 / botocore 1.43.62 on the b1 bed, 6 November
/// 2026): `Transfer-Encoding: chunked`, `Expect: 100-continue`, no `Content-Length`.
fn botocore_trailer_request(alg: &str) -> Owned {
    let trailer = format!("x-amz-checksum-{}", alg.to_ascii_lowercase());
    signed_with(
        "PUT",
        "s3.amazonaws.com",
        "/examplebucket/u.txt",
        "",
        &[
            ("expect", "100-continue"),
            ("transfer-encoding", "chunked"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-trailer", trailer.as_str()),
            ("x-amz-decoded-content-length", "11"),
            ("x-amz-sdk-checksum-algorithm", alg),
        ],
        Payload::Sha256Hex("STREAMING-UNSIGNED-PAYLOAD-TRAILER".into()),
        "s3",
        "us-east-1",
    )
    .0
}

/// `aws` wrapped in HTTP/1.1 chunks of at most `size` bytes, then the last chunk and the empty trailer section.
fn te_wrap(aws: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for c in aws.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        out.extend_from_slice(c);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// SEAM-07 §3.6.1, the HTTP framing of the stock aws-cli PUT (the bed found it: before this, 411 MissingContentLength).
/// PRESERVE: the aws-chunked trailer body inside HTTP chunks (several chunk sizes, several read sizes) normalizes to the
/// decoded length and completes; the validator reports `is_done` only at the last HTTP chunk and consumes nothing past
/// it (a pipelined next head). DENY on the same fixture: a wrong CRC32 is `400 BadDigest`; an HTTP trailer field is a
/// malformed message (`400`); a body that ends before the last HTTP chunk gets no final validation.
#[test]
fn ct_s3_49_the_botocore_chunked_transfer_trailer_put_completes() {
    let req = botocore_trailer_request("CRC32");
    let aws = unsigned_trailer_body("x-amz-checksum-crc32", TR_GOOD_CRC32);
    let a = adapter();
    let (ev, _) = trailer_validator(&req);
    assert_eq!(ev.payload, UNSIGNED_TRAILER);
    let head = wire(&req);
    let p = a.parse_head(&Conn::example().ctx(), &head).unwrap();
    assert!(p.expect_continue());
    let op = a.normalize(&p, &ev).unwrap();
    assert_eq!(
        op.body,
        BodyPlan::Relay {
            declared_length: 11
        }
    );
    for size in [1, 7, aws.len()] {
        let body = te_wrap(&aws, size);
        for piece in [1, 5, body.len()] {
            let (_, mut v) = trailer_validator(&req);
            let mut pipelined = body.clone();
            pipelined.extend_from_slice(b"GET / HTTP/1.1\r\n");
            assert!(!v.is_done());
            let d = drain(&mut v, &pipelined, piece, 7).unwrap();
            assert!(v.is_done(), "size {size} piece {piece}");
            assert_eq!(d.consumed, body.len(), "size {size} piece {piece}");
            assert_eq!(d.decoded, b"hello world");
            let fin = v.finish().unwrap();
            assert_eq!(fin.decoded_length, 11);
            assert_eq!(
                fin.received_digest.as_sha256().map(|d| hex(d)).as_deref(),
                Some(HELLO_SHA256_HEX)
            );
        }
    }
    // DENY: a wrong checksum inside the HTTP chunks
    let bad = te_wrap(
        &unsigned_trailer_body("x-amz-checksum-crc32", HELLO_CRC32C),
        7,
    );
    let (_, mut v) = trailer_validator(&req);
    let e = drain(&mut v, &bad, 4_096, 7).unwrap_err();
    assert_eq!(code(&e), "S3_CHECKSUM_MISMATCH");
    assert_eq!(rendered(&e), (400, "BadDigest".into()));
    assert!(v.finish().is_err());
    // DENY: an HTTP trailer field is refused, never dropped
    let mut field = te_wrap(&aws, 7);
    field.truncate(field.len() - 2);
    field.extend_from_slice(b"x-amz-checksum-crc32: AAAAAA==\r\n\r\n");
    let (_, mut v) = trailer_validator(&req);
    let e = drain(&mut v, &field, 4_096, 7).unwrap_err();
    assert_eq!(code(&e), "ERR_MALFORMED_MESSAGE");
    assert_eq!(rendered(&e).0, 400);
    // DENY: the aws-chunked body complete but the last HTTP chunk missing: not done, no final validation
    let body = te_wrap(&aws, 7);
    let (_, mut v) = trailer_validator(&req);
    drain(&mut v, &body[..body.len() - 5], 4_096, 7).unwrap();
    assert!(!v.is_done());
    assert_eq!(code(&v.finish().unwrap_err()), "S3_INCOMPLETE_BODY");
}

/// The UploadPart half (XO 2026-11-06: UploadPart's normalization goes through the same trailer validator). An
/// UploadPart-classified request carrying the aws-cli default trailer gets the same `body_validator` as PutObject: the
/// validator keys on the verified payload mode only, never on the operation. #786's UploadPart normalizes through
/// `put_args`, which runs the same `trailer_algorithm` header checks. PRESERVE: the good CRC32 completes; DENY: a wrong
/// one is `400 BadDigest`.
#[test]
fn ct_s3_49_upload_part_bodies_go_through_the_same_trailer_validator() {
    let body = unsigned_trailer_body("x-amz-checksum-crc32", TR_GOOD_CRC32);
    let req = unsigned_trailer_request("partNumber=1&uploadId=u1", "CRC32", body.len(), &[]);
    let head = wire(&req);
    let p = adapter().parse_head(&Conn::example().ctx(), &head).unwrap();
    assert_eq!(p.op(), S3OperationId::UploadPart);
    assert_eq!(run_trailer(&req, &body, 3).unwrap(), b"hello world");
    let bad = unsigned_trailer_body("x-amz-checksum-crc32", HELLO_CRC32C);
    let req = unsigned_trailer_request("partNumber=1&uploadId=u1", "CRC32", bad.len(), &[]);
    let e = run_trailer(&req, &bad, 3).unwrap_err();
    assert_eq!(code(&e), "S3_CHECKSUM_MISMATCH");
    assert_eq!(rendered(&e), (400, "BadDigest".into()));
}

/// SEAM-07 §3.6.1 header rules (INV-S3-22). DENY: `x-amz-trailer` naming SHA1, or sent without a trailer
/// mode, and an `x-amz-sdk-checksum-algorithm` other than the trailer's, are `501`; a trailer mode without
/// `x-amz-trailer` is a framing refusal. PRESERVE: the matching pair normalizes, CRC64NVME included.
#[test]
fn ct_s3_49_trailer_headers_are_checked() {
    let a = adapter();
    let conn = Conn::new("ep", "ep");
    let norm = |payload: PayloadMode, extra: &[(&str, &str)]| {
        let mut headers = vec![
            ("Content-Length", "60"),
            ("Content-Encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "11"),
        ];
        headers.extend_from_slice(extra);
        let head = wire(&unverified("PUT", "ep", "/bk1/k", "", &headers));
        let p = a.parse_head(&conn.ctx(), &head).unwrap();
        a.normalize(&p, &evidence(payload))
    };
    let crc32 = ("x-amz-trailer", "x-amz-checksum-crc32");
    assert!(
        norm(
            UNSIGNED_TRAILER,
            &[crc32, ("x-amz-sdk-checksum-algorithm", "CRC32")]
        )
        .is_ok()
    );
    assert!(
        norm(
            SIGNED_TRAILER,
            &[("x-amz-trailer", "x-amz-checksum-sha256")]
        )
        .is_ok()
    );
    // the current SDK default (aws-cli 2.31.35)
    assert!(
        norm(
            UNSIGNED_TRAILER,
            &[
                ("x-amz-trailer", "x-amz-checksum-crc64nvme"),
                ("x-amz-sdk-checksum-algorithm", "CRC64NVME")
            ]
        )
        .is_ok()
    );
    for (payload, extra) in [
        (
            UNSIGNED_TRAILER,
            vec![("x-amz-trailer", "x-amz-checksum-sha1")],
        ),
        (
            UNSIGNED_TRAILER,
            vec![(
                "x-amz-trailer",
                "x-amz-checksum-crc32,x-amz-checksum-sha256",
            )],
        ),
        (
            UNSIGNED_TRAILER,
            vec![crc32, ("x-amz-sdk-checksum-algorithm", "CRC32C")],
        ),
        (
            UNSIGNED_TRAILER,
            vec![crc32, ("x-amz-checksum-crc32", "DUoRhQ==")],
        ),
        (STREAMING, vec![crc32]),
        (STREAMING, vec![("x-amz-sdk-checksum-algorithm", "CRC32")]),
    ] {
        let e = norm(payload, &extra).unwrap_err();
        assert_eq!(code(&e), "S3_HEADER_UNSUPPORTED", "{payload:?} {extra:?}");
        assert_eq!(rendered(&e), (501, "NotImplemented".into()));
    }
    for extra in [vec![], vec![crc32, crc32]] {
        let e = norm(UNSIGNED_TRAILER, &extra).unwrap_err();
        assert_eq!(code(&e), "S3_CHUNK_FRAMING_INVALID", "{extra:?}");
    }
}

/// The trait identifies the adapter: the digest and instance generation it was built with (reporting, not
/// enforcement: the kernel compares the evidence with its own configured value).
#[test]
fn ct_s3_49_adapter_reports_its_digest_and_generation() {
    let a = adapter();
    assert_eq!(a.adapter_digest(), ArtifactDigest([7u8; 32]));
    assert_eq!(a.instance_generation().get(), 3);
    let boxed: Box<dyn S3ProtocolAdapter> = Box::new(adapter());
    assert_eq!(boxed.instance_generation().get(), 3);
}

// ---------------------------------------------------------------- S4.3 row 45: x-amz-checksum-crc32c on UploadPart

/// CRC-32C("hello") 0x9A71BB4C and CRC-32C("hellp") 0xD43C4007, standard base64 of the big-endian bytes (a bitwise
/// Python CRC-32C, reflected 0x82F63B78, independent of crc_fast).
const HELLO_PART_CRC32C: &str = "mnG7TA==";
const HELLP_PART_CRC32C: &str = "1DxABw==";
/// An UploadPart's query on the example endpoint.
const PART_QUERY: &str = "partNumber=7&uploadId=up_0123456789abcdefghjkmnpqrs";

/// The checksum algorithm the lb hands storage for `req` (`part_checksum_algorithm`, after `verify`).
fn part_alg(req: &Owned) -> Option<nv_stx_cp_021_s3::checksum::Algorithm> {
    let a = adapter();
    let conn = Conn::example();
    let keys = Keys::new();
    let head = wire(req);
    let p = a.parse_head(&conn.ctx(), &head).unwrap();
    let ev = a
        .verify(
            &p,
            &conn.ctx(),
            &keys,
            &now(EXAMPLE_TIME_MS, EXAMPLE_TIME_MS),
        )
        .unwrap();
    nv_stx_cp_021_s3::adapter::part_checksum_algorithm(&p, &ev).unwrap()
}

/// S4.3 row 45 (the pinned mc RELEASE.2025-08-13T08-35-41Z signs `x-amz-checksum-crc32c` on every UploadPart, with
/// `UNSIGNED-PAYLOAD`), SEAM-07 INV-S3-20 and INV-S3-22. ALLOW (red on main: `501 S3_HEADER_UNSUPPORTED` at
/// `normalize`): the signed header matching the part normalizes as UploadPart, its CRC-32C is compared at `finish`, and
/// the matched value is the part's checksum (CRC32C, the header's 4 bytes) for storage to keep, under both the SHA-256
/// validator and the bit-18 CRC-32C one (whose own digest is the compared value); the lb names CRC32C to storage, which
/// refuses it on an upload that requested another algorithm. An `x-amz-sdk-checksum-algorithm: CRC32C` beside it is
/// accepted. DENY: a part whose CRC-32C differs is `400 BadDigest` (`S3_CHECKSUM_MISMATCH`) at `finish`, under both
/// validators: no final validation, so no permit and nothing stored. PRESERVE: the same part without the header carries
/// no checksum and no algorithm.
#[test]
fn ct_s3_49_upload_part_checksum_crc32c_is_compared_and_kept() {
    let req = sha_req(
        PART_QUERY,
        Payload::Unsigned,
        &[("x-amz-checksum-crc32c", HELLO_PART_CRC32C)],
    );
    let fin = sha_put_through(&req, b"hello").unwrap();
    assert_eq!(fin.decoded_length, 5);
    assert_eq!(fin.received_digest.as_sha256(), Some(&sha256(b"hello")));
    let kept = fin.checksum.expect("the part's checksum");
    assert_eq!(kept.algorithm, "CRC32C");
    assert_eq!(kept.value(), &[0x9A, 0x71, 0xBB, 0x4C]);
    assert_eq!(
        part_alg(&req),
        Some(nv_stx_cp_021_s3::checksum::Algorithm::Crc32c)
    );
    // the bit-18 validator compares its own CRC-32C
    let mut v = crc_validator(&req).unwrap();
    drain(&mut v, b"hello", 2, 3).unwrap();
    let fin = v.finish().unwrap();
    assert_eq!(fin.received_digest.as_crc32c(), Some(0x9A71_BB4C));
    assert_eq!(
        fin.checksum.expect("kept").value(),
        &[0x9A, 0x71, 0xBB, 0x4C]
    );
    // the SDK's statement of the algorithm beside it
    let sdk = sha_req(
        PART_QUERY,
        Payload::Unsigned,
        &[
            ("x-amz-checksum-crc32c", HELLO_PART_CRC32C),
            ("x-amz-sdk-checksum-algorithm", "CRC32C"),
        ],
    );
    assert!(sha_put_through(&sdk, b"hello").unwrap().checksum.is_some());
    // DENY: a mismatch stores nothing, under either validator
    let (step, e) = sha_put_through(&req, b"hellp").unwrap_err();
    assert_eq!((step, code(&e)), ("finish", "S3_CHECKSUM_MISMATCH"));
    assert_eq!(rendered(&e), (400, "BadDigest".into()));
    let mut v = crc_validator(&req).unwrap();
    drain(&mut v, b"hellp", 2, 3).unwrap();
    assert_eq!(code(&v.finish().unwrap_err()), "S3_CHECKSUM_MISMATCH");
    let other = sha_req(
        PART_QUERY,
        Payload::Unsigned,
        &[("x-amz-checksum-crc32c", HELLP_PART_CRC32C)],
    );
    let (step, e) = sha_put_through(&other, b"hello").unwrap_err();
    assert_eq!((step, code(&e)), ("finish", "S3_CHECKSUM_MISMATCH"));
    // PRESERVE
    let plain = sha_req(PART_QUERY, Payload::Unsigned, &[]);
    assert!(
        sha_put_through(&plain, b"hello")
            .unwrap()
            .checksum
            .is_none()
    );
    assert_eq!(part_alg(&plain), None);
}

/// S4.3 row 45, the deny half (SEAM-07 INV-S3-02, INV-S3-22). DENY, each before any body byte: the header outside
/// SignedHeaders is `403 SignatureDoesNotMatch`; a value that is not base64 of exactly 4 bytes, or the header twice, is
/// `400 InvalidDigest`; every other algorithm's header form on UploadPart (SHA1, CRC32, CRC64NVME, SHA256) stays `501`,
/// as does an `x-amz-sdk-checksum-algorithm` naming another algorithm beside the CRC32C header, and the CRC32C header
/// on a PutObject (served on UploadPart only). ALLOW: the signed, well-formed header on the same part (previous test).
#[test]
fn ct_s3_49_upload_part_checksum_crc32c_refusals() {
    let mut unsigned = sha_req(PART_QUERY, Payload::Unsigned, &[]);
    unsigned.headers.push((
        b"x-amz-checksum-crc32c".to_vec(),
        HELLO_PART_CRC32C.as_bytes().to_vec(),
    ));
    let (step, e) = sha_put_through(&unsigned, b"hello").unwrap_err();
    assert_eq!((step, code(&e)), ("normalize", "S3_SIGNATURE_MISMATCH"));
    assert_eq!(rendered(&e), (403, "SignatureDoesNotMatch".into()));
    for (what, extra) in [
        ("bad base64", vec![("x-amz-checksum-crc32c", "not base64!")]),
        ("3 bytes", vec![("x-amz-checksum-crc32c", "AAAA")]),
        ("5 bytes", vec![("x-amz-checksum-crc32c", "AAAAAAA=")]),
        (
            "two headers",
            vec![
                ("x-amz-checksum-crc32c", HELLO_PART_CRC32C),
                ("x-amz-checksum-crc32c", HELLO_PART_CRC32C),
            ],
        ),
    ] {
        let req = sha_req(PART_QUERY, Payload::Unsigned, &extra);
        let (step, e) = sha_put_through(&req, b"hello").unwrap_err();
        assert_eq!(
            (step, code(&e)),
            ("normalize", "S3_DIGEST_MALFORMED"),
            "{what}"
        );
        assert_eq!(rendered(&e), (400, "InvalidDigest".into()), "{what}");
    }
    let not_implemented = |what: &str, query: &str, extra: &[(&str, &str)]| {
        let req = sha_req(query, Payload::Unsigned, extra);
        let (step, e) = sha_put_through(&req, b"hello").unwrap_err();
        assert_eq!(
            (step, code(&e)),
            ("normalize", "S3_HEADER_UNSUPPORTED"),
            "{what}"
        );
        assert_eq!(rendered(&e), (501, "NotImplemented".into()), "{what}");
    };
    not_implemented(
        "sha1",
        PART_QUERY,
        &[("x-amz-checksum-sha1", "qvTGHdzF6KLavt4PO0gs2a6pQ00=")],
    );
    not_implemented("crc32", PART_QUERY, &[("x-amz-checksum-crc32", "NhCmhg==")]);
    not_implemented(
        "crc64nvme",
        PART_QUERY,
        &[("x-amz-checksum-crc64nvme", "AAAAAAAAAAA=")],
    );
    not_implemented(
        "sha256",
        PART_QUERY,
        &[("x-amz-checksum-sha256", HELLO_B64)],
    );
    not_implemented(
        "sdk CRC32 beside",
        PART_QUERY,
        &[
            ("x-amz-checksum-crc32c", HELLO_PART_CRC32C),
            ("x-amz-sdk-checksum-algorithm", "CRC32"),
        ],
    );
    not_implemented(
        "PutObject",
        "",
        &[("x-amz-checksum-crc32c", HELLO_PART_CRC32C)],
    );
}
