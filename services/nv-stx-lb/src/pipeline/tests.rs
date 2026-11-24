//! CT-S3-50 (SEAM-07 0.7 §10; WP-D0-16 P5-3d-2 plan §3): the lb's S3 front end, both halves of every rule on one
//! fixture. The pipeline runs on a real storage session against the in-process acceptor (`session/acceptor.rs`), whose
//! META answers come from the storage double (`double.rs`, SEAM-03's own encoders, keyed by the envelope's namespace);
//! the connection rules run over real rustls on loopback with the fixture `tls.s3` acceptor of `serve/tests.rs`.
//!
//! Oracles, none of them the code under test: requests are signed by nv-stx4's independent AWS SigV4 client signer
//! (`nv_stx_scenarios::sigv4`, #347), and kSigning is derived by `double::k_signing` with aws-lc-rs HMAC; the expected
//! S3 codes and statuses are SEAM-07 §3.23's, written here as literals; byte comparisons are of two rendered responses.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use nv_stx_auth::decision::{ChoiceError, EvaluatorChoice};
use nv_stx_errors::{NvStxError, auz, dm, err};
use nv_stx_kernel_clock::{self as kernel_clock, KernelClockReading};
use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_metadata::lb_adapter::{CredentialAnswer, LookupCredential, SigningKey};
use nv_stx_s3::adapter::ParsedRequest;
use nv_stx_scenarios::sigv4::{Credentials, Payload, Request, SigningParams, UriMode, sign};
use nv_stx_types::generation::{CredentialGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    CredentialId, EndpointId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId, RequestKind,
    TenantId,
};
use nv_stx_types::{ArtifactDigest, CredentialRef, NamespaceScope};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::double::{self, Cred, CredState, Double, Sel};
use super::*;
use crate::serve::gate::{Gate, Limits};
use crate::serve::respond::Entropy;
use crate::serve::tests::{NAME, acceptor, connector, name};
use crate::session::tests::acceptor::{Script, StorageId};
use crate::session::tests::{case, with_streams};

// S4.6 tagging slice 2: its own file, a child of this module so it reuses these helpers
#[path = "legal_hold_tests.rs"]
mod legal_hold_tests;
#[path = "retention_tests.rs"]
mod retention_tests;
#[path = "tag_write_tests.rs"]
mod tag_write_tests;
// S4.7: the namespace identity mappings, a child of this module so it reuses these helpers
#[path = "identity_mapping_tests.rs"]
mod identity_mapping_tests;
// S4.7 (WP-D3-07): a bucket folder's security descriptor, likewise a child of this module
#[path = "folder_security_tests.rs"]
mod folder_security_tests;
// S4.7: the folder ACL layer of GetObject and HeadObject (SEAM-14 §3.10 L3), likewise a child of this module
#[path = "windows_get_tests.rs"]
mod windows_get_tests;

// S1.23 P11: the front end over a directory from the signed metadata catalog (nv-stx8's F1-F3), reusing these helpers
#[path = "catalog_tests.rs"]
mod catalog_tests;

// S3.10 slice 3: the lb-side isolation probes from the put.admit gate worker, reusing these helpers
#[cfg(feature = "dev-worker")]
#[path = "s310_lb_gate_tests.rs"]
mod s310_lb_gate_tests;

const T: [u8; 16] = [0x11; 16];
/// The namespace the endpoint binds.
const A: [u8; 16] = [0x22; 16];
/// Another namespace of the same tenant.
const B: [u8; 16] = [0x23; 16];
const EP: [u8; 16] = [0x31; 16];
const OWNER: [u8; 16] = [0x51; 16];
const OTHER: [u8; 16] = [0x52; 16];
const REGION: &str = "us-east-1";
const OWNER_KEY: &str = "AKIDBEDOWNER0000001";
const OTHER_KEY: &str = "AKIDBEDOTHER0000001";
const UNKNOWN_KEY: &str = "AKIDBEDUNKNOWN00001";
const REVOKED_KEY: &str = "AKIDBEDREVOKED00001";
/// An active key of the owner that exists only in namespace B.
const FOREIGN_KEY: &str = "AKIDBEDFOREIGN00001";
/// The owner's key restricted to bucket `own` and `s3:GetObject`.
const GET_ONLY_KEY: &str = "AKIDBEDGETONLY00001";
/// The owner's key restricted to empty lists (matches nothing).
const EMPTY_KEY: &str = "AKIDBEDEMPTYRS00001";
const SECRET: &str = "bed-owner-secret-key-0001";
const OTHER_SECRET: &str = "bed-other-secret-key-0001";

fn creds() -> Vec<Cred> {
    let c = |akid: &str, secret: &str, principal, namespace, state| Cred {
        akid: akid.into(),
        secret: secret.into(),
        principal,
        namespace,
        state,
    };
    vec![
        c(OWNER_KEY, SECRET, OWNER, A, CredState::Active),
        c(OTHER_KEY, OTHER_SECRET, OTHER, A, CredState::Active),
        c(REVOKED_KEY, SECRET, OWNER, A, CredState::Revoked),
        c(FOREIGN_KEY, SECRET, OWNER, B, CredState::Active),
        c(GET_ONLY_KEY, SECRET, OWNER, A, CredState::Active),
        c(EMPTY_KEY, SECRET, OWNER, A, CredState::Active),
    ]
}

/// `own` and `own2` in A (the caller's), `b` in B only (owned by the caller there too).
fn buckets() -> Vec<([u8; 16], Vec<u8>, [u8; 16])> {
    vec![
        (A, b"own".to_vec(), OWNER),
        (A, b"own2".to_vec(), OWNER),
        (B, b"b".to_vec(), OWNER),
    ]
}

fn world() -> Double {
    let mut d = Double::new(creds(), buckets());
    d.restrictions = vec![
        (
            GET_ONLY_KEY.into(),
            vec![double::bucket_id(&A, b"own")],
            vec!["s3:GetObject".into()],
        ),
        (EMPTY_KEY.into(), Vec::new(), Vec::new()),
    ];
    d
}

/// The endpoint file text binding `alias` to namespace `ns` (the format of `endpoint.rs`).
fn endpoint_file(alias: &str, ns: [u8; 16]) -> String {
    format!(
        "# a bed endpoint\nschema = \"nv-stx.lb-endpoints.v1\"\n\n[[endpoint]]\nalias = \"{alias}\"\nendpoint = \"{}\"\n\
         generation = 1\ntenant = \"{}\"\nnamespace = \"{}\"\nsigning_region = \"{REGION}\"\nstate = \"active\"\n\
         profile_id = \"{}\"\nprofile_version = 1\npolicy_generation = 4\nnamespace_epoch = 2\nstorage_format_version = 1\n",
        EndpointId::from_bytes(EP).unwrap(),
        TenantId::from_bytes(T).unwrap(),
        NamespaceId::from_bytes(ns).unwrap(),
        NamespaceProfileId::from_bytes([0x33; 16]).unwrap(),
    )
}

fn directory(alias: &str) -> EndpointDirectory {
    EndpointDirectory::parse(&endpoint_file(alias, A)).expect("the fixture directory")
}

fn node() -> NodeId {
    NodeId::from_bytes([0x5A; 16]).unwrap()
}

/// Days since the epoch as (year, month, day) (H. Hinnant's civil_from_days).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap();
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap();
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `x-amz-date` of the host clock now plus `offset_ms`.
fn amz_date(offset_ms: i64) -> String {
    let ms = i64::try_from(crate::admission::system_now_ms().unwrap()).unwrap() + offset_ms;
    let s = ms.div_euclid(1000);
    let (y, mo, d) = civil(s.div_euclid(86_400));
    let t = s.rem_euclid(86_400);
    format!(
        "{y:04}{mo:02}{d:02}T{:02}{:02}{:02}Z",
        t / 3600,
        t / 60 % 60,
        t % 60
    )
}

/// A request head signed by the independent client signer for `akid`/`secret` at host-clock time + `offset_ms`.
#[allow(clippy::too_many_arguments)]
fn signed_at(
    method: &'static str,
    host: &str,
    path: &str,
    extra: &[(&str, &str)],
    akid: &str,
    secret: &str,
    offset_ms: i64,
) -> Vec<u8> {
    signed_query_at(method, host, path, "", extra, akid, secret, offset_ms)
}

/// [`signed_at`] with a query string, as sent (empty: none).
#[allow(clippy::too_many_arguments)]
fn signed_query_at(
    method: &'static str,
    host: &str,
    path: &str,
    query: &str,
    extra: &[(&str, &str)],
    akid: &str,
    secret: &str,
    offset_ms: i64,
) -> Vec<u8> {
    let mut headers: Vec<(String, String)> = vec![("host".into(), host.into())];
    headers.extend(
        extra
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned())),
    );
    let date = amz_date(offset_ms);
    let s = sign(
        &Request {
            method,
            path,
            query,
            headers: &headers,
            payload: Payload::Unsigned,
        },
        &SigningParams {
            region: REGION,
            service: "s3",
            amz_date: &date,
            uri_mode: UriMode::S3,
            content_sha256_header: true,
            omit_session_token: false,
        },
        &Credentials::new(akid, secret),
    )
    .expect("signed");
    let wire_path = s.canonical_request.split('\n').nth(1).unwrap().to_owned();
    let sep = if query.is_empty() { "" } else { "?" };
    let mut b = format!("{method} {wire_path}{sep}{query} HTTP/1.1\r\n").into_bytes();
    for (n, v) in headers.iter().chain(s.added_headers.iter()) {
        b.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    b.extend_from_slice(format!("Authorization: {}\r\n\r\n", s.authorization_header).as_bytes());
    b
}

fn signed(method: &'static str, path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    signed_at(method, NAME, path, extra, OWNER_KEY, SECRET, 0)
}

fn get_own() -> Vec<u8> {
    signed("GET", "/own/k", &[])
}

fn mint() -> RequestId {
    nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Lb, RequestKind>(&mut Entropy::new()).unwrap()
}

fn facts(sni: &str) -> ConnFacts {
    ConnFacts {
        sni: sni.to_owned(),
        source: SourceAddr::V4([127, 0, 0, 1], 40_000),
        resumed: false,
    }
}

fn pipeline(
    dir: EndpointDirectory,
    clock: bool,
    client: crate::session::streams::Client,
) -> Pipeline {
    let clock =
        clock.then(|| HeadClock::Bed(BedClock::admit("dev-bed", node()).expect("the bed clock")));
    pipeline_clocked(dir, clock, client)
}

/// [`pipeline`] with any producer (or none).
fn pipeline_clocked(
    dir: EndpointDirectory,
    clock: Option<HeadClock>,
    client: crate::session::streams::Client,
) -> Pipeline {
    Pipeline {
        adapter: Cp021Adapter::new(ArtifactDigest([7; 32]), NonZeroU64::MIN),
        endpoints: dir,
        clock,
        meta: MetaClient::new(client),
        policy_cache: authz::PolicyCache::default(),
        bucket_hints: authz::BucketHints::default(),
        holder_hints: super::holder_hint::HolderHints::default(),
        keys: LbSigningKeyProvider::new(authn::CacheOnly, BoottimeClock),
        config_generation: NonZeroU64::new(3).unwrap(),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0x5C; 16]).unwrap(),
        exec: None,
        direct: None,
        direct_read: None,
        gate: None,
        stage: super::stage::LbStage::default(),
        metering: super::metering::MeterSlot::default(),
        s3_metrics: Arc::new(super::s3_metrics::S3RequestMetrics::new()),
        warns: &super::warn_gate::PRE_AUTH,
        probe: Probe::default(),
    }
}

fn script(s: &StorageId, d: &Arc<Double>) -> Script {
    let d = Arc::clone(d);
    let mut sc = Script::meta(s, Vec::new());
    sc.policy_state = true;
    // S4.6 slice 3b: a storage before slice 3b offers no bit 21
    sc.list_versions = !d.no_list_versions;
    // S4.7 task 3: a storage before the ResolveRead pin offers no bit 24
    sc.resolve_pin = !d.no_resolve_pin;
    sc.responder = Some(Arc::new(
        move |seen: &crate::session::tests::acceptor::MetaSeen, _| {
            d.record_envelope(&seen.request_id, &seen.trace);
            d.respond(seen.method, &seen.namespace, &seen.body)
        },
    ));
    sc
}

/// What the pipeline's [`Probe`] saw over one run: the accepted pair lists, `from_s3`'s `PrincipalFactsMissing`
/// refusals and its built authorities.
#[derive(Debug)]
struct Probed {
    accepted: Vec<Vec<(nv_stx_types::PolicyGuardKey, u64)>>,
    facts_missing: usize,
    authorities: usize,
    /// Every byte the pipeline wrote on the connection itself (only an interim `100 Continue` may be).
    written: Vec<u8>,
}

/// The answers to `reqs` (SNI, head), in order, on one pipeline over a real session served by `d`.
fn answers(
    tag: &str,
    d: Double,
    dir: EndpointDirectory,
    clock: bool,
    reqs: Vec<(&str, Vec<u8>)>,
) -> (Vec<Answer>, Arc<Double>) {
    let (out, d, _) = answers_probed(tag, d, dir, clock, reqs);
    (out, d)
}

/// [`answers`], with what the pipeline's probe saw.
fn answers_probed(
    tag: &str,
    d: Double,
    dir: EndpointDirectory,
    clock: bool,
    reqs: Vec<(&str, Vec<u8>)>,
) -> (Vec<Answer>, Arc<Double>, Probed) {
    let clock =
        clock.then(|| HeadClock::Bed(BedClock::admit("dev-bed", node()).expect("the bed clock")));
    answers_clocked(tag, d, dir, clock, reqs)
}

/// [`answers_probed`] with any producer (or none).
fn answers_clocked(
    tag: &str,
    d: Double,
    dir: EndpointDirectory,
    clock: Option<HeadClock>,
    reqs: Vec<(&str, Vec<u8>)>,
) -> (Vec<Answer>, Arc<Double>, Probed) {
    let d = Arc::new(d);
    let (c, storage) = case(tag);
    let sc = script(&storage, &d);
    let ((out, probed), _, _) = with_streams(&c, storage, sc, async move |client| {
        let p = pipeline_clocked(dir, clock, client);
        let mut out = Vec::new();
        // the connection: no body bytes to read; what the pipeline writes on it (an interim 100) is kept
        let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
        for (sni, head) in reqs {
            let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
            out.push(
                Box::pin(p.answer(
                    &facts(sni),
                    &head,
                    Root::unsampled(mint()),
                    deadline,
                    false,
                    &mut conn,
                ))
                .await,
            );
        }
        let probed = Probed {
            accepted: p.probe.accepted.lock().unwrap().clone(),
            facts_missing: p.probe.facts_missing.load(Ordering::Relaxed),
            authorities: p.probe.authorities.load(Ordering::Relaxed),
            written: conn.into_inner().1,
        };
        (out, probed)
    });
    (out, d, probed)
}

/// One answer to `head` on a connection whose read side is `rd` (the body the client sends), with how long it took and
/// how many body bytes the pipeline read.
fn answer_reading<R: tokio::io::AsyncBufRead + Unpin + Send + 'static>(
    tag: &str,
    head: Vec<u8>,
    rd: R,
) -> (Answer, Duration, u64) {
    let d = Arc::new(world());
    let (c, storage) = case(tag);
    let sc = script(&storage, &d);
    let (out, _, _) = with_streams(&c, storage, sc, async move |client| {
        let p = pipeline(directory(NAME), true, client);
        let mut conn = tokio::io::join(rd, Vec::new());
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
        let t = Instant::now();
        let a = Box::pin(p.answer(
            &facts(NAME),
            &head,
            Root::unsampled(mint()),
            deadline,
            false,
            &mut conn,
        ))
        .await;
        let took = t.elapsed();
        let (rd, _) = conn.into_inner();
        (a, took, rd)
    });
    let (a, took, mut rd) = out;
    // what is left on the read side was not read by the pipeline
    let left = {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use tokio::io::AsyncReadExt as _;
            let mut rest = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_millis(50), rd.read_to_end(&mut rest)).await;
            rest.len() as u64
        })
    };
    (a, took, left)
}

/// T1-37 r5: 8 of a 64 MiB PUT c32 run's requests ended at the client with "Broken pipe (os error 32)": the lb answered
/// a PUT before reading its body and closed over the unread bytes (its close drains only 256 KiB), so the kernel reset
/// the client mid-send and the answer was lost. PRESERVE: a PUT answered before its body (authorized, never accepted:
/// the not-ready 503) whose client sends the whole 1 MiB body has it read and discarded before the answer, and keeps
/// the connection. DENY: a client that sends nothing (waiting for a 100 that never comes) is not waited for past the
/// idle bound, and its connection closes.
#[test]
fn a_put_answered_before_its_body_drains_it_and_keeps_the_connection() {
    const BODY: usize = 1 << 20;
    let head = signed("PUT", "/own/k", &[("content-length", "1048576")]);
    let (a, _, left) = answer_reading(
        "p-drain-sent",
        head.clone(),
        std::io::Cursor::new(vec![0x5Au8; BODY]),
    );
    assert_eq!(a.stage, Stage::Authorized, "authorized");
    assert_eq!(a.response.status, 503, "and never accepted");
    assert_eq!(
        left, 0,
        "PRESERVE: the whole body was read before the answer"
    );
    assert!(
        a.keep_alive,
        "PRESERVE: a body read to its end keeps the connection"
    );
    // DENY: a refusal before SigV4 verified (a wrong signature, 403) never reads an anonymous body (the close's own
    // small drain only)
    let bad = signed_at(
        "PUT",
        NAME,
        "/own/k",
        &[("content-length", "1048576")],
        OWNER_KEY,
        "not-the-secret",
        0,
    );
    let (a, _, left) = answer_reading(
        "p-drain-preauth",
        bad,
        std::io::Cursor::new(vec![0x5Au8; BODY]),
    );
    assert_eq!(a.response.status, 403, "a wrong signature");
    assert_eq!(left, BODY as u64, "DENY: no pre-auth body byte read");
    assert!(!a.keep_alive, "DENY: and the connection closes");
    // a client that never sends its body: a duplex whose write half is held open and never written
    let (rd, held) = tokio::io::duplex(64);
    let (a, took, _) = answer_reading("p-drain-silent", head, tokio::io::BufReader::new(rd));
    drop(held);
    assert_eq!(a.response.status, 503);
    assert!(!a.keep_alive, "DENY: an unsent body closes the connection");
    assert!(
        took < Duration::from_secs(2),
        "DENY: a silent client is not waited for past the idle bound: {took:?}"
    );
}

/// [`one`], with what the pipeline's probe saw.
fn one_probed(tag: &str, d: Double, head: Vec<u8>) -> (Answer, Arc<Double>, Probed) {
    let (mut a, d, p) = answers_probed(tag, d, directory(NAME), true, vec![(NAME, head)]);
    (a.remove(0), d, p)
}

fn one(tag: &str, d: Double, head: Vec<u8>) -> (Answer, Arc<Double>) {
    let (mut a, d) = answers(tag, d, directory(NAME), true, vec![(NAME, head)]);
    (a.remove(0), d)
}

/// The `<Code>` of a rendered error body ("" for none).
fn s3_code(a: &Answer) -> String {
    let b = String::from_utf8(a.response.body.clone()).unwrap();
    b.split_once("<Code>")
        .and_then(|(_, r)| r.split_once("</Code>"))
        .map(|(c, _)| c.to_owned())
        .unwrap_or_default()
}

fn message(a: &Answer) -> String {
    let b = String::from_utf8(a.response.body.clone()).unwrap();
    b.split_once("<Message>")
        .and_then(|(_, r)| r.split_once("</Message>"))
        .map(|(c, _)| c.to_owned())
        .unwrap_or_default()
}

/// The response's wire bytes with its request id replaced, for byte comparisons of two responses.
fn masked(a: &Answer) -> Vec<u8> {
    let id = a
        .response
        .headers
        .iter()
        .find(|(n, _)| *n == "x-amz-request-id")
        .map(|(_, v)| v.clone())
        .expect("x-amz-request-id");
    let bytes = render::frame(&a.response, a.head_only, !a.keep_alive);
    String::from_utf8(bytes)
        .unwrap()
        .replace(&id, "rq_X")
        .into_bytes()
}

fn authorized(a: &Answer) -> bool {
    a.stage == Stage::Authorized
        && a.response.status == 503
        && a.code == nv_stx_errors::dep::DEP_NOT_READY
        && s3_code(a) == "ServiceUnavailable"
}

fn assert_authorized(a: &Answer, what: &str) {
    assert!(
        authorized(a),
        "PRESERVE {what}: authorized (503 DEP_NOT_READY), got {} {:?} {} {:?}",
        a.response.status,
        a.stage,
        s3_code(a),
        a.code.name()
    );
}

fn assert_refused(a: &Answer, status: u16, code: &str, what: &str) {
    assert_eq!(
        (a.response.status, s3_code(a).as_str()),
        (status, code),
        "DENY {what}: stage {:?}, err {:?}",
        a.stage,
        a.code.name()
    );
}

// ---- authentication ---------------------------------------------------------------------------------------------

#[test]
fn ct_s3_50_a_wrong_signature_is_403_and_the_right_one_is_authorized() {
    let bad = signed_at("GET", NAME, "/own/k", &[], OWNER_KEY, "not-the-secret", 0);
    let (a, d) = answers(
        "p-sig",
        world(),
        directory(NAME),
        true,
        vec![(NAME, bad), (NAME, get_own())],
    );
    assert_refused(&a[0], 403, "SignatureDoesNotMatch", "a wrong signature");
    assert_eq!(a[0].stage, Stage::Authn);
    assert_authorized(&a[1], "the same request signed right");
    // the mismatch refetched once (2 lookups), the good request was answered from the cache it refilled
    assert_eq!(d.calls(double::LOOKUP_CREDENTIAL), 2);
}

#[test]
fn ct_s3_50_unknown_and_revoked_keys_render_alike_and_an_active_key_is_authorized() {
    let unknown = signed_at("GET", NAME, "/own/k", &[], UNKNOWN_KEY, SECRET, 0);
    let revoked = signed_at("GET", NAME, "/own/k", &[], REVOKED_KEY, SECRET, 0);
    let (a, _) = answers(
        "p-keys",
        world(),
        directory(NAME),
        true,
        vec![(NAME, unknown), (NAME, revoked), (NAME, get_own())],
    );
    assert_refused(&a[0], 403, "InvalidAccessKeyId", "an unknown key");
    assert_refused(&a[1], 403, "InvalidAccessKeyId", "a revoked key");
    // SEAM-14 INV-AUZ-31: byte for byte the same response but for the request id
    assert_eq!(masked(&a[0]), masked(&a[1]));
    assert_authorized(&a[2], "an active key");
}

/// Fix round 3 (SEAM-14 owner review LOW-4; binding check 1): the double's lookup is keyed by (envelope namespace,
/// access key), as CP-019's. DENY: the owner's active key that exists only in namespace B, used on A's endpoint, is
/// refused byte for byte as a key that exists nowhere (but for the request id). PRESERVE: the owner's key of A.
#[test]
fn ct_s3_50_a_key_of_another_namespace_renders_as_an_unknown_key() {
    let foreign = signed_at("GET", NAME, "/own/k", &[], FOREIGN_KEY, SECRET, 0);
    let unknown = signed_at("GET", NAME, "/own/k", &[], UNKNOWN_KEY, SECRET, 0);
    let (a, d) = answers(
        "p-foreign-key",
        world(),
        directory(NAME),
        true,
        vec![(NAME, foreign), (NAME, unknown), (NAME, get_own())],
    );
    assert_refused(&a[0], 403, "InvalidAccessKeyId", "a key of namespace B");
    assert_eq!(a[0].code, auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_refused(&a[1], 403, "InvalidAccessKeyId", "a key of no namespace");
    assert_eq!(a[1].code, auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(
        masked(&a[0]),
        masked(&a[1]),
        "a foreign key renders as an unknown one"
    );
    assert_authorized(&a[2], "the owner's key of A");
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every lookup was made under A"
    );
}

#[test]
fn ct_s3_50_no_authorization_is_403_access_denied_and_signed_is_authorized() {
    let anon = format!("GET /own/k HTTP/1.1\r\nHost: {NAME}\r\n\r\n").into_bytes();
    let (a, d) = answers(
        "p-anon",
        world(),
        directory(NAME),
        true,
        vec![(NAME, anon), (NAME, get_own())],
    );
    assert_refused(&a[0], 403, "AccessDenied", "no Authorization (OD-S3-07)");
    assert!(!a[0].keep_alive, "a head that failed parse_head closes");
    assert_authorized(&a[1], "signed");
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        1,
        "the anonymous request looked nothing up"
    );
}

#[test]
fn ct_s3_50_an_unsigned_nv_stx_header_is_refused_before_any_lookup() {
    let mut unsigned = get_own();
    // an x-nv-stx-* header outside SignedHeaders, added after signing
    let at = unsigned.len() - 2;
    unsigned.splice(at..at, b"x-nv-stx-lock-token: abc\r\n".iter().copied());
    let (a, d) = one("p-unsigned", world(), unsigned);
    assert_refused(&a, 400, "InvalidRequest", "an unsigned x-nv-stx-* header");
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        0,
        "refused before any lookup"
    );
    let (a, _) = one("p-unsigned-ok", world(), get_own());
    assert_authorized(&a, "no unsigned authority header");
}

#[test]
fn ct_s3_50_host_must_equal_sni() {
    let other = signed_at(
        "GET",
        "other.bed.invalid",
        "/own/k",
        &[],
        OWNER_KEY,
        SECRET,
        0,
    );
    // the virtual-hosted form of the alias is a Host other than SNI too: 421 from the SNI check, never the 501 the
    // later addressing step gives a virtual-hosted request (so the SNI check, not addressing, answers it)
    let virtual_hosted = signed_at(
        "GET",
        &format!("own.{NAME}"),
        "/k",
        &[],
        OWNER_KEY,
        SECRET,
        0,
    );
    // an unsigned request under a foreign Host: 421 before the Authorization refusal (403) is reached
    let anon = b"GET /own/k HTTP/1.1\r\nHost: other.bed.invalid\r\n\r\n".to_vec();
    let (a, d) = answers(
        "p-host",
        world(),
        directory(NAME),
        true,
        vec![
            (NAME, other),
            (NAME, virtual_hosted),
            (NAME, anon),
            (NAME, get_own()),
        ],
    );
    assert_refused(&a[0], 421, "MisdirectedRequest", "Host other than SNI");
    assert_refused(
        &a[1],
        421,
        "MisdirectedRequest",
        "Host a virtual-hosted form of SNI",
    );
    assert_refused(
        &a[2],
        421,
        "MisdirectedRequest",
        "Host other than SNI, unsigned",
    );
    assert_authorized(&a[3], "Host equal to SNI");
    assert_eq!(d.calls(double::LOOKUP_CREDENTIAL), 1);
}

#[test]
fn ct_s3_50_an_sni_no_alias_matches_is_421_with_no_lookup() {
    // the leaf covers NAME; the directory binds only another alias
    let (a, d) = answers(
        "p-alias",
        world(),
        directory("other.bed.invalid"),
        true,
        vec![(NAME, get_own())],
    );
    assert_refused(&a[0], 421, "MisdirectedRequest", "no alias for the SNI");
    assert_eq!(a[0].stage, Stage::Endpoint);
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
    let (a, _) = one("p-alias-ok", world(), get_own());
    assert_authorized(&a, "the alias");
}

#[test]
fn ct_s3_50_the_skew_bound_is_checked_before_any_lookup() {
    let skewed = signed_at("GET", NAME, "/own/k", &[], OWNER_KEY, SECRET, 16 * 60_000);
    let (a, d) = one("p-skew", world(), skewed);
    assert_refused(&a, 403, "RequestTimeTooSkewed", "16 min ahead");
    assert_eq!(d.calls(double::LOOKUP_CREDENTIAL), 0);
    let near = signed_at("GET", NAME, "/own/k", &[], OWNER_KEY, SECRET, 14 * 60_000);
    let (a, _) = one("p-skew-ok", world(), near);
    assert_authorized(&a, "14 min ahead");
}

#[test]
fn ct_s3_50_no_qualified_time_is_503_and_the_bed_clock_authorizes() {
    let (a, d) = answers(
        "p-clock",
        world(),
        directory(NAME),
        false,
        vec![(NAME, get_own())],
    );
    assert_eq!(a[0].response.status, 503);
    assert_eq!(
        a[0].code,
        auz::AUZ_TIME_UNTRUSTED,
        "SEAM-07 §3.6.3: no admitted time source"
    );
    assert!(!authorized(&a[0]), "never the authorized answer");
    assert_ne!(message(&a[0]), "", "a message");
    assert!(d.seen.lock().unwrap().is_empty());
    let (a, _) = one("p-clock-ok", world(), get_own());
    assert_authorized(&a, "Some(BedClock)");
}

// ---- P8: the product QualifiedNow producer (SEAM-06 OD-LK-25 widened, XO ruling on q89 A) -----------------------

/// A kernel reading at the host's realtime clock with this state, status and maximum error.
fn kernel_at(state: i32, status: i32, max_error_us: i64) -> std::io::Result<KernelClockReading> {
    let ms = i128::from(crate::admission::system_now_ms().expect("HARNESS: the host clock"));
    Ok(KernelClockReading {
        realtime_ns: ms * 1_000_000,
        state,
        status,
        max_error_us,
        est_error_us: max_error_us / 2,
    })
}
fn kernel_synced() -> std::io::Result<KernelClockReading> {
    kernel_at(0, 0, 20_000)
}
fn kernel_at_the_limit() -> std::io::Result<KernelClockReading> {
    kernel_at(0, 0, clock::SYNC_MAX_ERROR_US)
}
fn kernel_unsync_bit() -> std::io::Result<KernelClockReading> {
    kernel_at(0, kernel_clock::STA_UNSYNC, 20_000)
}
fn kernel_time_error() -> std::io::Result<KernelClockReading> {
    kernel_at(kernel_clock::TIME_ERROR, 0, 20_000)
}
fn kernel_too_wide() -> std::io::Result<KernelClockReading> {
    kernel_at(0, 0, clock::SYNC_MAX_ERROR_US + 1)
}
fn kernel_unreadable() -> std::io::Result<KernelClockReading> {
    Err(std::io::Error::from_raw_os_error(1))
}

fn synced(read: fn() -> std::io::Result<KernelClockReading>) -> Option<HeadClock> {
    Some(HeadClock::Synced(SyncedClock::with_source(node(), read)))
}

fn one_clocked(
    tag: &str,
    d: Double,
    clock: Option<HeadClock>,
    head: Vec<u8>,
) -> (Answer, Arc<Double>) {
    let (mut a, d, _) = answers_clocked(tag, d, directory(NAME), clock, vec![(NAME, head)]);
    (a.remove(0), d)
}

fn assert_time_untrusted(a: &Answer, d: &Double, what: &str) {
    assert_eq!(a.response.status, 503, "DENY {what}");
    assert_eq!(
        a.code,
        auz::AUZ_TIME_UNTRUSTED,
        "DENY {what}: SEAM-07 §3.6.3"
    );
    assert_eq!(a.stage, Stage::Time, "DENY {what}");
    assert!(!authorized(a), "DENY {what}: never the authorized answer");
    assert!(
        d.seen.lock().unwrap().is_empty(),
        "DENY {what}: no META call"
    );
}

/// DENY (authn): a kernel clock that is unsynchronised (`STA_UNSYNC`, or `TIME_ERROR`) or unreadable gives no time, so
/// a correctly signed request is 503 `AUZ_TIME_UNTRUSTED` before any lookup. ALLOW: the same request on a synchronised
/// clock is authorized through the real pipeline.
#[test]
fn p8_an_unsynchronised_kernel_clock_is_503_and_a_synchronised_one_authorizes() {
    for (read, what) in [
        (kernel_unsync_bit as fn() -> _, "STA_UNSYNC"),
        (kernel_time_error, "TIME_ERROR"),
        (kernel_unreadable, "an unreadable kernel clock"),
    ] {
        let (a, d) = one_clocked("p8-unsync", world(), synced(read), get_own());
        assert_time_untrusted(&a, &d, what);
    }
    let (a, _) = one_clocked("p8-sync", world(), synced(kernel_synced), get_own());
    assert_authorized(&a, "a synchronised kernel clock (maxerror 20 ms)");
}

/// DENY (authn): a maximum error over [`clock::SYNC_MAX_ERROR_US`] is 503, even with the clock synchronised; ALLOW:
/// at the limit it is authorized.
#[test]
fn p8_an_error_bound_over_the_limit_is_503_and_at_the_limit_authorizes() {
    let (a, d) = one_clocked("p8-wide", world(), synced(kernel_too_wide), get_own());
    assert_time_untrusted(&a, &d, "maxerror 5 s + 1 us");
    let (a, _) = one_clocked("p8-limit", world(), synced(kernel_at_the_limit), get_own());
    assert_authorized(&a, "maxerror exactly 5 s");
}

/// DENY (authn): on a synchronised kernel clock, a credential whose `not_after_ms` is at or before the interval's
/// upper end is refused, never served (the protective side: `upper` is now + maxerror). ALLOW: one valid past the
/// upper end is authorized.
#[test]
fn p8_an_expired_credential_is_refused_on_the_synced_clock() {
    let now = crate::admission::system_now_ms().expect("HARNESS: the host clock");
    let mut d = world();
    d.not_after_ms = Some(now - 60_000);
    let (a, _) = one_clocked("p8-expired", d, synced(kernel_synced), get_own());
    assert!(
        !authorized(&a),
        "DENY an expired credential: never authorized"
    );
    assert_eq!(
        a.code,
        auz::AUZ_CREDENTIAL_REVOKED,
        "DENY an expired credential (SEAM-14 INV-AUZ-18: answered like a revoked one): {:?}",
        a.stage
    );
    // within the kernel's error bound of now: still refused (the bound counts against the credential)
    let mut d = world();
    d.not_after_ms = Some(now + 5_000);
    let (a, _) = one_clocked("p8-in-bound", d, synced(kernel_at_the_limit), get_own());
    assert_eq!(
        a.code,
        auz::AUZ_CREDENTIAL_REVOKED,
        "DENY a credential valid only inside the error bound"
    );
    let mut d = world();
    d.not_after_ms = Some(now + 3_600_000);
    let (a, _) = one_clocked("p8-valid", d, synced(kernel_synced), get_own());
    assert_authorized(&a, "a credential valid for another hour");
}

#[test]
fn ct_s3_50_an_unserved_operation_is_501_before_any_lookup() {
    // a version's PutObjectTagging (S4.6 slice 2 serves the current version's only) is not served, nor is a
    // GetObjectTagging of a version (with CopyObject served, every operation CP-021 classifies is in SERVED, so an
    // unserved one is refused at parse, still before any lookup)
    let cl: &[(&str, &str)] = &[("content-length", "0")];
    for (method, query, what) in [
        (
            "PUT",
            "tagging&versionId=1abc",
            "a version's PutObjectTagging",
        ),
        (
            "GET",
            "tagging&versionId=1abc",
            "a version's GetObjectTagging",
        ),
    ] {
        let head = signed_query_at(method, NAME, "/own/k", query, cl, OWNER_KEY, SECRET, 0);
        let (a, d) = one("p-del", world(), head);
        assert_refused(&a, 501, "NotImplemented", what);
        assert_eq!(a.stage, Stage::Parse, "{what}");
        assert!(d.seen.lock().unwrap().is_empty(), "{what}: no META call");
    }
    let (a, _) = one("p-del-ok", world(), get_own());
    assert_authorized(&a, "GetObject");
}

/// GetObjectTagging (S4.6, pilot) is decided as `s3:GetObjectTagging` on the object and answered from the resolved
/// current version, like a HEAD, with no EXEC client. PRESERVE: the owner gets `200` and an empty `TagSet` (no version
/// stores tags yet). DENY: a non-owner is `403` with no ResolveRead; the owner's key of namespace B and namespace B's
/// bucket are never `200` and never see a `TagSet`.
#[test]
fn ct_s3_50_get_object_tagging_a_non_owner_is_denied_and_the_owner_gets_an_empty_tag_set() {
    let tagging = |path: &str, akid: &str, secret: &str| {
        signed_query_at("GET", NAME, path, "tagging", &[], akid, secret, 0)
    };
    let (a, d, p) = answers_probed(
        "p-tagging-other",
        world(),
        directory(NAME),
        true,
        vec![(NAME, tagging("/own/k", OTHER_KEY, OTHER_SECRET))],
    );
    assert_refused(
        &a[0],
        403,
        "AccessDenied",
        "DENY a non-owner's GetObjectTagging",
    );
    assert_eq!(a[0].op, Some(S3OperationId::GetObjectTagging));
    assert_eq!((p.authorities, d.calls(double::RESOLVE_READ)), (0, 0));
    let (a, _) = answers(
        "p-tagging-foreign",
        world().serving_plan(),
        directory(NAME),
        true,
        vec![
            (NAME, tagging("/own/k", FOREIGN_KEY, SECRET)),
            (NAME, tagging("/b/k", OWNER_KEY, SECRET)),
        ],
    );
    for (i, what) in [
        (0, "the owner's key of namespace B"),
        (1, "namespace B's bucket"),
    ] {
        assert_ne!(a[i].response.status, 200, "DENY {what}");
        let body = String::from_utf8_lossy(&a[i].response.body);
        assert!(!body.contains("<TagSet>"), "DENY {what}: {body}");
    }
    let (a, d) = one(
        "p-tagging-owner",
        world().serving_plan(),
        tagging("/own/k", OWNER_KEY, SECRET),
    );
    assert_eq!(
        (a.response.status, a.stage, a.code.error(), a.head_only),
        (200, Stage::Served, None, false),
        "PRESERVE the owner's GetObjectTagging, got {:?}",
        a.code.name()
    );
    assert_eq!(a.op, Some(S3OperationId::GetObjectTagging));
    assert_eq!(a.response.header("content-type"), Some("application/xml"));
    let body = String::from_utf8(a.response.body.clone()).unwrap();
    assert!(
        body.ends_with(
            "<Tagging xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><TagSet></TagSet></Tagging>"
        ),
        "{body}"
    );
    assert_eq!(d.calls(double::RESOLVE_READ), 1, "one ResolveRead");
    assert_eq!(
        authz::action_of(S3OperationId::GetObjectTagging),
        Some("s3:GetObjectTagging")
    );
    // S4.6 ALLOW: a tagged version's set (LbReadPlan field 16) is the owner's TagSet, in stored order, text escaped
    let (a, _) = one(
        "p-tagging-owner-tagged",
        world().serving_plan_with_metadata(),
        tagging("/own/k", OWNER_KEY, SECRET),
    );
    assert_eq!(a.response.status, 200);
    let body = String::from_utf8(a.response.body.clone()).unwrap();
    assert!(
        body.ends_with(
            "<TagSet><Tag><Key>env</Key><Value>prod</Value></Tag><Tag><Key>note</Key><Value>a&lt;b</Value></Tag>\
             </TagSet></Tagging>"
        ),
        "{body}"
    );
}

/// Pilot multipart (row L): each step is authorized on the object, Create, UploadPart and Complete as `s3:PutObject`
/// and Abort as `s3:AbortMultipartUpload`. DENY: a non-owner is refused 403 `AUZ_DENIED`. PRESERVE: the bucket owner is
/// authorized.
#[test]
fn ct_s3_50_multipart_a_non_owner_is_denied_and_the_owner_is_authorized() {
    const UP: &str = "uploadId=up_0123456789abcdefghjkmnpqrs";
    type Headers<'a> = &'a [(&'a str, &'a str)];
    let cl: Headers<'_> = &[("content-length", "0")];
    let steps: [(S3OperationId, &str, String, Headers<'_>); 4] = [
        (
            S3OperationId::CreateMultipartUpload,
            "POST",
            "uploads".to_owned(),
            &[],
        ),
        (
            S3OperationId::UploadPart,
            "PUT",
            format!("partNumber=1&{UP}"),
            cl,
        ),
        (
            S3OperationId::CompleteMultipartUpload,
            "POST",
            UP.to_owned(),
            cl,
        ),
        (
            S3OperationId::AbortMultipartUpload,
            "DELETE",
            UP.to_owned(),
            &[],
        ),
    ];
    for (op, method, query, extra) in steps {
        let other = signed_query_at(
            method,
            NAME,
            "/own/k",
            &query,
            extra,
            OTHER_KEY,
            OTHER_SECRET,
            0,
        );
        let own = signed_query_at(method, NAME, "/own/k", &query, extra, OWNER_KEY, SECRET, 0);
        let (a, _) = answers(
            "p-mpu-owner",
            world(),
            directory(NAME),
            true,
            vec![(NAME, other), (NAME, own)],
        );
        assert_refused(&a[0], 403, "AccessDenied", &format!("a non-owner {op:?}"));
        assert_eq!(a[0].code, auz::AUZ_DENIED);
        assert_authorized(&a[1], &format!("the bucket owner's {op:?}"));
        assert_eq!(a[1].op, Some(op));
    }
}

/// Pilot multipart listing: ListMultipartUploads is `s3:ListBucketMultipartUploads` on the bucket, ListParts
/// `s3:ListMultipartUploadParts` on the object. DENY: a non-owner is refused 403 `AUZ_DENIED` for each. PRESERVE: the
/// bucket owner's is served 200 with its result document.
#[test]
fn ct_s3_50_multipart_listing_a_non_owner_is_denied_and_the_owner_is_authorized() {
    let steps: [(S3OperationId, &str, &str); 2] = [
        (S3OperationId::ListMultipartUploads, "/own", "uploads"),
        (
            S3OperationId::ListParts,
            "/own/k",
            "uploadId=up_0123456789abcdefghjkmnpqrs",
        ),
    ];
    for (op, path, query) in steps {
        let other = signed_query_at("GET", NAME, path, query, &[], OTHER_KEY, OTHER_SECRET, 0);
        let own = signed_query_at("GET", NAME, path, query, &[], OWNER_KEY, SECRET, 0);
        let (a, _) = answers(
            "p-mpl-owner",
            world(),
            directory(NAME),
            true,
            vec![(NAME, other), (NAME, own)],
        );
        assert_refused(&a[0], 403, "AccessDenied", &format!("a non-owner {op:?}"));
        assert_eq!(a[0].code, auz::AUZ_DENIED);
        // the owner's listing is served: one C2 page (the double's is empty), rendered 200 as its result document
        assert_eq!(
            (a[1].response.status, a[1].stage),
            (200, Stage::Served),
            "PRESERVE the bucket owner's {op:?}"
        );
        assert_eq!(a[1].op, Some(op));
        let body = String::from_utf8(a[1].response.body.clone()).unwrap();
        let root = match op {
            S3OperationId::ListParts => "<ListPartsResult",
            _ => "<ListMultipartUploadsResult",
        };
        assert!(body.contains(root), "{op:?}: {body}");
        if op == S3OperationId::ListParts {
            // the Initiator is the upload record's (the adapter's page), the Owner the bucket's, never swapped
            let initiator = PrincipalId::from_bytes(double::PARTS_INITIATOR)
                .unwrap()
                .to_string();
            let owner = PrincipalId::from_bytes(OWNER).unwrap().to_string();
            assert_ne!(initiator, owner);
            assert!(
                body.contains(&format!(
                    "</UploadId><Initiator><ID>{initiator}</ID></Initiator><Owner><ID>{owner}</ID></Owner><StorageClass>"
                )),
                "{body}"
            );
        }
    }
    assert_eq!(
        authz::action_of(S3OperationId::ListMultipartUploads),
        Some("s3:ListBucketMultipartUploads")
    );
    assert_eq!(
        authz::action_of(S3OperationId::ListParts),
        Some("s3:ListMultipartUploadParts")
    );
}

/// XO ruling R2: a key DELETE is authorized as `s3:DeleteObject` on the object. DENY: a non-owner is refused 403
/// `AUZ_DENIED`. PRESERVE: the bucket owner is authorized.
#[test]
fn ct_s3_50_delete_a_non_owner_is_denied_and_the_owner_is_authorized() {
    let other = signed_at("DELETE", NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let (a, _) = answers(
        "p-del-owner",
        world(),
        directory(NAME),
        true,
        vec![(NAME, other), (NAME, signed("DELETE", "/own/k", &[]))],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner DELETE");
    assert_eq!(a[0].code, auz::AUZ_DENIED);
    assert_authorized(&a[1], "the bucket owner's DELETE");
    assert_eq!(a[1].op, Some(S3OperationId::DeleteObject));
}

// ---- authorization ----------------------------------------------------------------------------------------------

#[test]
fn ct_s3_50_a_non_owner_is_denied_and_the_owner_is_authorized() {
    let other = signed_at("GET", NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let (a, _) = answers(
        "p-owner",
        world(),
        directory(NAME),
        true,
        vec![(NAME, other), (NAME, get_own())],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner principal");
    assert_eq!(a[0].code, auz::AUZ_DENIED);
    assert_authorized(&a[1], "the bucket owner");
}

/// LIST (XO ruling R1) is authorized as `s3:ListBucket` on the bucket. DENY: a non-owner is refused 403 `AUZ_DENIED`.
/// PRESERVE: the owner is authorized, and the accepted set binds `NsPolicy` stripe 0 (SEAM-14 §3.12: a bucket operation
/// has no key's stripe, and CP-019 reads stripe 0) with the bucket, credential, principal and tenant guards.
#[test]
fn ct_s3_50_list_a_non_owner_is_denied_and_the_owner_is_authorized() {
    use nv_stx_types::PolicyGuardKey as K;
    let list =
        |akid, secret| signed_query_at("GET", NAME, "/own", "list-type=2", &[], akid, secret, 0);
    let (a, d, p) = answers_probed(
        "p-list",
        world(),
        directory(NAME),
        true,
        vec![
            (NAME, list(OTHER_KEY, OTHER_SECRET)),
            (NAME, list(OWNER_KEY, SECRET)),
        ],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner LIST");
    assert_eq!(a[0].code, auz::AUZ_DENIED);
    assert_eq!(a[1].op, Some(S3OperationId::ListObjectsV2));
    assert_list_answered(&a[1], &d, p.authorities, "the bucket owner's LIST");
    let (a, d, p) = one_probed("p-list-set", world(), list(OWNER_KEY, SECRET));
    assert_list_answered(&a, &d, p.authorities, "the owner");
    let keys: Vec<K> = p.accepted[0].iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(keys.len(), 5, "{keys:?}");
    assert!(keys.contains(&K::NsPolicy { stripe: 0 }), "{keys:?}");
}

/// ListObjectsV2 `fetch-owner=true` (minio-go and warp send it by default): every listed object names the bucket's
/// owner, the principal the decision's policy answer read in the endpoint's namespace (no object ACLs; S3's
/// BucketOwnerEnforced). PRESERVE: the owner's listing names its own principal ID in each `Contents`, and
/// `fetch-owner=false` names none. DENY (tenancy): another principal of the namespace, the owner's key of another
/// namespace, and a bucket of another namespace are refused before any `ListObjects`, so no owner is ever named to them.
#[test]
fn ct_s3_50_fetch_owner_names_the_bucket_owner_and_never_to_another_tenant() {
    let list = |path: &str, query: &str, akid, secret| {
        signed_query_at("GET", NAME, path, query, &[], akid, secret, 0)
    };
    let mut d = world();
    d.list_entry = true;
    let (a, d, p) = answers_probed(
        "p-list-owner",
        d,
        directory(NAME),
        true,
        vec![
            (
                NAME,
                list("/own", "fetch-owner=true&list-type=2", OWNER_KEY, SECRET),
            ),
            (
                NAME,
                list("/own", "fetch-owner=false&list-type=2", OWNER_KEY, SECRET),
            ),
            (
                NAME,
                list(
                    "/own",
                    "fetch-owner=true&list-type=2",
                    OTHER_KEY,
                    OTHER_SECRET,
                ),
            ),
            (
                NAME,
                list("/own", "fetch-owner=true&list-type=2", FOREIGN_KEY, SECRET),
            ),
            (
                NAME,
                list("/b", "fetch-owner=true&list-type=2", OWNER_KEY, SECRET),
            ),
        ],
    );
    assert!(
        p.authorities > 0,
        "the probe built an authority: the listing is served"
    );
    let owner = PrincipalId::from_bytes(OWNER).unwrap().to_string();
    let body = |i: usize| String::from_utf8(a[i].response.body.clone()).unwrap();
    // PRESERVE: the owner, fetch-owner=true: 200 and the listed object names the bucket owner
    assert_eq!((a[0].response.status, a[0].stage), (200, Stage::Served));
    assert!(
        body(0).contains(&format!("<Key>{}</Key>", double::LIST_ENTRY_KEY))
            && body(0).contains(&format!(
                "<StorageClass>STANDARD</StorageClass><Owner><ID>{owner}</ID></Owner></Contents>"
            )),
        "{}",
        body(0)
    );
    // PRESERVE: fetch-owner=false lists the same object and names no owner
    assert_eq!((a[1].response.status, a[1].stage), (200, Stage::Served));
    assert!(
        body(1).contains("<Contents>") && !body(1).contains("<Owner>"),
        "{}",
        body(1)
    );
    // DENY: another principal is refused; the owner's key of another namespace and another namespace's bucket answer
    // as unknown (never this bucket's owner)
    assert_refused(&a[2], 403, "AccessDenied", "a non-owner's fetch-owner LIST");
    for (i, what) in [
        (3, "the owner's key of namespace B"),
        (4, "namespace B's bucket"),
    ] {
        assert_ne!(a[i].response.status, 200, "{what}");
        assert!(!body(i).contains("<Owner>"), "{what}: {}", body(i));
    }
    assert_eq!(
        d.calls(double::LIST_OBJECTS),
        2,
        "only the owner's two listings reach ListObjects"
    );
}

/// WP-D3-02 task 7: ListObjectVersions is authorized as `s3:ListBucketVersions` on the bucket. DENY: another principal
/// of the namespace is refused 403, and the owner's key of another namespace is never answered 200; neither reaches
/// `ListObjects`. PRESERVE: the owner's page is served over the head scan, each head the `null`, latest version, naming
/// the bucket's owner.
#[test]
fn list_object_versions_a_non_owner_is_denied_and_the_owner_lists_null_versions() {
    let lv = |akid, secret| signed_query_at("GET", NAME, "/own", "versions", &[], akid, secret, 0);
    let mut d = world();
    d.list_entry = true;
    let (a, d, p) = answers_probed(
        "p-versions",
        d,
        directory(NAME),
        true,
        vec![
            (NAME, lv(OTHER_KEY, OTHER_SECRET)),
            (NAME, lv(FOREIGN_KEY, SECRET)),
            (NAME, lv(OWNER_KEY, SECRET)),
        ],
    );
    assert!(p.authorities > 0, "the probe built an authority");
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner ListObjectVersions");
    assert_eq!(a[0].code, auz::AUZ_DENIED);
    assert_ne!(a[1].response.status, 200, "the owner's key of namespace B");
    let body = String::from_utf8(a[2].response.body.clone()).unwrap();
    assert_eq!(
        (a[2].response.status, a[2].stage, a[2].op),
        (200, Stage::Served, Some(S3OperationId::ListObjectVersions)),
        "{body}"
    );
    let owner = PrincipalId::from_bytes(OWNER).unwrap().to_string();
    assert!(
        body.contains(&format!(
            "<Version><Key>{}</Key><VersionId>null</VersionId><IsLatest>true</IsLatest>",
            double::LIST_ENTRY_KEY
        )) && body.contains(&format!(
            "<Owner><ID>{owner}</ID></Owner><StorageClass>STANDARD</StorageClass></Version>"
        )) && body.contains("<IsTruncated>false</IsTruncated>"),
        "{body}"
    );
    assert_eq!(
        d.calls(double::LIST_OBJECTS),
        1,
        "only the owner's listing reaches ListObjects"
    );
}

/// ListObjects v1 (`GET /<bucket>`, SEAM-07 §3.8 row 11) is authorized as ListObjectsV2 is: `s3:ListBucket` on the
/// bucket target, the bucket's owner only (SEAM-14 §3.10, §3.11.1), and answered over the versions head scan.
/// PRESERVE: the owner's bare `GET /own` is 200 with a v1 `ListBucketResult` naming the listed key and its owner.
/// DENY: another principal of the namespace is 403 `AUZ_DENIED`; namespace B's key is refused; neither reaches
/// ListObjects. A v1 query with a v2 parameter is 501 before any lookup.
#[test]
fn list_objects_v1_a_non_owner_is_denied_and_the_owner_lists_the_bucket() {
    let lv =
        |query, akid, secret| signed_query_at("GET", NAME, "/own", query, &[], akid, secret, 0);
    let mut d = world();
    d.list_entry = true;
    let (a, d) = answers(
        "p-list-v1",
        d,
        directory(NAME),
        true,
        vec![
            (NAME, lv("", OTHER_KEY, OTHER_SECRET)),
            (NAME, lv("", FOREIGN_KEY, SECRET)),
            (NAME, lv("", OWNER_KEY, SECRET)),
            (NAME, lv("start-after=a", OWNER_KEY, SECRET)),
        ],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner ListObjects");
    assert_eq!(a[0].code, auz::AUZ_DENIED);
    assert_ne!(a[1].response.status, 200, "the owner's key of namespace B");
    let body = String::from_utf8(a[2].response.body.clone()).unwrap();
    assert_eq!(
        (a[2].response.status, a[2].stage, a[2].op),
        (200, Stage::Served, Some(S3OperationId::ListObjects)),
        "{body}"
    );
    let owner = PrincipalId::from_bytes(OWNER).unwrap().to_string();
    assert!(
        body.contains(
            "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>own</Name>"
        ) && body.contains(&format!("<Contents><Key>{}</Key>", double::LIST_ENTRY_KEY))
            && body.contains(&format!(
                "<Owner><ID>{owner}</ID></Owner><StorageClass>STANDARD</StorageClass></Contents>"
            ))
            && body.contains("<IsTruncated>false</IsTruncated>"),
        "{body}"
    );
    assert_refused(
        &a[3],
        501,
        "NotImplemented",
        "a v2 parameter on a v1 listing",
    );
    assert_eq!(
        d.calls(double::LIST_OBJECTS),
        1,
        "only the owner's listing reaches ListObjects"
    );
}

fn list_answer(
    keys: &[&str],
    prefixes: &[&str],
    next: Option<&[u8]>,
) -> nv_stx_metadata::lb_adapter::ListObjectsAnswer {
    nv_stx_metadata::lb_adapter::ListObjectsAnswer {
        entries: keys
            .iter()
            .map(|k| nv_stx_metadata::lb_adapter::ListEntry {
                key: k.as_bytes().to_vec(),
                logical_length: 5,
                etag: double::PLAN_ETAG.as_bytes().to_vec(),
                last_modified_ms: 1_762_000_000_000,
                version: None,
            })
            .collect(),
        common_prefixes: prefixes.iter().map(|p| p.as_bytes().to_vec()).collect(),
        is_truncated: next.is_some(),
        next_continuation: next.map(<[u8]>::to_vec),
    }
}

/// ListObjectVersions paging: the client's `key-marker` is `start_after`; a common prefix at or before it (returned on
/// the client's previous page) is dropped; a truncated page left empty is continued with CP-019's own token, which
/// never reaches the client; the next markers name the last returned version.
#[test]
fn list_object_versions_resumes_after_the_key_marker_and_continues_an_empty_page() {
    let d = world();
    *d.list_script.lock().unwrap() = vec![
        list_answer(&[], &["a/"], Some(b"t1")),
        list_answer(&["b"], &[], Some(b"t2")),
    ];
    let q = "delimiter=%2F&key-marker=a%2Fb&max-keys=1&version-id-marker=null&versions";
    let (a, d, p) = one_probed(
        "p-versions-page",
        d,
        signed_query_at("GET", NAME, "/own", q, &[], OWNER_KEY, SECRET, 0),
    );
    assert!(p.authorities > 0, "the probe built an authority");
    let body = String::from_utf8(a.response.body.clone()).unwrap();
    assert_eq!((a.response.status, a.stage), (200, Stage::Served), "{body}");
    assert!(
        body.contains(
            "<KeyMarker>a/b</KeyMarker><VersionIdMarker>null</VersionIdMarker><NextKeyMarker>b</NextKeyMarker><NextVersionIdMarker>null</NextVersionIdMarker>"
        ) && body.contains("<IsTruncated>true</IsTruncated><Version><Key>b</Key>")
            && !body.contains("<CommonPrefixes>")
            && !body.contains("t1")
            && !body.contains("t2"),
        "{body}"
    );
    assert_eq!(
        *d.list_requests.lock().unwrap(),
        vec![
            (b"a/b".to_vec(), None),
            (b"a/b".to_vec(), Some(b"t1".to_vec()))
        ]
    );
}

/// SEAM-07 OD-S3-27: a run of empty truncated pages stops at the hard budget, `503` with
/// `S3_LIST_SCAN_BUDGET_EXHAUSTED`, never an empty `200` that claims more; and a malformed `version-id-marker` is
/// `400 InvalidArgument` before any metadata call.
#[test]
fn list_object_versions_stops_at_the_scan_budget_and_refuses_a_malformed_marker_first() {
    let d = world();
    *d.list_script.lock().unwrap() = (0..list::VERSIONS_CALLS)
        .map(|_| list_answer(&[], &[], Some(b"t")))
        .collect();
    let (a, d, _) = one_probed(
        "p-versions-budget",
        d,
        signed_query_at("GET", NAME, "/own", "versions", &[], OWNER_KEY, SECRET, 0),
    );
    assert_refused(&a, 503, "SlowDown", "an exhausted versions scan");
    assert_eq!(a.code, nv_stx_errors::s3::S3_LIST_SCAN_BUDGET_EXHAUSTED);
    assert_eq!(
        d.calls(double::LIST_OBJECTS),
        usize::try_from(list::VERSIONS_CALLS).unwrap()
    );
    let (a, d, _) = one_probed(
        "p-versions-bad-marker",
        world(),
        signed_query_at(
            "GET",
            NAME,
            "/own",
            "key-marker=k&version-id-marker=nope&versions",
            &[],
            OWNER_KEY,
            SECRET,
            0,
        ),
    );
    assert_refused(&a, 400, "InvalidArgument", "a malformed version-id-marker");
    assert_eq!(a.stage, Stage::Parse);
    assert_eq!(d.calls(double::LIST_OBJECTS), 0);
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        0,
        "refused before any lookup"
    );
}

/// (S6.28 short pages) The owner's ListObjectsV2 with `query` (sorted, without `list-type=2`), answered by `script`.
fn list_v2_filled(
    tag: &str,
    query: &str,
    script: Vec<nv_stx_metadata::lb_adapter::ListObjectsAnswer>,
    refusals: Vec<(usize, nv_stx_errors::ErrorCode)>,
) -> (Answer, Arc<Double>, String) {
    let mut d = world();
    *d.list_script.lock().unwrap() = script;
    d.list_refusals = refusals;
    let q = if query.is_empty() {
        "list-type=2".to_owned()
    } else {
        format!("list-type=2&{query}")
    };
    let mut parts: Vec<&str> = q.split('&').collect();
    parts.sort_unstable();
    let q = parts.join("&");
    let (a, d) = one(
        tag,
        d,
        signed_query_at("GET", NAME, "/own", &q, &[], OWNER_KEY, SECRET, 0),
    );
    let body = String::from_utf8(a.response.body.clone()).unwrap();
    (a, d, body)
}

/// The texts between each `open` and the next `close` of `body`, in order.
fn xml_texts(body: &str, open: &str, close: &str) -> Vec<String> {
    body.split(open)
        .skip(1)
        .filter_map(|r| r.split_once(close).map(|(t, _)| t.to_owned()))
        .collect()
}

/// (S6.28 short pages) A page CP-019 cut at its items budget is filled to max-keys over further C2 calls: every key
/// once, in order; the follow-ups carry the previous answer's token, no `start-after` and only the remaining count;
/// the client sees the last call's truncation and token, never an intermediate one. A script entry past the full page
/// is never asked for.
#[test]
fn list_v2_fills_a_budget_cut_page_to_max_keys_across_c2_calls() {
    let (a, d, body) = list_v2_filled(
        "p-list-fill",
        "max-keys=5&start-after=0",
        vec![
            list_answer(&["a", "b"], &[], Some(b"t1")),
            list_answer(&["c", "d"], &[], Some(b"t2")),
            list_answer(&["e"], &[], Some(b"t3")),
            list_answer(&["f"], &[], None),
        ],
        Vec::new(),
    );
    assert_eq!((a.response.status, a.stage), (200, Stage::Served), "{body}");
    assert_eq!(
        xml_texts(&body, "<Key>", "</Key>"),
        ["a", "b", "c", "d", "e"],
        "{body}"
    );
    assert!(
        body.contains("<MaxKeys>5</MaxKeys><KeyCount>5</KeyCount>")
            && body.contains("<IsTruncated>true</IsTruncated>")
            && body.contains("<StartAfter>0</StartAfter>"),
        "{body}"
    );
    let tok = |t: &[u8]| nv_stx_cp_021_s3::list::token_text(t);
    assert_eq!(
        xml_texts(&body, "<NextContinuationToken>", "</NextContinuationToken>"),
        [tok(b"t3")],
        "the last call's token"
    );
    assert!(!body.contains(&tok(b"t1")) && !body.contains(&tok(b"t2")));
    assert_eq!(d.calls(double::LIST_OBJECTS), 3);
    assert_eq!(
        *d.list_requests.lock().unwrap(),
        vec![
            (b"0".to_vec(), None),
            (Vec::new(), Some(b"t1".to_vec())),
            (Vec::new(), Some(b"t2".to_vec())),
        ],
        "the token passes through and start-after is dropped on a follow-up"
    );
    assert_eq!(*d.list_max_keys.lock().unwrap(), [5, 3, 1]);
}

/// (S6.28 short pages) A common prefix that ends one C2 answer and starts the next is listed once, and the page's
/// items (keys and prefixes alike, S3's count) stay in order; a non-truncated follow-up ends the page untruncated.
#[test]
fn list_v2_merges_common_prefixes_across_c2_calls_without_duplicates() {
    let (a, d, body) = list_v2_filled(
        "p-list-fill-cp",
        "delimiter=%2F&max-keys=10",
        vec![
            list_answer(&["a"], &["p/"], Some(b"t1")),
            list_answer(&["r"], &["p/", "q/"], None),
        ],
        Vec::new(),
    );
    assert_eq!((a.response.status, a.stage), (200, Stage::Served), "{body}");
    assert_eq!(xml_texts(&body, "<Key>", "</Key>"), ["a", "r"], "{body}");
    assert_eq!(
        xml_texts(&body, "<CommonPrefixes><Prefix>", "</Prefix>"),
        ["p/", "q/"],
        "{body}"
    );
    assert!(
        body.contains("<KeyCount>4</KeyCount>")
            && body.contains("<IsTruncated>false</IsTruncated>")
            && !body.contains("<NextContinuationToken>"),
        "{body}"
    );
    assert_eq!(d.calls(double::LIST_OBJECTS), 2);
    assert_eq!(*d.list_max_keys.lock().unwrap(), [10, 8]);
}

/// (S6.28 short pages) The fill stops at `LIST_FILL_CALLS`: short answers (one empty but truncated, the scan budget
/// spent, which is continued within the cap) leave the page short, returned truncated with the last call's token and
/// never a further call.
#[test]
fn list_v2_fill_stops_at_the_call_cap_truncated_with_the_last_token() {
    let (a, d, body) = list_v2_filled(
        "p-list-fill-cap",
        "max-keys=100",
        vec![
            list_answer(&["a"], &[], Some(b"t1")),
            list_answer(&[], &[], Some(b"t2")),
            list_answer(&["b"], &[], Some(b"t3")),
            list_answer(&["c"], &[], Some(b"t4")),
            list_answer(&["d"], &[], Some(b"t5")),
        ],
        Vec::new(),
    );
    assert_eq!((a.response.status, a.stage), (200, Stage::Served), "{body}");
    assert_eq!(
        d.calls(double::LIST_OBJECTS),
        usize::try_from(list::LIST_FILL_CALLS).unwrap()
    );
    assert_eq!(list::LIST_FILL_CALLS, 4);
    assert_eq!(
        xml_texts(&body, "<Key>", "</Key>"),
        ["a", "b", "c"],
        "{body}"
    );
    assert!(body.contains("<IsTruncated>true</IsTruncated>"), "{body}");
    assert_eq!(
        xml_texts(&body, "<NextContinuationToken>", "</NextContinuationToken>"),
        [nv_stx_cp_021_s3::list::token_text(b"t4")]
    );
    assert_eq!(*d.list_max_keys.lock().unwrap(), [100, 99, 99, 98]);
}

/// (S6.28 short pages) DENY: a follow-up C2 call's refusal fails the whole request exactly as the first call's does,
/// never a partial page answered 200. PRESERVE: the same script with no refusal is served.
#[test]
fn list_v2_a_follow_up_c2_refusal_fails_the_request() {
    let script = || {
        vec![
            list_answer(&["a"], &[], Some(b"t1")),
            list_answer(&["b"], &[], None),
        ]
    };
    let (first, _, _) = list_v2_filled(
        "p-list-fill-err0",
        "max-keys=5",
        script(),
        vec![(0, auz::AUZ_POLICY_CHANGED)],
    );
    let (follow, d, body) = list_v2_filled(
        "p-list-fill-err1",
        "max-keys=5",
        script(),
        vec![(1, auz::AUZ_POLICY_CHANGED)],
    );
    assert_ne!(follow.response.status, 200, "{body}");
    assert!(!body.contains("<ListBucketResult"), "{body}");
    assert_eq!(d.calls(double::LIST_OBJECTS), 2);
    assert_eq!(
        (follow.response.status, s3_code(&follow), follow.code),
        (first.response.status, s3_code(&first), first.code),
        "a follow-up refusal answers as the first call's"
    );
    assert_eq!(follow.code, auz::AUZ_POLICY_CHANGED);
    let (ok, d, body) = list_v2_filled("p-list-fill-ok", "max-keys=5", script(), Vec::new());
    assert_eq!(
        (ok.response.status, ok.stage),
        (200, Stage::Served),
        "{body}"
    );
    assert_eq!(xml_texts(&body, "<Key>", "</Key>"), ["a", "b"], "{body}");
    assert_eq!(d.calls(double::LIST_OBJECTS), 2);
}

/// (S6.28 short pages) `max-keys=0` makes one call as before (even an answer claiming truncation is not continued),
/// and an untruncated first answer makes exactly one call.
#[test]
fn list_v2_max_keys_zero_and_an_untruncated_answer_make_one_call() {
    let (a, d, body) = list_v2_filled(
        "p-list-fill-0",
        "max-keys=0",
        vec![
            list_answer(&[], &[], Some(b"t1")),
            list_answer(&["a"], &[], None),
        ],
        Vec::new(),
    );
    assert_eq!((a.response.status, a.stage), (200, Stage::Served), "{body}");
    assert_eq!(d.calls(double::LIST_OBJECTS), 1);
    assert_eq!(*d.list_max_keys.lock().unwrap(), [0]);
    let (a, d, body) = list_v2_filled(
        "p-list-fill-one",
        "max-keys=5",
        vec![
            list_answer(&["a", "b"], &[], None),
            list_answer(&["c"], &[], None),
        ],
        Vec::new(),
    );
    assert_eq!((a.response.status, a.stage), (200, Stage::Served), "{body}");
    assert_eq!(d.calls(double::LIST_OBJECTS), 1);
    assert_eq!(xml_texts(&body, "<Key>", "</Key>"), ["a", "b"], "{body}");
    assert!(body.contains("<IsTruncated>false</IsTruncated>"), "{body}");
}

/// The owner's LIST past authorization. With an authority (`from_s3` built one: the principal's facts are served,
/// #738) it is one C2 `ListObjects` and a served `200` `ListBucketResult` (the double's empty page); without one, the
/// not-ready `503` and no `ListObjects` call. The probe, not the answer, decides which applies.
fn assert_list_answered(a: &Answer, d: &Double, authorities: usize, what: &str) {
    let lists = d.calls(double::LIST_OBJECTS);
    if authorities == 0 {
        assert_authorized(a, what);
        assert_eq!(lists, 0, "{what}: no ListObjects without an authority");
        return;
    }
    assert_eq!(
        (a.response.status, a.stage, a.code.error()),
        (200, Stage::Served, None),
        "PRESERVE {what}: served, got {:?}",
        a.code.name()
    );
    assert_eq!(a.response.header("content-type"), Some("application/xml"));
    let body = String::from_utf8(a.response.body.clone()).unwrap();
    assert!(
        body.contains("<ListBucketResult") && body.contains("<KeyCount>0</KeyCount>"),
        "{body}"
    );
    assert_eq!(lists, 1, "{what}: exactly one ListObjects");
}

/// The bucket names of a served `ListAllMyBucketsResult`, in document order.
fn listed_names(a: &Answer) -> Vec<String> {
    let body = String::from_utf8(a.response.body.clone()).unwrap();
    assert!(body.contains("<ListAllMyBucketsResult"), "{body}");
    body.split("<Name>")
        .skip(1)
        .map(|s| s.split("</Name>").next().unwrap().to_owned())
        .collect()
}

/// ListBuckets (bucket ops PR2a; SEAM-14 §3.11.1 rule 3): `s3:ListBuckets` evaluated per bucket.
/// PRESERVE: the owner sees exactly their own buckets of the endpoint's namespace, in name order, with their creation
/// time and the endpoint's region; the other principal sees exactly theirs.
/// DENY: neither sees the other's bucket, and nobody sees namespace B's bucket (`b`, the owner's own there): every META
/// envelope, the list's included, carries namespace A.
#[test]
fn list_buckets_answers_only_the_callers_own_buckets_of_the_endpoints_namespace() {
    let ls = |akid, secret| signed_at("GET", NAME, "/", &[], akid, secret, 0);
    let mut d = world();
    d.buckets.push((A, b"theirs".to_vec(), OTHER));
    let (a, d) = answers(
        "p-lsb",
        d,
        directory(NAME),
        true,
        vec![
            (NAME, ls(OWNER_KEY, SECRET)),
            (NAME, ls(OTHER_KEY, OTHER_SECRET)),
        ],
    );
    for (x, who) in a.iter().zip(["the owner", "the other principal"]) {
        assert_eq!(
            (x.response.status, x.stage, x.code.error(), x.op),
            (200, Stage::Served, None, Some(S3OperationId::ListBuckets)),
            "PRESERVE {who}: served, got {:?}",
            x.code.name()
        );
        assert_eq!(x.response.header("content-type"), Some("application/xml"));
    }
    assert_eq!(
        listed_names(&a[0]),
        ["own", "own2"],
        "the owner's own, in A only"
    );
    assert_eq!(
        listed_names(&a[1]),
        ["theirs"],
        "the other principal's own only"
    );
    let body = String::from_utf8(a[0].response.body.clone()).unwrap();
    assert!(
        body.contains("<CreationDate>2026-11-06T00:00:00.000Z</CreationDate>")
            && body.contains(&format!("<BucketRegion>{REGION}</BucketRegion>"))
            && body.contains(&format!(
                "<Owner><ID>{}</ID></Owner>",
                PrincipalId::from_bytes(OWNER).unwrap()
            )),
        "{body}"
    );
    assert_eq!(d.calls(double::LIST_BUCKETS), 2, "one C2 list per request");
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope carries the endpoint's namespace"
    );
    // the namespace read names no bucket: NsPolicy stripe 0 and the three keys needing no bucket ID
    use nv_stx_types::PolicyGuardKey as K;
    let keys = d.policy_keys.lock().unwrap();
    assert!(
        keys.iter().all(|k| k.len() == 4
            && k.contains(&K::NsPolicy { stripe: 0 })
            && !k.iter().any(|k| matches!(k, K::BucketPolicy { .. }))),
        "{keys:?}"
    );
}

/// ListBuckets with a principal owning no bucket in the namespace is the empty list, never an error (PRESERVE), and
/// a restricted credential is refused 403 `AUZ_DENIED` before any list (DENY; SEAM-14 §3.8 check 6: no answered bucket
/// matches any restriction), the same for a key restricted to the owner's own bucket and one restricted to nothing.
#[test]
fn list_buckets_is_empty_for_a_principal_without_buckets_and_denied_to_a_restricted_key() {
    let ls = |akid, secret| signed_at("GET", NAME, "/", &[], akid, secret, 0);
    let (a, d) = answers(
        "p-lsb-deny",
        world(),
        directory(NAME),
        true,
        vec![
            (NAME, ls(OTHER_KEY, OTHER_SECRET)),
            (NAME, ls(GET_ONLY_KEY, SECRET)),
            (NAME, ls(EMPTY_KEY, SECRET)),
        ],
    );
    assert_eq!((a[0].response.status, a[0].stage), (200, Stage::Served));
    assert!(listed_names(&a[0]).is_empty(), "no bucket of the other's");
    for (x, what) in a[1..]
        .iter()
        .zip(["a key restricted to own", "an empty restriction"])
    {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    assert_eq!(
        d.calls(double::LIST_BUCKETS),
        1,
        "the restricted keys reach no list"
    );
}

/// A ListBuckets with a body is refused 501 before any lookup (SEAM-07 §3.8 row 1, CP-021's `list_buckets_args`).
#[test]
fn list_buckets_with_a_body_is_refused_before_any_lookup() {
    let bad = signed_at(
        "GET",
        NAME,
        "/",
        &[("content-length", "3")],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, d) = one("p-lsb-body", world(), bad);
    assert_eq!(a.response.status, 501, "{:?}", a.code.name());
    assert_eq!(a.stage, Stage::Parse);
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
}

/// A signed CreateBucket of `/newb` with an empty body.
fn create_bucket(akid: &str, secret: &str) -> Vec<u8> {
    signed_at(
        "PUT",
        NAME,
        "/newb",
        &[("content-length", "0")],
        akid,
        secret,
        0,
    )
}

/// CreateBucket (bucket ops PR2b; SEAM-14 §3.11.1 OD-AUZ-30): `s3:CreateBucket` on the namespace target.
/// PRESERVE: the namespace owner's create passes the decision and the kernel's acceptance (only an accepted decision
/// reaches `Stage::Authorized`; with no EXEC client that is the not-ready 503), after one namespace read naming no
/// bucket, in the endpoint's namespace.
/// DENY: a member who is not the namespace owner, a restricted key of the owner, and any caller when the read answered
/// no owner are refused 403 `AUZ_DENIED` at authorization, before any dispatch; a key of namespace B on A's endpoint
/// never authenticates there.
#[test]
fn create_bucket_is_allowed_to_the_namespace_owner_only() {
    let mut d = world();
    d.namespace_owner = Some(Some(OWNER));
    let (a, d) = answers(
        "p-mb",
        d,
        directory(NAME),
        true,
        vec![
            (NAME, create_bucket(OWNER_KEY, SECRET)),
            (NAME, create_bucket(OTHER_KEY, OTHER_SECRET)),
            (NAME, create_bucket(GET_ONLY_KEY, SECRET)),
            (NAME, create_bucket(FOREIGN_KEY, SECRET)),
        ],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].code, a[0].op),
        (
            503,
            Stage::Authorized,
            dep::DEP_NOT_READY.into(),
            Some(S3OperationId::CreateBucket)
        ),
        "PRESERVE the namespace owner: accepted, got {:?}",
        a[0].code.name()
    );
    for (x, what) in a[1..3].iter().zip([
        "a member who is not the owner",
        "the owner's restricted key",
    ]) {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    // SEAM-07 INV-S3-03: namespace B's key on A's endpoint is an unknown key there
    assert_refused(&a[3], 403, "InvalidAccessKeyId", "a key of namespace B");
    assert_eq!(a[3].code, auz::AUZ_CREDENTIAL_UNKNOWN);
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope carries the endpoint's namespace"
    );
    use nv_stx_types::PolicyGuardKey as K;
    let keys = d.policy_keys.lock().unwrap();
    assert!(
        keys.iter()
            .all(|k| !k.iter().any(|k| matches!(k, K::BucketPolicy { .. }))),
        "a create's read names no bucket: {keys:?}"
    );
    drop(keys);
    // no owner answered: nobody is the owner (SEAM-14 INV-AUZ-62: an absent owner never matches)
    let mut d = world();
    d.namespace_owner = Some(None);
    let (a, _) = one("p-mb-noowner", d, create_bucket(OWNER_KEY, SECRET));
    assert_refused(&a, 403, "AccessDenied", "no namespace owner answered");
    assert_eq!(a.stage, Stage::Authz);
}

/// A signed CreateTenantPrincipal (`POST /?x-nv-stx-principals`, no body).
fn create_principal(akid: &str, secret: &str) -> Vec<u8> {
    signed_query_at(
        "POST",
        NAME,
        "/",
        "x-nv-stx-principals",
        &[("content-length", "0")],
        akid,
        secret,
        0,
    )
}

/// S1.14 task 3 (SEAM-14 OD-AUZ-30): `nvstx:CreateTenantPrincipal` on the namespace target, as CreateBucket.
/// PRESERVE: the namespace owner's create passes the decision and the kernel's acceptance (with no EXEC client, the
/// authorized 503), after one namespace read naming no bucket.
/// DENY: a member who is not the namespace owner, a restricted key of the owner, and any caller when the read answered
/// no owner are refused 403 `AUZ_DENIED` at authorization; namespace B's key never authenticates on A's endpoint. Each
/// refusal's rendered error (status, headers, body) carries no `SecretAccessKey` and no `<AccessKeyId>`, and storage is
/// never dispatched: refused at `Stage::Authz`, before the EXEC check, and the only META calls are the credential lookup
/// and the namespace read, so nothing is minted or written (SEAM-07 owner nv-stx8's added assertion).
#[test]
fn create_tenant_principal_is_allowed_to_the_namespace_owner_only() {
    let mut d = world();
    d.namespace_owner = Some(Some(OWNER));
    let (a, d) = answers(
        "p-ctp",
        d,
        directory(NAME),
        true,
        vec![
            (NAME, create_principal(OWNER_KEY, SECRET)),
            (NAME, create_principal(OTHER_KEY, OTHER_SECRET)),
            (NAME, create_principal(GET_ONLY_KEY, SECRET)),
            (NAME, create_principal(FOREIGN_KEY, SECRET)),
        ],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].code, a[0].op),
        (
            503,
            Stage::Authorized,
            dep::DEP_NOT_READY.into(),
            Some(S3OperationId::CreateTenantPrincipal)
        ),
        "PRESERVE the namespace owner: accepted, got {:?}",
        a[0].code.name()
    );
    let no_credential_in = |x: &Answer, what: &str| {
        let body = String::from_utf8_lossy(&x.response.body).into_owned();
        assert!(
            !body.contains("SecretAccessKey") && !body.contains("<AccessKeyId>"),
            "{what}: {body}"
        );
        for (n, v) in &x.response.headers {
            assert!(
                !v.contains("SecretAccessKey")
                    && !v.contains("<AccessKeyId>")
                    && !v.starts_with("NX"),
                "{what}: header {n}"
            );
        }
        assert_ne!(
            x.response.header("cache-control"),
            Some("no-store"),
            "{what}"
        );
    };
    for (x, what) in a[1..3].iter().zip([
        "a member who is not the owner",
        "the owner's restricted key",
    ]) {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
        assert_eq!(x.stage, Stage::Authz, "{what}");
        no_credential_in(x, what);
    }
    // SEAM-07 INV-S3-03: namespace B's key on A's endpoint is an unknown key there
    assert_refused(&a[3], 403, "InvalidAccessKeyId", "a key of namespace B");
    assert_eq!(a[3].code, auz::AUZ_CREDENTIAL_UNKNOWN);
    no_credential_in(&a[3], "a key of namespace B");
    no_credential_in(&a[0], "the owner's not-ready 503");
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope carries the endpoint's namespace"
    );
    // storage never dispatched and nothing written: the only META calls are reads
    assert!(
        d.seen
            .lock()
            .unwrap()
            .iter()
            .all(|(m, _)| matches!(*m, double::LOOKUP_CREDENTIAL | double::READ_POLICY_STATE)),
        "a principal create's refusal reaches no other call"
    );
    use nv_stx_types::PolicyGuardKey as K;
    let keys = d.policy_keys.lock().unwrap();
    assert!(
        keys.iter()
            .all(|k| !k.iter().any(|k| matches!(k, K::BucketPolicy { .. }))),
        "a principal create's read names no bucket: {keys:?}"
    );
    drop(keys);
    // no owner answered: nobody is the owner (SEAM-14 INV-AUZ-62: an absent owner never matches)
    let mut d = world();
    d.namespace_owner = Some(None);
    let (a, _) = one("p-ctp-noowner", d, create_principal(OWNER_KEY, SECRET));
    assert_refused(&a, 403, "AccessDenied", "no namespace owner answered");
    assert_eq!((a.stage, a.code), (Stage::Authz, auz::AUZ_DENIED.into()));
    no_credential_in(&a, "no namespace owner answered");
    // a body, a bucket path or an extra parameter never reaches a lookup (CP-021's `create_principal_args`/classifier)
    let with_body = signed_query_at(
        "POST",
        NAME,
        "/",
        "x-nv-stx-principals",
        &[("content-length", "3")],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, d) = one("p-ctp-body", world(), with_body);
    assert_eq!((a.response.status, a.stage), (501, Stage::Parse));
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
}

/// A gate of `per_window` lines in a window no test outlives, for the tests that count lines (never the process's
/// PRE_AUTH, which every other test shares).
fn test_gate(per_window: u32) -> &'static super::warn_gate::WarnGate {
    Box::leak(Box::new(super::warn_gate::WarnGate::new(
        per_window, 3_600_000,
    )))
}

/// The answers to `heads` on one pipeline whose WARN budget is `gate`, with every line logged on this thread.
fn answers_logged(
    tag: &str,
    gate: &'static super::warn_gate::WarnGate,
    heads: Vec<Vec<u8>>,
) -> (Vec<Answer>, Vec<String>) {
    crate::log::hold_a_second_dispatcher();
    let log = Arc::new(AllLog::default());
    let out = tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        let d = Arc::new(world());
        let (c, storage) = case(tag);
        let sc = script(&storage, &d);
        let (out, _, _) = with_streams(&c, storage, sc, async move |client| {
            let mut p = pipeline(directory(NAME), true, client);
            p.warns = gate;
            let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
            let mut out = Vec::new();
            for head in heads {
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        &head,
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
        out
    });
    let lines = log.0.lock().unwrap().clone();
    (out, lines)
}

/// SEAM-18 (WARN rate-limited with a suppressed count; #1198 review M2, #1199 review M1/M2): real refusals through
/// `Pipeline::answer` and the pipeline's own budget. DENY: 8 wrong-signature PUTs with an unsent body (403 before SigV4
/// verified) write the budget's 3 lines; the next window writes one count line of 5. PRESERVE: 8 authorized PUTs
/// answered 503 with the body unsent, interleaved, write all 8 lines although the budget is spent.
#[test]
fn pre_auth_warnings_are_rate_limited_and_verified_ones_are_not() {
    const N: usize = 8;
    let gate = test_gate(3);
    let bad = signed_at(
        "PUT",
        NAME,
        "/own/k",
        &[("content-length", "5")],
        OWNER_KEY,
        "not-the-secret",
        0,
    );
    let good = signed("PUT", "/own/k", &[("content-length", "5")]);
    let heads = (0..N).flat_map(|_| [bad.clone(), good.clone()]).collect();
    let (a, mut lines) = answers_logged("p-warn-gate", gate, heads);
    assert!(
        a.iter()
            .step_by(2)
            .all(|a| a.response.status == 403 && a.stage == Stage::Authn)
    );
    assert!(
        a.iter()
            .skip(1)
            .step_by(2)
            .all(|a| a.response.status == 503 && a.stage == Stage::Authorized)
    );
    let log = Arc::new(AllLog::default());
    crate::log::hold_a_second_dispatcher();
    tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        // the next window's first line carries the count
        gate.warn_at(u64::MAX / 2, || {
            tracing::warn!("next window");
        });
    });
    lines.extend(log.0.lock().unwrap().iter().cloned());
    let unread = |stage: &str| {
        lines
            .iter()
            .filter(|l| {
                l.contains("body unread or a server error")
                    && l.contains(&format!("stage=\"{stage}\""))
            })
            .count()
    };
    assert_eq!(unread("authn"), 3, "DENY: the budget only: {lines:?}");
    assert_eq!(
        unread("authorized"),
        N,
        "PRESERVE: every verified request's line: {lines:?}"
    );
    let counts: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("warnings suppressed"))
        .collect();
    assert_eq!(counts.len(), 1, "{lines:?}");
    assert!(counts[0].contains("suppressed=5;"), "{counts:?}");
}

/// #1199 review M1/M3: a connection's end is logged through the anonymous budget only when it served no verified
/// request. DENY: 5 SNI-less handshakes (ERROR) write the budget's 2 lines; 5 abnormal ends of unsigned connections
/// write none once it is spent. PRESERVE: 5 abnormal ends of connections that served a verified request write all 5,
/// unlimited; the next window's count line carries the 8 suppressed.
#[test]
fn a_signed_connections_end_is_never_hidden_by_the_anonymous_budget() {
    use super::connection::ConnOutcome;
    let gate = test_gate(2);
    let ended = ConnOutcome::Closed {
        requests: 1,
        why: "transport",
    };
    let log = Arc::new(AllLog::default());
    crate::log::hold_a_second_dispatcher();
    tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        for _ in 0..5 {
            ConnOutcome::NoSni.log(Some(gate));
        }
        for _ in 0..5 {
            ended.log(Some(gate));
        }
        for _ in 0..5 {
            ended.log(None);
        }
        gate.warn_at(u64::MAX / 2, || {
            tracing::warn!("next window");
        });
    });
    let lines = log.0.lock().unwrap().clone();
    let n = |what: &str| lines.iter().filter(|l| l.contains(what)).count();
    assert_eq!(
        n("without SNI"),
        2,
        "DENY: the SNI-less ERRORs within the budget: {lines:?}"
    );
    assert_eq!(
        n("closed by the lb or the transport"),
        5,
        "PRESERVE: a signed connection's 5 ends, unsigned ones suppressed: {lines:?}"
    );
    assert_eq!(n("suppressed=8;"), 1, "{lines:?}");
}

/// A test-only subscriber recording every event and span field at every level, TRACE included, on the thread it is
/// the default of.
#[derive(Default)]
struct AllLog(std::sync::Mutex<Vec<String>>);

struct AllFields(String);

impl tracing::field::Visit for AllFields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?};", f.name()));
    }
}

impl tracing::Subscriber for AllLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }
    fn new_span(&self, a: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut f = AllFields(a.metadata().name().to_owned());
        a.record(&mut f);
        self.0.lock().unwrap().push(f.0);
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, r: &tracing::span::Record<'_>) {
        let mut f = AllFields(String::new());
        r.record(&mut f);
        self.0.lock().unwrap().push(f.0);
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut f = AllFields(String::new());
        e.record(&mut f);
        self.0.lock().unwrap().push(f.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// S1.14 task 3, the KEYS test at the lb boundary (SEAM-07 INV-S3-39, XO ruling (a)): storage's `PrincipalDone`
/// (synthetic bytes) rendered by `create_principal::render_created` under a TRACE-level capture.
/// ALLOW: the one 2xx body carries the secret's text form exactly once, with the principal's canonical text and the
/// access key ID, and `Cache-Control: no-store`. DENY: no header carries the secret or the access key ID, no captured
/// line carries any spelling of the secret (raw bytes, hex, text) or the access key ID, and the response's `Debug` shows
/// neither; a malformed outcome (a 29-byte secret, a lowercase access key ID) is `ERR_INTERNAL`, never a document.
#[test]
fn create_tenant_principal_renders_the_secret_once_and_logs_none_of_it() {
    const AKID: &str = "NXSYNTHETICAAAAAAAAA";
    let secret = [0x5E_u8; 30];
    let principal = PrincipalId::from_bytes([0x61; 16]).unwrap();
    let done = |secret: &[u8], akid: &str| nv_stx_rpc::proto::exec::PrincipalDone {
        principal_id: principal.as_bytes().to_vec(),
        access_key_id: akid.as_bytes().to_vec(),
        secret: secret.to_vec(),
        commit_id: vec![0x7C; 16],
    };
    let adapter = Cp021Adapter::new(ArtifactDigest([7; 32]), NonZeroU64::MIN);
    let rid = mint();
    let log = Arc::new(AllLog::default());
    crate::log::hold_a_second_dispatcher();
    let (ok, short, lower) = tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        (
            super::create_principal::render_created(&adapter, &done(&secret, AKID), &rid),
            super::create_principal::render_created(&adapter, &done(&secret[..29], AKID), &rid),
            super::create_principal::render_created(
                &adapter,
                &done(&secret, "NXsyntheticaaaaaaaaa"),
                &rid,
            ),
        )
    });
    let r = ok.expect("rendered");
    let text = nv_stx_auth::s3cred::secret_text(&secret);
    let text = core::str::from_utf8(&*text).unwrap().to_owned();
    // ALLOW
    assert_eq!(r.status, 200);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    let body = core::str::from_utf8(&r.body).unwrap();
    assert_eq!(body.matches(text.as_str()).count(), 1, "{}", body.len());
    assert!(body.contains(&format!("<Principal>{}</Principal>", principal.to_text())));
    assert!(body.contains(&format!("<AccessKeyId>{AKID}</AccessKeyId>")));
    // DENY
    for (n, v) in &r.headers {
        assert!(
            !v.contains(text.as_str()) && !v.contains(AKID),
            "header {n}"
        );
    }
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let raw = format!("{:?}", &secret[..]);
    let raw = raw.trim_start_matches('[').trim_end_matches(']').to_owned();
    let lines = log.0.lock().unwrap();
    for leak in [text.as_str(), hex.as_str(), raw.as_str(), AKID] {
        assert!(
            lines.iter().all(|l| !l.contains(leak)),
            "a captured line carries a secret spelling"
        );
        assert!(
            !format!("{r:?}").contains(leak),
            "Debug carries a secret spelling"
        );
    }
    assert!(
        !lines.is_empty(),
        "the refusals' error events were captured"
    );
    for e in [short, lower] {
        assert_eq!(e.expect_err("refused").error().code(), err::ERR_INTERNAL);
    }
}

/// Every EXEC REQUEST envelope the acceptor received, in arrival order.
type ExecSeen = Arc<std::sync::Mutex<Vec<nv_stx_rpc::proto::Envelope>>>;

/// [`script`], also answering the EXEC service the way storage does (`nv-stx-storage` `exec/serve.rs`,
/// `create_principal_with`): `ReserveCredits` gets SEAM-08's golden `response-credit-grant`, and a `Dispatch` gets an
/// OK `Completed` holding `done` with `AuditEvidence { required: false }`. Any other EXEC request is refused with
/// `ERR_UNSUPPORTED`. Every EXEC request is recorded in `seen`; META requests go to the double.
fn principal_script(
    s: &StorageId,
    d: &Arc<Double>,
    done: nv_stx_rpc::proto::exec::PrincipalDone,
    seen: ExecSeen,
) -> Script {
    use nv_stx_rpc::proto::{self, exec as px};
    use prost::Message as _;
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
            let ok = |body| {
                proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                    error: None,
                    required: None,
                    body: Some(body),
                }
                .encode_to_vec()
            };
            let answer = match &e.body {
                Some(proto::envelope::Body::ReserveCredits(_)) => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                Some(proto::envelope::Body::Dispatch(_)) => {
                    ok(proto::response_envelope::Body::Completed(px::Completed {
                        outcome: Some(px::Outcome {
                            kind: Some(px::outcome::Kind::Principal(done.clone())),
                        }),
                        audit: Some(px::AuditEvidence {
                            required: false,
                            persisted: Vec::new(),
                        }),
                    }))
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
            };
            seen.lock().unwrap().push(e);
            answer
        },
    ));
    sc
}

/// The configuration [`grant_script`]'s storage answers a `GET_LOCK_CONFIG` with (S4.6 Object Lock slice 2): the SEAM-08
/// wire form of `GOVERNANCE` for 30 `Days`.
const STORED_LOCK_CONFIG: [u8; 6] = [1, 1, 0, 0, 0, 30];

/// [`principal_script`] for the destination-grant writes (WP-D2-05 task 2 PR-2), answering a `Bucket` `Dispatch` the
/// way storage does (`exec/serve.rs` `create_destination_grant` / `revoke_destination_grant`): `Completed` with
/// `BucketDone` naming the target's bucket and, for a `CREATE_GRANT` only, `minted` as its grant ID.
fn grant_script(s: &StorageId, d: &Arc<Double>, minted: [u8; 16], seen: ExecSeen) -> Script {
    grant_script_with(s, d, minted, seen, None)
}

/// [`grant_script`] whose storage keeps the bucket's lock configuration in `stored` when one is given (S4.6 Object Lock
/// slice 2): a `PUT_LOCK_CONFIG` writes its document there and a `GET_LOCK_CONFIG` answers what it holds, as storage's
/// field 64 does; with none, the read answers [`STORED_LOCK_CONFIG`].
fn grant_script_with(
    s: &StorageId,
    d: &Arc<Double>,
    minted: [u8; 16],
    seen: ExecSeen,
    stored: Option<Arc<std::sync::Mutex<Vec<u8>>>>,
) -> Script {
    use nv_stx_rpc::proto::{self, exec as px};
    use prost::Message as _;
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
            let bucket_target = match &e.body {
                Some(proto::envelope::Body::Dispatch(x)) => {
                    match x.target.as_ref().and_then(|t| t.kind.as_ref()) {
                        Some(px::target_identity::Kind::Bucket(b)) => Some(b.clone()),
                        _ => None,
                    }
                }
                _ => None,
            };
            // the stateful store: a configuration write lands where the next read finds it
            if let (Some(st), Some(b)) = (&stored, &bucket_target)
                && b.op == px::BUCKET_OP_PUT_LOCK_CONFIG
            {
                *st.lock().unwrap() = b.document.clone();
            }
            let answer = match (&e.body, bucket_target) {
                (Some(proto::envelope::Body::ReserveCredits(_)), _) => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                (Some(proto::envelope::Body::Dispatch(_)), Some(b)) => proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                    error: None,
                    required: None,
                    body: Some(proto::response_envelope::Body::Completed(px::Completed {
                        outcome: Some(px::Outcome {
                            kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                                // a create names no bucket: storage answers the one it minted
                                bucket: if b.op == px::BUCKET_OP_CREATE {
                                    vec![0x66; 16]
                                } else {
                                    b.bucket.clone()
                                },
                                commit_id: vec![0x7D; 16],
                                grant_id: if b.op == px::BUCKET_OP_CREATE_GRANT {
                                    minted.to_vec()
                                } else {
                                    Vec::new()
                                },
                                document: Vec::new(),
                                limits_generation: 0,
                                // S4.6 Object Lock slice 2: storage's read answers the stored configuration
                                object_lock: if b.op == px::BUCKET_OP_GET_LOCK_CONFIG {
                                    stored.as_ref().map_or_else(
                                        || STORED_LOCK_CONFIG.to_vec(),
                                        |st| st.lock().unwrap().clone(),
                                    )
                                } else {
                                    Vec::new()
                                },
                            })),
                        }),
                        audit: Some(px::AuditEvidence {
                            required: false,
                            persisted: Vec::new(),
                        }),
                    })),
                }
                .encode_to_vec(),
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
            };
            seen.lock().unwrap().push(e);
            answer
        },
    ));
    sc
}

/// WP-D2-05 task 2 PR-2 (SEAM-14 §3.16, an owner-only bucket-admin op): CreateDestinationGrant and
/// RevokeDestinationGrant end to end through `Pipeline::answer` with a real EXEC client on a real storage session, whose
/// acceptor answers as storage does ([`grant_script`]). One session carries, in order, a non-owner's create, the bucket
/// owner's create, the owner's revoke, a non-owner's revoke and the owner's create with a malformed digest.
/// ALLOW: the owner's create is 200 with exactly the `CreateDestinationGrantResult` document naming the minted grant's
/// canonical text; its revoke is 204. Each reached storage as `ReserveCredits` then one `Dispatch` that passes the
/// receiver's `validate_dispatch` as a `Bucket` target with op 56 / 57 big-endian, the bucket's ID, and the digest /
/// grant the request named. (S3.3 task 6) Each `Dispatch` pins the bucket's binding-set generation the policy read
/// answered (SEAM-03 field 16, 3 here) as `PinnedGenerations.binding`.
/// DENY: both non-owners are 403 `AccessDenied` at `Stage::Authz` and none of their EXEC requests reached storage; the
/// malformed digest is 400 `InvalidArgument` at `Stage::Parse`, before any lookup or EXEC request.
#[test]
fn destination_grant_writes_are_the_bucket_owners_and_render_the_minted_grant() {
    use nv_stx_rpc::proto::{self, exec as px};
    const DIGEST: &str = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";
    let minted = nv_stx_types::id::DestinationGrantId::from_bytes([0xD8; 16]).unwrap();
    let revoked = nv_stx_types::id::DestinationGrantId::from_bytes([0xD9; 16]).unwrap();
    let create = |akid: &str, secret: &str, digest: &str| {
        signed_query_at(
            "POST",
            NAME,
            "/own",
            &format!("x-nv-stx-destination-grants={digest}"),
            &[("content-length", "0")],
            akid,
            secret,
            0,
        )
    };
    let revoke = |akid: &str, secret: &str| {
        signed_query_at(
            "DELETE",
            NAME,
            "/own",
            &format!("x-nv-stx-destination-grant={}", revoked.to_text()),
            &[],
            akid,
            secret,
            0,
        )
    };
    let mut w = world();
    w.binding_set_generation = 3;
    let d = Arc::new(w);
    let seen: ExecSeen = Arc::default();
    let (c, storage) = case("p-dgrant-e2e");
    let sc = grant_script(&storage, &d, *minted.as_bytes(), Arc::clone(&seen));
    let rids = [mint(), mint(), mint(), mint(), mint()];
    let reqs = vec![
        (rids[0], create(OTHER_KEY, OTHER_SECRET, DIGEST)),
        (rids[1], create(OWNER_KEY, SECRET, DIGEST)),
        (rids[2], revoke(OWNER_KEY, SECRET)),
        (rids[3], revoke(OTHER_KEY, OTHER_SECRET)),
        (
            rids[4],
            create(OWNER_KEY, SECRET, &DIGEST.to_ascii_uppercase()),
        ),
    ];
    let (a, held, _) =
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
            out
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    // DENY: the non-owners, at authorization
    for (x, what) in [
        (&a[0], "a non-owner's create"),
        (&a[3], "a non-owner's revoke"),
    ] {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    // DENY: a malformed digest, before any lookup
    assert_refused(&a[4], 400, "InvalidArgument", "an uppercase digest");
    assert_eq!(a[4].stage, Stage::Parse);
    // ALLOW: the owner's create renders the minted grant, and its revoke is 204
    assert_eq!(
        (a[1].response.status, a[1].stage, a[1].op),
        (
            200,
            Stage::Served,
            Some(S3OperationId::CreateDestinationGrant)
        ),
        "PRESERVE the owner's create: got {:?} {}",
        a[1].code.name(),
        s3_code(&a[1])
    );
    assert_eq!(
        core::str::from_utf8(&a[1].response.body).unwrap(),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CreateDestinationGrantResult><GrantId>{}</GrantId></CreateDestinationGrantResult>",
            minted.to_text()
        )
    );
    assert_eq!(
        (a[2].response.status, a[2].stage, a[2].op),
        (
            204,
            Stage::Served,
            Some(S3OperationId::RevokeDestinationGrant)
        ),
        "PRESERVE the owner's revoke: got {:?} {}",
        a[2].code.name(),
        s3_code(&a[2])
    );
    // storage saw exactly the owner's two writes, each its reservation and one Dispatch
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
    let expected = vec![
        nv_stx_rpc::exec::method::RESERVE_CREDITS,
        nv_stx_rpc::exec::method::DISPATCH,
    ];
    for (rid, op, target_op) in [
        (&rids[1], 56u16, px::BUCKET_OP_CREATE_GRANT),
        (&rids[2], 57u16, px::BUCKET_OP_REVOKE_GRANT),
    ] {
        let mine = of(rid);
        assert_eq!(
            mine.iter().map(|e| e.method).collect::<Vec<_>>(),
            expected,
            "op {op}: its reservation and one Dispatch"
        );
        let dispatch = mine[1];
        let Some(proto::envelope::Body::Dispatch(x)) = &dispatch.body else {
            panic!("the last EXEC request is a Dispatch");
        };
        assert_eq!(
            nv_stx_rpc::exec::validate_dispatch(
                x,
                dispatch.ids.as_ref().unwrap(),
                dispatch.scope.as_ref().unwrap()
            ),
            Ok(nv_stx_rpc::exec::TargetKind::Bucket),
            "op {op}: the receiver's structural rules"
        );
        assert_eq!(x.op, op.to_be_bytes().to_vec(), "op {op}, big-endian");
        assert_eq!(
            x.pins.as_ref().map(|p| p.binding),
            Some(3),
            "op {op}: the head row's binding-set generation is pinned"
        );
        let Some(px::target_identity::Kind::Bucket(b)) =
            x.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            panic!("op {op}: a Bucket target");
        };
        assert_eq!(b.op, target_op);
        assert_eq!(b.bucket.len(), 16, "op {op}: the decided bucket");
        if op == 56 {
            assert_eq!(b.release_digest, vec![0xD1; 32]);
            assert!(b.grant_id.is_empty());
        } else {
            assert!(b.release_digest.is_empty());
            assert_eq!(b.grant_id, revoked.as_bytes().to_vec());
        }
        assert!(!x.capability.is_empty() && x.capability_id.len() == 16);
    }
    assert_eq!(seen.len(), 4, "no other EXEC request reached storage");
}

/// S3.9 1b (SEAM-07 op 56's two signed headers; SEAM-08 `BucketTarget` tags 10 and 11) through `Pipeline::answer`
/// with a real EXEC client, as [`destination_grant_writes_are_the_bucket_owners_and_render_the_minted_grant`].
/// ALLOW: the owner's create naming source bucket `own2` (namespace A) and grantee P reaches storage with tag 10 = the
/// ID `ReadPolicyState` answers for `own2` (never its name) and tag 11 = P's 16 bytes; a create naming its own bucket
/// as source with no grantee carries that bucket's decided ID and an empty tag 11.
/// DENY: a source bucket of namespace B only (`theirs-b`) and one of no namespace (`nosuch`) are the same concealed 404,
/// nothing dispatched; another source bucket with no grantee is 400 `InvalidArgument` at `Stage::Parse`; an unsigned
/// source-bucket header and an unsigned grantee header are each 400 `InvalidRequest` (INV-S3-25), before any lookup.
#[test]
fn destination_grant_create_carries_the_source_bucket_id_and_grantee() {
    use nv_stx_rpc::proto::{self, exec as px};
    const DIGEST: &str = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";
    let minted = nv_stx_types::id::DestinationGrantId::from_bytes([0xD8; 16]).unwrap();
    let grantee = nv_stx_types::id::PrincipalId::from_bytes([0x50; 16]).unwrap();
    let who = grantee.to_text();
    let create = |extra: &[(&str, &str)]| {
        let mut headers = vec![("content-length", "0")];
        headers.extend_from_slice(extra);
        signed_query_at(
            "POST",
            NAME,
            "/own",
            &format!("x-nv-stx-destination-grants={DIGEST}"),
            &headers,
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    // an x-nv-stx-* header outside SignedHeaders, added after signing
    let unsigned = |line: String| {
        let mut b = create(&[]);
        let at = b.len() - 2;
        b.splice(at..at, line.into_bytes());
        b
    };
    let src = "x-nv-stx-grant-source-bucket";
    let gr = "x-nv-stx-grant-grantee";
    // a validly named bucket of namespace B (the fixture's `b` is too short a name to pass the head check)
    let mut w = world();
    w.buckets.push((B, b"theirs-b".to_vec(), OWNER));
    let d = Arc::new(w);
    let seen: ExecSeen = Arc::default();
    let (c, storage) = case("p-dgrant-src");
    let sc = grant_script(&storage, &d, *minted.as_bytes(), Arc::clone(&seen));
    let rids = [mint(), mint(), mint(), mint(), mint(), mint(), mint()];
    let reqs = vec![
        (rids[0], create(&[(src, "own2"), (gr, who.as_str())])),
        (rids[1], create(&[(src, "theirs-b"), (gr, who.as_str())])),
        (rids[2], create(&[(src, "nosuch"), (gr, who.as_str())])),
        (rids[3], create(&[(src, "own2")])),
        (rids[4], unsigned(format!("{src}: own2\r\n"))),
        (rids[5], unsigned(format!("{gr}: {who}\r\n"))),
        (rids[6], create(&[(src, "own")])),
    ];
    let (a, held, _) =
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
            out
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    // DENY: another namespace's bucket and a bucket of no namespace answer alike (no oracle), nothing dispatched
    assert_eq!(
        a[1].response.status, 404,
        "DENY namespace B's source bucket"
    );
    assert_eq!(
        (a[1].response.status, s3_code(&a[1])),
        (a[2].response.status, s3_code(&a[2])),
        "DENY a source bucket of no namespace answers as namespace B's"
    );
    assert_refused(&a[3], 400, "InvalidArgument", "another source, no grantee");
    assert_eq!(a[3].stage, Stage::Parse);
    assert_refused(
        &a[4],
        400,
        "InvalidRequest",
        "an unsigned source-bucket header",
    );
    assert_refused(&a[5], 400, "InvalidRequest", "an unsigned grantee header");
    // ALLOW: both creates are served
    for i in [0, 6] {
        assert_eq!(
            (a[i].response.status, a[i].stage),
            (200, Stage::Served),
            "PRESERVE create {i}: got {:?} {}",
            a[i].code.name(),
            s3_code(&a[i])
        );
    }
    let seen = seen.lock().unwrap();
    let target_of = |rid: &RequestId| {
        let mine: Vec<_> = seen
            .iter()
            .filter(|e| {
                e.ids
                    .as_ref()
                    .is_some_and(|i| i.request_id == rid.as_bytes())
            })
            .collect();
        assert_eq!(mine.len(), 2, "its reservation and one Dispatch");
        let Some(proto::envelope::Body::Dispatch(x)) = &mine[1].body else {
            panic!("the last EXEC request is a Dispatch");
        };
        assert_eq!(
            nv_stx_rpc::exec::validate_dispatch(
                x,
                mine[1].ids.as_ref().unwrap(),
                mine[1].scope.as_ref().unwrap()
            ),
            Ok(nv_stx_rpc::exec::TargetKind::Bucket),
            "the receiver's structural rules"
        );
        let Some(px::target_identity::Kind::Bucket(b)) =
            x.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            panic!("a Bucket target");
        };
        b.clone()
    };
    let cross = target_of(&rids[0]);
    assert_eq!(cross.op, px::BUCKET_OP_CREATE_GRANT);
    assert_eq!(
        cross.grant_source_bucket,
        double::bucket_id(&A, b"own2").to_vec(),
        "the source's ID in the endpoint's namespace"
    );
    assert_eq!(cross.grant_grantee, grantee.as_bytes().to_vec());
    let same = target_of(&rids[6]);
    assert_eq!(same.grant_source_bucket, same.bucket, "its own decided ID");
    assert!(same.grant_grantee.is_empty());
    assert_eq!(seen.len(), 4, "no other EXEC request reached storage");
}

/// The view [`limits_script`]'s storage answers a GetBucketLimits with (opaque to the lb: rendered verbatim).
const LIMITS_VIEW: &[u8] = br#"{"generation":3,"etag":"\"lim-3\"","dimensions":[]}"#;
/// A well-formed SEAM-21 change no registry has to enforce (an unset).
const LIMITS_UNSET: &[u8] = br#"{"unset":["ingress_rate"]}"#;
/// A well-formed SEAM-21 change setting a ceiling.
const LIMITS_SET: &[u8] = br#"{"set":[{"dimension":"request_rate","ceiling":{"mode":"max","value":"100"},"guaranteed":"0","burst":{"mode":"none"}}]}"#;

/// A PutBucketLimits or GetBucketLimits of `bucket` signed for `akid`, with `if_match` (`None`: no `If-Match`) and a
/// `len`-byte body declared (PUT only).
fn limits_req(
    method: &'static str,
    bucket: &str,
    akid: &str,
    secret: &str,
    if_match: Option<&str>,
    len: usize,
) -> Vec<u8> {
    let len = len.to_string();
    let mut extra: Vec<(&str, &str)> = Vec::new();
    if method == "PUT" {
        extra.push(("content-length", len.as_str()));
    }
    if let Some(m) = if_match {
        extra.push(("if-match", m));
    }
    signed_query_at(
        method,
        NAME,
        &format!("/{bucket}"),
        "x-nv-stx-limits",
        &extra,
        akid,
        secret,
        0,
    )
}

/// SEAM-21 slice 1 (an owner-only bucket-admin op, XO ruling D2): GetBucketLimits and PutBucketLimits through
/// `Pipeline::answer` with no EXEC client, so an accepted decision is the not-ready 503 at `Stage::Authorized`.
/// PRESERVE: the owner's GET and the owner's PUT of a well-formed change with `If-Match: "lim-0"` are authorized.
/// DENY: a member who does not own the bucket and the owner's restricted key are 403 `AUZ_DENIED` at authorization
/// (GET and PUT); namespace B's bucket is 404 `NoSuchBucket` for GET and PUT, byte for byte as a bucket of no namespace;
/// a malformed change is 400 `InvalidArgument` (`ADM_LIMIT_ENCODING_INVALID`) after the decision, never dispatched; a
/// PUT with no `If-Match` is 403 `ERR_PRECONDITION_REQUIRED` and one naming no limits ETag 412 `PreconditionFailed`,
/// both before any lookup; a body over 4 KiB is 400 before any lookup.
#[test]
fn bucket_limits_are_the_owners_and_never_reach_another_namespace() {
    let mut w = world();
    w.buckets.push((B, b"theirs-b".to_vec(), OWNER));
    let bad = br#"{"unset":["no_such_dimension"]}"#.to_vec();
    let put = |bucket: &str, akid: &str, secret: &str, m: Option<&str>, body: &[u8]| {
        (
            limits_req("PUT", bucket, akid, secret, m, body.len()),
            body.to_vec(),
        )
    };
    let get = |bucket: &str, akid: &str, secret: &str| {
        (limits_req("GET", bucket, akid, secret, None, 0), Vec::new())
    };
    let lim0 = Some("\"lim-0\"");
    let (a, _, _) = answers_with_bodies(
        "p-limits",
        w,
        vec![
            get("own", OWNER_KEY, SECRET),
            put("own", OWNER_KEY, SECRET, lim0, LIMITS_UNSET),
            put("own", OWNER_KEY, SECRET, lim0, &bad),
            get("own", OTHER_KEY, OTHER_SECRET),
            put("own", OTHER_KEY, OTHER_SECRET, lim0, LIMITS_UNSET),
            get("own", GET_ONLY_KEY, SECRET),
            get("theirs-b", OWNER_KEY, SECRET),
            get("nowhere", OWNER_KEY, SECRET),
            put("theirs-b", OWNER_KEY, SECRET, lim0, LIMITS_UNSET),
            put("own", OWNER_KEY, SECRET, None, LIMITS_UNSET),
            put("own", OWNER_KEY, SECRET, Some("\"v1\""), LIMITS_UNSET),
            (
                limits_req("PUT", "own", OWNER_KEY, SECRET, lim0, 4097),
                Vec::new(),
            ),
        ],
    );
    // PRESERVE: the owner's GET and well-formed PUT pass the decision
    assert_eq!(a[0].op, Some(S3OperationId::GetBucketLimits));
    assert_authorized(&a[0], "the owner's GetBucketLimits");
    assert_eq!(a[1].op, Some(S3OperationId::PutBucketLimits));
    assert_authorized(&a[1], "the owner's PutBucketLimits of a well-formed change");
    // DENY: a malformed change, read after the decision and refused before any dispatch
    assert_refused(&a[2], 400, "InvalidArgument", "an unknown dimension");
    assert_eq!(a[2].code, nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID);
    assert_eq!(a[2].stage, Stage::Relay);
    // DENY: not the bucket's owner, or a key restricted to s3:GetObject
    for (x, what) in [
        (&a[3], "a member's GET"),
        (&a[4], "a member's PUT"),
        (&a[5], "the owner's restricted key"),
    ] {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    // DENY: another namespace's bucket is concealed as one that exists nowhere
    assert_refused(&a[6], 404, "NoSuchBucket", "namespace B's bucket (GET)");
    assert_refused(&a[7], 404, "NoSuchBucket", "a bucket of no namespace");
    assert_eq!(
        masked(&a[6]),
        masked(&a[7]),
        "another namespace's bucket renders as one that exists nowhere"
    );
    assert_refused(&a[8], 404, "NoSuchBucket", "namespace B's bucket (PUT)");
    // DENY: the If-Match and the bound, before any lookup
    assert_refused(&a[9], 403, "AccessDenied", "no If-Match");
    assert_eq!(a[9].code, err::ERR_PRECONDITION_REQUIRED);
    assert_refused(
        &a[10],
        412,
        "PreconditionFailed",
        "an If-Match of no limits ETag",
    );
    assert_eq!(a[10].code, err::ERR_REVISION_CONFLICT);
    assert_refused(&a[11], 400, "InvalidArgument", "a change over 4 KiB");
    assert_eq!(a[11].code, nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID);
    for x in &a[9..] {
        assert_eq!(x.stage, Stage::Parse);
    }
}

/// (S4.7 slice 3) A NamespaceRoleBinding `0x43` body for `subject` holding `role` at `scope` (tenant, namespace).
fn binding(
    subject: nv_stx_metadata::records::role_binding::binding_subject::Subject,
    role: [u8; 16],
    scope: ([u8; 16], [u8; 16]),
) -> nv_stx_metadata::records::role_binding::NamespaceRoleBinding {
    use nv_stx_metadata::records::role_binding::{
        BindingScope, BindingScopeKind, NamespaceRoleBinding, RoleBindingState,
    };
    NamespaceRoleBinding {
        binding_id: vec![0xB1; 16],
        subject: Some(subject),
        role_id: role.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::Namespace as i32,
            tenant_id: scope.0.to_vec(),
            namespace_id: scope.1.to_vec(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: OWNER.to_vec(),
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    }
}

/// S4.7 slice 3 (SEAM-14 §3.9, §3.11.1; the XO's integrate-first slice): `namespace.admin` reaches the bucket limits on
/// the live route. The member's own Active binding arrives in read #2's answer (SEAM-03 `PolicyStateAnswer` field 11)
/// and the owner-only evaluator allows the limits actions through `rbac::effective_permission`.
/// ALLOW: a member who does not own the bucket, holding `namespace.admin` on the endpoint's namespace, is authorized for
/// GetBucketLimits and PutBucketLimits.
/// DENY (the same member, the same requests, 403 `AUZ_DENIED` at authorization): no binding (the owner-only test
/// above); `namespace.key-admin` instead; `namespace.admin` with a time bound (no trusted time reaches the decision) or
/// a `not_after_ns`; on another namespace; held by another principal; held by a group the member may belong to.
#[test]
fn namespace_admin_reaches_the_bucket_limits_and_nothing_else_does() {
    use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_NAMESPACE_KEY_ADMIN};
    use nv_stx_metadata::records::role_binding::{
        BindingCondition, binding_condition::Condition, binding_subject::Subject,
    };
    let other = || Subject::PrincipalId(OTHER.to_vec());
    let lim0 = Some("\"lim-0\"");
    let reqs = || {
        vec![
            (
                limits_req("GET", "own", OTHER_KEY, OTHER_SECRET, None, 0),
                Vec::new(),
            ),
            (
                limits_req(
                    "PUT",
                    "own",
                    OTHER_KEY,
                    OTHER_SECRET,
                    lim0,
                    LIMITS_UNSET.len(),
                ),
                LIMITS_UNSET.to_vec(),
            ),
        ]
    };
    // ALLOW
    let mut w = world();
    w.role_bindings = vec![(A, binding(other(), ROLE_NAMESPACE_ADMIN, (T, A)))];
    let (a, _, _) = answers_with_bodies("p-ns-admin-limits", w, reqs());
    assert_eq!(a[0].op, Some(S3OperationId::GetBucketLimits));
    assert_authorized(&a[0], "namespace.admin's GetBucketLimits");
    assert_eq!(a[1].op, Some(S3OperationId::PutBucketLimits));
    assert_authorized(&a[1], "namespace.admin's PutBucketLimits");
    // DENY
    let mut timed = binding(other(), ROLE_NAMESPACE_ADMIN, (T, A));
    timed.conditions = vec![BindingCondition {
        condition: Some(Condition::NotAfterMs(4_102_444_800_000)),
    }];
    let mut expiring = binding(other(), ROLE_NAMESPACE_ADMIN, (T, A));
    expiring.not_after_ns = Some(4_102_444_800_000_000_000);
    let cases = [
        (
            "namespace.key-admin",
            binding(other(), ROLE_NAMESPACE_KEY_ADMIN, (T, A)),
        ),
        ("a time-bound namespace.admin", timed),
        ("an expiring namespace.admin", expiring),
        (
            "namespace.admin on another namespace",
            binding(other(), ROLE_NAMESPACE_ADMIN, (T, B)),
        ),
        (
            "another principal's namespace.admin",
            binding(
                Subject::PrincipalId(vec![0x53; 16]),
                ROLE_NAMESPACE_ADMIN,
                (T, A),
            ),
        ),
        (
            "a group's namespace.admin",
            binding(
                Subject::GroupId(vec![0x61; 16]),
                ROLE_NAMESPACE_ADMIN,
                (T, A),
            ),
        ),
    ];
    for (what, b) in cases {
        let mut w = world();
        w.role_bindings = vec![(A, b)];
        let (a, _, _) = answers_with_bodies("p-ns-admin-limits-deny", w, reqs());
        for x in &a {
            assert_refused(x, 403, "AccessDenied", what);
            assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
            assert_eq!(x.stage, Stage::Authz, "{what}");
        }
    }
}

/// [`grant_script`] for the bucket-limits operations (SEAM-21 slice 1), answering a `Bucket` `Dispatch` the way storage
/// does (`exec/serve.rs` `get_bucket_limits` / `put_bucket_limits`) over a bucket whose limits document is at
/// generation 3: a `GET_LIMITS` is `BucketDone` with [`LIMITS_VIEW`] and no commit; a `PUT_LIMITS` naming another
/// generation is `ERR_REVISION_CONFLICT`; one setting a ceiling is `ADM_DIMENSION_UNSUPPORTED` (the production registry
/// enforces none); any other is committed at generation 4.
fn limits_script(s: &StorageId, d: &Arc<Double>, seen: ExecSeen) -> Script {
    use nv_stx_rpc::proto::{self, exec as px};
    use prost::Message as _;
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
            let refuse = |code: ErrorCode| {
                proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
                    error: Some(NvStxError::builder(code).build().to_status().into()),
                    required: None,
                    body: None,
                }
                .encode_to_vec()
            };
            let done = |b: &px::BucketTarget, commit: bool, document: &[u8], generation| {
                proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                    error: None,
                    required: None,
                    body: Some(proto::response_envelope::Body::Completed(px::Completed {
                        outcome: Some(px::Outcome {
                            kind: Some(px::outcome::Kind::Bucket(px::BucketDone {
                                bucket: b.bucket.clone(),
                                commit_id: if commit { vec![0x7D; 16] } else { Vec::new() },
                                grant_id: Vec::new(),
                                document: document.to_vec(),
                                limits_generation: generation,
                                object_lock: Vec::new(),
                            })),
                        }),
                        audit: Some(px::AuditEvidence {
                            required: false,
                            persisted: Vec::new(),
                        }),
                    })),
                }
                .encode_to_vec()
            };
            let bucket_target = match &e.body {
                Some(proto::envelope::Body::Dispatch(x)) => {
                    match x.target.as_ref().and_then(|t| t.kind.as_ref()) {
                        Some(px::target_identity::Kind::Bucket(b)) => Some(b.clone()),
                        _ => None,
                    }
                }
                _ => None,
            };
            let answer = match (&e.body, bucket_target) {
                (Some(proto::envelope::Body::ReserveCredits(_)), _) => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                (Some(proto::envelope::Body::Dispatch(_)), Some(b))
                    if b.op == px::BUCKET_OP_GET_LIMITS =>
                {
                    done(&b, false, LIMITS_VIEW, 3)
                }
                (Some(proto::envelope::Body::Dispatch(_)), Some(b))
                    if b.op == px::BUCKET_OP_PUT_LIMITS =>
                {
                    if b.expected_generation != 3 {
                        refuse(err::ERR_REVISION_CONFLICT)
                    } else if holds(&b.document, b"\"set\"") {
                        refuse(nv_stx_errors::adm::ADM_DIMENSION_UNSUPPORTED)
                    } else {
                        done(&b, true, &[], 4)
                    }
                }
                _ => refuse(err::ERR_UNSUPPORTED),
            };
            seen.lock().unwrap().push(e);
            answer
        },
    ));
    sc
}

/// SEAM-21 slice 1: GetBucketLimits and PutBucketLimits end to end through `Pipeline::answer` with a real EXEC client
/// on a real storage session, whose acceptor answers as storage does ([`limits_script`]).
/// ALLOW: the owner's GET is 200 `application/json` with storage's view verbatim and `ETag: "lim-3"`; the owner's PUT of
/// an unset at `If-Match: "lim-3"` is 200 with no body and `ETag: "lim-4"`. Each reached storage as `ReserveCredits`
/// then one `Dispatch` that passes the receiver's `validate_dispatch` as a `Bucket` target with op 63 / 64 big-endian,
/// the bucket's ID and, for a PUT, the change byte for byte and the generation its `If-Match` named.
/// DENY: a ceiling the production registry does not enforce is storage's 501 `ADM_DIMENSION_UNSUPPORTED`; a stale
/// `If-Match` is storage's 412 `PreconditionFailed`; a non-owner's GET is 403 at `Stage::Authz` and never reached
/// storage.
#[test]
fn bucket_limits_render_storages_view_and_generation() {
    use nv_stx_rpc::proto::{self, exec as px};
    let d = Arc::new(world());
    let seen: ExecSeen = Arc::default();
    let (c, storage) = case("p-limits-e2e");
    let sc = limits_script(&storage, &d, Arc::clone(&seen));
    let rids = [mint(), mint(), mint(), mint(), mint()];
    let put = |m: &str, body: &[u8]| {
        (
            limits_req("PUT", "own", OWNER_KEY, SECRET, Some(m), body.len()),
            body.to_vec(),
        )
    };
    let reqs = vec![
        (
            rids[0],
            (
                limits_req("GET", "own", OWNER_KEY, SECRET, None, 0),
                Vec::new(),
            ),
        ),
        (rids[1], put("\"lim-3\"", LIMITS_SET)),
        (rids[2], put("\"lim-2\"", LIMITS_UNSET)),
        (rids[3], put("\"lim-3\"", LIMITS_UNSET)),
        (
            rids[4],
            (
                limits_req("GET", "own", OTHER_KEY, OTHER_SECRET, None, 0),
                Vec::new(),
            ),
        ),
    ];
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
    let header = |x: &Answer, n: &str| {
        x.response
            .headers
            .iter()
            .find(|(h, _)| h.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
    };
    // ALLOW: the view, verbatim, with its ETag
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].op),
        (200, Stage::Served, Some(S3OperationId::GetBucketLimits)),
        "PRESERVE the owner's GET: got {:?} {}",
        a[0].code.name(),
        s3_code(&a[0])
    );
    assert_eq!(a[0].response.body, LIMITS_VIEW);
    assert_eq!(
        header(&a[0], "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(header(&a[0], "etag").as_deref(), Some("\"lim-3\""));
    // DENY: storage's refusals, rendered
    assert_eq!(a[1].response.status, 501, "a ceiling no registry enforces");
    assert_eq!(a[1].code, nv_stx_errors::adm::ADM_DIMENSION_UNSUPPORTED);
    assert_refused(&a[2], 412, "PreconditionFailed", "a stale If-Match");
    assert_eq!(a[2].code, err::ERR_REVISION_CONFLICT);
    // ALLOW: the committed change's new ETag, no body
    assert_eq!(
        (a[3].response.status, a[3].stage, a[3].op),
        (200, Stage::Served, Some(S3OperationId::PutBucketLimits)),
        "PRESERVE the owner's PUT: got {:?} {}",
        a[3].code.name(),
        s3_code(&a[3])
    );
    assert!(a[3].response.body.is_empty());
    assert_eq!(header(&a[3], "etag").as_deref(), Some("\"lim-4\""));
    // DENY: a non-owner, at authorization
    assert_refused(&a[4], 403, "AccessDenied", "a non-owner's GET");
    assert_eq!(a[4].stage, Stage::Authz);
    // storage saw exactly the owner's four requests, each its reservation and one Dispatch
    let seen = seen.lock().unwrap();
    let expected = vec![
        nv_stx_rpc::exec::method::RESERVE_CREDITS,
        nv_stx_rpc::exec::method::DISPATCH,
    ];
    for (rid, op, target_op, document, generation) in [
        (&rids[0], 63u16, px::BUCKET_OP_GET_LIMITS, &b""[..], 0u64),
        (&rids[1], 64u16, px::BUCKET_OP_PUT_LIMITS, LIMITS_SET, 3),
        (&rids[2], 64u16, px::BUCKET_OP_PUT_LIMITS, LIMITS_UNSET, 2),
        (&rids[3], 64u16, px::BUCKET_OP_PUT_LIMITS, LIMITS_UNSET, 3),
    ] {
        let mine: Vec<_> = seen
            .iter()
            .filter(|e| {
                e.ids
                    .as_ref()
                    .is_some_and(|i| i.request_id == rid.as_bytes())
            })
            .collect();
        assert_eq!(
            mine.iter().map(|e| e.method).collect::<Vec<_>>(),
            expected,
            "op {op}: its reservation and one Dispatch"
        );
        let dispatch = mine[1];
        let Some(proto::envelope::Body::Dispatch(x)) = &dispatch.body else {
            panic!("the last EXEC request is a Dispatch");
        };
        assert_eq!(
            nv_stx_rpc::exec::validate_dispatch(
                x,
                dispatch.ids.as_ref().unwrap(),
                dispatch.scope.as_ref().unwrap()
            ),
            Ok(nv_stx_rpc::exec::TargetKind::Bucket),
            "op {op}: the receiver's structural rules"
        );
        assert_eq!(x.op, op.to_be_bytes().to_vec(), "op {op}, big-endian");
        let Some(px::target_identity::Kind::Bucket(b)) =
            x.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            panic!("op {op}: a Bucket target");
        };
        assert_eq!(b.op, target_op);
        assert_eq!(b.bucket.len(), 16, "op {op}: the decided bucket");
        assert_eq!(b.document, document, "op {op}: the change, byte for byte");
        assert_eq!(b.expected_generation, generation, "op {op}: the If-Match");
        assert!(b.name.is_empty() && b.release_digest.is_empty() && b.grant_id.is_empty());
        assert!(!x.capability.is_empty() && x.capability_id.len() == 16);
    }
    assert_eq!(seen.len(), 8, "no other EXEC request reached storage");
}

/// S4.6 Object Lock slice 2: PutObjectLockConfiguration, GetObjectLockConfiguration and a lock-enabled CreateBucket end
/// to end through `Pipeline::answer` with a real EXEC client on a real storage session whose acceptor answers as storage
/// does ([`grant_script`]: the read answers [`STORED_LOCK_CONFIG`]). The lb only relays: it never reads field 64.
/// ALLOW: the bucket owner's PUT is 200 with no body, dispatched as a `Bucket` target op 40 whose document is the
/// configuration's SEAM-08 wire form; its GET is 200 with the `ObjectLockConfiguration` document of the configuration
/// storage answered, dispatched as op 41; the namespace owner's CreateBucket with `x-amz-bucket-object-lock-enabled: true`
/// is 200, dispatched with `BucketTarget.object_lock_enabled` set and no document (the session negotiated bit 23), and a
/// plain create with neither (PRESERVE). Each Dispatch passes the receiver's `validate_dispatch`.
/// DENY: a member who does not own the bucket is 403 `AccessDenied` at `Stage::Authz` on both, and nothing of theirs
/// reached storage; a malformed configuration is 400 `MalformedXML` and never dispatched.
#[test]
fn object_lock_configuration_is_the_bucket_owners_and_is_relayed_to_storage() {
    use nv_stx_rpc::proto::{self, exec as px};
    let config = b"<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>7</Years></DefaultRetention></Rule></ObjectLockConfiguration>".to_vec();
    let bad = b"<ObjectLockConfiguration><ObjectLockEnabled>Disabled</ObjectLockEnabled></ObjectLockConfiguration>".to_vec();
    let put = |akid: &str, secret: &str, body: &[u8]| {
        let len = body.len().to_string();
        signed_query_at(
            "PUT",
            NAME,
            "/own",
            "object-lock",
            &[("content-length", len.as_str())],
            akid,
            secret,
            0,
        )
    };
    let get = |akid: &str, secret: &str| {
        signed_query_at("GET", NAME, "/own", "object-lock", &[], akid, secret, 0)
    };
    let create = |path: &str, extra: &[(&str, &str)]| {
        let mut h = vec![("content-length", "0")];
        h.extend_from_slice(extra);
        signed_at("PUT", NAME, path, &h, OWNER_KEY, SECRET, 0)
    };
    let mut w = world();
    w.namespace_owner = Some(Some(OWNER));
    let d = Arc::new(w);
    let seen: ExecSeen = Arc::default();
    let (c, storage) = case("p-olc-e2e");
    let sc = grant_script(&storage, &d, [0xD8; 16], Arc::clone(&seen));
    let rids = [mint(), mint(), mint(), mint(), mint(), mint(), mint()];
    let reqs = vec![
        (
            rids[0],
            put(OTHER_KEY, OTHER_SECRET, &config),
            config.clone(),
        ),
        (rids[1], put(OWNER_KEY, SECRET, &config), config.clone()),
        (rids[2], get(OWNER_KEY, SECRET), Vec::new()),
        (rids[3], get(OTHER_KEY, OTHER_SECRET), Vec::new()),
        (rids[4], put(OWNER_KEY, SECRET, &bad), bad.clone()),
        (
            rids[5],
            create("/newb", &[("x-amz-bucket-object-lock-enabled", "true")]),
            Vec::new(),
        ),
        (rids[6], create("/newc", &[]), Vec::new()),
    ];
    let (a, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            for (rid, head, body) in reqs {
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
    // DENY: the non-owner, at authorization, on both
    for (x, what) in [(&a[0], "a non-owner's PUT"), (&a[3], "a non-owner's GET")] {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    // DENY: a configuration outside the baseline, before any dispatch
    assert_refused(&a[4], 400, "MalformedXML", "ObjectLockEnabled Disabled");
    // ALLOW: the owner's PUT is 200 with no body, its GET the stored configuration's document
    for (x, op) in [
        (&a[1], S3OperationId::PutObjectLockConfiguration),
        (&a[2], S3OperationId::GetObjectLockConfiguration),
        (&a[5], S3OperationId::CreateBucket),
        (&a[6], S3OperationId::CreateBucket),
    ] {
        assert_eq!(
            (x.response.status, x.stage, x.op),
            (200, Stage::Served, Some(op)),
            "PRESERVE {op:?}: got {:?} {}",
            x.code.name(),
            s3_code(x)
        );
    }
    assert!(a[1].response.body.is_empty());
    assert_eq!(
        core::str::from_utf8(&a[2].response.body).unwrap(),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
    );
    // storage saw exactly the owner's four requests, each its reservation and one Dispatch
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
    let expected = vec![
        nv_stx_rpc::exec::method::RESERVE_CREDITS,
        nv_stx_rpc::exec::method::DISPATCH,
    ];
    // COMPLIANCE (2) for 7 Years (2), as the SEAM-08 wire form; the lock-enabled create is the CREATE-only flag
    // `object_lock_enabled` (tag 7, bit 23) with no document, and the plain create neither
    for (rid, op, target_op, document, lock_flag) in [
        (
            &rids[1],
            40u16,
            px::BUCKET_OP_PUT_LOCK_CONFIG,
            vec![2u8, 2, 0, 0, 0, 7],
            false,
        ),
        (
            &rids[2],
            41u16,
            px::BUCKET_OP_GET_LOCK_CONFIG,
            Vec::new(),
            false,
        ),
        (
            &rids[5],
            nv_stx_rpc::exec::BUCKET_OPERATION_CREATE,
            px::BUCKET_OP_CREATE,
            Vec::new(),
            true,
        ),
        (
            &rids[6],
            nv_stx_rpc::exec::BUCKET_OPERATION_CREATE,
            px::BUCKET_OP_CREATE,
            Vec::new(),
            false,
        ),
    ] {
        let mine = of(rid);
        assert_eq!(
            mine.iter().map(|e| e.method).collect::<Vec<_>>(),
            expected,
            "op {op}: its reservation and one Dispatch"
        );
        let dispatch = mine[1];
        let Some(proto::envelope::Body::Dispatch(x)) = &dispatch.body else {
            panic!("the last EXEC request is a Dispatch");
        };
        assert_eq!(
            nv_stx_rpc::exec::validate_dispatch(
                x,
                dispatch.ids.as_ref().unwrap(),
                dispatch.scope.as_ref().unwrap()
            ),
            Ok(nv_stx_rpc::exec::TargetKind::Bucket),
            "op {op}: the receiver's structural rules"
        );
        assert_eq!(x.op, op.to_be_bytes().to_vec(), "op {op}, big-endian");
        let Some(px::target_identity::Kind::Bucket(b)) =
            x.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            panic!("op {op}: a Bucket target");
        };
        assert_eq!(b.op, target_op);
        assert_eq!(b.document, document, "op {op}: the document");
        assert_eq!(b.object_lock_enabled, lock_flag, "op {op}: the lock flag");
        if target_op == px::BUCKET_OP_CREATE {
            assert!(b.bucket.is_empty(), "a create names no bucket");
        } else {
            assert_eq!(b.bucket.len(), 16, "op {op}: the decided bucket");
        }
    }
    assert_eq!(seen.len(), 8, "no other EXEC request reached storage");
}

/// The answers of `reqs` (request ID, head, body) through `Pipeline::answer` on one real storage session whose acceptor
/// runs `sc`, and whether the session stayed up.
fn lock_answers(
    c: &crate::session::tests::Case,
    storage: StorageId,
    sc: Script,
    reqs: Vec<(RequestId, Vec<u8>, Vec<u8>)>,
) -> Vec<Answer> {
    let (a, held, _) =
        crate::session::tests::with_exec_streams(c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            for (rid, head, body) in reqs {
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
    a
}

/// The EXEC requests of `rid` that reached storage, by method.
fn methods_of(seen: &ExecSeen, rid: &RequestId) -> Vec<u32> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|e| {
            e.ids
                .as_ref()
                .is_some_and(|i| i.request_id == rid.as_bytes())
        })
        .map(|e| e.method)
        .collect()
}

/// S4.6 Object Lock slice 2, ops 40/41 authorization (the OL2 step 2d brief, Part A), on a storage that keeps what it is
/// given ([`grant_script_with`]: a `PUT_LOCK_CONFIG` writes the stored configuration, a `GET_LOCK_CONFIG` answers it).
/// DENY: a member of the namespace who does not own the bucket is 403 `AccessDenied` (`AUZ_DENIED`, `Stage::Authz`) on
/// PutObjectLockConfiguration and on GetObjectLockConfiguration; a credential of another namespace (B's key on A's
/// endpoint) is 403 `InvalidAccessKeyId` on both (SEAM-07 INV-S3-03). None of their requests reached storage, so the
/// denied PUTs wrote nothing (the owner's GET still reads the owner's configuration, never theirs).
/// ALLOW: the owner's PUT (COMPLIANCE for 7 Years) is 200, and the owner's GET then answers exactly that configuration.
#[test]
fn object_lock_configuration_deny_non_owner_and_foreign_namespace_allow_owner_put_then_get() {
    let mine = b"<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>7</Years></DefaultRetention></Rule></ObjectLockConfiguration>".to_vec();
    let theirs = b"<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>".to_vec();
    let put = |akid: &str, secret: &str, body: &[u8]| {
        let len = body.len().to_string();
        signed_query_at(
            "PUT",
            NAME,
            "/own",
            "object-lock",
            &[("content-length", len.as_str())],
            akid,
            secret,
            0,
        )
    };
    let get = |akid: &str, secret: &str| {
        signed_query_at("GET", NAME, "/own", "object-lock", &[], akid, secret, 0)
    };
    let d = Arc::new(world());
    let seen: ExecSeen = Arc::default();
    let stored = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (c, storage) = case("p-olc-authz");
    let sc = grant_script_with(
        &storage,
        &d,
        [0xD8; 16],
        Arc::clone(&seen),
        Some(Arc::clone(&stored)),
    );
    let rids = [mint(), mint(), mint(), mint(), mint(), mint()];
    let reqs = vec![
        (
            rids[0],
            put(OTHER_KEY, OTHER_SECRET, &theirs),
            theirs.clone(),
        ),
        (rids[1], put(FOREIGN_KEY, SECRET, &theirs), theirs.clone()),
        (rids[2], put(OWNER_KEY, SECRET, &mine), mine.clone()),
        (rids[3], get(OTHER_KEY, OTHER_SECRET), Vec::new()),
        (rids[4], get(FOREIGN_KEY, SECRET), Vec::new()),
        (rids[5], get(OWNER_KEY, SECRET), Vec::new()),
    ];
    let a = lock_answers(&c, storage, sc, reqs);
    // DENY: a non-owner member of the namespace, at authorization, on both operations
    for (x, what) in [(&a[0], "a non-owner's PUT"), (&a[3], "a non-owner's GET")] {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    // DENY: another namespace's credential is unknown on this endpoint, on both operations
    for (x, what) in [(&a[1], "namespace B's PUT"), (&a[4], "namespace B's GET")] {
        assert_refused(x, 403, "InvalidAccessKeyId", what);
        assert_eq!(x.code, auz::AUZ_CREDENTIAL_UNKNOWN, "{what}");
    }
    for rid in [&rids[0], &rids[1], &rids[3], &rids[4]] {
        assert!(
            methods_of(&seen, rid).is_empty(),
            "a denied request reached storage"
        );
    }
    // ALLOW: the owner's PUT, then the owner's GET answers what was put (COMPLIANCE (2) for 7 Years (2))
    for (x, op) in [
        (&a[2], S3OperationId::PutObjectLockConfiguration),
        (&a[5], S3OperationId::GetObjectLockConfiguration),
    ] {
        assert_eq!(
            (x.response.status, x.stage, x.op),
            (200, Stage::Served, Some(op)),
            "PRESERVE {op:?}: got {:?} {}",
            x.code.name(),
            s3_code(x)
        );
    }
    assert_eq!(*stored.lock().unwrap(), vec![2u8, 2, 0, 0, 0, 7]);
    assert_eq!(
        core::str::from_utf8(&a[5].response.body).unwrap(),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>7</Years></DefaultRetention></Rule></ObjectLockConfiguration>"
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        4,
        "only the owner's two requests"
    );
}

/// S4.6 Object Lock slice 2 (SEAM-08 co-owner ruling, lane nv-stx-8c, 10 November 2026): feature bit 23
/// `exec.object-lock-config` gates the lock-enabled CreateBucket and bucket ops 8/9 on the lb.
/// DENY: on a session whose storage did not offer bit 23 (an older storage), the namespace owner's lock-enabled
/// CreateBucket and the bucket owner's PutObjectLockConfiguration and GetObjectLockConfiguration are each 501
/// `NotImplemented` (`ERR_FEATURE_NOT_INSTALLED`) answered by the lb, and nothing of theirs reached storage: no
/// `ReserveCredits`, no `Dispatch`.
/// PRESERVE: on the same session a plain CreateBucket is 200, dispatched with `object_lock_enabled` unset.
/// ALLOW: on a session whose storage offered bit 23, the same lock-enabled CreateBucket is 200, dispatched as a CREATE
/// with `object_lock_enabled` set and no document.
#[test]
fn without_bit_23_object_lock_requests_are_501_and_nothing_is_dispatched() {
    use nv_stx_rpc::proto::{self, exec as px};
    let config = b"<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>".to_vec();
    let len = config.len().to_string();
    let put = signed_query_at(
        "PUT",
        NAME,
        "/own",
        "object-lock",
        &[("content-length", len.as_str())],
        OWNER_KEY,
        SECRET,
        0,
    );
    let get = signed_query_at(
        "GET",
        NAME,
        "/own",
        "object-lock",
        &[],
        OWNER_KEY,
        SECRET,
        0,
    );
    let create = |path: &str, extra: &[(&str, &str)]| {
        let mut h = vec![("content-length", "0")];
        h.extend_from_slice(extra);
        signed_at("PUT", NAME, path, &h, OWNER_KEY, SECRET, 0)
    };
    let lock_create = create("/newb", &[("x-amz-bucket-object-lock-enabled", "true")]);
    let mut w = world();
    w.namespace_owner = Some(Some(OWNER));
    let d = Arc::new(w);
    // DENY: an older storage, without bit 23
    let seen: ExecSeen = Arc::default();
    let (c, storage) = case("p-olc-nobit");
    let mut sc = grant_script(&storage, &d, [0xD8; 16], Arc::clone(&seen));
    sc.object_lock = false;
    let rids = [mint(), mint(), mint(), mint()];
    let reqs = vec![
        (rids[0], lock_create.clone(), Vec::new()),
        (rids[1], put, config.clone()),
        (rids[2], get, Vec::new()),
        (rids[3], create("/newc", &[]), Vec::new()),
    ];
    let a = lock_answers(&c, storage, sc, reqs);
    for (x, what) in [
        (&a[0], "a lock-enabled create"),
        (&a[1], "PutObjectLockConfiguration"),
        (&a[2], "GetObjectLockConfiguration"),
    ] {
        assert_refused(x, 501, "NotImplemented", what);
        assert_eq!(x.code, err::ERR_FEATURE_NOT_INSTALLED, "{what}");
    }
    for rid in &rids[..3] {
        assert!(
            methods_of(&seen, rid).is_empty(),
            "nothing dispatched without bit 23"
        );
    }
    // PRESERVE: a plain create still goes out, without the flag
    assert_eq!(
        (a[3].response.status, a[3].stage),
        (200, Stage::Served),
        "PRESERVE a plain create: got {:?} {}",
        a[3].code.name(),
        s3_code(&a[3])
    );
    let flag_of = |seen: &ExecSeen, rid: &RequestId| {
        seen.lock().unwrap().iter().find_map(|e| {
            let ours = e
                .ids
                .as_ref()
                .is_some_and(|i| i.request_id == rid.as_bytes());
            match &e.body {
                Some(proto::envelope::Body::Dispatch(x)) if ours => {
                    match x.target.as_ref().and_then(|t| t.kind.as_ref()) {
                        Some(px::target_identity::Kind::Bucket(b)) => {
                            Some((b.op, b.object_lock_enabled, b.document.clone()))
                        }
                        _ => None,
                    }
                }
                _ => None,
            }
        })
    };
    assert_eq!(
        flag_of(&seen, &rids[3]),
        Some((px::BUCKET_OP_CREATE, false, Vec::new()))
    );
    assert_eq!(seen.lock().unwrap().len(), 2, "only the plain create");
    // ALLOW: a storage offering bit 23 receives the lock-enabled create with the flag
    let seen: ExecSeen = Arc::default();
    let (c, storage) = case("p-olc-bit");
    let sc = grant_script(&storage, &d, [0xD8; 16], Arc::clone(&seen));
    assert!(sc.object_lock, "harness: storage offers bit 23");
    let rid = mint();
    let a = lock_answers(&c, storage, sc, vec![(rid, lock_create, Vec::new())]);
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].op),
        (200, Stage::Served, Some(S3OperationId::CreateBucket)),
        "ALLOW the lock-enabled create: got {:?} {}",
        a[0].code.name(),
        s3_code(&a[0])
    );
    assert_eq!(
        flag_of(&seen, &rid),
        Some((px::BUCKET_OP_CREATE, true, Vec::new()))
    );
}

/// S4.6 Object Lock slice 2: storage's refusals render as SEAM-07 §3.23 and SEAM-20 say. A bucket without a
/// configuration (storage's concealed not-found on op 41) is 404 `ObjectLockConfigurationNotFoundError`; suspending a
/// lock-enabled bucket's versioning is 409 `InvalidBucketState`; a configuration on a bucket whose versioning is not
/// Enabled is the `state_conflict` kind default, 400 `InvalidRequest`.
#[test]
fn object_lock_refusals_render_as_s3_answers() {
    use nv_stx_errors::map::s3::to_s3;
    let resource = |op| {
        nv_stx_s3::adapter::ErrorTarget {
            head_only: false,
            op: Some(op),
            version_selected: false,
        }
        .resource()
    };
    for (op, c, want) in [
        (
            S3OperationId::GetObjectLockConfiguration,
            err::ERR_CONCEALED_NOT_FOUND,
            ("ObjectLockConfigurationNotFoundError", 404),
        ),
        (
            S3OperationId::PutBucketVersioning,
            nv_stx_errors::lk::LK_OBJECT_LOCK_IRREVERSIBLE,
            ("InvalidBucketState", 409),
        ),
        (
            S3OperationId::PutObjectLockConfiguration,
            nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED,
            ("InvalidRequest", 400),
        ),
    ] {
        let e = S3Error::code(c);
        let m = to_s3(e.error(), resource(op));
        assert_eq!((m.code, m.http), want, "{op:?}");
    }
}

/// `needle` occurs in `hay` (byte search).
fn holds(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// S1.14 task 3, PR-B2: CreateTenantPrincipal end to end through `Pipeline::answer` with a real EXEC client on a real
/// storage session. The acceptor answers the EXEC service as storage does ([`principal_script`]), with synthetic
/// `PrincipalDone` bytes. One fixture (one session) carries, in order, a non-owner's create, the namespace owner's create,
/// and the non-owner's again.
/// ALLOW: the owner gets 200 with `Cache-Control: no-store`. The body holds the access key ID, the principal's canonical
/// text and the secret's 40-character text form exactly once (oracle: `nv_stx_auth::s3cred::secret_text` over the bytes
/// served). Storage received exactly `ReserveCredits` and then one `Dispatch` for that request. The `Dispatch` passes the
/// receiver's `validate_dispatch` as a `Principal` dispatch, with op 55 big-endian, target op `PRINCIPAL_OP_CREATE` and a
/// non-empty capability. The capability verifies under `verify_bucket_admin` as kind 13 target `CreatePrincipal`,
/// operation 55, for the owner. The holder's instance and device digest come from the acceptor's own values.
/// DENY (keys): no response header and no byte written on the connection carries the secret text, the raw secret or the
/// access key ID. The raw secret is nowhere in the framed response. No log line captured on the lb's thread carries a
/// spelling of either. The same token is refused for CreateBucket's operation (2).
/// DENY (authz): both non-owner creates are 403 `AccessDenied` (`AUZ_DENIED`, `Stage::Authz`) with neither value in
/// them, and no EXEC request of theirs reached storage (no `ReserveCredits`, no `Dispatch`), so nothing was minted or
/// written. Every META call of the run is a read.
#[test]
fn create_tenant_principal_relays_the_owners_create_and_dispatches_nothing_for_a_non_owner() {
    principal_create(false);
}

/// OD-RPC-15 (b), bit 12 (XO GO and nv-stx's allow test, 7 November 2026). The same run as
/// `create_tenant_principal_relays_the_owners_create_and_dispatches_nothing_for_a_non_owner` with storage offering bit
/// 12: the owner's create reaches storage as ONE Dispatch whose credit is `ReserveInline`, with bit 12 in `required`,
/// and no `ReserveCredits` round trip; every other assertion (the owner served, the non-owners denied with no EXEC
/// request, the keys) holds unchanged.
#[test]
fn with_bit_12_the_owners_create_is_one_dispatch_with_reserve_inline_and_no_reserve_credits() {
    principal_create(true);
}

fn principal_create(inline: bool) {
    use nv_stx_auth::capability::{
        BucketAdminTarget, BucketBodyClaim, BucketCurrencyCheck, BucketRequestFacts, CapHeader,
        HolderContext, SeenTable, device_context_digest, verify_bucket_admin,
    };
    use nv_stx_rpc::proto::{self, exec as px};
    use nv_stx_types::context::OperationCode;
    use nv_stx_types::id::{AdmissionId, InstanceId, ScopedCapabilityId};
    use nv_stx_types::topology::InstanceRef;

    struct Current;
    impl BucketCurrencyCheck for Current {
        fn is_current(
            &self,
            _: &CapHeader,
            _: &BucketBodyClaim,
        ) -> Result<bool, nv_stx_auth::error::AuthError> {
            Ok(true)
        }
        fn is_revoked(
            &self,
            _: &ScopedCapabilityId,
        ) -> Result<bool, nv_stx_auth::error::AuthError> {
            Ok(false)
        }
    }

    const AKID: &str = "NXE2ETESTPRINCIPALAB";
    // synthetic and non-uniform, every byte >= 0x80, so it can never occur by chance in ASCII text
    let secret: [u8; 30] =
        core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(37) | 0x80);
    let principal = PrincipalId::from_bytes([0x64; 16]).unwrap();
    let done = px::PrincipalDone {
        principal_id: principal.as_bytes().to_vec(),
        access_key_id: AKID.as_bytes().to_vec(),
        secret: secret.to_vec(),
        commit_id: vec![0x7D; 16],
    };
    let text = nv_stx_auth::s3cred::secret_text(&secret);
    let text = core::str::from_utf8(&*text).unwrap().to_owned();
    assert_eq!(text.len(), 40);
    // harness: the golden grant is an OK CreditGrant that `validate_credit_grant` accepts
    {
        use prost::Message as _;
        let g = proto::ResponseEnvelope::decode(
            crate::session::tests::acceptor::golden_exec("response-credit-grant").as_slice(),
        )
        .unwrap();
        assert_eq!(g.status, nv_stx_rpc::status::RpcStatus::Ok.to_wire());
        let Some(proto::response_envelope::Body::CreditGrant(cg)) = &g.body else {
            panic!("harness: the golden grant holds a CreditGrant");
        };
        nv_stx_rpc::exec::validate_credit_grant(cg).expect("harness: a valid grant");
    }

    let mut w = world();
    w.namespace_owner = Some(Some(OWNER));
    let d = Arc::new(w);
    let seen: ExecSeen = Arc::default();
    let (c, storage) = case(if inline { "p-ctp-e2e-i" } else { "p-ctp-e2e" });
    // the holder as the acceptor presents it: its HELLO_ACK instance ([0x1D; 16], generation 1) and its decision's keys
    // 7, 30 and 33, rebuilt by the shared fixture writer (not the lb's reading of them)
    let decision = crate::session::tests::acceptor::storage_decision(
        storage.spki_sha256,
        &c.bed.member,
        c.now_ms,
        crate::session::tests::acceptor::ROLE_STORAGE,
    );
    let device = device_context_digest(
        &NodeId::from_bytes(decision.common.node_id).unwrap(),
        &AdmissionId::from_bytes(decision.service.as_ref().unwrap().device_decision.0).unwrap(),
        &storage.spki_sha256,
    );
    let mut sc = principal_script(&storage, &d, done, Arc::clone(&seen));
    sc.reserve_inline = inline;
    let (rid_other, rid_owner, rid_other2) = (mint(), mint(), mint());
    let reqs = vec![
        (rid_other, create_principal(OTHER_KEY, OTHER_SECRET)),
        (rid_owner, create_principal(OWNER_KEY, SECRET)),
        (rid_other2, create_principal(OTHER_KEY, OTHER_SECRET)),
    ];
    let seen_in = Arc::clone(&seen);
    let log = Arc::new(AllLog::default());
    crate::log::hold_a_second_dispatcher();
    let ((a, written, verdicts), held, _) =
        tracing::subscriber::with_default(Arc::clone(&log), || {
            tracing::callsite::rebuild_interest_cache();
            crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
                let mut p = pipeline(directory(NAME), true, client.clone());
                p.exec =
                    super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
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
                // the owner's Dispatch capability, verified as storage's kernel would (SEAM-14 §3.15 steps 1-7)
                let token = seen_in
                    .lock()
                    .unwrap()
                    .iter()
                    .find_map(|e| match &e.body {
                        Some(proto::envelope::Body::Dispatch(x)) => Some(x.capability.clone()),
                        _ => None,
                    })
                    .unwrap_or_default();
                let picked = p.exec.as_ref().unwrap().pick();
                let verify = |operation: u16| {
                    verify_bucket_admin(
                        &token,
                        &HolderContext {
                            key: &picked.peer().cap_key,
                            instance: InstanceRef {
                                id: InstanceId::from_bytes([0x1D; 16]).unwrap(),
                                generation: nv_stx_types::generation::InstanceGeneration::new(1)
                                    .unwrap(),
                            },
                            device_context_digest: device,
                            now_ns: 1_000,
                            trusted_now_ms: None,
                        },
                        &BucketRequestFacts {
                            scope: &NamespaceScope {
                                tenant: TenantId::from_bytes(T).unwrap(),
                                namespace: NamespaceId::from_bytes(A).unwrap(),
                            },
                            target: &BucketAdminTarget::CreatePrincipal,
                            operation: OperationCode(operation),
                        },
                        &Current,
                        &mut SeenTable::new(8),
                    )
                    .map(|v| (v.header().kind, v.body().principal))
                    .map_err(|r| r.error)
                };
                let verdicts = (verify(55), verify(2));
                drop(picked);
                (out, conn.into_inner().1, verdicts)
            })
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");

    // ALLOW: the owner's create
    let owner = &a[1];
    assert_eq!(
        (
            owner.response.status,
            owner.stage,
            owner.code.error(),
            owner.op
        ),
        (
            200,
            Stage::Served,
            None,
            Some(S3OperationId::CreateTenantPrincipal)
        ),
        "PRESERVE the namespace owner: served, got {:?} {}",
        owner.code.name(),
        s3_code(owner)
    );
    assert_eq!(owner.response.header("cache-control"), Some("no-store"));
    let body = core::str::from_utf8(&owner.response.body).unwrap();
    assert_eq!(
        body.matches(text.as_str()).count(),
        1,
        "the secret's text once"
    );
    assert!(body.contains(&format!("<AccessKeyId>{AKID}</AccessKeyId>")));
    assert!(body.contains(&format!("<Principal>{}</Principal>", principal.to_text())));
    // storage saw exactly ReserveCredits then one Dispatch, all for the owner's request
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
    let mine = of(&rid_owner);
    let expected = if inline {
        // OD-RPC-15 (b): no ReserveCredits round trip; the Dispatch reserves its own credit
        vec![nv_stx_rpc::exec::method::DISPATCH]
    } else {
        vec![
            nv_stx_rpc::exec::method::RESERVE_CREDITS,
            nv_stx_rpc::exec::method::DISPATCH,
        ]
    };
    assert_eq!(
        mine.iter().map(|e| e.method).collect::<Vec<_>>(),
        expected,
        "the owner's create: its reservation and one Dispatch"
    );
    assert_eq!(
        seen.len(),
        expected.len(),
        "no other EXEC request reached storage"
    );
    let dispatch = mine[mine.len() - 1];
    let Some(proto::envelope::Body::Dispatch(x)) = &dispatch.body else {
        panic!("the last EXEC request is a Dispatch");
    };
    let reserve_inline = nv_stx_rpc::features::FeatureSet::from(dispatch.required.unwrap())
        .contains(nv_stx_rpc::features::Feature::EXEC_RESERVE_INLINE);
    match x.credit.as_ref().and_then(|c| c.kind.as_ref()) {
        Some(px::credit_ref::Kind::ReserveInline(_)) => {
            assert!(
                inline && reserve_inline,
                "ReserveInline only with bit 12, and it is required"
            );
        }
        Some(px::credit_ref::Kind::GrantId(_)) => {
            assert!(
                !inline && !reserve_inline,
                "an explicit grant without bit 12"
            );
        }
        None => panic!("a Dispatch without a credit"),
    }
    assert_eq!(
        nv_stx_rpc::exec::validate_dispatch(
            x,
            dispatch.ids.as_ref().unwrap(),
            dispatch.scope.as_ref().unwrap()
        ),
        Ok(nv_stx_rpc::exec::TargetKind::Principal),
        "the receiver's structural rules"
    );
    assert_eq!(x.op, vec![0x00, 55], "op is S3OperationId 55, big-endian");
    assert_eq!(
        x.target.as_ref().and_then(|t| t.kind.clone()),
        Some(px::target_identity::Kind::Principal(px::PrincipalTarget {
            op: px::PRINCIPAL_OP_CREATE
        }))
    );
    assert!(!x.capability.is_empty() && x.capability_id.len() == 16);
    assert_eq!(dispatch.scope.as_ref().unwrap().namespace, A.to_vec());
    let (ok, other_op) = verdicts;
    assert_eq!(
        ok,
        Ok((
            nv_stx_auth::capability::CapKind::BucketAdmin,
            PrincipalId::from_bytes(OWNER).unwrap()
        )),
        "kind 13, target CreatePrincipal, operation 55, the owner"
    );
    assert!(
        other_op.is_err(),
        "DENY the same token for CreateBucket's operation"
    );

    // DENY (keys): nothing outside the body carries the secret or the access key ID
    let frame = render::frame(&owner.response, owner.head_only, !owner.keep_alive);
    let head_end = frame
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a framed head");
    let head = &frame[..head_end];
    for (what, leak) in [
        ("the secret's text", text.as_bytes()),
        ("the raw secret", &secret[..]),
        ("the access key ID", AKID.as_bytes()),
    ] {
        assert!(!holds(head, leak), "a response header carries {what}");
        assert!(
            !holds(&written, leak),
            "the connection was written {what} outside the response"
        );
    }
    assert!(
        !holds(&frame, &secret),
        "the raw secret is nowhere in the response"
    );
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let raw = format!("{:?}", &secret[..]);
    let raw = raw.trim_start_matches('[').trim_end_matches(']').to_owned();
    let lines = log.0.lock().unwrap();
    assert!(!lines.is_empty(), "harness: the lb's events were captured");
    for leak in [text.as_str(), hex.as_str(), raw.as_str(), AKID] {
        assert!(
            lines.iter().all(|l| !l.contains(leak)),
            "a captured line carries a secret spelling"
        );
    }
    drop(lines);

    // DENY (authz): the non-owner, before and after the owner's create, on the same session
    for (x, rid, what) in [
        (&a[0], &rid_other, "a non-owner before the owner's create"),
        (&a[2], &rid_other2, "a non-owner after the owner's create"),
    ] {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(
            (x.stage, x.code),
            (Stage::Authz, auz::AUZ_DENIED.into()),
            "{what}"
        );
        assert_ne!(
            x.response.header("cache-control"),
            Some("no-store"),
            "{what}"
        );
        assert!(
            !holds(&x.response.body, text.as_bytes()) && !holds(&x.response.body, AKID.as_bytes())
        );
        assert!(
            of(rid).is_empty(),
            "{what}: no ReserveCredits and no Dispatch reached storage"
        );
    }
    drop(seen);
    assert!(
        d.seen
            .lock()
            .unwrap()
            .iter()
            .all(|(m, _)| matches!(*m, double::LOOKUP_CREDENTIAL | double::READ_POLICY_STATE)),
        "every META call is a read: the create's write went over EXEC only"
    );
}

/// CreateBucket's own checks run before any lookup (SEAM-07 §3.8 row 2, CP-021's `create_bucket_args`): a name
/// outside the S3 rule is 400, an Object Lock create is 501 (never a bucket created unlocked).
/// A signed DeleteBucket of `/<bucket>`.
fn delete_bucket(akid: &str, secret: &str, bucket: &str) -> Vec<u8> {
    signed_at("DELETE", NAME, &format!("/{bucket}"), &[], akid, secret, 0)
}

/// DeleteBucket (bucket ops PR2c; SEAM-14 §3.11.1): `s3:DeleteBucket` on the bucket target, the bucket's owner only.
/// PRESERVE: the owner's delete of `own` passes the decision and the kernel's acceptance (with no EXEC client, the
/// authorized 503).
/// DENY: another principal of the namespace and the owner's restricted key are refused 403 `AUZ_DENIED` at
/// authorization; namespace B's bucket `theirs-b` is answered as absent here (404 `NoSuchBucket`), byte for byte as a bucket
/// that exists nowhere, so another namespace's bucket can be neither deleted nor learned.
#[test]
fn delete_bucket_is_allowed_to_the_bucket_owner_only_and_never_reaches_another_namespace() {
    let mut w = world();
    // a validly named bucket that exists only in namespace B, owned by the caller's principal there
    w.buckets.push((B, b"theirs-b".to_vec(), OWNER));
    let (a, d) = answers(
        "p-rb",
        w,
        directory(NAME),
        true,
        vec![
            (NAME, delete_bucket(OWNER_KEY, SECRET, "own")),
            (NAME, delete_bucket(OTHER_KEY, OTHER_SECRET, "own")),
            (NAME, delete_bucket(GET_ONLY_KEY, SECRET, "own")),
            (NAME, delete_bucket(OWNER_KEY, SECRET, "theirs-b")),
            (NAME, delete_bucket(OWNER_KEY, SECRET, "nowhere")),
        ],
    );
    assert_authorized(&a[0], "the bucket owner's delete");
    assert_eq!(a[0].op, Some(S3OperationId::DeleteBucket));
    for (x, what) in a[1..3].iter().zip([
        "a member who does not own the bucket",
        "the owner's restricted key",
    ]) {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    assert_refused(&a[3], 404, "NoSuchBucket", "namespace B's bucket");
    assert_refused(&a[4], 404, "NoSuchBucket", "a bucket of no namespace");
    assert_eq!(
        a[3].code, a[4].code,
        "another namespace's bucket renders as one that exists nowhere"
    );
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope carries the endpoint's namespace"
    );
}

/// GetBucketLocation (`GET /<bucket>?location`, SEAM-07 §3.8 row 5; mc and the SDKs call it before a listing) is
/// authorized as HeadBucket is: `s3:ListBucket` on the bucket target, the bucket's owner only (SEAM-14 §3.11.1).
/// PRESERVE: the owner's `?location` and `?location=` of `own` are 200 with the endpoint's region as the
/// `LocationConstraint` (empty for `us-east-1`), with no further call after the decision.
/// DENY: another principal of the namespace and the owner's restricted key are refused 403 `AUZ_DENIED` at
/// authorization; namespace B's bucket `theirs-b` (owned by the caller there) is 404 `NoSuchBucket` here, byte for byte as a
/// bucket that exists nowhere, so another namespace's bucket and its region can be neither read nor learned.
#[test]
fn get_bucket_location_is_the_owners_region_and_never_reaches_another_namespace() {
    let loc = |akid, secret, bucket: &str, query| {
        signed_query_at(
            "GET",
            NAME,
            &format!("/{bucket}"),
            query,
            &[],
            akid,
            secret,
            0,
        )
    };
    let mut w = world();
    // a validly named bucket that exists only in namespace B, owned by the caller's principal there
    w.buckets.push((B, b"theirs-b".to_vec(), OWNER));
    let (a, d) = answers(
        "p-loc",
        w,
        directory(NAME),
        true,
        vec![
            (NAME, loc(OWNER_KEY, SECRET, "own", "location")),
            (NAME, loc(OWNER_KEY, SECRET, "own", "location=")),
            (NAME, loc(OTHER_KEY, OTHER_SECRET, "own", "location=")),
            (NAME, loc(GET_ONLY_KEY, SECRET, "own", "location=")),
            (NAME, loc(OWNER_KEY, SECRET, "theirs-b", "location=")),
            (NAME, loc(OWNER_KEY, SECRET, "nowhere", "location=")),
        ],
    );
    for x in &a[..2] {
        assert_eq!(x.op, Some(S3OperationId::GetBucketLocation));
        assert_eq!(
            (x.response.status, x.stage),
            (200, Stage::Served),
            "the owner"
        );
        let body = String::from_utf8(x.response.body.clone()).expect("utf-8");
        assert!(
            body.ends_with(
                "<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></LocationConstraint>"
            ),
            "us-east-1 is the empty constraint: {body}"
        );
    }
    for (x, what) in a[2..4].iter().zip([
        "a member who does not own the bucket",
        "the owner's restricted key",
    ]) {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    assert_refused(&a[4], 404, "NoSuchBucket", "namespace B's bucket");
    assert_refused(&a[5], 404, "NoSuchBucket", "a bucket of no namespace");
    assert_eq!(
        masked(&a[4]),
        masked(&a[5]),
        "another namespace's bucket renders as one that exists nowhere"
    );
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        0,
        "GetBucketLocation never reads an object"
    );
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope carries the endpoint's namespace"
    );
}

/// GetBucketVersioning (`GET /<bucket>?versioning`, SEAM-07 §3.8 row 6) is authorized as `s3:GetBucketVersioning` on
/// the bucket target, the bucket's owner only (SEAM-14 §3.10 row 6, §3.11.1), and answered unversioned: with no
/// versioning provider every bucket is (operator directive, 3 November 2026).
/// PRESERVE: the owner's `?versioning` and `?versioning=` of `own` are 200 with an empty `VersioningConfiguration` (no
/// `Status`), with no object read.
/// DENY: another principal of the namespace and the owner's restricted key are 403 `AUZ_DENIED` at authorization;
/// namespace B's bucket (owned by the caller there) is 404 `NoSuchBucket`, byte for byte as a bucket of no namespace;
/// PutBucketVersioning is 501 before any lookup.
#[test]
fn get_bucket_versioning_is_unversioned_for_the_owner_and_never_reaches_another_namespace() {
    let ver = |method, akid, secret, bucket: &str, query| {
        signed_query_at(
            method,
            NAME,
            &format!("/{bucket}"),
            query,
            &[("content-length", "0")],
            akid,
            secret,
            0,
        )
    };
    let mut w = world();
    w.buckets.push((B, b"theirs-b".to_vec(), OWNER));
    let (a, d) = answers(
        "p-ver",
        w,
        directory(NAME),
        true,
        vec![
            (NAME, ver("GET", OWNER_KEY, SECRET, "own", "versioning")),
            (NAME, ver("GET", OWNER_KEY, SECRET, "own", "versioning=")),
            (
                NAME,
                ver("GET", OTHER_KEY, OTHER_SECRET, "own", "versioning"),
            ),
            (NAME, ver("GET", GET_ONLY_KEY, SECRET, "own", "versioning")),
            (
                NAME,
                ver("GET", OWNER_KEY, SECRET, "theirs-b", "versioning"),
            ),
            (NAME, ver("GET", OWNER_KEY, SECRET, "nowhere", "versioning")),
        ],
    );
    for x in &a[..2] {
        assert_eq!(x.op, Some(S3OperationId::GetBucketVersioning));
        assert_eq!(
            (x.response.status, x.stage),
            (200, Stage::Served),
            "the owner"
        );
        let body = String::from_utf8(x.response.body.clone()).expect("utf-8");
        assert!(
            body.ends_with(
                "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></VersioningConfiguration>"
            ),
            "unversioned is the empty configuration: {body}"
        );
    }
    for (x, what) in a[2..4].iter().zip([
        "a member who does not own the bucket",
        "the owner's restricted key",
    ]) {
        assert_refused(x, 403, "AccessDenied", what);
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
        assert_eq!(x.stage, Stage::Authz, "{what}");
    }
    assert_refused(&a[4], 404, "NoSuchBucket", "namespace B's bucket");
    assert_refused(&a[5], 404, "NoSuchBucket", "a bucket of no namespace");
    assert_eq!(
        masked(&a[4]),
        masked(&a[5]),
        "another namespace's bucket renders as one that exists nowhere"
    );
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        0,
        "GetBucketVersioning never reads an object"
    );
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope carries the endpoint's namespace"
    );
    // PutBucketVersioning without its configuration body is refused before any lookup
    let (x, d) = one(
        "p-ver-put",
        world(),
        ver("PUT", OWNER_KEY, SECRET, "own", "versioning"),
    );
    assert_refused(
        &x,
        400,
        "MissingRequestBodyError",
        "PutBucketVersioning, no body",
    );
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
}

/// The versioning answers (#1043's review): all three operations are served. Since S4.6 slice 2 both reads take the
/// bucket's versioning state from the policy answer (field 7) and no longer assume Unversioned: GetBucketVersioning
/// renders it, and ListObjectVersions lists heads only for an Unversioned bucket and is 501 otherwise
/// (`get_bucket_versioning_reads_the_state_and_list_versions_fails_closed_on_a_versioned_bucket`) until slice 3.
#[test]
fn versioning_is_answered_unversioned_only_while_storage_installs_no_versioning_provider() {
    assert!(SERVED.contains(&S3OperationId::GetBucketVersioning));
    assert!(SERVED.contains(&S3OperationId::ListObjectVersions));
    assert!(SERVED.contains(&S3OperationId::PutBucketVersioning));
}

/// S4.6 slice 1: PutBucketVersioning (`PUT /<bucket>?versioning`, SEAM-07 §3.8 row 7) is checked by CP-021, authorized as
/// `s3:PutBucketVersioning` on the bucket target (the owner only), and only then dispatched to storage.
/// PRESERVE: the owner's `Enabled` and `Suspended` documents pass authorization (this world has no EXEC client: the
/// authorized stage's 503 `DEP_NOT_READY`, never a success).
/// DENY: a member who does not own the bucket is 403 at authorization; a malformed document is 400 `MalformedXML`;
/// `MfaDelete` `Enabled` and an `x-amz-mfa` header are 501 (refused, never ignored); the header before any lookup.
#[test]
fn put_bucket_versioning_is_the_owners_and_reaches_storage_only_when_well_formed() {
    let doc = |status: &str| {
        format!(
            "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>{status}</Status></VersioningConfiguration>"
        )
        .into_bytes()
    };
    let put = |akid: &str, secret: &str, body: &[u8], extra: &[(&str, &str)]| {
        let len = body.len().to_string();
        let mut h: Vec<(&str, &str)> = vec![("content-length", len.as_str())];
        h.extend_from_slice(extra);
        signed_query_at("PUT", NAME, "/own", "versioning", &h, akid, secret, 0)
    };
    let enabled = doc("Enabled");
    let suspended = doc("Suspended");
    let bad = doc("On");
    let mfa = b"<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>".to_vec();
    let (a, _, _) = answers_with_bodies(
        "p-ver-put-body",
        world(),
        vec![
            (put(OWNER_KEY, SECRET, &enabled, &[]), enabled.clone()),
            (put(OWNER_KEY, SECRET, &suspended, &[]), suspended.clone()),
            (put(OTHER_KEY, OTHER_SECRET, &enabled, &[]), enabled.clone()),
            (put(OWNER_KEY, SECRET, &bad, &[]), bad.clone()),
            (put(OWNER_KEY, SECRET, &mfa, &[]), mfa.clone()),
        ],
    );
    for x in &a {
        assert_eq!(x.op, Some(S3OperationId::PutBucketVersioning));
    }
    assert_authorized(&a[0], "the owner's Enabled");
    assert_authorized(&a[1], "the owner's Suspended");
    assert_refused(
        &a[2],
        403,
        "AccessDenied",
        "a member who does not own the bucket",
    );
    assert_eq!(a[2].stage, Stage::Authz);
    assert_refused(&a[3], 400, "MalformedXML", "a Status that is not a state");
    assert_refused(&a[4], 501, "NotImplemented", "MfaDelete Enabled");
    let (x, d) = one(
        "p-ver-put-mfa",
        world(),
        put(OWNER_KEY, SECRET, &enabled, &[("x-amz-mfa", "1234 567890")]),
    );
    assert_refused(&x, 501, "NotImplemented", "an x-amz-mfa header");
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
}

/// Storage's refusal of a non-empty bucket's delete renders 409 `BucketNotEmpty` (SEAM-07 §3.23).
#[test]
fn delete_bucket_not_empty_renders_409() {
    use nv_stx_errors::map::s3::{S3Resource, to_s3};
    let e = S3Error::code(nv_stx_errors::md::MD_BUCKET_NOT_EMPTY);
    let m = to_s3(e.error(), S3Resource::Bucket);
    assert_eq!((m.code, m.http), ("BucketNotEmpty", 409));
}

#[test]
fn create_bucket_checks_are_refused_before_any_lookup() {
    let bad_name = signed_at(
        "PUT",
        NAME,
        "/Bad_Name",
        &[("content-length", "0")],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, d) = one("p-mb-name", world(), bad_name);
    assert_eq!(
        (a.response.status, a.stage),
        (400, Stage::Parse),
        "{:?}",
        a.code.name()
    );
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
    let locked = signed_at(
        "PUT",
        NAME,
        "/newb",
        &[
            ("content-length", "0"),
            // S4.6 Object Lock slice 2: `true` is served now (`object_lock_configuration_is_the_bucket_owners_...`);
            // a value other than `true` or `false` is still refused before any lookup
            ("x-amz-bucket-object-lock-enabled", "maybe"),
        ],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, d) = one("p-mb-lock", world(), locked);
    assert_eq!(
        (a.response.status, a.stage),
        (501, Stage::Parse),
        "{:?}",
        a.code.name()
    );
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
}

/// A taken name, as storage answers it (SEAM-08 0.15: `FAILED` with the MD code), renders 409: the caller's own bucket
/// `BucketAlreadyOwnedByYou`, another principal's in the namespace `BucketAlreadyExists` (SEAM-07 §3.23).
#[test]
fn create_bucket_taken_names_render_409() {
    use nv_stx_errors::map::s3::{S3Resource, to_s3};
    for (c, want) in [
        (
            nv_stx_errors::md::MD_BUCKET_OWNED,
            "BucketAlreadyOwnedByYou",
        ),
        (nv_stx_errors::md::MD_BUCKET_EXISTS, "BucketAlreadyExists"),
    ] {
        let e = S3Error::code(c);
        let m = to_s3(e.error(), S3Resource::Bucket);
        assert_eq!((m.code, m.http), (want, 409), "{}", e.code_name());
    }
}

/// SEAM-07 §3.13: a continuation token that cannot be one is refused 400 before any metadata call.
#[test]
fn ct_s3_50_a_bad_list_token_is_refused_before_any_lookup() {
    let bad = signed_query_at(
        "GET",
        NAME,
        "/own",
        "continuation-token=Zm9v.&list-type=2",
        &[],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, d) = one("p-list-tok", world(), bad);
    assert_eq!(a.code, nv_stx_errors::md::MD_TOKEN_INVALID);
    assert_eq!(a.response.status, 400);
    assert_eq!(a.stage, Stage::Parse);
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
}

/// HeadObject is decided as `s3:GetObject` (a HEAD discloses what a GET does): a non-owner is denied with no
/// ResolveRead, and the owner's HEAD is served from the resolved plan, with no EXEC client at all.
#[test]
fn ct_s3_50_head_a_non_owner_is_denied_and_the_owner_is_authorized() {
    let other = signed_at("HEAD", NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let own = signed("HEAD", "/own/k", &[]);
    let (a, d, p) = answers_probed(
        "p-head-owner",
        world(),
        directory(NAME),
        true,
        vec![(NAME, other)],
    );
    assert_eq!(
        (a[0].response.status, a[0].code, a[0].head_only),
        (403, auz::AUZ_DENIED.into(), true),
        "DENY a non-owner HEAD"
    );
    assert_eq!(a[0].op, Some(S3OperationId::HeadObject));
    assert_eq!((p.authorities, d.calls(double::RESOLVE_READ)), (0, 0));
    let (a, d) = one("p-head-owner-ok", world().serving_plan(), own);
    assert_head_served(&a, "PRESERVE the owner's HEAD");
    assert_eq!(d.calls(double::RESOLVE_READ), 1, "one ResolveRead");
}

/// The warp-mixed fix (XO and the SEAM-07 owner, 10 November 2026), through the pipeline, carried over S4.6 slice 3a
/// (#1620 supersedes #1705's interim 501s; XO ruling, 10 November 2026).
/// ALLOW: the owner's `HEAD ?versionId=null` is served (200, the plan's length and ETag), and its ResolveRead names
/// `Null` (a plain HEAD names `Current`). DENY: a non-owner gets 403 before any ResolveRead, decided as
/// `s3:GetObjectVersion`. When CP-019 finds no null version, its concealed answer is a 404, never the current version
/// served instead. `Null`, `NULL` and an empty value are bad version-id text: 400 `DM_INVALID_ID` at parse, with no
/// ResolveRead.
#[test]
fn a_head_of_the_null_version_is_served_and_bad_version_text_is_refused() {
    let null = |m, q, key, secret| signed_query_at(m, NAME, "/own/k", q, &[], key, secret, 0);
    let (a, d) = one(
        "p-head-null",
        world().serving_plan(),
        null("HEAD", "versionId=null", OWNER_KEY, SECRET),
    );
    // the header renders the plan's `public_version` (the double's golden plan is a Versioned version); CP-019 answers
    // none for the null version (`a_null_selector_on_a_legacy_head_resolves_only_on_a_never_versioned_bucket`)
    assert_head_served(&a, "ALLOW the owner's HEAD of versionId=null");
    assert_eq!(
        *d.resolve_versions.lock().unwrap(),
        vec![nv_stx_types::PublicVersionSelector::Null]
    );
    let (_, d) = one(
        "p-head-current",
        world().serving_plan(),
        signed("HEAD", "/own/k", &[]),
    );
    assert_eq!(
        *d.resolve_versions.lock().unwrap(),
        vec![nv_stx_types::PublicVersionSelector::Current],
        "PRESERVE a plain HEAD names the current version"
    );

    let (a, d) = one(
        "p-head-null-other",
        world().serving_plan(),
        null("HEAD", "versionId=null", OTHER_KEY, OTHER_SECRET),
    );
    assert_eq!(
        (a.response.status, a.code, a.head_only),
        (403, auz::AUZ_DENIED.into(), true),
        "DENY a non-owner's HEAD of versionId=null"
    );
    assert_eq!(d.calls(double::RESOLVE_READ), 0);

    let mut no_null = world().serving_plan();
    no_null.resolve_refusals = vec![(0, err::ERR_CONCEALED_NOT_FOUND)];
    let (a, _) = one(
        "p-head-null-absent",
        no_null,
        null("HEAD", "versionId=null", OWNER_KEY, SECRET),
    );
    assert_eq!(
        (a.response.status, a.code, a.head_only),
        (404, err::ERR_CONCEALED_NOT_FOUND.into(), true),
        "DENY no null version: the concealed 404, never the current version"
    );

    for q in ["versionId=Null", "versionId=NULL", "versionId="] {
        let (a, d) = one(
            "p-null-spelling",
            world().serving_plan(),
            null("HEAD", q, OWNER_KEY, SECRET),
        );
        assert_eq!(
            (a.response.status, a.code),
            (400, nv_stx_errors::dm::DM_INVALID_ID.into()),
            "DENY HEAD {q}: bad version-id text"
        );
        assert_eq!(d.calls(double::RESOLVE_READ), 0, "HEAD {q}");
    }
    // a GET with bad text is never read as the current version either. This harness has no EXEC pool, so the GET stops
    // at the not-ready gate (503) before its relay reads the text; cp-021's
    // `a_version_id_classifies_a_get_head_or_delete_and_bad_text_is_refused` pins the GET's 400
    for q in ["versionId=NULL", "versionId="] {
        let (a, d) = one(
            "p-null-spelling-get",
            world().serving_plan(),
            null("GET", q, OWNER_KEY, SECRET),
        );
        assert_ne!(a.response.status, 200, "DENY GET {q}");
        assert_eq!(d.calls(double::RESOLVE_READ), 0, "GET {q}");
    }
}

/// The action and the refusal mapping of the null version, and (b) the PUT answer's version header.
/// - `versionId=null` on a GET or HEAD is `s3:GetObjectVersion` (AWS); without it, and on every other operation, the
///   action is unchanged.
/// - A `Null` resolve's `ERR_FEATURE_DISABLED` is `S3_OPERATION_UNSUPPORTED`; a `Current` resolve's, and every other
///   code, is unchanged.
/// - A PUT answer naming no version (storage's answer for a never-versioned bucket) has no `x-amz-version-id`; one
///   naming `null` (a versioned or suspended bucket) still has it.
#[test]
fn the_null_versions_action_refusal_and_put_header() {
    use nv_stx_s3::adapter::{S3ProtocolAdapter as _, SuccessOutcome};
    use nv_stx_types::PublicVersionSelector as V;
    for op in [S3OperationId::GetObject, S3OperationId::HeadObject] {
        assert_eq!(authz::action_for(op, true), Some("s3:GetObjectVersion"));
        assert_eq!(authz::action_for(op, false), Some("s3:GetObject"));
    }
    assert_eq!(
        authz::action_for(S3OperationId::PutObject, true),
        Some("s3:PutObject")
    );
    let s3 = nv_stx_errors::s3::S3_OPERATION_UNSUPPORTED;
    assert_eq!(
        super::relay::null_refusal(V::Null, err::ERR_FEATURE_DISABLED),
        s3
    );
    assert_eq!(
        super::relay::null_refusal(V::Current, err::ERR_FEATURE_DISABLED),
        err::ERR_FEATURE_DISABLED
    );
    for c in [err::ERR_CONCEALED_NOT_FOUND, auz::AUZ_POLICY_CHANGED] {
        assert_eq!(super::relay::null_refusal(V::Null, c), c);
    }
    let adapter = Cp021Adapter::new(ArtifactDigest([7; 32]), NonZeroU64::MIN);
    let rid = mint();
    let put = |v: &[u8]| {
        adapter.render_success(
            SuccessOutcome::PutObject {
                etag: b"\"e\"",
                version_id: Some(v),
            },
            &rid,
        )
    };
    assert_eq!(put(b"").header("x-amz-version-id"), None, "never versioned");
    assert_eq!(
        put(b"null").header("x-amz-version-id"),
        Some("null"),
        "PRESERVE a versioned or suspended bucket"
    );
}

/// D37 policy cache, PRESERVE: repeated GetObject/HeadObject decisions reuse read #2's answer. Three owner HEADs on
/// one pipeline are all served with the first request's two `ReadPolicyState` calls only, each still through its own
/// ResolveRead (the recheck). Tenancy: another principal's HEAD of the same bucket never sees that answer: it makes
/// its own reads and is denied.
#[test]
fn policy_cache_serves_repeated_heads_from_one_read_and_never_another_principal() {
    let own = || signed("HEAD", "/own/k", &[]);
    let other = signed_at("HEAD", NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let (a, d) = answers(
        "p-policy-cache-hit",
        world().serving_plan(),
        directory(NAME),
        true,
        vec![(NAME, own()), (NAME, own()), (NAME, own()), (NAME, other)],
    );
    for (i, x) in a.iter().take(3).enumerate() {
        assert_head_served(x, &format!("PRESERVE owner HEAD {i}"));
    }
    assert_eq!(
        (a[3].response.status, a[3].code, a[3].head_only),
        (403, auz::AUZ_DENIED.into(), true),
        "DENY the other principal's HEAD"
    );
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        4,
        "the owner's two reads once, the other principal's two"
    );
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        3,
        "every served HEAD resolved"
    );
}

/// D37 policy cache, DENY: a decision from a cached answer whose ResolveRead finds a guard or the policy generation
/// moved is never served on that answer. It is decided once more on a fresh read, and that decision refuses: the
/// bucket's owner changed, so the owner's second HEAD is 403, with no second ResolveRead.
#[test]
fn policy_cache_moved_policy_is_redecided_and_the_fresh_decision_refuses() {
    let own = || signed("HEAD", "/own/k", &[]);
    let mut d = world().serving_plan();
    d.resolve_refusals = vec![(1, auz::AUZ_POLICY_CHANGED)];
    // the re-decision's read #2 (the 4th ReadPolicyState) answers the bucket owned by another principal
    d.tweaks = vec![(3, double::Tweak::Owner(OTHER))];
    let (a, d) = answers(
        "p-policy-cache-moved-deny",
        d,
        directory(NAME),
        true,
        vec![(NAME, own()), (NAME, own())],
    );
    assert_head_served(&a[0], "PRESERVE the first HEAD");
    assert_eq!(
        (a[1].response.status, a[1].code, a[1].head_only),
        (403, auz::AUZ_DENIED.into(), true),
        "DENY: the fresh decision refuses"
    );
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        4,
        "two reads, none for the cached decision, two for the re-decision"
    );
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        2,
        "the refused re-decision never resolves"
    );
}

/// D37 policy cache, a refusal from a cached answer is never final. The first HEAD's read answers the bucket owned by
/// another principal: DENY, 403. The policy then moves back to the owner: the second HEAD's cached answer still
/// refuses, so the slot is dropped and the fresh decision serves it (PRESERVE); the third HEAD is served from that
/// fresh answer with no further read.
#[test]
fn policy_cache_refusal_from_a_cached_answer_is_decided_again_on_a_fresh_read() {
    let own = || signed("HEAD", "/own/k", &[]);
    let mut d = world().serving_plan();
    d.tweaks = vec![(1, double::Tweak::Owner(OTHER))];
    let (a, d) = answers(
        "p-policy-cache-refusal-redecided",
        d,
        directory(NAME),
        true,
        vec![(NAME, own()), (NAME, own()), (NAME, own())],
    );
    assert_eq!(
        (a[0].response.status, a[0].code, a[0].head_only),
        (403, auz::AUZ_DENIED.into(), true),
        "DENY the HEAD decided while another principal owned the bucket"
    );
    assert_head_served(&a[1], "PRESERVE: the fresh decision allows");
    assert_head_served(&a[2], "PRESERVE: served from the fresh answer");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        4,
        "two reads for the refused HEAD, two for the second HEAD's fresh decision, none for the third"
    );
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        2,
        "only the served HEADs resolved"
    );
}

/// D37 policy cache, PRESERVE after a change: a cached decision whose ResolveRead finds the policy moved, but whose
/// fresh decision still allows, is served (never a 503 for a change that does not concern it), and the fresh answer
/// is kept: the third HEAD is served from it with no further read.
#[test]
fn policy_cache_moved_but_still_allowed_is_served_after_the_redecision() {
    let own = || signed("HEAD", "/own/k", &[]);
    let mut d = world().serving_plan();
    d.resolve_refusals = vec![(1, auz::AUZ_POLICY_CHANGED)];
    let (a, d) = answers(
        "p-policy-cache-moved-allow",
        d,
        directory(NAME),
        true,
        vec![(NAME, own()), (NAME, own()), (NAME, own())],
    );
    for (i, x) in a.iter().enumerate() {
        assert_head_served(x, &format!("PRESERVE HEAD {i}"));
    }
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        4,
        "two reads, two for the re-decision, none for the third HEAD"
    );
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        4,
        "the second HEAD resolved twice (refused, then on its fresh decision)"
    );
}

/// The cache's own rules: an answer older than [`authz::POLICY_CACHE_TTL`] is never used; another credential
/// generation, endpoint generation or bucket name is another slot; an answer without a bucket is never kept.
#[test]
fn policy_cache_ages_out_and_keys_on_every_read_input() {
    use nv_stx_metadata::lb_adapter::wire;
    let req = wire::decode_read_policy_state(&double::md_golden("read-policy-state")).unwrap();
    let answer =
        wire::decode_policy_state_answer(&double::md_golden("policy-state-answer-owners"), &req)
            .unwrap();
    let cred = [0x0Cu8; 16];
    let slot = |ep_gen: u64, cred_gen: u64, bucket: &[u8]| -> authz::SlotKey {
        ([0x0E; 16], ep_gen, cred, cred_gen, bucket.to_vec())
    };
    let c = authz::PolicyCache::default();
    let t0 = Instant::now();
    c.put(slot(1, 1, b"own"), b"k", &answer, t0);
    assert_eq!(
        c.get(&slot(1, 1, b"own"), b"k", t0),
        Some(answer.clone()),
        "PRESERVE a fresh answer"
    );
    assert_eq!(
        c.get(&slot(1, 1, b"own"), b"k", t0 + authz::POLICY_CACHE_TTL),
        None,
        "DENY an aged answer"
    );
    c.put(slot(1, 1, b"own"), b"k", &answer, t0);
    for (what, other) in [
        ("another bucket name", slot(1, 1, b"other")),
        ("another credential generation", slot(1, 2, b"own")),
        ("another endpoint generation", slot(2, 1, b"own")),
    ] {
        assert_eq!(c.get(&other, b"k", t0), None, "{what}");
    }
    let bucket = answer.bucket.as_ref().unwrap().bucket;
    c.evict(
        &nv_stx_types::id::CredentialId::from_bytes(cred).unwrap(),
        &bucket,
    );
    assert_eq!(c.get(&slot(1, 1, b"own"), b"k", t0), None, "evicted");
    let mut absent = answer;
    absent.bucket = None;
    c.put(slot(1, 1, b"own"), b"k", &absent, t0);
    assert_eq!(
        c.get(&slot(1, 1, b"own"), b"k", t0),
        None,
        "no bucket, never kept"
    );
}

/// The read #2 answer of the golden fixture, its bucket's ID, and one object key per policy stripe of that bucket
/// (`keys[s]` lies in stripe `s`).
fn cache_fixture() -> (
    nv_stx_metadata::lb_adapter::PolicyStateAnswer,
    nv_stx_types::id::BucketId,
    Vec<Vec<u8>>,
) {
    use nv_stx_metadata::lb_adapter::wire;
    let req = wire::decode_read_policy_state(&double::md_golden("read-policy-state")).unwrap();
    let answer =
        wire::decode_policy_state_answer(&double::md_golden("policy-state-answer-owners"), &req)
            .unwrap();
    let bucket = answer.bucket.as_ref().unwrap().bucket;
    let stripes = nv_stx_metadata::authority::STRIPES;
    let mut keys: Vec<Option<Vec<u8>>> = vec![None; usize::from(stripes)];
    for n in 0u32.. {
        let k = format!("obj-{n}").into_bytes();
        let s = usize::from(authz::stripe_of(&bucket, &k));
        if keys[s].is_none() {
            keys[s] = Some(k);
        }
        if keys.iter().all(Option::is_some) {
            break;
        }
    }
    (
        answer,
        bucket,
        keys.into_iter().map(Option::unwrap).collect(),
    )
}

/// The cache tests' slot, and the credential it is keyed on.
const CACHE_CRED: [u8; 16] = [0x0C; 16];
fn cache_slot() -> authz::SlotKey {
    ([0x0E; 16], 1, CACHE_CRED, 1, b"own".to_vec())
}

/// R4 attribution row 2a (window 01, 1 MiB GET c1 on the card): 17.3% of GETs paid +7.25 ms for two extra
/// `ReadPolicyState` calls, 16 at a time every 2.006 s, because one clock per slot expired all 16 object-policy stripes
/// together and the next request of each stripe re-read it on the request path (lb p90 26 ms, client p99 29 ms). The
/// card numbers come from the R4 instrumented cell; this test is the model of that tail.
///
/// A steady c1 stream, one GET every 20 ms for 10 s, round robin over the 16 stripes of one slot, on an injected
/// clock. The old rule is computed below (a model of it, not its code): the slot's clock starts at its first insert,
/// and at TTL the whole slot goes, so 16 request-path misses at warm-up and 16 more in each of the 4 later 2 s windows,
/// 80 in all. The new rule (each entry on its own clock, refresh-ahead from half its life, the background read landing
/// 7.25 ms later, or a slow 100 ms later) misses once per stripe, at its first touch, and never after: 16 in all, 0
/// after warm-up, so no steady GET pays the two reads.
#[test]
fn policy_cache_steady_gets_pay_no_request_path_miss_after_each_stripes_first_touch() {
    const STEP: Duration = Duration::from_millis(20);
    const REQUESTS: u32 = 500;
    let (answer, _, keys) = cache_fixture();
    let n = keys.len();
    assert_eq!(n, 16, "16 object policy stripes");
    let ttl = authz::POLICY_CACHE_TTL;

    // the old rule, as a model: one clock per slot, the whole slot dropped at TTL
    let (mut slot_at, mut held, mut old_misses, mut old_after_warmup) =
        (None, vec![false; n], 0, 0);
    for i in 0..REQUESTS {
        let t = STEP * i;
        let s = i as usize % n;
        if slot_at.is_some_and(|at: Duration| t - at >= ttl) {
            (slot_at, held) = (None, vec![false; n]);
        }
        if !held[s] {
            old_misses += 1;
            if i as usize >= n {
                old_after_warmup += 1;
            }
            slot_at.get_or_insert(t);
            held[s] = true;
        }
    }
    assert_eq!(
        (old_misses, old_after_warmup),
        (80, 64),
        "the old rule: 16 misses at warm-up and 16 per 2 s window after it (4 windows)"
    );

    for latency in [Duration::from_micros(7_250), Duration::from_millis(100)] {
        let c = authz::PolicyCache::default();
        let t0 = Instant::now();
        let (mut misses, mut after_warmup, mut claimed, mut landed) = (0, 0, 0, 0);
        let mut pending: Vec<(Instant, authz::Refresh)> = Vec::new();
        for i in 0..REQUESTS {
            let now = t0 + STEP * i;
            // the background reads due by now land first
            let (due, later): (Vec<_>, Vec<_>) =
                pending.into_iter().partition(|(at, _)| *at <= now);
            pending = later;
            for (_, r) in due {
                assert!(c.refreshed(r, &answer), "a timely refresh lands");
                landed += 1;
            }
            let key = &keys[i as usize % n];
            match c.lookup(&cache_slot(), key, now) {
                Some((a, refresh)) => {
                    assert_eq!(a, answer);
                    if let Some(r) = refresh {
                        claimed += 1;
                        pending.push((now + latency, r));
                    }
                }
                None => {
                    misses += 1;
                    if i as usize >= n {
                        after_warmup += 1;
                    }
                    c.put(cache_slot(), key, &answer, now);
                }
            }
        }
        assert_eq!(
            (misses, after_warmup),
            (16, 0),
            "{latency:?}: one request-path miss per stripe at its first touch, none after"
        );
        // each stripe is touched every 320 ms and claims its refresh at the first touch past half its life (1 s), so
        // every fourth touch (1,280 ms): 7 per stripe in 10 s, 112 in all (the landed answer's `read_at` is the claim's
        // time, whatever the latency)
        assert!(
            claimed == 112 && landed + pending.len() == claimed,
            "{latency:?}: the refreshes ran in the background ({claimed} claimed, {landed} landed)"
        );
    }
}

/// DENY: an entry is never served at or after its expiry, `read_at + entry_lifetime(stripe)` (and so never at or
/// after `read_at + TTL`), whether its refresh is still running or failed; a running refresh is claimed once, and a
/// refresh landing after its entry expired never reinserts it.
#[test]
fn policy_cache_never_serves_an_entry_past_its_ttl_with_a_refresh_in_flight_or_failed() {
    let (answer, _, keys) = cache_fixture();
    let ttl = authz::POLICY_CACHE_TTL;
    let ns = Duration::from_nanos(1);
    for (s, key) in keys.iter().enumerate() {
        let life = authz::entry_lifetime(u16::try_from(s).unwrap());
        for failed in [false, true] {
            let c = authz::PolicyCache::default();
            let t0 = Instant::now();
            c.put(cache_slot(), key, &answer, t0);
            let (a, r) = c.lookup(&cache_slot(), key, t0 + ttl / 2).unwrap();
            assert_eq!(a, answer);
            let r = r.expect("a hit at half its life claims a refresh");
            let again = c.lookup(&cache_slot(), key, t0 + ttl / 2).unwrap();
            assert!(
                again.1.is_none(),
                "stripe {s}: one refresh in flight, never a stampede"
            );
            if failed {
                c.refresh_failed(r);
                assert_eq!(
                    c.get(&cache_slot(), key, t0 + life - ns),
                    Some(answer.clone())
                );
                assert_eq!(
                    c.get(&cache_slot(), key, t0 + life),
                    None,
                    "stripe {s}: failed refresh, expired"
                );
            } else {
                assert_eq!(
                    c.get(&cache_slot(), key, t0 + life - ns),
                    Some(answer.clone())
                );
                assert_eq!(
                    c.get(&cache_slot(), key, t0 + life),
                    None,
                    "stripe {s}: refresh in flight, expired"
                );
                assert!(
                    !c.refreshed(r, &answer),
                    "stripe {s}: a refresh never revives a dropped entry"
                );
            }
            assert_eq!(
                c.get(&cache_slot(), key, t0 + ttl),
                None,
                "stripe {s}: never at read_at + TTL"
            );
        }
    }
}

/// DENY: `evict(credential, bucket)` after a moved generation drops every stripe of the slot, and a refresh started
/// before it never lands: not into the emptied cache, and not into the slot a later fresh read starts (which keeps its
/// own, newer answer). `forget` does the same.
#[test]
fn policy_cache_evict_drops_every_stripe_and_an_earlier_refresh_never_reinserts() {
    let (answer, bucket, keys) = cache_fixture();
    let ttl = authz::POLICY_CACHE_TTL;
    let cred = nv_stx_types::id::CredentialId::from_bytes(CACHE_CRED).unwrap();
    let mut moved = answer.clone();
    moved.bucket_owner = Some(PrincipalId::from_bytes(OTHER).unwrap());
    let t0 = Instant::now();
    let half = t0 + ttl / 2;
    let c = authz::PolicyCache::default();
    for k in &keys {
        c.put(cache_slot(), k, &answer, t0);
    }
    let r = c.lookup(&cache_slot(), &keys[3], half).unwrap().1.unwrap();
    c.evict(&cred, &bucket);
    for (s, k) in keys.iter().enumerate() {
        assert_eq!(c.get(&cache_slot(), k, half), None, "stripe {s} evicted");
    }
    assert!(
        !c.refreshed(r, &answer),
        "an earlier refresh never lands in the emptied slot"
    );
    assert_eq!(c.get(&cache_slot(), &keys[3], half), None);

    // the refresh is claimed, the slot evicted, and a fresh request's read (the moved state) starts it again
    for k in &keys {
        c.put(cache_slot(), k, &answer, t0);
    }
    let r = c.lookup(&cache_slot(), &keys[3], half).unwrap().1.unwrap();
    c.evict(&cred, &bucket);
    c.put(cache_slot(), &keys[3], &moved, half);
    assert!(
        !c.refreshed(r, &answer),
        "an earlier refresh never lands in a later slot"
    );
    assert_eq!(
        c.get(&cache_slot(), &keys[3], half),
        Some(moved.clone()),
        "the fresh read's answer stays"
    );

    let r = c
        .lookup(&cache_slot(), &keys[3], half + ttl / 2)
        .unwrap()
        .1
        .unwrap();
    c.forget(&cache_slot());
    assert!(!c.refreshed(r, &moved), "nor after forget");
    assert_eq!(c.get(&cache_slot(), &keys[3], half + ttl / 2), None);
}

/// DENY: a revoked policy (the next fresh read returns the new state) is in effect within TTL of the old read. A
/// refresh that reads it replaces the old answer at once; with every refresh failing, the old answer is never served at
/// or after `read_at + TTL`, and the next request reads the new state. Probed every 10 ms over three TTLs.
#[test]
fn policy_cache_a_revoked_policy_takes_effect_within_the_ttl_of_the_old_read() {
    let (old, _, keys) = cache_fixture();
    let ttl = authz::POLICY_CACHE_TTL;
    let mut revoked = old.clone();
    revoked.bucket_owner = Some(PrincipalId::from_bytes(OTHER).unwrap());
    for refresh_works in [true, false] {
        for (s, key) in keys.iter().enumerate() {
            let c = authz::PolicyCache::default();
            let t0 = Instant::now();
            c.put(cache_slot(), key, &old, t0);
            let mut last_old = None;
            for i in 0..(3 * ttl.as_millis() / 10) {
                let now = t0 + Duration::from_millis(10) * u32::try_from(i).unwrap();
                match c.lookup(&cache_slot(), key, now) {
                    Some((a, r)) => {
                        if a == old {
                            last_old = Some(now);
                        }
                        if let Some(r) = r {
                            if refresh_works {
                                assert!(c.refreshed(r, &revoked));
                            } else {
                                c.refresh_failed(r);
                            }
                        }
                    }
                    // a miss: the request's fresh read returns the new state
                    None => c.put(cache_slot(), key, &revoked, now),
                }
            }
            let last_old = last_old.unwrap();
            assert!(
                last_old < t0 + ttl,
                "stripe {s}, refresh works {refresh_works}: the old answer served at +{:?}",
                last_old - t0
            );
            if refresh_works {
                assert!(
                    last_old < t0 + ttl / 2 + Duration::from_millis(10),
                    "replaced by the first refresh"
                );
            }
            assert_eq!(
                c.get(&cache_slot(), key, t0 + 3 * ttl - Duration::from_millis(10)),
                Some(revoked.clone())
            );
        }
    }
}

/// PRESERVE: the jitter never makes an entry's lifetime longer than TTL and never shorter than 3/4 TTL, spreads the 16
/// stripes of a slot over 16 distinct lifetimes, and the cache serves each stripe for exactly its lifetime.
#[test]
fn policy_cache_jitter_keeps_each_lifetime_between_three_quarters_ttl_and_ttl() {
    let ttl = authz::POLICY_CACHE_TTL;
    let mut seen = std::collections::BTreeSet::new();
    for s in 0..=u16::MAX {
        let life = authz::entry_lifetime(s);
        assert!(
            life <= ttl && life > ttl * 3 / 4,
            "stripe {s}: lifetime {life:?}"
        );
        seen.insert(life);
    }
    assert_eq!(seen.len(), 16, "16 distinct lifetimes");
    let (answer, _, keys) = cache_fixture();
    let c = authz::PolicyCache::default();
    let t0 = Instant::now();
    for (s, k) in keys.iter().enumerate() {
        c.put(cache_slot(), k, &answer, t0);
        let life = authz::entry_lifetime(u16::try_from(s).unwrap());
        assert_eq!(
            c.get(&cache_slot(), k, t0 + life - Duration::from_nanos(1)),
            Some(answer.clone())
        );
    }
    // dropping one expired stripe leaves the others: stripe 15's lifetime is the shortest
    let shortest = authz::entry_lifetime(15);
    assert_eq!(c.get(&cache_slot(), &keys[15], t0 + shortest), None);
    assert_eq!(
        c.get(&cache_slot(), &keys[0], t0 + shortest),
        Some(answer.clone()),
        "PRESERVE the other stripes"
    );
}

/// PRESERVE: a bucket replaced under the same name starts a fresh slot: only the new bucket's answer is held, and a
/// refresh claimed under the old bucket never lands.
#[test]
fn policy_cache_a_replaced_bucket_starts_fresh() {
    let (answer, bucket, keys) = cache_fixture();
    let ttl = authz::POLICY_CACHE_TTL;
    let other = nv_stx_types::id::BucketId::from_bytes([0x77; 16]).unwrap();
    assert_ne!(other, bucket);
    let mut replaced = answer.clone();
    replaced.bucket.as_mut().unwrap().bucket = other;
    let c = authz::PolicyCache::default();
    let t0 = Instant::now();
    for k in &keys {
        c.put(cache_slot(), k, &answer, t0);
    }
    let r = c
        .lookup(&cache_slot(), &keys[0], t0 + ttl / 2)
        .unwrap()
        .1
        .unwrap();
    c.put(cache_slot(), &keys[0], &replaced, t0 + ttl / 2);
    assert_eq!(c.entries().len(), 1, "only the new bucket's answer is held");
    assert_eq!(
        c.get(&cache_slot(), &keys[0], t0 + ttl / 2),
        Some(replaced.clone())
    );
    assert!(
        !c.refreshed(r, &answer),
        "the old bucket's refresh never lands"
    );
    assert_eq!(c.get(&cache_slot(), &keys[0], t0 + ttl / 2), Some(replaced));
}

/// The refresh through the pipeline (real session, the storage double): an owner HEAD reads twice and is cached; with
/// its entry aged past half of TTL, the next HEAD is served from the cache and starts ONE background `ReadPolicyState`
/// (read #2's keys for the cached bucket ID), which lands a newer entry; a third HEAD reads nothing.
#[test]
fn policy_cache_a_hit_past_half_its_life_refreshes_in_the_background_with_one_read() {
    let d = Arc::new(world().serving_plan());
    let (c, storage) = case("p-policy-cache-refresh");
    let sc = script(&storage, &d);
    let d2 = Arc::clone(&d);
    let ((reads, statuses, before, entries), _, _) =
        with_streams(&c, storage, sc, async move |client| {
            let p = pipeline(directory(NAME), true, client);
            let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
            let mut statuses = Vec::new();
            let mut reads = Vec::new();
            let mut before = None;
            for i in 0..3 {
                if i == 1 {
                    p.policy_cache.backdate(authz::POLICY_CACHE_TTL * 6 / 10);
                    before = Some(Instant::now());
                }
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                let head = signed("HEAD", "/own/k", &[]);
                let a = Box::pin(p.answer(
                    &facts(NAME),
                    &head,
                    Root::unsampled(mint()),
                    deadline,
                    false,
                    &mut conn,
                ))
                .await;
                statuses.push((a.response.status, a.code.name()));
                // a bounded wait for a running refresh to end
                for _ in 0..200 {
                    if p.policy_cache.entries().iter().all(|(_, running)| !running) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                reads.push(d2.calls(double::READ_POLICY_STATE));
            }
            (reads, statuses, before.unwrap(), p.policy_cache.entries())
        });
    assert!(
        statuses.iter().all(|(status, _)| *status == 200),
        "every HEAD served: {statuses:?}"
    );
    assert_eq!(
        reads,
        vec![2, 3, 3],
        "two reads for the first HEAD, one background refresh for the aged hit, none for the third"
    );
    assert_eq!(entries.len(), 1);
    assert!(
        entries[0].0 >= before && !entries[0].1,
        "the refresh landed a newer entry and ended"
    );
}

/// WP-D1-07 slice 2 part B, through the pipeline: ALLOW, a HEAD of a version that stores a Content-Type and two
/// user-metadata entries (`LbReadPlan` fields 14 and 15) answers them as `Content-Type` and `x-amz-meta-<name>` lines,
/// in stored order, and the framed bytes carry each line once before the blank line; PRESERVE, a version that stores
/// none answers neither (no Content-Type, no x-amz-meta-* and no x-amz-missing-meta line).
#[test]
fn a_head_answers_the_versions_stored_content_type_and_user_metadata() {
    let own = signed("HEAD", "/own/k", &[]);
    let (a, _) = one("p-head-meta", world().serving_plan_with_metadata(), own);
    assert_head_served(&a, "ALLOW the owner's HEAD with metadata");
    assert_eq!(
        a.response.header("content-type"),
        Some(double::PLAN_CONTENT_TYPE)
    );
    let want: Vec<(Vec<u8>, Vec<u8>)> = double::PLAN_USER_METADATA
        .iter()
        .map(|(n, v)| {
            (
                format!("x-amz-meta-{n}").into_bytes(),
                v.as_bytes().to_vec(),
            )
        })
        .collect();
    assert_eq!(a.response.meta_headers, want);
    let framed = render::frame(&a.response, a.head_only, !a.keep_alive);
    let text = String::from_utf8(framed).unwrap();
    let head = text.split("\r\n\r\n").next().unwrap();
    for line in [
        "x-amz-meta-camera: x100v",
        "x-amz-meta-color: blue sky",
        // S4.6: the plan's field 16 holds two tags
        "x-amz-tagging-count: 2",
    ] {
        assert_eq!(head.matches(line).count(), 1, "{line} once in {head:?}");
    }
    let own = signed("HEAD", "/own/k", &[]);
    let (a, _) = one(
        "p-head-meta-none",
        world().serving_plan_without_metadata(),
        own,
    );
    assert_head_served(&a, "PRESERVE a version with no metadata");
    assert!(a.response.meta_headers.is_empty());
    assert_eq!(a.response.header("content-type"), None);
    let framed = render::frame(&a.response, a.head_only, !a.keep_alive);
    let framed = String::from_utf8(framed).unwrap();
    assert!(!framed.contains("x-amz-meta"));
    assert!(
        !framed.contains("x-amz-tagging-count"),
        "an untagged version"
    );
}

/// A HEAD served from the double's plan: 200, head-only, the golden version's length and the stored ETag.
fn assert_head_served(a: &Answer, what: &str) {
    assert_eq!(
        (a.response.status, a.stage, a.code.error(), a.head_only),
        (200, Stage::Served, None, true),
        "{what}: served, got {:?}",
        a.code.name()
    );
    assert_eq!(a.response.header("content-length"), Some("5"), "{what}");
    assert_eq!(a.response.header("etag"), Some(double::PLAN_ETAG), "{what}");
    assert!(a.response.body.is_empty(), "{what}");
}

/// SEAM-07 §3.11 `If-Match` through the lb pipeline, against the version ResolveRead pinned (the double's ETag
/// [`double::PLAN_ETAG`]). PRESERVE: the stored tag quoted, unquoted, in a list, and `*` are served. DENY: another tag
/// and a weak copy of the same one are `412 PreconditionFailed`, the status alone for a HEAD.
#[test]
fn ct_s3_50_if_match_is_served_when_it_names_the_version_and_412_otherwise() {
    let tag = double::PLAN_ETAG.trim_matches('"');
    let unquoted = tag.to_owned();
    let listed = format!("\"x\", {}", double::PLAN_ETAG);
    for (v, what) in [
        (double::PLAN_ETAG, "the stored tag"),
        (unquoted.as_str(), "unquoted"),
        (listed.as_str(), "in a list"),
        ("*", "any"),
    ] {
        let (a, _) = one(
            "p-if-match",
            world().serving_plan(),
            signed("HEAD", "/own/k", &[("if-match", v)]),
        );
        assert_head_served(&a, what);
    }
    let weak = format!("W/{}", double::PLAN_ETAG);
    for (v, what) in [
        ("\"0123456789abcdef0123456789abcdee\"", "another tag"),
        (weak.as_str(), "a weak tag"),
    ] {
        let (a, d) = one(
            "p-if-match-412",
            world().serving_plan(),
            signed("HEAD", "/own/k", &[("if-match", v)]),
        );
        assert_eq!(
            (a.response.status, a.code, a.stage, a.head_only),
            (
                412,
                nv_stx_errors::io::IO_PRECONDITION_FAILED.into(),
                Stage::Relay,
                true
            ),
            "DENY {what}"
        );
        assert!(a.response.body.is_empty(), "{what}: the status alone");
        assert_eq!(
            d.calls(double::RESOLVE_READ),
            1,
            "{what}: decided on the pinned plan"
        );
    }
}

#[test]
fn ct_s3_50_another_namespaces_bucket_is_an_absent_bucket() {
    // `b` exists only in B (owned by the caller there); the lb is bound to A by SNI, so `b` is absent here, byte for byte
    // as a bucket that exists nowhere; `own` (in A) is authorized. Every envelope carries A.
    let (a, d) = answers(
        "p-foreign",
        world(),
        directory(NAME),
        true,
        vec![
            (NAME, signed("GET", "/b/k", &[])),
            (NAME, signed("GET", "/nowhere/k", &[])),
            (NAME, get_own()),
        ],
    );
    assert_eq!(a[0].code, err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(a[0].response.status, 404);
    assert_eq!(
        masked(&a[0]),
        masked(&a[1]),
        "a foreign bucket answers as an absent one"
    );
    assert_authorized(&a[2], "own bucket");
    let seen = d.namespaces();
    assert!(!seen.is_empty());
    assert!(
        seen.iter().all(|n| n.as_slice() == A),
        "every envelope binds A: {seen:?}"
    );
}

/// Read budget (P5-3d-3a, plan revision 4 G3 condition 5): one retry in total per request, redoing both reads. The
/// counts below are re-derived per path from that bound (`authz::ATTEMPTS` = 2, two reads per attempt), each exact:
/// - twice refused: read #1 fails, the retry's read #1 fails, no third attempt: exactly 2 reads, refused;
/// - once, then OK: read #1 fails, the retry's reads #1 and #2 answer: exactly 3 reads, authorized.
#[test]
fn ct_s3_50_service_not_assigned_is_retried_exactly_once() {
    let mut twice = world();
    twice.policy_codes = vec![auz::AUZ_SERVICE_NOT_ASSIGNED, auz::AUZ_SERVICE_NOT_ASSIGNED];
    let (a, d) = one("p-sna2", twice, get_own());
    assert_refused(&a, 403, "AccessDenied", "AUZ_SERVICE_NOT_ASSIGNED twice");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        2,
        "exactly two reads: read #1 of each attempt"
    );
    let mut once = world();
    once.policy_codes = vec![auz::AUZ_SERVICE_NOT_ASSIGNED];
    let (a, d) = one("p-sna1", once, get_own());
    assert_authorized(&a, "once, then OK");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        3,
        "exactly three reads: the failed read #1, then both reads of the retry"
    );
}

#[test]
fn ct_s3_50_guard_key_unknown_is_retried_exactly_once() {
    // DENY: MD_GUARD_KEY_UNKNOWN twice is refused after exactly two reads (never a third, never authorized), as the
    // lb's own SEAM-14 decision: 403 AUZ_DENIED, byte for byte the evaluator's deny (but for the request id), never a
    // retryable 503 carrying the MD code (SEAM-03 §6: not client-facing; fix round 3, SEAM-14 owner review MED-2)
    let mut twice = world();
    twice.policy_codes = vec![
        nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN,
        nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN,
    ];
    let (a, d) = one("p-gku2", twice, get_own());
    assert!(!authorized(&a), "MD_GUARD_KEY_UNKNOWN twice is refused");
    assert_refused(&a, 403, "AccessDenied", "MD_GUARD_KEY_UNKNOWN twice");
    assert_eq!(a.code, auz::AUZ_DENIED);
    assert_eq!(a.stage, Stage::Authz);
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        2,
        "exactly two reads: read #1 of each attempt (budget as for AUZ_SERVICE_NOT_ASSIGNED)"
    );
    // the refresh rereads ReadPolicyState only, never LookupCredential (SEAM-14 owner, §11 addendum 2; mutant MF15)
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        1,
        "DENY: one credential lookup"
    );
    let other = signed_at("GET", NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let (denied, _) = one("p-gku-eval", world(), other);
    assert_eq!(denied.code, auz::AUZ_DENIED, "the evaluator's deny");
    assert_eq!(
        masked(&a),
        masked(&denied),
        "rendered as the evaluator's deny"
    );
    // PRESERVE: once, then OK, is authorized on the retry
    let mut once = world();
    once.policy_codes = vec![nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN];
    let (a, d) = one("p-gku1", once, get_own());
    assert_authorized(&a, "once, then OK");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        3,
        "exactly three reads: the failed read #1, then both reads of the retry"
    );
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        1,
        "PRESERVE: one credential lookup"
    );
}

/// Fix round 3 (SEAM-14 owner review MED-1): only `AUZ_SERVICE_NOT_ASSIGNED` and `MD_GUARD_KEY_UNKNOWN` are retried.
/// DENY: `code`, followed by an OK the double would give, is refused with its own code after exactly one read (a retry
/// would have been authorized). PRESERVE on the same fixture: no refusal, the happy path's two reads (P5-3d-3a's
/// discovery read and decision read), authorized (the once-then-OK cases
/// above are the retried codes' PRESERVE). One test per code, so a "retry any code" mutant turns each one red.
fn never_retried(tag: &str, code: nv_stx_errors::ErrorCode, status: u16, s3: &str) {
    let mut d = world();
    d.policy_codes = vec![code];
    let (a, d) = one(tag, d, get_own());
    assert!(!authorized(&a), "DENY {tag}: never retried into the OK");
    assert_refused(&a, status, s3, tag);
    assert_eq!(a.code, code, "{tag}");
    assert_eq!(a.stage, Stage::Authz, "{tag}");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        1,
        "{tag}: exactly one read (read #1 fails; no read #2, no retry)"
    );
    let (a, d) = one(&format!("{tag}-ok"), world(), get_own());
    assert_authorized(&a, "no refusal");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        2,
        "exactly two reads: the happy path's #1 and #2"
    );
}

#[test]
fn ct_s3_50_feature_disabled_is_never_retried() {
    never_retried("p-fd1", err::ERR_FEATURE_DISABLED, 501, "NotImplemented");
}

#[test]
fn ct_s3_50_dependency_unavailable_is_never_retried() {
    never_retried(
        "p-dep1",
        auz::AUZ_DEPENDENCY_UNAVAILABLE,
        503,
        "ServiceUnavailable",
    );
}

// ---- P5-3d-3a: the second read, CT-AUZ-26's lb site, the accepted set, from_s3, G3 --------------------------------

/// The golden view's policy generation and the golden bucket policy's generation (the double's fixture state).
fn golden_generations() -> (u64, u64) {
    use nv_stx_metadata::lb_adapter::wire;
    let req = wire::decode_read_policy_state(&double::md_golden("read-policy-state")).unwrap();
    let a =
        wire::decode_policy_state_answer(&double::md_golden("policy-state-answer-owners"), &req)
            .unwrap();
    (
        a.namespace_authority.policy_generation.get(),
        a.bucket_policy.unwrap().generation.get(),
    )
}

/// SEAM-14 CT-AUZ-26, the lb site (P5-3d-3a): `Credential(c)` read by #2 one generation ahead of the evidence's, and
/// one behind, is `AUZ_POLICY_CHANGED` (503, never retried: the evidence is fixed), with no authority built and no
/// accepted decision. PRESERVE on the same fixture: read at the evidence's generation, the request passes to
/// `from_s3`'s 503 `DEP_NOT_READY`.
#[test]
fn ct_auz_26_lb_credential_read_ahead_or_behind_is_policy_changed() {
    for (tag, answer, guard, what) in [
        ("p-c26-ahead", 2, 3, "one ahead"),
        ("p-c26-behind", 3, 2, "one behind"),
    ] {
        let mut d = world();
        d.answer_generation = answer;
        d.credential_generation = guard;
        let (a, d, p) = one_probed(tag, d, get_own());
        assert_eq!(a.code, auz::AUZ_POLICY_CHANGED, "DENY {what}");
        assert_eq!(
            (a.response.status, s3_code(&a).as_str()),
            (503, "ServiceUnavailable"),
            "{what}"
        );
        assert_eq!(a.stage, Stage::Authz, "{what}");
        assert_eq!(d.calls(double::READ_POLICY_STATE), 2, "{what}: no retry");
        assert!(p.accepted.is_empty(), "{what}: nothing accepted");
        assert_eq!((p.facts_missing, p.authorities), (0, 0), "{what}");
    }
    let mut d = world();
    d.answer_generation = 3;
    d.credential_generation = 3;
    let (a, d, p) = one_probed("p-c26-equal", d, get_own());
    assert_authorized(&a, "Credential(c) at the evidence's generation");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2);
    assert_eq!(
        (p.facts_missing, p.authorities),
        (0, 1),
        "from_s3 built the authority"
    );
    // The lb's own check, not only the kernel acceptance after it: a request outside the credential's restriction is
    // AUZ_POLICY_CHANGED while the generation is moved (the check precedes binding check 6, so the acceptance is never
    // reached) and the restriction's AUZ_DENIED at the evidence's generation (PRESERVE of the order)
    let outside = || signed_at("GET", NAME, "/own2/k", &[], GET_ONLY_KEY, SECRET, 0);
    let (changed, denied) = (auz::AUZ_POLICY_CHANGED, auz::AUZ_DENIED);
    for (tag, answer, guard, code, what) in [
        ("p-c26-r-ahead", 2, 3, changed, "one ahead"),
        ("p-c26-r-behind", 3, 2, changed, "one behind"),
        ("p-c26-r-equal", 3, 3, denied, "equal: check 6"),
    ] {
        let mut d = world();
        d.answer_generation = answer;
        d.credential_generation = guard;
        let (a, d, p) = one_probed(tag, d, outside());
        assert_eq!(a.code, code, "outside the restriction, {what}");
        assert_eq!(a.stage, Stage::Authz, "{what}");
        assert_eq!(d.calls(double::READ_POLICY_STATE), 2, "{what}: no retry");
        assert!(p.accepted.is_empty(), "{what}: nothing accepted");
    }
}

/// The stripe oracle (`schemas/records/md/fixtures/policy-stripe/v1/stripes.tsv`, from `tools/fixture-ref/md_stripe.py`):
/// the stripe of (bucket ID, key), read at test time.
fn oracle_stripe(bucket: [u8; 16], key: &[u8]) -> u16 {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/policy-stripe/v1/stripes.tsv");
    let t = std::fs::read_to_string(&p).expect("harness: the stripe oracle");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let (bh, kh) = (hex(&bucket), hex(key));
    t.lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .find(|f| f.len() == 3 && f[0] == bh && f[1] == kh)
        .map(|f| f[2].trim().parse().unwrap())
        .unwrap_or_else(|| panic!("harness: no oracle row for {bh} {kh}"))
}

/// PRESERVE (plan revision 4 G3, R4-M4): an owner GET's accepted set, read through `AcceptedDecision::guards()` (the
/// pipeline's test probe; nothing unsealed), is exactly the five pairs `NsPolicy{stripe}`, `BucketPolicy(id)`,
/// `Credential(c)`, `PrincipalMirror(p)`, `TenantMirror`, at the generations read #2 answered; the stripe is the
/// oracle table's, never the lb's own computation; read #2 named exactly those five keys and read #1 the three that
/// need no bucket ID. Three (bucket ID, key) rows, two stripes.
#[test]
fn ct_auz_26_lb_the_accepted_set_is_exactly_the_five_pairs_at_the_oracle_stripe() {
    use nv_stx_types::PolicyGuardKey as K;
    use nv_stx_types::id::{BucketId, CredentialId, PrincipalId};
    let (policy_gen, bucket_gen) = golden_generations();
    let photos: &[u8] = b"photos/2026/11/02/img_0001.jpg";
    for (i, (bucket, key)) in [
        ([0x30u8; 16], &b"a"[..]),
        ([0x30; 16], photos),
        ([0x31; 16], photos),
    ]
    .into_iter()
    .enumerate()
    {
        let mut d = world();
        d.ids = vec![(b"own".to_vec(), bucket)];
        let path = format!("/own/{}", std::str::from_utf8(key).unwrap());
        let (a, d, p) = one_probed(&format!("p-set{i}"), d, signed("GET", &path, &[]));
        assert_authorized(&a, "the owner");
        let stripe = oracle_stripe(bucket, key);
        let b = BucketId::from_bytes(bucket).unwrap();
        let credential = CredentialId::from_bytes(double::cred_id(OWNER_KEY)).unwrap();
        let principal = PrincipalId::from_bytes(OWNER).unwrap();
        let want = vec![
            (K::NsPolicy { stripe }, policy_gen),
            (K::BucketPolicy { bucket: b }, bucket_gen),
            (K::Credential { credential }, 1),
            (K::PrincipalMirror { principal }, 1),
            (K::TenantMirror, 1),
        ];
        assert_eq!(p.accepted, vec![want.clone()], "row {i}");
        let keys = d.policy_keys.lock().unwrap().clone();
        assert_eq!(keys.len(), 2, "row {i}: two reads");
        let by_bytes = |k: &K| nv_stx_types::Cbe::to_cbe_vec(k);
        let mut second = keys[1].clone();
        second.sort_by_key(by_bytes);
        let mut want_keys: Vec<K> = want.into_iter().map(|(k, _)| k).collect();
        want_keys.sort_by_key(by_bytes);
        assert_eq!(
            second, want_keys,
            "row {i}: read #2 names exactly the five keys"
        );
        assert_eq!(
            keys[0],
            vec![
                K::Credential { credential },
                K::PrincipalMirror { principal },
                K::TenantMirror
            ],
            "row {i}: read #1 names the three keys that need no bucket ID"
        );
    }
    // the rows are not all one stripe, so a constant stripe cannot pass
    assert_ne!(
        oracle_stripe([0x30; 16], b"a"),
        oracle_stripe([0x30; 16], photos)
    );
}

/// nv-stx7's condition (SEAM-14 0.26): an owner GET that reaches `from_s3` answers the 503 `DEP_NOT_READY` document
/// (SEAM-20's registered message) and no request context is minted; the decision was accepted first. Since SEAM-03
/// 0.32 serves the principal's kind and home, `from_s3` builds the authority, and with no EXEC client in this build
/// the authorized request is still that 503 (the relay is lane nv-stx8's). DENY pair on the same fixture: a non-owner
/// is 403 and never reaches `from_s3` at all.
#[test]
fn ct_s3_50_an_owner_get_reaching_from_s3_is_503_not_ready_with_no_context_minted() {
    let (a, _, p) = one_probed("p-nomint", world(), get_own());
    assert_authorized(&a, "the owner GET");
    let want = nv_stx_errors::registry::lookup(nv_stx_errors::dep::DEP_NOT_READY)
        .unwrap()
        .message();
    assert_eq!(message(&a), want);
    assert_eq!(p.accepted.len(), 1, "accepted before from_s3");
    assert_eq!(
        p.facts_missing, 0,
        "the principal's kind and home are served"
    );
    assert_eq!(p.authorities, 1, "from_s3 built the authority");
    let other = signed_at("GET", NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let (a, _, p) = one_probed("p-nomint-deny", world(), other);
    assert_refused(&a, 403, "AccessDenied", "a non-owner");
    assert_eq!(
        (p.accepted.len(), p.facts_missing, p.authorities),
        (0, 0, 0)
    );
}

/// B3 (SEAM-20 INV-ERR-06, nv-stx's SEAM-08 amendment): an unresolved GET's miss comes from the worker as
/// `IO_NOT_FOUND` (absent key, foreign key and current delete marker alike), where the lb's own ResolveRead miss was
/// `ERR_CONCEALED_NOT_FOUND`. The relay renders the worker's miss with [`relay::unresolved_get_code`], so the client
/// gets byte for byte the concealed NoSuchKey it got before (the two codes' messages differ, so the mapping is needed).
#[test]
fn b3_the_workers_miss_renders_as_the_concealed_miss() {
    let dir = directory(NAME);
    let ep = dir.lookup(NAME).expect("the fixture endpoint");
    let adapter = Cp021Adapter::new(ArtifactDigest([7; 32]), NonZeroU64::MIN);
    let request_id = mint();
    let ctx = ConnectionContext {
        sni_host: NAME.as_bytes(),
        endpoint_alias: ep.alias.as_bytes(),
        endpoint: ep.binding,
        signing_region: &ep.region,
        state: ep.state,
        transport: TransportFacts { resumed: false },
        source: SourceAddr::V4([127, 0, 0, 1], 40_000),
        request_id,
    };
    let head = signed("GET", "/own/k", &[]);
    let p = adapter.parse_head(&ctx, &head).expect("parsed");
    let target = ErrorTarget::for_request(&p);
    let render = |c| adapter.render_error(&S3Error::code(c), target, &request_id);
    let worker = render(super::relay::unresolved_get_code(
        nv_stx_errors::io::IO_NOT_FOUND,
    ));
    let lb = render(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND);
    // every other refusal passes through as the worker raised it
    assert_eq!(
        super::relay::unresolved_get_code(nv_stx_errors::io::IO_PRECONDITION_FAILED),
        nv_stx_errors::io::IO_PRECONDITION_FAILED
    );
    assert_eq!(worker.status, 404);
    assert_eq!(
        (worker.status, &worker.headers, &worker.body),
        (lb.status, &lb.headers, &lb.body)
    );
}

/// CP-021's own rendering of `S3_SIGNATURE_MISMATCH` for `head` (the answer #701's authentication stage gives a bad
/// signature: `fail(e, Stage::Authn)` over `parse_head`'s request), as an [`Answer`] for [`masked`].
fn signature_mismatch_reference(head: &[u8]) -> Answer {
    let dir = directory(NAME);
    let ep = dir.lookup(NAME).expect("the fixture endpoint");
    let adapter = Cp021Adapter::new(ArtifactDigest([7; 32]), NonZeroU64::MIN);
    let request_id = mint();
    let ctx = ConnectionContext {
        sni_host: NAME.as_bytes(),
        endpoint_alias: ep.alias.as_bytes(),
        endpoint: ep.binding,
        signing_region: &ep.region,
        state: ep.state,
        transport: TransportFacts { resumed: false },
        source: SourceAddr::V4([127, 0, 0, 1], 40_000),
        request_id,
    };
    let p = adapter.parse_head(&ctx, head).expect("parsed");
    let target = ErrorTarget::for_request(&p);
    let code = nv_stx_errors::s3::S3_SIGNATURE_MISMATCH;
    Answer {
        response: adapter.render_error(&S3Error::code(code), target, &request_id),
        head_only: target.head_only,
        keep_alive: p.keep_alive() && matches!(p.framing(), Framing::None | Framing::Length(0)),
        stage: Stage::Authn,
        code: code.into(),
        op: Some(p.op()),
        streamed: None,
    }
}

/// SEAM-14 INV-AUZ-41 (the SEAM-01/03 owner's constraint on P5-3d-3a): the not-ready 503 is answered only after
/// `verify` accepts the signature, never when `LookupCredential` answers.
/// - DENY: a known key with a bad signature gets exactly #701's answer: `SignatureDoesNotMatch` 403 after its one
///   refetch (2 lookups), byte for byte CP-021's own rendering of `S3_SIGNATURE_MISMATCH` for the same request (but
///   for the request id), at the authentication stage; no policy read, nothing accepted, `from_s3` never reached.
/// - PRESERVE: the same key with a good signature gets the 503 `DEP_NOT_READY` after `from_s3` built the authority
///   from the served principal facts (SEAM-03 0.32), with no context minted (no EXEC client in this build).
#[test]
fn inv_auz_41_the_not_ready_503_comes_only_after_verify_accepts_the_signature() {
    let bad = signed_at("GET", NAME, "/own/k", &[], OWNER_KEY, "not-the-secret", 0);
    let (a, d, p) = one_probed("p-order-bad", world(), bad.clone());
    assert_refused(&a, 403, "SignatureDoesNotMatch", "a bad signature");
    assert_eq!(a.code, nv_stx_errors::s3::S3_SIGNATURE_MISMATCH);
    assert_eq!(a.stage, Stage::Authn);
    assert_eq!(masked(&a), masked(&signature_mismatch_reference(&bad)));
    assert_eq!(d.calls(double::LOOKUP_CREDENTIAL), 2, "one refetch");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 0);
    assert_eq!(
        (p.accepted.len(), p.facts_missing, p.authorities),
        (0, 0, 0)
    );
    let (a, d, p) = one_probed("p-order-good", world(), get_own());
    assert_authorized(&a, "a good signature");
    assert_eq!(d.calls(double::LOOKUP_CREDENTIAL), 1);
    assert_eq!(
        (p.accepted.len(), p.facts_missing, p.authorities),
        (1, 0, 1)
    );
}

/// SEAM-14 §3.8 binding check 4, the membership half (SEAM-03 0.32 field 9), answered only after `verify` accepts the
/// signature (INV-AUZ-41), so only a holder of the secret learns the membership state.
/// - DENY: an `Inactive` member with a good signature is 403 `AccessDenied` (`AUZ_PRINCIPAL_INACTIVE`) at the
///   authentication stage: one lookup, no policy read, nothing accepted, no authority.
/// - DENY (order): the same member with a bad signature gets #701's `SignatureDoesNotMatch` after its one refetch,
///   byte for byte, never the inactive answer.
/// - PRESERVE: the same request with an `Active` membership is authorized and builds the authority.
#[test]
fn seam14_check4_an_inactive_member_is_403_after_the_signature_and_an_active_one_is_authorized() {
    use nv_stx_metadata::lb_adapter::MembershipFact;
    let inactive = || {
        let mut d = world();
        d.membership = MembershipFact::Inactive;
        d
    };
    let (a, d, p) = one_probed("p-inactive", inactive(), get_own());
    assert_refused(&a, 403, "AccessDenied", "an inactive member");
    assert_eq!(a.code, auz::AUZ_PRINCIPAL_INACTIVE);
    assert_eq!(a.stage, Stage::Authn);
    assert_eq!(d.calls(double::LOOKUP_CREDENTIAL), 1, "no refetch");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 0, "no policy read");
    assert_eq!(
        (p.accepted.len(), p.facts_missing, p.authorities),
        (0, 0, 0)
    );
    let bad = signed_at("GET", NAME, "/own/k", &[], OWNER_KEY, "not-the-secret", 0);
    let (a, d, p) = one_probed("p-inactive-bad", inactive(), bad.clone());
    assert_refused(
        &a,
        403,
        "SignatureDoesNotMatch",
        "an inactive member, bad signature",
    );
    assert_eq!(a.code, nv_stx_errors::s3::S3_SIGNATURE_MISMATCH);
    assert_eq!(masked(&a), masked(&signature_mismatch_reference(&bad)));
    assert_eq!(d.calls(double::LOOKUP_CREDENTIAL), 2, "one refetch");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 0);
    assert_eq!(
        (p.accepted.len(), p.facts_missing, p.authorities),
        (0, 0, 0)
    );
    let mut d = world();
    d.membership = MembershipFact::Active;
    let (a, d, p) = one_probed("p-active", d, get_own());
    assert_authorized(&a, "an active member");
    assert_eq!(d.calls(double::LOOKUP_CREDENTIAL), 1);
    assert_eq!(
        (p.accepted.len(), p.facts_missing, p.authorities),
        (1, 0, 1)
    );
}

/// (SEAM-03 0.32) Field 10, the fence: the decision binds the `PrincipalMirror(p)` pair at exactly the generation the
/// grant's principal facts were read at (the double serves them at 1), so facts cached as `Active` are never bound
/// after the mirror moved.
/// - DENY: read #2 answers the mirror at 2: `AUZ_POLICY_CHANGED` 503 at the authorization stage, the two reads only
///   (no retry), nothing accepted, no authority.
/// - PRESERVE: the mirror at the grant's generation: authorized, with the authority built.
#[test]
fn seam03_032_a_moved_principal_mirror_is_policy_changed_and_the_read_generation_is_authorized() {
    let mut d = world();
    d.mirror_generation = 2;
    let (a, d, p) = one_probed("p-mirror-moved", d, get_own());
    assert_eq!(a.code, auz::AUZ_POLICY_CHANGED, "DENY a moved mirror");
    assert_eq!(
        (a.response.status, s3_code(&a).as_str()),
        (503, "ServiceUnavailable")
    );
    assert_eq!(a.stage, Stage::Authz);
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2, "no retry");
    assert_eq!(
        (p.accepted.len(), p.facts_missing, p.authorities),
        (0, 0, 0)
    );
    let mut d = world();
    d.mirror_generation = 1;
    let (a, d, p) = one_probed("p-mirror-equal", d, get_own());
    assert_authorized(&a, "the mirror at the grant's generation");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2);
    assert_eq!(
        (p.accepted.len(), p.facts_missing, p.authorities),
        (1, 0, 1)
    );
}

/// G3 condition 1: only read #2 decides. The bucket's owner answered by read #1 is not the one answered by read #2:
/// the owner (per #2) is authorized although #1 named another owner (PRESERVE), and the owner per #1 is denied when #2
/// names another (DENY). Two reads each, no retry: an owner change is no bucket-ID change.
#[test]
fn g3_a_policy_change_between_the_reads_is_decided_on_the_second_read() {
    let mut d = world();
    d.tweaks = vec![(0, double::Tweak::Owner(OTHER))];
    let (a, d) = one("p-g3-own2", d, get_own());
    assert_authorized(&a, "the owner per read #2");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2);
    let mut d = world();
    d.tweaks = vec![(1, double::Tweak::Owner(OTHER))];
    let (a, d) = one("p-g3-own1", d, get_own());
    assert_refused(&a, 403, "AccessDenied", "the owner per read #1 only");
    assert_eq!(a.code, auz::AUZ_DENIED);
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2);
}

/// G3 condition 2 with the read budget: a bucket ID (or namespace authority view) changed between the reads is
/// re-read once. Changed once: served on the redo after exactly 4 reads (PRESERVE). Changed on both attempts:
/// `AUZ_POLICY_CHANGED` (503, never 412) after exactly 4 reads, nothing accepted, no authority (DENY).
#[test]
fn g3_a_bucket_id_or_view_changed_once_is_served_and_twice_refused() {
    let (policy_gen, _) = golden_generations();
    let cases = [
        (
            "id",
            double::Tweak::BucketId([0x77; 16]),
            double::Tweak::BucketId([0x78; 16]),
        ),
        (
            "view",
            double::Tweak::PolicyGeneration(policy_gen + 1),
            double::Tweak::PolicyGeneration(policy_gen + 2),
        ),
    ];
    for (what, first, second) in cases {
        let mut once = world();
        once.tweaks = vec![(1, first)];
        let (a, d, p) = one_probed(&format!("p-g3-{what}1"), once, get_own());
        assert_authorized(&a, &format!("{what} changed once"));
        assert_eq!(
            d.calls(double::READ_POLICY_STATE),
            4,
            "{what}: exactly 4 reads"
        );
        assert_eq!(p.accepted.len(), 1);
        let mut twice = world();
        twice.tweaks = vec![(1, first), (3, second)];
        let (a, d, p) = one_probed(&format!("p-g3-{what}2"), twice, get_own());
        assert_eq!(a.code, auz::AUZ_POLICY_CHANGED, "{what} changed twice");
        assert_eq!(
            (a.response.status, s3_code(&a).as_str()),
            (503, "ServiceUnavailable")
        );
        assert_eq!(
            d.calls(double::READ_POLICY_STATE),
            4,
            "{what}: exactly 4 reads, never a fifth"
        );
        // the bound the pipeline states is the one counted here
        assert_eq!(authz::POLICY_READS, 4);
        assert_eq!(
            (p.accepted.len(), p.facts_missing, p.authorities),
            (0, 0, 0)
        );
    }
}

/// G3 condition 3: a bucket absent in read #1 and one present in #1 but absent in #2 answer byte for byte alike
/// (404, but for the request id), after one and two reads; neither is retried.
#[test]
fn g3_a_missing_bucket_answers_identically_whichever_read_finds_it() {
    let mut first = world();
    first.tweaks = vec![(0, double::Tweak::BucketAbsent)];
    let (a1, d1) = one("p-g3-abs1", first, get_own());
    let mut second = world();
    second.tweaks = vec![(1, double::Tweak::BucketAbsent)];
    let (a2, d2) = one("p-g3-abs2", second, get_own());
    assert_eq!(a1.code, err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(a1.response.status, 404);
    assert_eq!(masked(&a1), masked(&a2));
    assert_eq!(d1.calls(double::READ_POLICY_STATE), 1);
    assert_eq!(d2.calls(double::READ_POLICY_STATE), 2);
    let (a, _) = one("p-g3-abs-ok", world(), get_own());
    assert_authorized(&a, "present in both");
}

/// SEAM-14 OD-AUZ-28 (b), R4-M5: an `Absent` answer for a non-folder key (`TenantMirror`) is refused at decode by
/// SEAM-03's `PolicyStateAnswer::check_against`: the meta client's malformed-answer code, `AUZ_DEPENDENCY_UNAVAILABLE`
/// (503), never a default generation, nothing accepted. PRESERVE: the same request with the guard present.
#[test]
fn ct_s3_50_an_absent_non_folder_guard_is_refused_at_decode() {
    let mut d = world();
    d.tweaks = vec![(1, double::Tweak::TenantMirrorAbsent)];
    let (a, d, p) = one_probed("p-absent", d, get_own());
    assert_eq!(a.code, auz::AUZ_DEPENDENCY_UNAVAILABLE);
    assert_eq!(a.response.status, 503);
    assert_eq!(a.stage, Stage::Authz);
    assert_eq!(d.calls(double::READ_POLICY_STATE), 2);
    assert!(p.accepted.is_empty());
    let (a, _) = one("p-absent-ok", world(), get_own());
    assert_authorized(&a, "every guard present");
}

/// R4-M5: the snapshot takes only `Present` pairs; an `Absent` one is an error, never a generation. PRESERVE: the
/// Present pairs, unchanged.
#[test]
fn present_pairs_never_default_an_absent_guard() {
    use core::num::NonZeroU64;
    use nv_stx_metadata::lb_adapter::GuardRead;
    use nv_stx_types::PolicyGuardKey as K;
    let g = |n| NonZeroU64::new(n).unwrap();
    let present = vec![
        (K::TenantMirror, GuardRead::Present(g(4))),
        (K::NsPolicy { stripe: 3 }, GuardRead::Present(g(9))),
    ];
    let set = authz::present_pairs(&present).unwrap();
    let pairs: Vec<_> = set.pairs().map(|(k, n)| (k.clone(), n.get())).collect();
    assert_eq!(
        pairs,
        vec![(K::NsPolicy { stripe: 3 }, 9), (K::TenantMirror, 4)]
    );
    let mut absent = present;
    absent.push((
        K::BucketPolicy {
            bucket: nv_stx_types::id::BucketId::from_bytes([1; 16]).unwrap(),
        },
        GuardRead::Absent,
    ));
    assert_eq!(authz::present_pairs(&absent).err(), Some(err::ERR_INTERNAL));
}

/// The refusal map (plan revision 5; SEAM-14 0.27 B5): a principal homed in another tenant (`NamespaceMismatch`) is
/// `AUZ_NAMESPACE_MISMATCH`, rendered as binding check 2's `AccessDenied`; the rest as the plan maps them. The
/// pipeline-level DENY of a foreign home waits for SEAM-03 to serve the home (the lb fills none in 3a); its kernel half
/// is `authority::s3_input_tests::deny_a_foreign_namespace_from_each_source`.
#[test]
fn the_authority_and_acceptance_refusals_map_to_their_codes() {
    use nv_stx_auth::decision::{DecisionEffect, DenyReason};
    use nv_stx_kernel::authority::{AcceptRefusal as A, AuthorityRefusal as R};
    assert_eq!(
        authz::authority_code(R::NamespaceMismatch),
        auz::AUZ_NAMESPACE_MISMATCH
    );
    assert_eq!(
        authz::authority_code(R::CredentialMismatch),
        err::ERR_INTERNAL
    );
    assert_eq!(
        authz::authority_code(R::CredentialGenerationMismatch),
        auz::AUZ_POLICY_CHANGED
    );
    assert_eq!(
        authz::authority_code(R::PolicyViewInvalid),
        err::ERR_INTERNAL
    );
    assert_eq!(
        authz::authority_code(R::PrincipalFactsMissing),
        nv_stx_errors::dep::DEP_NOT_READY
    );
    assert_eq!(
        authz::authority_code(R::DecisionMismatch),
        err::ERR_INTERNAL
    );
    assert_eq!(
        authz::accept_code(A::NotAllowed(DecisionEffect::Deny(DenyReason::NotOwner))),
        auz::AUZ_DENIED
    );
    for r in [
        A::PrincipalMismatch,
        A::PolicyGenerationMismatch,
        A::TargetMismatch,
        A::GuardNotRead,
        A::CredentialGenerationMismatch,
    ] {
        assert_eq!(authz::accept_code(r), auz::AUZ_POLICY_CHANGED, "{r:?}");
    }
    assert_eq!(authz::accept_code(A::Malformed), err::ERR_INTERNAL);
}

/// SEAM-18 INV-TEL-45 (nv-stx3 LOW): every META envelope of one request carries the lb's root trace: the trace ID is
/// the request's `RequestId` bytes (the envelope's `ids.request_id`, whose `rq_` text is the response's
/// `x-amz-request-id`), namespace scope, the lb's own non-zero root span as the parent (the last 8 RequestId bytes), no
/// flags, version 1. Decoded by hand from the 32 bytes the acceptor received (SEAM-18 `trace-context.v1` layout), not
/// by the lb's encoder; then through `TraceContext::decode`, the decoder storage's span line uses, whose parent must be
/// the `span_id` of the lb's own span line (bed builds), so storage's span names the lb's span as its parent.
#[test]
fn root_trace_carries_the_roots_sampling_flags() {
    let rid = RequestId::from_bytes([0x42; 16]).unwrap();
    let sampled = TraceFlags {
        sampled: true,
        ..TraceFlags::default()
    };
    let forced = TraceFlags {
        dev_forced: true,
        ..TraceFlags::default()
    };
    assert_eq!(root_trace(&rid, TraceFlags::default())[1], 0);
    assert_eq!(root_trace(&rid, sampled)[1], 1, "bit 0: sampled");
    assert_eq!(root_trace(&rid, forced)[1], 2, "bit 1: dev_forced");
    let decoded = TraceContext::decode(&root_trace(&rid, forced)).unwrap();
    assert_eq!(decoded.flags, forced);
    assert_eq!(&decoded.trace_id, rid.as_bytes());
}

#[test]
fn root_trace_is_the_request_id_with_namespace_scope_the_lb_span_as_parent_no_flags() {
    let (a, d) = one("p-trace", world(), get_own());
    assert_authorized(&a, "the owner GET");
    let header = a
        .response
        .headers
        .iter()
        .find(|(n, _)| *n == "x-amz-request-id")
        .map(|(_, v)| v.clone())
        .unwrap();
    let envelopes = d.envelopes.lock().unwrap().clone();
    assert_eq!(
        envelopes.len(),
        3,
        "LookupCredential and two ReadPolicyState"
    );
    for (rid, trace) in &envelopes {
        assert_eq!(rid, &envelopes[0].0, "one request id");
        assert_eq!(
            RequestId::from_bytes(rid.as_slice().try_into().unwrap())
                .unwrap()
                .to_string(),
            header
        );
        assert_eq!(trace.len(), 32);
        assert_eq!(trace[0], 1, "version");
        assert_eq!(trace[1], 0, "no flags");
        assert_eq!(trace[2], 3, "namespace scope");
        assert_eq!(trace[3], 0, "reserved");
        assert_eq!(&trace[4..20], rid.as_slice(), "trace_id = RequestId bytes");
        assert_eq!(
            &trace[20..28],
            &rid[8..16],
            "parent span = the lb's root span"
        );
        assert_ne!(&trace[20..28], &[0u8; 8], "the parent span is never zero");
        assert_eq!(&trace[28..32], &[0u8; 4], "sample rate 0");
        let decoded = nv_stx_telemetry::TraceContext::decode(trace).unwrap();
        assert_eq!(decoded.trace_id.as_slice(), rid.as_slice());
        let rq = RequestId::from_bytes(rid.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(decoded.parent_span_id, root_span_id(&rq));
        #[cfg(feature = "bed-file-identity")]
        {
            let hex: String = decoded
                .parent_span_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let span = crate::bed_spans::line(&rq, "GetObject", 1, 2, 200, None);
            assert!(
                span.contains(&format!(
                    "\"span_id\":\"{hex}\",\"parent_span_id\":\"0000000000000000\""
                )),
                "storage's parent is the lb span's own id: {span}"
            );
        }
    }
}

/// The root span ID is the RequestId's last 8 bytes, and an all-zero tail still gives a non-zero span ID (W3C).
#[test]
fn root_span_id_is_the_request_tail_and_never_zero() {
    let mut b = [0u8; 16];
    b[0] = 7;
    let zero_tail = RequestId::from_bytes(b).unwrap();
    assert_eq!(root_span_id(&zero_tail), [0, 0, 0, 0, 0, 0, 0, 1]);
    let r = RequestId::from_bytes([3; 16]).unwrap();
    assert_eq!(root_span_id(&r), [3; 8]);
}

/// K2 condition (2) (plan revision 5; nv-stx, SEAM-01), as 3b (pilot goal 1) adds the call: the lb issues a capability
/// only in the relay, after `from_s3` built the request's authority. Every `.rs` file under this crate's `src/` is read
/// at test time; only `pipeline/relay.rs` names the kernel issuer or its request type. The needles are split here so
/// this file does not match itself.
#[test]
fn p5_3d_3b_the_lb_issues_a_capability_only_in_the_relay() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).expect("harness: read src") {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let needles = [
        concat!("capability", "::issue"),
        concat!("Issue", "Request"),
    ];
    let mut read_answer = false;
    let mut in_relay = 0usize;
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        read_answer |= text.contains("pub(crate) async fn answer<");
        let relay = f.ends_with("pipeline/relay.rs");
        for n in needles {
            if relay {
                in_relay += usize::from(text.contains(n));
            } else {
                assert!(!text.contains(n), "{} names {n}", f.display());
            }
        }
    }
    // the scan read the real sources (the pipeline's entry point and the relay among them), so a pass is not an empty
    // walk
    assert!(files.len() > 20, "harness: {} files", files.len());
    assert!(read_answer, "harness: the pipeline's source was not read");
    assert_eq!(in_relay, 2, "the relay names the issuer and its request");
}

/// D37 item C (child spans): a PutObject answered through the pipeline records its steps in its request's collector.
/// PRESERVE: refused at authorization (a key restricted to `s3:GetObject`), it records `lb.authn` with CP-021's
/// `lb.sigv4` inside, the C2 `meta.lookup_credential` of its grant and both `meta.read_policy_state` calls of its
/// decision (one line, `calls` 2), and `lb.authz` as failed. DENY: no Dispatch step and no body is recorded for a request refused before them, and the
/// next request's collector starts empty.
#[test]
fn a_put_records_its_authn_authz_and_c2_steps_and_nothing_past_its_refusal() {
    let put = signed_at(
        "PUT",
        NAME,
        "/own/k",
        &[("content-length", "0")],
        GET_ONLY_KEY,
        SECRET,
        0,
    );
    let get = signed_at("GET", NAME, "/own/k", &[], OWNER_KEY, SECRET, 0);
    let d = Arc::new(world());
    let (c, storage) = case("p-spans");
    let sc = script(&storage, &d);
    let (got, _, _) = with_streams(&c, storage, sc, async move |client| {
        let p = pipeline(directory(NAME), true, client);
        let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
        let mut got = Vec::new();
        for head in [put, get] {
            let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
            let answered = crate::bed_spans::collect_open(Box::pin(p.answer(
                &facts(NAME),
                &head,
                Root::unsampled(mint()),
                deadline,
                false,
                &mut conn,
            )))
            .await;
            got.push(answered);
        }
        got
    });
    let (refused, put_steps) = got.first().unwrap();
    assert_eq!(refused.code, auz::AUZ_DENIED);
    let step = |op: &str| put_steps.iter().find(|c| c.op == op);
    // an uncached decision is two ReadPolicyState calls (authz::read_policy_state: read #1 finds the bucket and the
    // object's stripe, read #2 reads the decision keys), folded into one line with `calls` 2
    for (op, calls) in [
        ("lb.authn", 1),
        ("lb.sigv4", 1),
        ("meta.lookup_credential", 1),
        ("meta.read_policy_state", 2),
    ] {
        let s = step(op).unwrap_or_else(|| panic!("{op} recorded: {put_steps:?}"));
        assert_eq!((s.calls, s.failed), (calls, 0), "{op}");
    }
    let authz = step("lb.authz").unwrap();
    assert_eq!(
        (authz.calls, authz.failed),
        (1, 1),
        "the refusal is a failed step"
    );
    let authn = step("lb.authn").unwrap();
    assert!(
        step("lb.sigv4").unwrap().duration <= authn.duration,
        "verify runs inside authentication"
    );
    for op in put_steps.iter().map(|c| c.op) {
        assert!(
            !op.starts_with("exec.") && op != "lb.body" && op != "lb.capability",
            "nothing past the refusal: {put_steps:?}"
        );
    }
    // the PUT's steps would make these 2
    let (_, get_steps) = got.get(1).unwrap();
    for op in ["lb.authn", "lb.authz"] {
        assert_eq!(
            get_steps.iter().find(|c| c.op == op).map(|c| c.calls),
            Some(1),
            "the next request's collector holds its own steps only: {get_steps:?}"
        );
    }
}

/// R4 instrumented cell (lane nv-stx4, XO ruling of 8 November 2026): a GET's span line carries its named child classes
/// with their counts, inside the root line (bed_spans: one line per GET). Two owner GETs through the scripted storage,
/// which refuses each Dispatch before `Accepted` (this harness cannot stream `Accepted`):
/// - the first misses both caches: `lb.grant.fetched` holding the C2 `meta.lookup_credential`, `lb.policy.fetched`
///   holding the two `meta.read_policy_state` calls of an uncached decision;
/// - the second hits both: `lb.grant.cached` and `lb.policy.cached`, and no C2 call;
/// - both mint the read capability and run the stream start (`exec.slot`, `exec.reserve`, `exec.dispatch`); storage's
///   answer before `Accepted` is a failed `exec.accepted`, and nothing past it is recorded. No GET resolves at the lb
///   (B3: the worker resolves it), so there is no `meta.resolve_read`.
///
/// Both are plain GETs with a direct writer configured: neither records an `rdma.write` nor writes to the provider.
/// The direct path's count is `exec::get_out_tests::a_direct_get_counts_its_rdma_writes_and_an_inline_get_none`;
/// which route a signed cuObject GET takes is nv-stx6's #1458 test, so this one does not depend on it.
#[test]
fn r4_a_get_span_line_carries_its_named_children_with_counts() {
    let d = Arc::new(world());
    let seen: Arc<std::sync::Mutex<Vec<PutSeen>>> = Arc::default();
    let (c, storage) = case("p-r4-get-spans");
    let sc = put_script(&storage, &d, Vec::new(), seen);
    let w = Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    let writer = Arc::clone(&w);
    let reqs = vec![get_own(), get_own()];
    let (got, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            p.adapter = p.adapter.with_cuobject_get();
            p.direct = Some(writer);
            let mut got = Vec::new();
            for head in reqs {
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                let id = mint();
                let answered = crate::bed_spans::collect_open(Box::pin(p.answer(
                    &facts(NAME),
                    &head,
                    Root::unsampled(id),
                    deadline,
                    false,
                    &mut conn,
                )))
                .await;
                got.push((id, answered));
            }
            got
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    // each GET's line, as the connection writes it (a forced root: the bed's stage spool)
    let dir = std::env::temp_dir().join(format!("nvstx-lb-r4-spans-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sink = crate::bed_spans::SpanSink::new();
    sink.attach(&dir).unwrap();
    let forced = TraceFlags {
        dev_forced: true,
        ..TraceFlags::default()
    };
    for (id, (a, children)) in &got {
        assert_eq!(a.op, Some(S3OperationId::GetObject), "{:?}", a.code.name());
        assert_eq!(
            a.code,
            err::ERR_UNSUPPORTED,
            "harness: storage refused the Dispatch"
        );
        let root = Root {
            id: *id,
            flags: forced,
        };
        sink.record_answer(
            &root,
            a.op,
            Duration::from_millis(3),
            a.response.status,
            a.code.name(),
            children,
        );
    }
    sink.sync();
    let text = std::fs::read_to_string(dir.join(crate::bed_spans::SPAN_FILE)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect();
    assert_eq!(lines.len(), 2, "one line per GET: {text}");
    // (calls, failed) of a class on a line; None when the line has no such class
    let class = |l: &serde_json::Value, op: &str| {
        l["children"].get(op).map(|v| {
            let a = v.as_array().unwrap();
            (
                a[0].as_u64().unwrap(),
                a.get(2).and_then(serde_json::Value::as_u64).unwrap_or(0),
            )
        })
    };
    let both = [
        ("lb.authn", (1, 0)),
        ("lb.sigv4", (1, 0)),
        ("lb.authz", (1, 0)),
        ("lb.capability", (1, 0)),
        ("exec.slot", (1, 0)),
        ("exec.reserve", (1, 0)),
        ("exec.dispatch", (1, 0)),
        ("exec.accepted", (1, 1)),
    ];
    let first = &lines[0];
    for (op, want) in both.iter().copied().chain([
        ("lb.grant.fetched", (1, 0)),
        ("meta.lookup_credential", (1, 0)),
        ("lb.policy.fetched", (1, 0)),
        ("meta.read_policy_state", (2, 0)),
    ]) {
        assert_eq!(class(first, op), Some(want), "{op}: {first}");
    }
    let second = &lines[1];
    for (op, want) in both
        .iter()
        .copied()
        .chain([("lb.grant.cached", (1, 0)), ("lb.policy.cached", (1, 0))])
    {
        assert_eq!(class(second, op), Some(want), "{op}: {second}");
    }
    for l in [first, second] {
        for op in [
            "meta.resolve_read",
            "exec.stream",
            "exec.tail",
            "lb.reply_head",
            "rdma.write",
        ] {
            assert_eq!(class(l, op), None, "{op}: {l}");
        }
    }
    for op in [
        "lb.grant.fetched",
        "meta.lookup_credential",
        "lb.policy.fetched",
        "meta.read_policy_state",
    ] {
        assert_eq!(
            class(second, op),
            None,
            "the second GET hit both caches: {op}: {second}"
        );
    }
    assert!(
        w.0.lock().unwrap().is_empty(),
        "no plain GET wrote to the provider"
    );
}

/// `n` object keys of bucket `own` (namespace `A`), each in its own namespace policy stripe, so none is decided from
/// another's cached read #2 answer (authz::PolicyCache is per stripe): each PUT of them takes a fresh read.
fn keys_in_distinct_stripes(n: usize) -> Vec<String> {
    let own = nv_stx_types::id::BucketId::from_bytes(double::bucket_id(&A, b"own")).unwrap();
    let mut stripes = Vec::new();
    let mut keys = Vec::new();
    for i in 0..10_000 {
        let k = if i == 0 {
            "k".to_owned()
        } else {
            format!("k{i}")
        };
        let s = authz::stripe_of(&own, k.as_bytes());
        if !stripes.contains(&s) {
            stripes.push(s);
            keys.push(k);
            if keys.len() == n {
                return keys;
            }
        }
    }
    panic!("harness: {n} distinct stripes");
}

/// `keys` with the `NsPolicy` stripe of object `from` replaced by object `to`'s (bucket `own`): read #2's keys for
/// another object of the same bucket.
fn with_stripe_of(
    keys: &[nv_stx_types::PolicyGuardKey],
    from: &str,
    to: &str,
) -> Vec<nv_stx_types::PolicyGuardKey> {
    use nv_stx_types::PolicyGuardKey as K;
    let own = nv_stx_types::id::BucketId::from_bytes(double::bucket_id(&A, b"own")).unwrap();
    let (f, t) = (
        authz::stripe_of(&own, from.as_bytes()),
        authz::stripe_of(&own, to.as_bytes()),
    );
    keys.iter()
        .map(|k| match k {
            K::NsPolicy { stripe } if *stripe == f => K::NsPolicy { stripe: t },
            other => other.clone(),
        })
        .collect()
}

/// D37 item C (authz::BucketHints): a PutObject whose bucket ID is known reads the policy state once, and that one
/// read decides as read #2 would. Each PUT names a key in a stripe no earlier PUT read, so none is decided from the
/// PutObject decision cache (D37 item C (b) step 2; its own tests below): the hinted read is what decides.
/// - PRESERVE: the owner's second PUT is authorized on one read of exactly read #2's keys, at its own object's stripe
///   (3 reads for 2 PUTs).
/// - DENY: the bucket's owner changes before the second PUT; that PUT's one read sees it and is refused (403), never
///   allowed on the first PUT's facts.
/// - PRESERVE: the third PUT, the owner restored, is authorized on one read again (4 reads for 3 PUTs).
#[test]
fn a_put_with_a_known_bucket_reads_the_policy_state_once_and_sees_a_change_on_the_next_put() {
    let keys = keys_in_distinct_stripes(3);
    let put = |i: usize| {
        signed(
            "PUT",
            &format!("/own/{}", keys[i]),
            &[("content-length", "0")],
        )
    };
    let (a, d) = answers(
        "p-hint-allow",
        world(),
        directory(NAME),
        true,
        vec![(NAME, put(0)), (NAME, put(1))],
    );
    assert_authorized(&a[0], "the first PUT (reads #1 and #2)");
    assert_authorized(&a[1], "the second PUT, on one read");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 3, "2 + 1");
    let read = d.policy_keys.lock().unwrap().clone();
    assert_eq!(
        read.get(2).cloned(),
        read.get(1).map(|k| with_stripe_of(k, &keys[0], &keys[1])),
        "the one read asks exactly read #2's keys, at its own object's stripe"
    );

    let mut changed = world();
    // the second PUT's one read (the 3rd ReadPolicyState) answers the bucket owned by another principal
    changed.tweaks = vec![(2, double::Tweak::Owner(OTHER))];
    let (a, d) = answers(
        "p-hint-deny",
        changed,
        directory(NAME),
        true,
        vec![(NAME, put(0)), (NAME, put(1)), (NAME, put(2))],
    );
    assert_authorized(&a[0], "the first PUT");
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "the PUT after the owner changed",
    );
    assert_eq!(a[1].code, auz::AUZ_DENIED);
    assert_authorized(&a[2], "the PUT after the owner was restored");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        4,
        "2, then 1 for each later PUT"
    );
}

/// D37 item C (authz::BucketHints), a hint that no longer holds is never the answer. The bucket is replaced under
/// its name before the second PUT: the hinted read answers another bucket, so the hint is dropped and the PUT takes
/// one full attempt, decided on the new bucket's keys (PRESERVE, 2 + 1 + 2 reads). The bucket is gone before the
/// second PUT: the hinted read answers none, and the full attempt's read #1 answers the concealed 404 (DENY, 2 + 1 +
/// 1 reads, never a fifth). Each PUT names a key in its own stripe, so no PutObject decision is cached for it.
#[test]
fn a_put_whose_bucket_hint_no_longer_holds_takes_one_full_attempt() {
    let keys = keys_in_distinct_stripes(2);
    let mut n = 0;
    let mut put = || {
        n += 1;
        signed(
            "PUT",
            &format!("/own/{}", keys[(n - 1) % 2]),
            &[("content-length", "0")],
        )
    };
    let new = [0x77; 16];
    let mut replaced = world();
    replaced.tweaks = (2..5).map(|i| (i, double::Tweak::BucketId(new))).collect();
    let (a, d) = answers(
        "p-hint-replaced",
        replaced,
        directory(NAME),
        true,
        vec![(NAME, put()), (NAME, put())],
    );
    assert_authorized(&a[0], "the first PUT");
    assert_authorized(&a[1], "the PUT into the replaced bucket");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 5, "2 + 1 + 2");
    let keys = d.policy_keys.lock().unwrap().clone();
    let new_guard = nv_stx_types::PolicyGuardKey::BucketPolicy {
        bucket: nv_stx_types::id::BucketId::from_bytes(new).unwrap(),
    };
    assert!(
        keys[4].contains(&new_guard),
        "decided on the new bucket's guard: {:?}",
        keys[4]
    );
    assert!(
        !keys[2].contains(&new_guard),
        "the hinted read asked the old bucket's"
    );

    let mut gone = world();
    gone.tweaks = vec![
        (2, double::Tweak::BucketAbsent),
        (3, double::Tweak::BucketAbsent),
    ];
    let (a, d) = answers(
        "p-hint-gone",
        gone,
        directory(NAME),
        true,
        vec![(NAME, put()), (NAME, put())],
    );
    assert_authorized(&a[0], "the first PUT");
    assert_eq!(
        (a[1].response.status, a[1].code),
        (404, err::ERR_CONCEALED_NOT_FOUND.into()),
        "DENY: the bucket is gone"
    );
    assert_eq!(d.calls(double::READ_POLICY_STATE), 4, "2 + 1 + 1");
}

/// What a scripted storage saw of one PutObject `Dispatch`: the `ReadPolicyState` calls the double had answered when it
/// arrived, and the carried guard set's bytes.
#[derive(Clone, Debug)]
struct PutSeen {
    reads: usize,
    guards: Vec<u8>,
    /// `PutTarget` fields 5 and 6 as storage received them: the content type, and (name, value) in wire order.
    content_type: Vec<u8>,
    user_metadata: Vec<(Vec<u8>, Vec<u8>)>,
    /// S4.6 slice 3: `PutTarget.lock_token` and the `Dispatch` capability's bytes, as storage received them.
    lock_token: Vec<u8>,
    capability: Vec<u8>,
    /// (S4.7 folder ACL slice B) `PutTarget.expected_head` (fields 9/10) as storage received it.
    expected_head: Option<nv_stx_rpc::proto::exec::put_target::ExpectedHead>,
    /// (S3 If-None-Match) `PutTarget.if_none_match_any` (field 11) as storage received it.
    if_none_match_any: bool,
}

/// [`script`], also answering the EXEC service as storage answers a PutObject refused at step 6 (`nv-stx-storage`
/// `exec/serve.rs` `dispatch_traced`, #1159): `ReserveCredits` gets SEAM-08's golden `response-credit-grant`, and the
/// `n`th PutObject `Dispatch` gets the `n`th of `refusals` (status, code) as its RESPONSE before `Accepted`; past the end
/// of `refusals`, `ERR_UNSUPPORTED`. A refusal other than step 6's stands for "storage admitted the decision and ended
/// the request" (this harness cannot stream `Accepted`, so a served PUT is the bed bench's evidence). Each Dispatch is
/// recorded in `seen`. META requests go to the double. (S4.7 folder ACL slice B) Storage offers bit 25 `exec.put-pin`
/// unless the double says otherwise (`Double::no_put_pin`), and each PutObject `Dispatch` first lands the next queued
/// overwrite (`Double::overwrites`: another writer's PUT landing while this one is in flight).
fn put_script(
    s: &StorageId,
    d: &Arc<Double>,
    refusals: Vec<(nv_stx_rpc::status::RpcStatus, ErrorCode)>,
    seen: Arc<std::sync::Mutex<Vec<PutSeen>>>,
) -> Script {
    use nv_stx_rpc::proto::{self, exec as px};
    use prost::Message as _;
    let d = Arc::clone(d);
    let mut sc = Script::meta(s, Vec::new());
    sc.policy_state = true;
    sc.put_pin = !d.no_put_pin;
    sc.put_if_none_match = !d.no_put_inm;
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, _| {
            let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
            if e.service != nv_stx_rpc::exec::service::EXEC {
                d.record_envelope(&m.request_id, &m.trace);
                return d.respond(m.method, &m.namespace, &m.body);
            }
            let refuse = |status: nv_stx_rpc::status::RpcStatus, code: ErrorCode| {
                proto::ResponseEnvelope {
                    status: status.to_wire(),
                    error: Some(NvStxError::builder(code).build().to_status().into()),
                    required: None,
                    body: None,
                }
                .encode_to_vec()
            };
            match &e.body {
                Some(proto::envelope::Body::ReserveCredits(_)) => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                Some(proto::envelope::Body::Dispatch(x))
                    if matches!(
                        x.target.as_ref().and_then(|t| t.kind.as_ref()),
                        Some(px::target_identity::Kind::Put(_))
                    ) =>
                {
                    let mut seen = seen.lock().unwrap();
                    let n = seen.len();
                    let Some(px::target_identity::Kind::Put(t)) =
                        x.target.as_ref().and_then(|t| t.kind.as_ref())
                    else {
                        unreachable!("matched a Put target above")
                    };
                    seen.push(PutSeen {
                        reads: d.calls(double::READ_POLICY_STATE),
                        guards: x.policy_guards.clone(),
                        content_type: t.content_type.clone(),
                        user_metadata: t
                            .user_metadata
                            .iter()
                            .map(|e| (e.name.clone(), e.value.clone()))
                            .collect(),
                        lock_token: t.lock_token.clone(),
                        capability: x.capability.clone(),
                        expected_head: t.expected_head.clone(),
                        if_none_match_any: t.if_none_match_any,
                    });
                    {
                        let mut queued = d.overwrites.lock().unwrap();
                        if !queued.is_empty() {
                            let (g, by) = queued.remove(0);
                            *d.head.lock().unwrap() = (Some(g), Some(by));
                            *d.missing.lock().unwrap() = false;
                        }
                    }
                    let (status, code) = refusals
                        .get(n)
                        .copied()
                        .unwrap_or((nv_stx_rpc::status::RpcStatus::Failed, err::ERR_UNSUPPORTED));
                    if d.put_retry_after_ms > 0 {
                        // S4.32 S5: storage's refusal carrying a retry hint (a lone server's R1)
                        return proto::ResponseEnvelope {
                            status: status.to_wire(),
                            error: Some(
                                NvStxError::builder(code)
                                    .retry_after(d.put_retry_after_ms)
                                    .build()
                                    .to_status()
                                    .into(),
                            ),
                            required: None,
                            body: None,
                        }
                        .encode_to_vec();
                    }
                    refuse(status, code)
                }
                _ => refuse(nv_stx_rpc::status::RpcStatus::Failed, err::ERR_UNSUPPORTED),
            }
        },
    ));
    sc
}

/// Storage step 6's refusal of a moved guard pair or policy generation (#1159).
const STALE: (nv_stx_rpc::status::RpcStatus, ErrorCode) = (
    nv_stx_rpc::status::RpcStatus::StaleGeneration,
    auz::AUZ_STALE_GENERATION,
);
/// A refusal that ends a PutObject storage admitted (the harness cannot stream `Accepted`).
const ENDED: (nv_stx_rpc::status::RpcStatus, ErrorCode) =
    (nv_stx_rpc::status::RpcStatus::Failed, err::ERR_UNSUPPORTED);

/// Runs `lbs` pipelines over one storage session with an EXEC pool and the scripted storage (`put_script`): each
/// `(lb, head)` request is answered by pipeline `lb`, in order. A pipeline is fresh (an empty cache: a restarted or
/// second lb) unless it has answered before. Returns the answers, every PutObject `Dispatch` storage saw and what the
/// connections had written (a `100 Continue` would show there).
fn put_through_storage(
    tag: &str,
    d: Double,
    refusals: Vec<(nv_stx_rpc::status::RpcStatus, ErrorCode)>,
    lbs: usize,
    reqs: Vec<(usize, Vec<u8>)>,
) -> (Vec<Answer>, Vec<PutSeen>, Vec<u8>, Arc<Double>) {
    put_through_gated_storage(tag, d, refusals, lbs, None, reqs)
}

/// [`put_through_storage`] with every pipeline's `put.admit` gate set to `gate` (S2.7).
fn put_through_gated_storage(
    tag: &str,
    d: Double,
    refusals: Vec<(nv_stx_rpc::status::RpcStatus, ErrorCode)>,
    lbs: usize,
    gate: Option<Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>>,
    reqs: Vec<(usize, Vec<u8>)>,
) -> (Vec<Answer>, Vec<PutSeen>, Vec<u8>, Arc<Double>) {
    let d = Arc::new(d);
    let seen: Arc<std::sync::Mutex<Vec<PutSeen>>> = Arc::default();
    let (c, storage) = case(tag);
    let sc = put_script(&storage, &d, refusals, Arc::clone(&seen));
    let ((a, written), held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let pool = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(
                client.clone(),
                peer,
            )]);
            assert!(pool.is_some(), "harness: an EXEC pool");
            let ps: Vec<Pipeline> = (0..lbs)
                .map(|_| {
                    let mut p = pipeline(directory(NAME), true, client.clone());
                    p.exec = pool.clone();
                    p.gate = gate.clone();
                    p
                })
                .collect();
            let mut out = Vec::new();
            let mut written = Vec::new();
            for (lb, head) in reqs {
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(ps[lb].answer(
                        &facts(NAME),
                        &head,
                        Root::unsampled(mint()),
                        deadline,
                        false,
                        &mut conn,
                    ))
                    .await,
                );
                written.extend_from_slice(conn.into_inner().1.as_slice());
            }
            (out, written)
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    let seen = seen.lock().unwrap().clone();
    (a, seen, written, d)
}

/// S6.29-AIS-L1 option C on the wire (the SEAM-08 owner's ruling of 13 November 2026, conditions 1, 3 and 5). On a
/// session that negotiated bit 12 (which would reserve inline with the `Dispatch` and its early windows), the own-node
/// probe is an explicit `ReserveCredits` at `route_attempt` 1, and storage's `DECLINED_INELIGIBLE` with
/// `RPC_DECLINED_INELIGIBLE` is `Probe::Ineligible`. The PUT placed as the single alternate sends its own explicit
/// `ReserveCredits` at `route_attempt` 2, and a decline there ends it as a retryable overload (`ERR_RESERVE_EXHAUSTED`,
/// 503) with nothing else sent: no `Dispatch`, so no body byte or early window, and no third attempt.
#[test]
fn ais_l1_the_probe_and_the_alternate_reserve_explicitly_and_a_second_decline_is_an_overload() {
    use nv_stx_rpc::proto::{self, exec as px};
    use prost::Message as _;
    let seen: Arc<std::sync::Mutex<Vec<(u32, u32)>>> = Arc::default();
    let (c, storage) = case("ais-l1-wire");
    let mut sc = Script::meta(&storage, Vec::new());
    sc.reserve_inline = true;
    let log = Arc::clone(&seen);
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, _| {
            let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
            let attempt = e.ids.as_ref().map_or(0, |i| i.route_attempt);
            log.lock().unwrap().push((e.method, attempt));
            let declined = matches!(&e.body, Some(proto::envelope::Body::ReserveCredits(_)));
            let (status, code) = if declined {
                (
                    nv_stx_rpc::status::RpcStatus::DeclinedIneligible,
                    nv_stx_errors::rpc::RPC_DECLINED_INELIGIBLE,
                )
            } else {
                (nv_stx_rpc::status::RpcStatus::Failed, err::ERR_UNSUPPORTED)
            };
            proto::ResponseEnvelope {
                status: status.to_wire(),
                error: Some(NvStxError::builder(code).build().to_status().into()),
                required: None,
                body: None,
            }
            .encode_to_vec()
        },
    ));
    let ((probe, fail), held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let exec = super::exec::ExecClient::new(client, peer);
            let header = || crate::meta::MetaHeader {
                request_id: mint(),
                scope: crate::meta::tests::scope([0x22; 16]),
                deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
                trace: [0xAA; 32],
                config_generation: std::num::NonZeroU64::new(7).expect("generation"),
            };
            let probe = exec.probe_put(&header()).await;
            let h = header();
            exec.place_next(&h.request_id, super::exec::place::RouteTry::ALTERNATE);
            let fail = {
                let parts = super::exec::DispatchParts {
                    op: Vec::new(),
                    context: Vec::new(),
                    capability: zeroize::Zeroizing::new(Vec::new()),
                    capability_id: [0x5C; 16],
                    evidence: px::OriginalRequestEvidence::default(),
                    pins: px::PinnedGenerations::default(),
                    policy_guards: Vec::new(),
                    digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
                };
                let begun = exec
                    .begin_put(
                        &h,
                        parts,
                        b"bkt".to_vec(),
                        b"k".to_vec(),
                        5,
                        [0x11; 16],
                        super::exec::PutMetadata::default(),
                        None,
                    )
                    .await;
                begun.err()
            };
            (probe, fail)
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    assert_eq!(probe, super::exec::place::Probe::Ineligible);
    let fail = fail.expect("the alternate ends at its reservation");
    assert_eq!(fail.code, err::ERR_RESERVE_EXHAUSTED, "{fail:?}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (nv_stx_rpc::exec::method::RESERVE_CREDITS, 1),
            (nv_stx_rpc::exec::method::RESERVE_CREDITS, 2),
        ],
        "an explicit reservation per try, at its route_attempt, and no Dispatch"
    );
}

/// A PutObject with `Expect: 100-continue` and a 5-byte body (never read: every answer here comes before `Accepted`).
fn expect_put(key: &str) -> Vec<u8> {
    signed(
        "PUT",
        &format!("/own/{key}"),
        &[("content-length", "5"), ("expect", "100-continue")],
    )
}

/// D37 item C (b) step 2, ALLOW: a PutObject decision is cached (authz::PolicyCache, PutObject since storage step 6
/// rereads its carried guards, #1159). An unchanged policy authorizes the owner's second PUT of the same key on 0
/// `ReadPolicyState` calls (2 + 0); a third, after the 2 s bound, would read again (not waited for here).
#[test]
fn an_unchanged_policy_authorizes_the_next_put_on_no_policy_read() {
    let put = || signed("PUT", "/own/k", &[("content-length", "0")]);
    let (a, d) = answers(
        "p-putcache-allow",
        world(),
        directory(NAME),
        true,
        vec![(NAME, put()), (NAME, put())],
    );
    assert_authorized(&a[0], "the first PUT (reads #1 and #2)");
    assert_authorized(&a[1], "the second PUT, from the cache");
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        2,
        "PRESERVE: 2 + 0, the second PUT read nothing"
    );
}

/// D37 item C (b) step 2, DENY: a change is refused on the very next PUT, whatever an lb holds. lb A's first PUT is
/// decided on reads #1 and #2 and dispatched (storage admits it). The bucket then changes owner (the double answers
/// every later read with another owner, and storage step 6 finds the decision's `BucketPolicy` pair moved).
/// - lb A's next PUT is decided from its cache (0 reads) and dispatched; storage refuses it stale before `Accepted`;
///   lb A decides it once more on a fresh read and refuses it 403 `AUZ_DENIED`, never dispatching it again.
/// - lb B, a second lb that never cached the bucket, reads fresh and refuses its PUT 403 with no Dispatch.
/// - lb C, a restarted lb (empty cache), likewise.
/// - Nothing is written on any connection: no `100 Continue`, so no body is ever sent.
#[test]
fn a_changed_policy_is_refused_on_the_next_put_across_a_cached_lb_a_second_lb_and_a_restart() {
    let mut d = world();
    d.tweaks = (2..12).map(|i| (i, double::Tweak::Owner(OTHER))).collect();
    let (a, seen, written, d) = put_through_storage(
        "p-putcache-owner",
        d,
        vec![ENDED, STALE],
        3,
        vec![
            (0, expect_put("k")),
            (0, expect_put("k")),
            (1, expect_put("k")),
            (2, expect_put("k")),
        ],
    );
    assert_eq!(
        a[0].code,
        err::ERR_UNSUPPORTED,
        "PRESERVE: lb A's first PUT was dispatched"
    );
    assert_eq!(seen.len(), 2, "two Dispatches only: {seen:?}");
    assert_eq!(seen[0].reads, 2, "the first PUT: reads #1 and #2");
    assert_eq!(
        seen[1].reads, 2,
        "the second PUT was dispatched on no read (the cache)"
    );
    assert_eq!(
        seen[0].guards, seen[1].guards,
        "the cached decision carries the first decision's guards"
    );
    for (i, what) in [
        (1, "lb A (cached, redecided)"),
        (2, "lb B (second lb)"),
        (3, "lb C (restarted)"),
    ] {
        assert_refused(&a[i], 403, "AccessDenied", what);
        assert_eq!(a[i].code, auz::AUZ_DENIED, "{what}");
    }
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        2 + 2 + 2 + 2,
        "the redecide and each fresh lb read both reads"
    );
    assert!(
        written.is_empty(),
        "no 100 Continue: {:?}",
        String::from_utf8_lossy(&written)
    );
}

/// S4.32 S5 (the S5 row, DESIGN §3.6 R1), the lb half of "lone server ⇒ 503 with `Retry-After: 5` in the S3
/// response, end to end from storage through the lb (EXEC path), before any byte": storage refuses the PutObject
/// `Dispatch` before `Accepted` with FAILED `IO_ADMISSION_REJECTED` and `retry_after_ms` 5000 (its W1 pin's R1, as
/// `nv-stx-storage` `s432_s5_a_lone_server_refuses_503_retry_after_5_before_any_byte` answers it); the S3 response is 503
/// SlowDown with `Retry-After: 5`, and nothing was written on the connection (no `100 Continue`, so no body byte).
/// PRESERVE: the same refusal without a hint renders 503 SlowDown with the lb's own `Retry-After: 1` (as before S5).
#[test]
fn s432_s5_a_lone_server_put_is_503_slowdown_with_retry_after_5_through_the_lb() {
    let retry_after = |a: &Answer| {
        a.response
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("retry-after"))
            .map(|(_, v)| v.clone())
    };
    let refused = (
        nv_stx_rpc::status::RpcStatus::Failed,
        nv_stx_errors::io::IO_ADMISSION_REJECTED,
    );
    let mut d = world();
    d.put_retry_after_ms = 5_000;
    let (a, seen, written, _) =
        put_through_storage("p-s432-r1", d, vec![refused], 1, vec![(0, expect_put("k"))]);
    assert_eq!(seen.len(), 1, "the PUT was dispatched once: {seen:?}");
    assert_refused(&a[0], 503, "SlowDown", "a lone server's R1");
    assert_eq!(a[0].code, nv_stx_errors::io::IO_ADMISSION_REJECTED);
    assert_eq!(retry_after(&a[0]).as_deref(), Some("5"), "Retry-After: 5");
    assert!(
        written.is_empty(),
        "before any byte: no 100 Continue: {:?}",
        String::from_utf8_lossy(&written)
    );
    // PRESERVE: no hint from storage keeps the lb's own hint
    let (a, _, _, _) = put_through_storage(
        "p-s432-r1-nohint",
        world(),
        vec![refused],
        1,
        vec![(0, expect_put("k"))],
    );
    assert_refused(&a[0], 503, "SlowDown", "no hint");
    assert_eq!(
        retry_after(&a[0]).as_deref(),
        Some("1"),
        "PRESERVE: no hint from storage keeps the lb's own 1 s, as before S5"
    );
}

/// D37 item C (b) step 2, DENY: a revoked credential (its `Credential(c)` guard moved past the evidence's generation)
/// is refused on the next PUT that lb A decides from its cache: storage refuses it stale, and the fresh decision
/// refuses it exactly as an lb with no cache refuses the same PUT (lb B, the paired control): the same status and
/// code, never a second Dispatch.
#[test]
fn a_revoked_credential_is_refused_on_the_next_cached_put_as_an_uncached_lb_refuses_it() {
    let mut d = world();
    d.tweaks = (2..12)
        .map(|i| (i, double::Tweak::CredentialGeneration(9)))
        .collect();
    let (a, seen, written, _) = put_through_storage(
        "p-putcache-revoked",
        d,
        vec![ENDED, STALE],
        2,
        vec![
            (0, expect_put("k")),
            (0, expect_put("k")),
            (1, expect_put("k")),
        ],
    );
    assert_eq!(
        a[0].code,
        err::ERR_UNSUPPORTED,
        "PRESERVE: the first PUT was dispatched"
    );
    assert_eq!(
        seen.len(),
        2,
        "the revoked PUT is dispatched once (from the cache), never again"
    );
    assert!(
        a[1].response.status >= 400 && a[1].code != err::ERR_UNSUPPORTED,
        "DENY: refused, not dispatched again: {} {:?}",
        a[1].response.status,
        a[1].code.name()
    );
    assert_eq!(
        (a[1].response.status, a[1].code),
        (a[2].response.status, a[2].code),
        "the cached lb refuses as the uncached lb does"
    );
    assert!(written.is_empty(), "no 100 Continue");
}

/// `PutTarget` fields 5 and 6 (XO GO, 7 November 2026: the carriage storage's put.admit gate and nv-stx8's store half
/// read). ALLOW: a PutObject with a Content-Type and two x-amz-meta-* headers (sent out of order, one in mixed case)
/// reaches storage with the content type and both pairs, prefix stripped, lower case and sorted by name. PRESERVE: a
/// PUT without them carries neither field. DENY: user metadata over SEAM-07's 2,048 bytes is 400 MetadataTooLarge at
/// the lb, and storage receives no Dispatch for it.
#[test]
fn a_put_carries_its_content_type_and_user_metadata_and_over_bound_metadata_is_never_dispatched() {
    let with = signed(
        "PUT",
        "/own/m",
        &[
            ("content-length", "5"),
            ("expect", "100-continue"),
            ("content-type", "text/csv"),
            ("x-amz-meta-zeta", "last"),
            ("x-amz-meta-Dataset-Id", "ds-1"),
        ],
    );
    let big = "v".repeat(2_048);
    let over = signed(
        "PUT",
        "/own/o",
        &[
            ("content-length", "5"),
            ("expect", "100-continue"),
            ("x-amz-meta-a", &big),
        ],
    );
    let (a, seen, _, _) = put_through_storage(
        "p-put-metadata",
        world(),
        vec![ENDED, ENDED],
        1,
        vec![(0, with), (0, expect_put("plain")), (0, over)],
    );
    assert_eq!(a[0].code, err::ERR_UNSUPPORTED, "ALLOW: dispatched");
    assert_eq!(a[1].code, err::ERR_UNSUPPORTED, "PRESERVE: dispatched");
    assert_eq!(
        seen.len(),
        2,
        "DENY: the over-bound PUT was never dispatched"
    );
    assert_eq!(seen[0].content_type, b"text/csv");
    assert_eq!(
        seen[0].user_metadata,
        vec![
            (b"dataset-id".to_vec(), b"ds-1".to_vec()),
            (b"zeta".to_vec(), b"last".to_vec()),
        ]
    );
    assert!(seen[1].content_type.is_empty() && seen[1].user_metadata.is_empty());
    assert_refused(&a[2], 400, "MetadataTooLarge", "DENY: over 2,048 bytes");
}

/// A sealed SEAM-06 §3.8 writer-lock token for bucket `[0x0B; 16]` of namespace (T, `ns`) under the pipeline's
/// cluster `[0x5C; 16]`. The lb never opens it, so the key is arbitrary.
fn sealed_lock_token(ns: [u8; 16]) -> nv_stx_locks::token::LockToken {
    use nv_stx_locks::token::{LockTokenHeader, LockTokenPayload, seal};
    use nv_stx_types::generation::{FencingCounter, LockTokenKeyGeneration, NamespaceEpoch};
    let header = LockTokenHeader {
        cluster: nv_stx_types::id::ClusterId::from_bytes([0x5C; 16]).unwrap(),
        scope: NamespaceScope {
            tenant: TenantId::from_bytes(T).unwrap(),
            namespace: NamespaceId::from_bytes(ns).unwrap(),
        },
        bucket: nv_stx_types::id::BucketId::from_bytes([0x0B; 16]).unwrap(),
        scope_generation: NamespaceEpoch::new(1).unwrap(),
        expires_at_ms: NonZeroU64::MAX,
        sealing_key_id: LockTokenKeyGeneration::new(1).unwrap(),
    };
    let payload = LockTokenPayload {
        workflow: true,
        identity_digest: [0x1D; 32],
        namespace_epoch: NamespaceEpoch::new(1).unwrap(),
        fencing_counter: FencingCounter::new(4).unwrap(),
        lock_session_id: nv_stx_types::id::LockSessionId::from_bytes([0x5E; 16]).unwrap(),
        owner_principal_id: PrincipalId::from_bytes(OWNER).unwrap(),
        issued_at_ms: 0,
    };
    seal(
        &header,
        &payload,
        &[0x42; 32],
        [0x3B; nv_stx_types::token::NONCE_LEN],
    )
    .unwrap()
}

/// S4.6 slice 3, the lb's half of the holder's own PutObject under its lock (`put_lock`, the oracle being
/// `IoCapabilityFields`' own decoder and `lock_token_fp` over the sealed bytes). ALLOW: a token of the endpoint's
/// namespace gives its 210 bytes and io `IoCapabilityFields { Some(lock_token_fp(bytes)) }`. PRESERVE: no token gives
/// neither (io stays `None`). DENY: a token of another namespace, of another cluster, and text that is not a token are
/// each the one `LK_TOKEN_INVALID`.
#[test]
fn put_lock_names_the_forwarded_token_in_io_and_refuses_a_foreign_one() {
    use nv_stx_types::Cbe as _;
    use nv_stx_types::io_capability::IoCapabilityFields;
    let cluster = nv_stx_types::id::ClusterId::from_bytes([0x5C; 16]).unwrap();
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(T).unwrap(),
        namespace: NamespaceId::from_bytes(A).unwrap(),
    };
    let token = sealed_lock_token(A);
    let (bytes, io) = super::relay::put_lock(Some(&token.to_text()), cluster, &scope).unwrap();
    assert_eq!(
        bytes.as_deref().map(Vec::as_slice),
        Some(&token.as_bytes()[..])
    );
    let io = IoCapabilityFields::from_cbe_slice(&io.unwrap()).unwrap();
    assert_eq!(
        io.lock_token_fp,
        Some(nv_stx_locks::token::lock_token_fp(token.as_bytes()))
    );
    let (none, no_io) = super::relay::put_lock(None, cluster, &scope).unwrap();
    assert!(none.is_none() && no_io.is_none());
    let other_cluster = nv_stx_types::id::ClusterId::from_bytes([0x5D; 16]).unwrap();
    for (what, text, cluster) in [
        ("another namespace", sealed_lock_token(B).to_text(), cluster),
        ("another cluster", token.to_text(), other_cluster),
        ("not a token", "AAAA".to_owned(), cluster),
    ] {
        let e = super::relay::put_lock(Some(&text), cluster, &scope).unwrap_err();
        assert_eq!(
            e.error().code(),
            nv_stx_errors::lk::LK_TOKEN_INVALID,
            "{what}"
        );
    }
}

/// S4.6 slice 3 through the pipeline and a scripted storage. ALLOW: the owner's PutObject presenting its signed
/// `x-nv-stx-lock-token` is dispatched with the token's 210 bytes in `PutTarget.lock_token`, and the capability carries
/// the io bytes naming its `lock_token_fp` (found as the length-prefixed `IoCapabilityFields` in the token: the oracle
/// is the fingerprint of the bytes sealed here). PRESERVE: a PUT without one carries an empty field and no io. DENY: a
/// token of another namespace is `400 InvalidArgument` (`LK_TOKEN_INVALID`) and is never dispatched.
#[test]
fn the_holders_put_carries_its_token_and_the_io_fingerprint() {
    use nv_stx_types::Cbe as _;
    use nv_stx_types::io_capability::IoCapabilityFields;
    let token = sealed_lock_token(A);
    let with = signed(
        "PUT",
        "/own/k",
        &[
            ("content-length", "5"),
            ("expect", "100-continue"),
            ("x-nv-stx-lock-token", &token.to_text()),
        ],
    );
    let foreign = signed(
        "PUT",
        "/own/k",
        &[
            ("content-length", "5"),
            ("expect", "100-continue"),
            ("x-nv-stx-lock-token", &sealed_lock_token(B).to_text()),
        ],
    );
    let (a, seen, _, _) = put_through_storage(
        "p-put-lock",
        world(),
        vec![ENDED, ENDED],
        1,
        vec![(0, with), (0, expect_put("plain")), (0, foreign)],
    );
    assert_eq!(a[0].code, err::ERR_UNSUPPORTED, "ALLOW: dispatched");
    assert_eq!(a[1].code, err::ERR_UNSUPPORTED, "PRESERVE: dispatched");
    assert_eq!(
        seen.len(),
        2,
        "DENY: the foreign token was never dispatched"
    );
    assert_eq!(seen[0].lock_token, token.as_bytes().to_vec());
    let io = IoCapabilityFields {
        lock_token_fp: Some(nv_stx_locks::token::lock_token_fp(token.as_bytes())),
    }
    .to_cbe_vec();
    let mut prefixed = u16::try_from(io.len()).unwrap().to_be_bytes().to_vec();
    prefixed.extend_from_slice(&io);
    let holds = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(
        holds(&seen[0].capability, &prefixed),
        "ALLOW: io names the fingerprint"
    );
    assert!(seen[1].lock_token.is_empty(), "PRESERVE: no token");
    assert!(
        !holds(&seen[1].capability, &io[..4]),
        "PRESERVE: no io struct in the token"
    );
    assert_refused(&a[2], 400, "InvalidArgument", "a foreign namespace's token");
    assert_eq!(a[2].code, nv_stx_errors::lk::LK_TOKEN_INVALID);
}

/// S2.7: a `put.admit` gate answering from a script, one answer per call, recording what it was shown.
type GateSeen = (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>);

struct ScriptedGate {
    answers: std::sync::Mutex<
        std::collections::VecDeque<
            Result<
                nv_stx_extension_api::hooks::GateOutcome,
                nv_stx_extension_api::errors::ExtError,
            >,
        >,
    >,
    seen: std::sync::Mutex<Vec<GateSeen>>,
}

impl nv_stx_extension_api::dispatch::HookDispatcher for ScriptedGate {
    fn plan(
        &self,
        _: &nv_stx_types::context::RequestContext,
        _: nv_stx_extension_api::plan::PlanOperation,
    ) -> Result<nv_stx_extension_api::plan::PlanRef, nv_stx_extension_api::errors::ExtError> {
        Ok(nv_stx_extension_api::plan::PlanRef::Empty)
    }

    fn metadata_gate(
        &self,
        _: &nv_stx_types::context::RequestContext,
        hook: nv_stx_extension_api::hooks::HookId,
        input: nv_stx_extension_api::dispatch::MetadataView<'_>,
        _: Duration,
    ) -> Result<nv_stx_extension_api::hooks::GateOutcome, nv_stx_extension_api::errors::ExtError>
    {
        assert_eq!(
            Some(hook),
            nv_stx_extension_api::hooks::HookId::from_name("put.admit")
        );
        self.seen.lock().unwrap().push((
            input.content_type.to_vec(),
            input
                .user_metadata
                .iter()
                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                .collect(),
        ));
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("harness: one scripted answer per put.admit")
    }

    fn pre_publish(
        &self,
        _: &nv_stx_types::context::RequestContext,
        _: nv_stx_extension_api::hooks::HookId,
        _: nv_stx_extension_api::dispatch::CandidateView<'_>,
        _: Duration,
    ) -> Result<
        nv_stx_extension_api::dispatch::PrePublishOutcome,
        nv_stx_extension_api::errors::ExtError,
    > {
        // object.pre-publish runs at storage's publication (WP-D2-02/03), never at the lb's put.admit gate
        panic!("harness: the lb never asks object.pre-publish")
    }
}

/// S2.7 (SEAM-16 INV-EXT-18, INV-EXT-39, OD-EXT-04 (a)): the lb's `put.admit` gate runs on a PutObject's metadata
/// before its Dispatch, its `100 Continue` and its body.
/// - ALLOW: `Continue` dispatches the PUT, and the gate saw its `Content-Type` and `x-amz-meta-*` (sorted).
/// - DENY: a veto is 403 AccessDenied (`EXT_HOOK_DENIED`), a crashed worker its own `EXT_WORKER_CRASHED` and an
///   outcome the lb cannot apply (`Restrict`) a veto; none reaches storage or sends `100 Continue`.
/// - PRESERVE: with no gate (the zero-plugin host) every other PUT test here dispatches unchanged.
#[test]
fn the_put_admit_gate_runs_before_the_dispatch_and_a_veto_or_failure_never_reaches_storage() {
    use nv_stx_extension_api::errors::ExtError;
    use nv_stx_extension_api::hooks::{BoundedReason, GateOutcome};
    let gate = Arc::new(ScriptedGate {
        answers: std::sync::Mutex::new(
            [
                Ok(GateOutcome::Deny {
                    reason: BoundedReason::new("dataset ds-1 is closed"),
                    code: None,
                }),
                Err(ExtError::WorkerCrashed),
                Ok(GateOutcome::Restrict {
                    restriction: BoundedReason::new("narrowed"),
                }),
                Ok(GateOutcome::Continue),
            ]
            .into(),
        ),
        seen: std::sync::Mutex::default(),
    });
    let meta = |key: &str| {
        signed(
            "PUT",
            &format!("/own/{key}"),
            &[
                ("content-length", "5"),
                ("expect", "100-continue"),
                ("content-type", "text/csv"),
                ("x-amz-meta-zeta", "last"),
                ("x-amz-meta-Dataset-Id", "ds-1"),
            ],
        )
    };
    let (a, seen, written, _) = put_through_gated_storage(
        "p-put-admit",
        world(),
        vec![ENDED],
        1,
        Some(Arc::clone(&gate) as Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>),
        vec![
            (0, meta("veto")),
            (0, meta("crash")),
            (0, meta("restrict")),
            (0, meta("pass")),
        ],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a put.admit veto");
    assert_eq!(a[0].code, nv_stx_errors::ext::EXT_HOOK_DENIED);
    assert_eq!(
        a[1].code,
        nv_stx_errors::ext::EXT_WORKER_CRASHED,
        "DENY: a crashed worker keeps its cause and is never a pass"
    );
    assert_eq!(
        a[2].code,
        nv_stx_errors::ext::EXT_HOOK_DENIED,
        "DENY: a restriction the lb cannot apply"
    );
    assert_eq!(a[3].code, err::ERR_UNSUPPORTED, "ALLOW: dispatched");
    assert_eq!(seen.len(), 1, "only the Continue PUT reached storage");
    assert!(
        !String::from_utf8_lossy(&written).contains("100 Continue"),
        "no refused PUT sent 100 Continue"
    );
    let shown = gate.seen.lock().unwrap().clone();
    assert_eq!(shown.len(), 4, "every PUT ran put.admit once");
    assert_eq!(shown[3].0, b"text/csv");
    assert_eq!(
        shown[3].1,
        vec![
            (b"dataset-id".to_vec(), b"ds-1".to_vec()),
            (b"zeta".to_vec(), b"last".to_vec()),
        ]
    );
}

/// D37 item C (b) step 2, bounded and fail-closed re-decision:
/// - ALLOW: storage refuses a cached PUT stale but the fresh decision still allows: the PUT is dispatched again (one
///   re-decision) and the request ends as storage ends it, never with the stale refusal (3 Dispatches).
/// - DENY (bounded): stale again after the re-decision is the answer (`AUZ_STALE_GENERATION`), with no third attempt
///   (3 Dispatches, not 4).
/// - PRESERVE: an uncached PUT storage refuses stale is not re-decided (its decision was fresh): 1 Dispatch.
#[test]
fn a_stale_cached_put_is_redecided_once() {
    let (a, seen, written, _) = put_through_storage(
        "p-putcache-redo",
        world(),
        vec![ENDED, STALE, ENDED],
        1,
        vec![(0, expect_put("k")), (0, expect_put("k"))],
    );
    assert_eq!(seen.len(), 3, "first, cached, redecided: {seen:?}");
    assert_eq!(seen[1].reads, 2, "the cached Dispatch read nothing");
    assert_eq!(
        seen[2].reads, 4,
        "the redecided Dispatch read #1 and #2 afresh"
    );
    assert_eq!(
        a[1].code,
        err::ERR_UNSUPPORTED,
        "ALLOW: ended by storage, never stale"
    );
    assert!(written.is_empty(), "no 100 Continue");

    let (a, seen, _, _) = put_through_storage(
        "p-putcache-twice",
        world(),
        vec![ENDED, STALE, STALE],
        1,
        vec![(0, expect_put("k")), (0, expect_put("k"))],
    );
    assert_eq!(seen.len(), 3, "one re-decision only");
    assert_eq!(
        a[1].code,
        auz::AUZ_STALE_GENERATION,
        "DENY: the second stale answer stands"
    );

    let (a, seen, _, _) = put_through_storage(
        "p-putcache-fresh",
        world(),
        vec![STALE],
        1,
        vec![(0, expect_put("k"))],
    );
    assert_eq!(seen.len(), 1, "a fresh decision is not decided again");
    assert_eq!(a[0].code, auz::AUZ_STALE_GENERATION);
}

/// Storage admission's refusal of a decision whose view is stale (`nv-stx-storage` `exec.rs` rows c, d, d2: a moved
/// namespace epoch or profile; status 3 with the interim `DM_STALE_GENERATION`).
const VIEW_STALE: (nv_stx_rpc::status::RpcStatus, ErrorCode) = (
    nv_stx_rpc::status::RpcStatus::StaleGeneration,
    dm::DM_STALE_GENERATION,
);

/// D36, #1166 review MED-1: a cached PutObject decision carries the view (namespace epoch, profile) it was decided
/// under; when that moved, storage admission refuses the PUT `DM_STALE_GENERATION` before `Accepted`. That is the same
/// case as a step-6 stale refusal, so it is decided once more on a fresh read, never answered 503 for the cache's 2 s:
/// - ALLOW: the fresh decision allows: dispatched again and ended by storage, never the stale refusal (3 Dispatches,
///   the third after reads #1 and #2 afresh).
/// - DENY (bounded): a second stale refusal is the answer, with no third attempt (3 Dispatches, not 4).
/// - PRESERVE: an uncached PUT refused this way is not re-decided (its decision was fresh): 1 Dispatch.
#[test]
fn a_cached_put_whose_view_went_stale_is_redecided_once() {
    let (a, seen, written, _) = put_through_storage(
        "p-putcache-view",
        world(),
        vec![ENDED, VIEW_STALE, ENDED],
        1,
        vec![(0, expect_put("k")), (0, expect_put("k"))],
    );
    assert_eq!(seen.len(), 3, "first, cached, redecided: {seen:?}");
    assert_eq!(seen[1].reads, 2, "the cached Dispatch read nothing");
    assert_eq!(
        seen[2].reads, 4,
        "the redecided Dispatch read #1 and #2 afresh"
    );
    assert_eq!(
        a[1].code,
        err::ERR_UNSUPPORTED,
        "ALLOW: ended by storage, never the stale view's refusal"
    );
    assert!(written.is_empty(), "no 100 Continue");

    let (a, seen, _, _) = put_through_storage(
        "p-putcache-view-twice",
        world(),
        vec![ENDED, VIEW_STALE, VIEW_STALE],
        1,
        vec![(0, expect_put("k")), (0, expect_put("k"))],
    );
    assert_eq!(seen.len(), 3, "one re-decision only");
    assert_eq!(
        a[1].code,
        dm::DM_STALE_GENERATION,
        "DENY: the second stale answer stands"
    );

    let (a, seen, _, _) = put_through_storage(
        "p-putcache-view-fresh",
        world(),
        vec![VIEW_STALE],
        1,
        vec![(0, expect_put("k"))],
    );
    assert_eq!(seen.len(), 1, "a fresh decision is not decided again");
    assert_eq!(a[0].code, dm::DM_STALE_GENERATION);
}

/// #1151 review MED-3: CP-019 refuses a hinted read #2 naming a guard key it has no record of (`MD_GUARD_KEY_UNKNOWN`:
/// the hinted bucket's `BucketPolicy` key, the bucket replaced or gone). The hint is dropped and the PUT takes one full
/// attempt (PRESERVE: authorized on 2 + 1 + 2 reads). When the full attempt's read is refused the same way, the PUT is
/// denied 403 as the lb's own decision, never allowed on the hint (DENY: 2 + 1 + 1 + 1, the one §6 refresh).
#[test]
fn a_put_whose_hinted_read_names_an_unknown_guard_takes_one_full_attempt() {
    let keys = keys_in_distinct_stripes(2);
    let put = |i: usize| {
        signed(
            "PUT",
            &format!("/own/{}", keys[i]),
            &[("content-length", "0")],
        )
    };
    let mut refused = world();
    refused.tweaks = vec![(
        2,
        double::Tweak::Refuse(nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN),
    )];
    let (a, d) = answers(
        "p-hint-unknown",
        refused,
        directory(NAME),
        true,
        vec![(NAME, put(0)), (NAME, put(1))],
    );
    assert_authorized(&a[0], "the first PUT");
    assert_authorized(&a[1], "the PUT whose hinted read was refused");
    assert_eq!(d.calls(double::READ_POLICY_STATE), 5, "2 + 1 + 2");

    let mut always = world();
    always.tweaks = (2..8)
        .map(|i| {
            (
                i,
                double::Tweak::Refuse(nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN),
            )
        })
        .collect();
    let (a, _) = answers(
        "p-hint-unknown-deny",
        always,
        directory(NAME),
        true,
        vec![(NAME, put(0)), (NAME, put(1))],
    );
    assert_authorized(&a[0], "the first PUT");
    assert_refused(&a[1], 403, "AccessDenied", "every later read refused");
    assert_eq!(a[1].code, auz::AUZ_DENIED);
}

/// Fix round 3 (SEAM-14 owner review MED-3): SEAM-14 §3.8 binding check 6 at the lb. Every key here is the bucket
/// owner's, so owner-only alone would allow each request; only the verified grant's restriction narrows it.
/// - DENY: the key restricted to (`own`, `s3:GetObject`) on the owned bucket `own2` (another bucket), and on a
///   PutObject to `own` (another action); the key restricted to empty lists on `own`. Each is 403 `AUZ_DENIED`, byte
///   for byte the owner-only evaluator's deny of the same request by a non-owner (but for the request id).
/// - PRESERVE: the restricted key's GetObject on `own` passes authorization and gets exactly what the unrestricted
///   owner gets there (the evaluator was reached and allowed: only an allow reaches `Stage::Authorized`). In #701 that
///   is the authorized 503 `DEP_NOT_READY`; the "real bytes" half comes with P5-3d-3b's data path. The unrestricted
///   owner (`None`) is served on `own2`.
/// - An absent bucket is still answered as absent before the check (SEAM-07 INV-S3-14): the restricted key's 404 is
///   the unrestricted owner's.
///
/// ListBuckets and CreateBucket (no answered bucket) cannot reach this check at the pipeline: #701's op gate answers
/// them 501 before any lookup (`the_op_gate_serves_exactly_what_cp021_normalizes`); the unit test
/// `binding_check_6_no_answered_bucket_is_outside_a_restriction` covers them.
#[test]
fn ct_s3_50_the_credential_restriction_narrows_the_owner() {
    let get = |akid: &str, path: &str| signed_at("GET", NAME, path, &[], akid, SECRET, 0);
    let put = |akid: &str, secret: &str| {
        signed_at(
            "PUT",
            NAME,
            "/own/k",
            &[("content-length", "0")],
            akid,
            secret,
            0,
        )
    };
    let other_get = |path: &str| signed_at("GET", NAME, path, &[], OTHER_KEY, OTHER_SECRET, 0);
    let (a, _) = answers(
        "p-restrict",
        world(),
        directory(NAME),
        true,
        vec![
            (NAME, get(GET_ONLY_KEY, "/own/k")),
            (NAME, get(OWNER_KEY, "/own/k")),
            (NAME, get(GET_ONLY_KEY, "/own2/k")),
            (NAME, other_get("/own2/k")),
            (NAME, put(GET_ONLY_KEY, SECRET)),
            (NAME, put(OTHER_KEY, OTHER_SECRET)),
            (NAME, get(EMPTY_KEY, "/own/k")),
            (NAME, other_get("/own/k")),
            (NAME, get(GET_ONLY_KEY, "/nowhere/k")),
            (NAME, get(OWNER_KEY, "/nowhere/k")),
            (NAME, get(OWNER_KEY, "/own2/k")),
        ],
    );
    // PRESERVE: inside the restriction, the owner's answer exactly
    assert_authorized(&a[0], "the restricted key on its own bucket and action");
    assert_authorized(&a[1], "the unrestricted owner");
    assert_eq!(
        masked(&a[0]),
        masked(&a[1]),
        "exactly what the unrestricted owner gets"
    );
    // DENY: another bucket, another action, empty lists; each the evaluator's deny byte for byte
    for (i, reference, what) in [
        (2, 3, "another bucket"),
        (4, 5, "another action"),
        (6, 7, "empty lists"),
    ] {
        assert_refused(&a[i], 403, "AccessDenied", what);
        assert_eq!(a[i].code, auz::AUZ_DENIED, "{what}");
        assert_eq!(a[i].stage, Stage::Authz, "{what}");
        assert_eq!(a[reference].code, auz::AUZ_DENIED, "{what}: the reference");
        assert_eq!(
            masked(&a[i]),
            masked(&a[reference]),
            "{what}: rendered as the evaluator's deny"
        );
    }
    // absence first: the restricted key's absent bucket is the owner's absent bucket
    assert_eq!(a[8].code, err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(masked(&a[8]), masked(&a[9]));
    // PRESERVE: None is unrestricted
    assert_authorized(&a[10], "the unrestricted owner on own2");
}

/// Fix round 3b, G4 (CYW adv 2): the restriction rides the refetch branch. The owner's key is rotated: its first lookup
/// answers the old secret with restriction R1, the second (the refetch after the signature mismatch) the new secret with
/// R2. The request is signed with the new secret, so only the refetched grant verifies, and binding check 6 must run
/// under R2, the verified grant's.
/// - DENY: R1 = (`own`, `s3:GetObject`) would allow GET /own/k; R2 = (`own2`, `s3:GetObject`) refuses it: 403
///   `AUZ_DENIED`.
/// - PRESERVE: R1 = (`own2`, ...) would refuse; R2 = (`own`, ...) allows: authorized.
///
/// Mutant MF16 (`verified(ev, first)` in the mismatch branch) turns both red.
#[test]
fn ct_s3_50_the_refetched_grants_restriction_decides() {
    const NEW: &str = "bed-owner-secret-key-0002";
    let r = |bucket: &[u8]| {
        (
            OWNER_KEY.to_owned(),
            vec![double::bucket_id(&A, bucket)],
            vec!["s3:GetObject".to_owned()],
        )
    };
    let rotated = |r1, r2| {
        let mut d = world();
        d.restrictions.push(r1);
        d.later_restrictions.push(r2);
        d.later
            .lock()
            .unwrap()
            .push((OWNER_KEY.into(), Ok(NEW.into())));
        d
    };
    let get_new = || signed_at("GET", NAME, "/own/k", &[], OWNER_KEY, NEW, 0);
    let (a, d) = one("p-rot-deny", rotated(r(b"own"), r(b"own2")), get_new());
    assert!(!authorized(&a), "DENY: decided under R2, not R1");
    assert_refused(&a, 403, "AccessDenied", "R2 excludes the bucket R1 allowed");
    assert_eq!(a.code, auz::AUZ_DENIED);
    assert_eq!(a.stage, Stage::Authz);
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        2,
        "the first fetch and the refetch"
    );
    let (a, d) = one("p-rot-allow", rotated(r(b"own2"), r(b"own")), get_new());
    assert_authorized(&a, "R2 allows what R1 excluded");
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        2,
        "the first fetch and the refetch"
    );
}

/// Fix round 3e (the SEAM-14 owner's revised ruling on G2; renamed from
/// `ct_s3_50_a_foreign_namespace_answer_is_an_unusable_answer`, which pinned 503 `AUZ_DEPENDENCY_UNAVAILABLE`): a
/// credential answer naming another namespace than the endpoint's is the peer breaking the `LookupCredential` contract
/// (SEAM-03 INV-MD-34), and it is answered exactly as an unknown key, because any other answer would tell the client the
/// key exists in another tenant's namespace (SEAM-14 INV-AUZ-41, SEAM-07 INV-S3-14). It is never SEAM-14 binding check 2
/// (CP-021's, after the signature). DENY: the double answers the owner's key of A with namespace B: 403
/// `InvalidAccessKeyId` (`AUZ_CREDENTIAL_UNKNOWN`) at authentication, never authorized, one lookup and no refetch,
/// rendered byte for byte as the next request's, a real unknown key on the same endpoint and connection fixture, but for
/// the request id. PRESERVE: no negative cache: the peer repaired, the next request with the owner's key looks up again
/// and is authorized. (On this front the META client's SEAM-03 decode refuses the answer first; the grant cache's own
/// check is the unit test `a_foreign_namespace_answer_answers_as_an_unknown_key_and_is_never_cached`.) Mutant MF17 (a
/// 503 at the site) turns the DENY red.
#[test]
fn ct_s3_50_a_foreign_namespace_answer_renders_as_an_unknown_key() {
    let mut foreign = world();
    foreign.answer_namespace = Some(B);
    foreign.answer_namespace_lookups = Some(1);
    let unknown = signed_at("GET", NAME, "/own/k", &[], UNKNOWN_KEY, SECRET, 0);
    let (a, d) = answers(
        "p-ans-foreign",
        foreign,
        directory(NAME),
        true,
        vec![(NAME, get_own()), (NAME, unknown), (NAME, get_own())],
    );
    assert!(!authorized(&a[0]), "DENY: never authorized");
    assert_refused(
        &a[0],
        403,
        "InvalidAccessKeyId",
        "an answer naming namespace B",
    );
    assert_eq!(a[0].code, auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(a[0].stage, Stage::Authn);
    assert_refused(
        &a[1],
        403,
        "InvalidAccessKeyId",
        "the reference: an unknown key",
    );
    assert_eq!(a[1].code, auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(
        masked(&a[0]),
        masked(&a[1]),
        "rendered byte for byte as an unknown key"
    );
    assert_authorized(&a[2], "the repaired peer's answer on the next request");
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        3,
        "one lookup each, no refetch, and the foreign answer never cached"
    );
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every lookup was made under A"
    );
}

// Binding check 6 (SEAM-14 §3.8) as a pure function, `authz::within_restriction(r, touches)` (fix round 3, the owner
// rulings on MED-3): `None` is the only "unrestricted"; with `Some(r)` every (bucket, action) pair must pass, a
// pair with no answered bucket matches nothing on the bucket axis, an empty list matches nothing, and an empty `touches`
// refuses. The bucket-less (ListBuckets, CreateBucket) and two-pair (COPY) shapes are tested here only: the op gate
// answers those operations 501 before any lookup, so no pipeline request reaches the check with them; their pipeline
// tests are owed with the slices that open them.

fn bid(x: u8) -> nv_stx_types::id::BucketId {
    nv_stx_types::id::BucketId::from_bytes([x; 16]).unwrap()
}

fn restriction(buckets: &[u8], actions: &[&str]) -> nv_stx_s3::sigv4::CredentialRestrictionView {
    nv_stx_s3::sigv4::CredentialRestrictionView::new(
        buckets.iter().map(|x| bid(*x)).collect(),
        actions.iter().map(|a| (*a).into()).collect(),
    )
    .unwrap()
}

/// DENY: `Some(r)` with no answered bucket, for `s3:ListBuckets` and `s3:CreateBucket`, also when `r` lists those
/// actions (so only the bucket axis refuses). PRESERVE: `None` with no bucket.
#[test]
fn binding_check_6_no_answered_bucket_is_outside_a_restriction() {
    let within = authz::within_restriction;
    let bucketless = restriction(&[1], &["s3:ListBuckets", "s3:CreateBucket"]);
    let get_only = restriction(&[1], &["s3:GetObject"]);
    assert!(!within(Some(&bucketless), &[(None, "s3:ListBuckets")]));
    assert!(!within(Some(&bucketless), &[(None, "s3:CreateBucket")]));
    assert!(!within(Some(&get_only), &[(None, "s3:ListBuckets")]));
    assert!(!within(Some(&get_only), &[(None, "s3:CreateBucket")]));
    assert!(within(None, &[(None, "s3:ListBuckets")]));
    assert!(within(None, &[(None, "s3:CreateBucket")]));
}

/// DENY: an empty `touches` with `Some(r)` (fail closed), and empty bucket or action lists. PRESERVE: `None` passes
/// everything, an empty `touches` too.
#[test]
fn binding_check_6_empty_touches_refuse_and_empty_lists_match_nothing() {
    let within = authz::within_restriction;
    let get_only = restriction(&[1], &["s3:GetObject"]);
    assert!(!within(Some(&get_only), &[]));
    let one = [(Some(&bid(1)), "s3:GetObject")];
    assert!(!within(Some(&restriction(&[], &[])), &one));
    assert!(!within(Some(&restriction(&[1], &[])), &one));
    assert!(!within(Some(&restriction(&[], &["s3:GetObject"])), &one));
    assert!(within(None, &[]));
    assert!(within(None, &one));
}

/// The Get/Head/Put shape, one pair. DENY: another bucket; another action. PRESERVE: its own bucket and action; `None`
/// on any.
#[test]
fn binding_check_6_one_pair_needs_both_axes() {
    let within = authz::within_restriction;
    let get_only = restriction(&[1], &["s3:GetObject"]);
    assert!(!within(Some(&get_only), &[(Some(&bid(2)), "s3:GetObject")]));
    assert!(!within(Some(&get_only), &[(Some(&bid(1)), "s3:PutObject")]));
    assert!(within(Some(&get_only), &[(Some(&bid(1)), "s3:GetObject")]));
    assert!(within(None, &[(Some(&bid(2)), "s3:PutObject")]));
}

/// The COPY shape, two pairs (source read, destination write); COPY stays behind the op gate, so its pipeline test is
/// owed with the copy slice. DENY: a key restricted to bucket A reading B and writing A (only the second pair is
/// inside), and the same pairs with the outside one second (which is what refuses a check of the first pair only).
/// PRESERVE: reading and writing A with both actions listed.
#[test]
fn binding_check_6_copy_every_pair_must_pass() {
    let within = authz::within_restriction;
    let (a, b) = (bid(1), bid(2));
    let a_only = restriction(&[1], &["s3:GetObject", "s3:PutObject"]);
    assert!(!within(
        Some(&a_only),
        &[(Some(&b), "s3:GetObject"), (Some(&a), "s3:PutObject")]
    ));
    assert!(!within(
        Some(&a_only),
        &[(Some(&a), "s3:PutObject"), (Some(&b), "s3:GetObject")]
    ));
    assert!(within(
        Some(&a_only),
        &[(Some(&a), "s3:GetObject"), (Some(&a), "s3:PutObject")]
    ));
}

#[test]
fn ct_s3_50_a_selected_or_missing_evaluator_is_never_owner_only() {
    let mut provider = world();
    provider.selection = Sel::Provider;
    let (a, _) = one("p-sel", provider, get_own());
    assert_eq!(
        (a.response.status, a.code.error()),
        (503, Some(auz::AUZ_EVALUATOR_UNAVAILABLE))
    );
    let mut missing = world();
    missing.selection = Sel::Missing;
    let (a, _) = one("p-sel-missing", missing, get_own());
    assert_eq!(
        (a.response.status, a.code.error()),
        (503, Some(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
        "no field 6: malformed, CP-019's failure (fix round 3, LOW-1)"
    );
    // PRESERVE: explicit none is owner-only, which decides both ways (the owner row above)
    let (a, _) = one("p-sel-none", world(), get_own());
    assert_authorized(&a, "explicit none, the owner");
}

/// WP-D0-17 task 1 (SEAM-14 §3.13 over §3.11.1): a namespace that selects the admitted CP-018 release is decided by
/// its bucket policy. ALLOW: the owner, and a member the policy grants `s3:GetObject`. DENY: that member's DELETE, a
/// GET once a deny statement names the member, and a stored document that does not parse (503, never owner-only).
/// The golden provider view's release stays unadmitted (the test above: 503).
#[test]
fn wp_d0_17_cp018_bucket_policy_grants_and_denies_a_member() {
    assert!(authz::admit_cp018(double::cp018_release()));
    let other = nv_stx_types::id::PrincipalId::from_bytes(OTHER)
        .unwrap()
        .to_text();
    let doc = |effect: &str| {
        format!(
            r#"{{"version":"nv-stx-bucket-policy/1","statements":[{{"effect":"{effect}","principals":[{{"principal":"{other}"}}],"actions":["s3:GetObject"],"resources":[{{"prefix":""}}]}}]}}"#
        )
        .into_bytes()
    };
    let w = |d: Vec<u8>| {
        let mut w = world();
        w.selection = Sel::Cp018;
        w.policy_document = Some(d);
        w
    };
    let as_other = |m: &'static str| signed_at(m, NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let (a, _) = one("cp018-owner", w(doc("allow")), get_own());
    assert_authorized(&a, "the owner, beside a policy");
    let (a, _) = one("cp018-granted", w(doc("allow")), as_other("GET"));
    assert_authorized(&a, "a member the policy grants s3:GetObject");
    let (a, _) = one("cp018-not-granted", w(doc("allow")), as_other("DELETE"));
    assert_refused(
        &a,
        403,
        "AccessDenied",
        "an action the policy does not grant",
    );
    assert_eq!(a.code, auz::AUZ_DENIED);
    let (a, _) = one("cp018-denied", w(doc("deny")), as_other("GET"));
    assert_refused(&a, 403, "AccessDenied", "a member a deny statement names");
    let (a, _) = one(
        "cp018-malformed",
        w(b"{\"version\":\"v0\"}".to_vec()),
        get_own(),
    );
    assert_eq!(
        (a.response.status, a.code.error()),
        (503, Some(auz::AUZ_EVALUATOR_UNAVAILABLE)),
        "a stored document that does not parse: no decision, not even for the owner"
    );
}

/// WP-D0-17 PR-2: Put/Get/DeleteBucketPolicy, decided by bucket ownership alone (CP-018 never lets a policy grant
/// them). ALLOW: the owner reads the stored document (200, its bytes), writes a well-formed one and deletes it
/// (accepted: with no EXEC client that is the not-ready 503 at `Stage::Authorized`). DENY: a member whom the stored
/// policy grants `s3:*` (403 AccessDenied on all three), the owner's key of another namespace (403
/// InvalidAccessKeyId), a bucket only namespace B holds (404 NoSuchBucket), a malformed document (400
/// MalformedPolicy), and every operation in a namespace with no authorization provider (501).
#[test]
fn wp_d0_17_bucket_policy_operations_are_the_owners_alone() {
    assert!(authz::admit_cp018(double::cp018_release()));
    let other = nv_stx_types::id::PrincipalId::from_bytes(OTHER)
        .unwrap()
        .to_text();
    let stored = format!(
        r#"{{"version":"nv-stx-bucket-policy/1","statements":[{{"effect":"allow","principals":[{{"principal":"{other}"}}],"actions":["s3:*"],"resources":[{{"prefix":""}}]}}]}}"#
    )
    .into_bytes();
    let cp018 = || {
        let mut w = world();
        w.selection = Sel::Cp018;
        w.policy_document = Some(stored.clone());
        // a bucket name S3 accepts that only namespace B holds (the fixture's `b` is refused by its name first)
        w.buckets.push((B, b"bonly".to_vec(), OWNER));
        w
    };
    let req = |m: &'static str, bucket: &str, akid: &str, secret: &str, len: usize| {
        let len = len.to_string();
        let cl = [("content-length", len.as_str())];
        let extra: &[(&str, &str)] = if m == "PUT" { &cl } else { &[] };
        signed_query_at(
            m,
            NAME,
            &format!("/{bucket}"),
            "policy",
            extra,
            akid,
            secret,
            0,
        )
    };
    let good = br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec();
    let bad = br#"{"version":"v0"}"#.to_vec();
    // the headers a current AWS SDK sends on PutBucketPolicy (a checksum is required): `good`'s CRC32 is "hN8cNg=="
    // (Python zlib.crc32, independent of the crate); "NhCmhg==" is the CRC32 of "hello". aws-cli 2.31.35 sends
    // CRC64NVME: "PlKqc8Ik2RE=" for `good` (its own --debug header, and an independent Python CRC-64/NVME);
    // "M3eFcAZSQlc=" is the CRC64NVME of "hello"
    let sum_put = |header: &'static str, alg: &'static str, value: &str| {
        signed_query_at(
            "PUT",
            NAME,
            "/own",
            "policy",
            &[
                ("content-length", "52"),
                (header, value),
                ("x-amz-sdk-checksum-algorithm", alg),
            ],
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    let (a, _, _) = answers_with_bodies(
        "bpol-cp018",
        cp018(),
        vec![
            (req("GET", "own", OWNER_KEY, SECRET, 0), vec![]),
            (
                req("PUT", "own", OWNER_KEY, SECRET, good.len()),
                good.clone(),
            ),
            (req("DELETE", "own", OWNER_KEY, SECRET, 0), vec![]),
            (req("PUT", "own", OWNER_KEY, SECRET, bad.len()), bad),
            (req("GET", "own", OTHER_KEY, OTHER_SECRET, 0), vec![]),
            (
                req("PUT", "own", OTHER_KEY, OTHER_SECRET, good.len()),
                good.clone(),
            ),
            (req("DELETE", "own", OTHER_KEY, OTHER_SECRET, 0), vec![]),
            (req("GET", "own", FOREIGN_KEY, SECRET, 0), vec![]),
            (req("GET", "bonly", OWNER_KEY, SECRET, 0), vec![]),
            (
                sum_put("x-amz-checksum-crc32", "CRC32", "hN8cNg=="),
                good.clone(),
            ),
            (
                sum_put("x-amz-checksum-crc32", "CRC32", "NhCmhg=="),
                good.clone(),
            ),
            (
                sum_put("x-amz-checksum-crc64nvme", "CRC64NVME", "PlKqc8Ik2RE="),
                good.clone(),
            ),
            (
                sum_put("x-amz-checksum-crc64nvme", "CRC64NVME", "M3eFcAZSQlc="),
                good.clone(),
            ),
        ],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage, &a[0].response.body),
        (200, Stage::Served, &stored),
        "PRESERVE the owner's GET: the stored document, byte for byte"
    );
    assert_authorized(&a[1], "the owner's PUT of a well-formed document");
    assert_authorized(&a[2], "the owner's DELETE");
    assert_refused(
        &a[3],
        400,
        "MalformedPolicy",
        "a document that does not parse",
    );
    assert_eq!(a[3].code, nv_stx_errors::s3::S3_POLICY_MALFORMED);
    for (x, what) in [(&a[4], "GET"), (&a[5], "PUT"), (&a[6], "DELETE")] {
        assert_refused(
            x,
            403,
            "AccessDenied",
            &format!("a member's {what}, though the policy grants s3:*"),
        );
        assert_eq!(x.code, auz::AUZ_DENIED, "{what}");
    }
    assert_refused(
        &a[7],
        403,
        "InvalidAccessKeyId",
        "the owner's key of namespace B",
    );
    assert_refused(
        &a[8],
        404,
        "NoSuchBucket",
        "a bucket only namespace B holds",
    );
    assert_authorized(&a[9], "the owner's PUT with the SDK's correct CRC32");
    assert_refused(&a[10], 400, "BadDigest", "a CRC32 that is not the body's");
    assert_eq!(a[10].code, nv_stx_errors::s3::S3_CHECKSUM_MISMATCH);
    assert_authorized(
        &a[11],
        "the owner's PUT with the aws-cli's correct CRC64NVME",
    );
    assert_refused(
        &a[12],
        400,
        "BadDigest",
        "a CRC64NVME that is not the body's",
    );
    assert_eq!(a[12].code, nv_stx_errors::s3::S3_CHECKSUM_MISMATCH);
    // DENY: an owner-only namespace does not serve the policy operations at all
    let (a, _, _) = answers_with_bodies(
        "bpol-none",
        world(),
        vec![
            (req("GET", "own", OWNER_KEY, SECRET, 0), vec![]),
            (req("PUT", "own", OWNER_KEY, SECRET, good.len()), good),
            (req("DELETE", "own", OWNER_KEY, SECRET, 0), vec![]),
        ],
    );
    for x in &a {
        assert_eq!(
            (x.response.status, x.code),
            (501, err::ERR_FEATURE_NOT_INSTALLED.into()),
            "DENY {:?} in an owner-only namespace",
            x.op
        );
    }
}

/// Each checksum algorithm CP-021 serves maps to its SEAM-08 `checksum_alg` code (the codes exec.proto lists), and
/// none to 0: the lb carries the code a CreateMultipartUpload requested (a stock aws-cli 2.31.35 `aws s3 cp` sends
/// `CRC64NVME`) and each part's trailer names. Whether the header is accepted is CP-021's `normalize`, run by the relay
/// (`ct_s3_49_create_multipart_takes_a_served_checksum_algorithm`); the mismatch refusal is storage's
/// (`the_requested_checksum_algorithm_is_recorded_and_a_part_of_another_is_refused`).
#[test]
fn checksum_algorithms_map_to_their_seam_08_codes() {
    use super::multipart::checksum_alg;
    use nv_stx_cp_021_s3::checksum::Algorithm as A;
    use nv_stx_rpc::proto::exec as px;
    assert_eq!(checksum_alg(None), px::CHECKSUM_ALG_NONE);
    assert_eq!(checksum_alg(Some(A::Crc32)), 1);
    assert_eq!(checksum_alg(Some(A::Crc32c)), 2);
    assert_eq!(checksum_alg(Some(A::Sha256)), 3);
    assert_eq!(checksum_alg(Some(A::Crc64Nvme)), 4);
}

#[test]
fn the_evaluator_mapping_never_falls_back_to_owner_only() {
    let code = |r: Result<_, _>| authz::evaluator_for(r).err();
    assert_eq!(
        code(Err(ChoiceError::SelectionMissing)),
        Some(auz::AUZ_EVALUATOR_UNAVAILABLE)
    );
    assert_eq!(
        code(Err(ChoiceError::ProviderUnavailable)),
        Some(auz::AUZ_EVALUATOR_UNAVAILABLE)
    );
    assert_eq!(
        code(Err(ChoiceError::SelectionInvalid(
            nv_stx_types::DomainError::MalformedEncoding
        ))),
        Some(err::ERR_INTERNAL)
    );
    assert!(authz::evaluator_for(Ok(EvaluatorChoice::OwnerOnly)).is_ok());
}

/// The op gate against its oracle, CP-021's `normalize`: for every operation CP-021's `parse_head` can classify (its
/// DEV-0 subset, GetBucketLocation and DeleteObjects, the 16 below), a request signed by the independent client signer that `parse_head` classifies as that
/// operation is authenticated through the lb's `authn::authenticate`, then normalized. SERVED holds the operation iff
/// `normalize` answers it; every other one is `S3_OPERATION_UNSUPPORTED` (501). Operations outside the subset never
/// reach the gate: `parse_head` itself answers them 501, so they have no request to build here.
#[test]
fn the_op_gate_serves_exactly_what_cp021_normalizes() {
    use S3OperationId as O;
    /// (operation, method, path, query, extra signed headers)
    type Case = (O, &'static str, &'static str, &'static str, Headers);
    type Headers = &'static [(&'static str, &'static str)];
    const CL: Headers = &[("content-length", "0")];
    const TAG_DOC: Headers = &[("content-length", "64")];
    const COPY: Headers = &[("content-length", "0"), ("x-amz-copy-source", "/own/src")];
    const DEL: Headers = &[
        ("content-length", "64"),
        ("content-md5", "1B2M2Y8AsgTpgAmY7PhCfg=="),
    ];
    const POLICY: Headers = &[("content-length", "64")];
    // S4.6 writer locks: CP-021 checks only the token's presence and ASCII (its shape is the kernel's and storage's)
    const LOCK: Headers = &[("x-nv-stx-lock-token", "t")];
    // slice 3: a break's two signed headers (CP-021 checks their forms)
    const BREAK: Headers = &[
        ("x-nv-stx-lock-expected-counter", "3"),
        ("x-nv-stx-lock-reason", "owner host lost"),
    ];
    const LIMITS: Headers = &[("content-length", "64"), ("if-match", "\"lim-0\"")];
    let cases: [Case; 52] = [
        // S4.6 Object Lock slice 2: a configuration document is required on the write; the read has no body
        (
            O::PutObjectLockConfiguration,
            "PUT",
            "/own",
            "object-lock",
            POLICY,
        ),
        (
            O::GetObjectLockConfiguration,
            "GET",
            "/own",
            "object-lock",
            &[],
        ),
        (O::GetBucketLimits, "GET", "/own", "x-nv-stx-limits", &[]),
        (O::PutBucketLimits, "PUT", "/own", "x-nv-stx-limits", LIMITS),
        // S4.7: the identity mappings (service path; a subject's `:` percent-encoded as an SDK sends it)
        (
            O::PutIdentityMapping,
            "PUT",
            "/",
            "x-nv-stx-identity-mapping=principal%3Apr_0123456789abcdefghjkmnpqrs&x-nv-stx-sid=S-1-5-32-544",
            CL,
        ),
        (
            O::GetIdentityMapping,
            "GET",
            "/",
            "x-nv-stx-identity-mapping=group%3Agr_0123456789abcdefghjkmnpqrs",
            &[],
        ),
        (
            O::DeleteIdentityMapping,
            "DELETE",
            "/",
            "x-nv-stx-identity-mapping=principal%3Apr_0123456789abcdefghjkmnpqrs",
            &[],
        ),
        (
            O::ListIdentityMappings,
            "GET",
            "/",
            "x-nv-stx-identity-mappings&max-keys=10",
            &[],
        ),
        // S4.7 (WP-D3-07): a folder's security descriptor (bucket path; the prefix's `/` percent-encoded)
        (
            O::PutFolderSecurity,
            "PUT",
            "/own",
            "x-nv-stx-folder-security=a%2F",
            POLICY,
        ),
        (
            O::GetFolderSecurity,
            "GET",
            "/own",
            "x-nv-stx-folder-security=a%2F",
            &[],
        ),
        (
            O::DeleteFolderSecurity,
            "DELETE",
            "/own",
            "x-nv-stx-folder-security=a",
            &[],
        ),
        (
            O::WriterLockReconcile,
            "POST",
            "/own/k",
            "x-nv-stx-lock-reconcile",
            LOCK,
        ),
        (
            O::WriterLockBreak,
            "POST",
            "/own/k",
            "x-nv-stx-lock-break",
            BREAK,
        ),
        (
            O::CreateDestinationGrant,
            "POST",
            "/own",
            "x-nv-stx-destination-grants=d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
            &[],
        ),
        (
            O::RevokeDestinationGrant,
            "DELETE",
            "/own",
            "x-nv-stx-destination-grant=gt_0123456789abcdefghjkmnpqrs",
            &[],
        ),
        (
            O::WriterLockAcquire,
            "POST",
            "/own/k",
            "x-nv-stx-lock-acquire",
            &[],
        ),
        (
            O::WriterLockHeartbeat,
            "POST",
            "/own/k",
            "x-nv-stx-lock-heartbeat",
            LOCK,
        ),
        (
            O::WriterLockRelease,
            "POST",
            "/own/k",
            "x-nv-stx-lock-release",
            LOCK,
        ),
        (O::GetBucketVersioning, "GET", "/own", "versioning", &[]),
        (O::PutBucketVersioning, "PUT", "/own", "versioning", POLICY),
        (O::ListObjects, "GET", "/own", "marker=a&max-keys=5", &[]),
        (O::ListObjectVersions, "GET", "/own", "versions", &[]),
        (
            O::CreateTenantPrincipal,
            "POST",
            "/",
            "x-nv-stx-principals",
            &[],
        ),
        (O::PutBucketPolicy, "PUT", "/own", "policy", POLICY),
        (O::GetBucketPolicy, "GET", "/own", "policy", &[]),
        (O::DeleteBucketPolicy, "DELETE", "/own", "policy", &[]),
        (O::ListBuckets, "GET", "/", "", &[]),
        (O::DeleteObjects, "POST", "/own", "delete", DEL),
        (O::CreateBucket, "PUT", "/newb", "", CL),
        (O::DeleteBucket, "DELETE", "/own", "", &[]),
        (O::HeadBucket, "HEAD", "/own", "", &[]),
        (O::GetBucketLocation, "GET", "/own", "location=", &[]),
        (O::ListObjectsV2, "GET", "/own", "list-type=2", &[]),
        (O::PutObject, "PUT", "/own/k", "", CL),
        (O::CopyObject, "PUT", "/own/k", "", COPY),
        (
            O::UploadPartCopy,
            "PUT",
            "/own/k",
            "partNumber=1&uploadId=up_0123456789abcdefghjkmnpqrs",
            COPY,
        ),
        (O::GetObject, "GET", "/own/k", "", &[]),
        (O::HeadObject, "HEAD", "/own/k", "", &[]),
        (O::GetObjectTagging, "GET", "/own/k", "tagging", &[]),
        // a tag document is required (an empty body is 400 MissingRequestBody)
        (O::PutObjectTagging, "PUT", "/own/k", "tagging", TAG_DOC),
        (O::DeleteObjectTagging, "DELETE", "/own/k", "tagging", &[]),
        // S4.6 Object Lock slice 1: a LegalHold document is required, a named version allowed
        (
            O::PutObjectLegalHold,
            "PUT",
            "/own/k",
            "legal-hold",
            TAG_DOC,
        ),
        (O::GetObjectLegalHold, "GET", "/own/k", "legal-hold", &[]),
        // S4.6 Object Lock slice 2: a Retention document is required, a named version allowed
        (O::PutObjectRetention, "PUT", "/own/k", "retention", TAG_DOC),
        (O::GetObjectRetention, "GET", "/own/k", "retention", &[]),
        (O::DeleteObject, "DELETE", "/own/k", "", &[]),
        (O::CreateMultipartUpload, "POST", "/own/k", "uploads", &[]),
        (
            O::UploadPart,
            "PUT",
            "/own/k",
            "partNumber=1&uploadId=up_0123456789abcdefghjkmnpqrs",
            CL,
        ),
        (
            O::CompleteMultipartUpload,
            "POST",
            "/own/k",
            "uploadId=up_0123456789abcdefghjkmnpqrs",
            CL,
        ),
        (
            O::AbortMultipartUpload,
            "DELETE",
            "/own/k",
            "uploadId=up_0123456789abcdefghjkmnpqrs",
            &[],
        ),
        (O::ListMultipartUploads, "GET", "/own", "uploads", &[]),
        (
            O::ListParts,
            "GET",
            "/own/k",
            "uploadId=up_0123456789abcdefghjkmnpqrs",
            &[],
        ),
    ];
    let mut normalized = Vec::new();
    for (want, method, path, query, extra) in cases {
        let head = signed_query_at(method, NAME, path, query, extra, OWNER_KEY, SECRET, 0);
        let fetch = Scripted(std::sync::Mutex::new(vec![Ok(SECRET)]));
        let (op, answer) = authenticate_head(BoottimeClock, &fetch, &head, |adapter, p, ev| {
            let ev =
                ev.unwrap_or_else(|e| panic!("{want:?}: authenticated: {:?}", e.error().code()));
            // ListObjectsV2, HeadBucket and ListBuckets are never normalized (none is relayed): their oracles are
            // CP-021's query parser, HeadBucket checks and ListBuckets checks
            let served = if p.op() == O::ListObjectsV2 {
                nv_stx_cp_021_s3::list::list_v2_args(p).map(|_| ())
            } else if matches!(
                p.op(),
                O::HeadBucket | O::GetBucketLocation | O::GetBucketVersioning
            ) {
                // GetBucketLocation and GetBucketVersioning are answered like HeadBucket, under HeadBucket's checks
                nv_stx_cp_021_s3::adapter::head_bucket_args(p)
            } else if p.op() == O::ListBuckets {
                nv_stx_cp_021_s3::bucket::list_buckets_args(p)
            } else if p.op() == O::CreateTenantPrincipal {
                // S1.14 task 3: dispatched as a Principal target, never normalized: CP-021's CreateTenantPrincipal checks
                nv_stx_cp_021_s3::bucket::create_principal_args(p)
            } else if matches!(
                p.op(),
                O::PutIdentityMapping
                    | O::GetIdentityMapping
                    | O::DeleteIdentityMapping
                    | O::ListIdentityMappings
            ) {
                // S4.7: dispatched as an IdentityMapping target, never normalized: CP-021's identity-mapping checks
                nv_stx_cp_021_s3::identity::identity_mapping_args(p).map(|_| ())
            } else if matches!(
                p.op(),
                O::PutFolderSecurity | O::GetFolderSecurity | O::DeleteFolderSecurity
            ) {
                // S4.7 (WP-D3-07): dispatched as a FolderSecurity target, never normalized: CP-021's checks
                nv_stx_cp_021_s3::folder::folder_security_args(p).map(|_| ())
            } else if p.op() == O::CreateBucket {
                // dispatched as a Bucket target (SEAM-08 0.15), never normalized: CP-021's CreateBucket checks
                nv_stx_cp_021_s3::bucket::create_bucket_args(p).map(|_| ())
            } else if p.op() == O::DeleteBucket {
                // dispatched as a Bucket target too: CP-021's DeleteBucket checks
                nv_stx_cp_021_s3::bucket::delete_bucket_args(p)
            } else if p.op() == O::DeleteObjects {
                // never normalized as a whole: CP-021's DeleteObjects checks; each key becomes a key DELETE
                nv_stx_cp_021_s3::delete::delete_objects_args(p).map(|_| ())
            } else if p.op() == O::ListMultipartUploads {
                nv_stx_cp_021_s3::mpl_list::uploads_args(p).map(|_| ())
            } else if p.op() == O::ListObjects {
                // WP-D3-02: the versions head scan, never normalized: CP-021's v1 query checks
                nv_stx_cp_021_s3::list_v1::list_v1_args(p).map(|_| ())
            } else if p.op() == O::ListObjectVersions {
                // WP-D3-02 task 7: answered over the C2 head scan, never normalized: CP-021's versions query checks
                nv_stx_cp_021_s3::versions::versions_args(p).map(|_| ())
            } else if p.op() == O::ListParts {
                nv_stx_cp_021_s3::mpl_list::parts_args(p).map(|_| ())
            } else if p.op() == O::PutBucketPolicy {
                // WP-D0-17 PR-2: a Bucket target, never normalized: CP-021's PutBucketPolicy checks
                nv_stx_cp_021_s3::bucket::put_bucket_policy_args(p).map(|_| ())
            } else if p.op() == O::PutBucketVersioning {
                // S4.6 slice 1: a Bucket target, never normalized: CP-021's PutBucketVersioning checks
                nv_stx_cp_021_s3::bucket::put_bucket_versioning_args(p).map(|_| ())
            } else if matches!(p.op(), O::GetBucketPolicy | O::DeleteBucketPolicy) {
                nv_stx_cp_021_s3::bucket::bucket_policy_args(p)
            } else if p.op() == O::PutObjectLockConfiguration {
                // S4.6 Object Lock slice 2: a Bucket target, never normalized: CP-021's PutObjectLockConfiguration checks
                nv_stx_cp_021_s3::bucket::put_object_lock_configuration_args(p).map(|_| ())
            } else if p.op() == O::GetObjectLockConfiguration {
                // GetBucketPolicy's head checks: a name, no body, no refused header
                nv_stx_cp_021_s3::bucket::bucket_policy_args(p)
            } else if p.op() == O::CreateDestinationGrant {
                // WP-D2-05 task 2 PR-2: a Bucket target, never normalized: CP-021's CreateDestinationGrant checks
                nv_stx_cp_021_s3::bucket::create_destination_grant_args(p).map(|_| ())
            } else if p.op() == O::RevokeDestinationGrant {
                nv_stx_cp_021_s3::bucket::revoke_destination_grant_args(p).map(|_| ())
            } else if matches!(
                p.op(),
                O::WriterLockAcquire
                    | O::WriterLockHeartbeat
                    | O::WriterLockRelease
                    | O::WriterLockReconcile
                    | O::WriterLockBreak
            ) {
                // S4.6 writer locks: a WriterLock target, never normalized: CP-021's writer-lock checks
                nv_stx_cp_021_s3::adapter::writer_lock_args(p).map(|_| ())
            } else if p.op() == O::GetBucketLimits {
                // Slice 1 of SEAM-21: a Bucket target, never normalized: CP-021's GetBucketLimits checks
                nv_stx_cp_021_s3::bucket::get_bucket_limits_args(p)
            } else if p.op() == O::PutBucketLimits {
                nv_stx_cp_021_s3::bucket::put_bucket_limits_args(p).map(|_| ())
            } else if p.op() == O::GetObjectTagging {
                // S4.6: answered from the resolved version, never normalized: CP-021's GetObjectTagging checks
                nv_stx_cp_021_s3::adapter::get_object_tagging_args(p)
            } else if p.op() == O::PutObjectTagging {
                // S4.6 slice 2: a Metadata target, never normalized: CP-021's PutObjectTagging checks
                nv_stx_cp_021_s3::adapter::put_object_tagging_args(p).map(|_| ())
            } else if p.op() == O::DeleteObjectTagging {
                nv_stx_cp_021_s3::adapter::delete_object_tagging_args(p)
            } else if p.op() == O::PutObjectLegalHold {
                // S4.6 Object Lock slice 1: a Metadata target, never normalized: CP-021's legal-hold checks
                nv_stx_cp_021_s3::adapter::put_object_legal_hold_args(p).map(|_| ())
            } else if p.op() == O::GetObjectLegalHold {
                nv_stx_cp_021_s3::adapter::get_object_legal_hold_args(p).map(|_| ())
            } else if p.op() == O::PutObjectRetention {
                // S4.6 Object Lock slice 2: a Metadata target, never normalized: CP-021's retention checks
                nv_stx_cp_021_s3::adapter::put_object_retention_args(p).map(|_| ())
            } else if p.op() == O::GetObjectRetention {
                nv_stx_cp_021_s3::adapter::get_object_retention_args(p).map(|_| ())
            } else if p.op() == O::UploadPartCopy {
                // S4.6: relayed as a ranged GET of the source and an UploadPart, never normalized: CP-021's checks
                nv_stx_cp_021_s3::adapter::upload_part_copy_args(p).map(|_| ())
            } else if p.op() == O::CopyObject {
                // relayed as a GET of the source and a PUT of the destination, never normalized: CP-021's copy checks
                nv_stx_cp_021_s3::adapter::copy_object_args(p).map(|_| ())
            } else {
                adapter.normalize(p, &ev).map(|_| ())
            };
            (p.op(), served.map_err(|e| e.error().code()))
        });
        assert_eq!(op, want, "parse_head classifies {method} {path}?{query}");
        match answer {
            Ok(()) => normalized.push(op),
            Err(code) => assert_eq!(
                code,
                s3_codes::S3_OPERATION_UNSUPPORTED,
                "{op:?}: normalize refuses an unserved op as 501 only"
            ),
        }
        assert_eq!(
            SERVED.contains(&op),
            answer.is_ok(),
            "{op:?}: the op gate and normalize disagree"
        );
    }
    // the gate holds nothing CP-021 cannot classify, and drops nothing it normalizes
    assert!(
        SERVED.iter().all(|op| normalized.contains(op)) && SERVED.len() == normalized.len(),
        "SERVED {SERVED:?} against normalized {normalized:?}"
    );
    // S4.6 slice 3: the SEAM-14 owner's action names; the break is the administrative override the owner-only
    // evaluator denies (CT-AUZ-64)
    assert_eq!(
        authz::action_of(S3OperationId::WriterLockReconcile),
        Some("nvstx:WriterLockReconcile")
    );
    assert_eq!(
        authz::action_of(S3OperationId::WriterLockBreak),
        Some("nvstx:WriterLockBreak")
    );
    assert_eq!(
        authz::action_of(S3OperationId::GetObject),
        Some("s3:GetObject")
    );
    assert_eq!(
        authz::action_of(S3OperationId::PutObject),
        Some("s3:PutObject")
    );
    assert_eq!(
        authz::action_of(S3OperationId::ListObjectsV2),
        Some("s3:ListBucket")
    );
    assert_eq!(
        authz::action_of(S3OperationId::HeadBucket),
        Some("s3:ListBucket")
    );
    assert_eq!(
        authz::action_of(S3OperationId::GetBucketLocation),
        Some("s3:ListBucket")
    );
    assert_eq!(
        authz::action_of(S3OperationId::DeleteObject),
        Some("s3:DeleteObject")
    );
    assert_eq!(
        authz::action_of(S3OperationId::CreateBucket),
        Some("s3:CreateBucket")
    );
    assert_eq!(
        authz::action_of(S3OperationId::HeadObject),
        Some("s3:GetObject")
    );
    assert_eq!(
        authz::action_of(S3OperationId::DeleteBucket),
        Some("s3:DeleteBucket")
    );
    for op in [
        S3OperationId::CreateMultipartUpload,
        S3OperationId::UploadPart,
        S3OperationId::CompleteMultipartUpload,
    ] {
        assert_eq!(authz::action_of(op), Some("s3:PutObject"), "{op:?}");
    }
    assert_eq!(
        authz::action_of(S3OperationId::AbortMultipartUpload),
        Some("s3:AbortMultipartUpload")
    );
}

// ---- framing --------------------------------------------------------------------------------------------------

#[test]
fn ct_s3_50_a_body_or_connection_close_ends_keep_alive() {
    let (a, _) = answers(
        "p-frame",
        world(),
        directory(NAME),
        true,
        vec![
            (NAME, signed("PUT", "/own/k", &[("content-length", "5")])),
            (
                NAME,
                signed("PUT", "/own/k", &[("transfer-encoding", "chunked")]),
            ),
            (NAME, signed("GET", "/own/k", &[("connection", "close")])),
            (NAME, get_own()),
            (NAME, signed("PUT", "/own/k", &[("content-length", "0")])),
        ],
    );
    for (i, what) in ["Content-Length 5", "chunked", "Connection: close"]
        .iter()
        .enumerate()
    {
        assert_authorized(&a[i], what);
        assert!(!a[i].keep_alive, "DENY: {what} closes");
    }
    assert!(
        a[3].keep_alive,
        "PRESERVE: a body-less GET keeps the connection"
    );
    assert!(
        a[4].keep_alive,
        "PRESERVE: an empty body keeps the connection"
    );
}

/// SEAM-07 §3.2 step 7: `100 Continue` only once storage accepted the PUT. A PUT with `Expect: 100-continue` that is
/// refused at authentication (a wrong signature, 403) or is authorized but never accepted (no storage session: the
/// not-ready 503) gets its final response alone: nothing is written on the connection, so the client never sends the
/// body, and the connection closes after the answer. The accepted half (the interim 100, then the body) needs a
/// storage worker: proven on the bed with a raw client and `aws s3api put-object` (the PR's evidence).
#[test]
fn an_expect_put_refused_before_accepted_gets_no_100() {
    let expect = [("content-length", "5"), ("expect", "100-continue")];
    let bad = signed_at(
        "PUT",
        NAME,
        "/own/k",
        &expect,
        OWNER_KEY,
        "not-the-secret",
        0,
    );
    let (a, _, p) = answers_probed(
        "p-expect",
        world(),
        directory(NAME),
        true,
        vec![(NAME, bad), (NAME, signed("PUT", "/own/k", &expect))],
    );
    assert_refused(&a[0], 403, "SignatureDoesNotMatch", "a wrong signature");
    assert_eq!(a[1].stage, Stage::Authorized, "the good PUT is authorized");
    assert_eq!(a[1].response.status, 503, "and never accepted");
    assert!(
        !a[0].keep_alive && !a[1].keep_alive,
        "an unsent body closes the connection"
    );
    assert!(
        p.written.is_empty(),
        "no 100 Continue before Accepted: {:?}",
        String::from_utf8_lossy(&p.written)
    );
}

/// SEAM-07 §3.2 step 7 for UploadPart (#782's rule): `100 Continue` only once storage accepted the part. An UploadPart
/// with `Expect: 100-continue` refused at authorization (a non-owner, 403) or authorized but never accepted (no storage
/// session: the not-ready 503) gets its final response alone, with nothing written on the connection. The accepted
/// half (100, then the body, then 200) needs a storage worker: proven on the bed with `aws s3api upload-part`.
#[test]
fn an_expect_upload_part_refused_before_accepted_gets_no_100() {
    let query = "partNumber=1&uploadId=up_0123456789abcdefghjkmnpqrs";
    let expect = [("content-length", "5"), ("expect", "100-continue")];
    let other = signed_query_at(
        "PUT",
        NAME,
        "/own/k",
        query,
        &expect,
        OTHER_KEY,
        OTHER_SECRET,
        0,
    );
    let own = signed_query_at("PUT", NAME, "/own/k", query, &expect, OWNER_KEY, SECRET, 0);
    let (a, _, p) = answers_probed(
        "p-expect-part",
        world(),
        directory(NAME),
        true,
        vec![(NAME, other), (NAME, own)],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner's UploadPart");
    assert_eq!(a[1].op, Some(S3OperationId::UploadPart));
    assert_eq!(
        a[1].stage,
        Stage::Authorized,
        "the owner's part is authorized"
    );
    assert_eq!(a[1].response.status, 503, "and never accepted");
    assert!(
        !a[0].keep_alive && !a[1].keep_alive,
        "an unsent body closes the connection"
    );
    assert!(
        p.written.is_empty(),
        "no 100 Continue before Accepted: {:?}",
        String::from_utf8_lossy(&p.written)
    );
}

// ---- the PinnedGrant and the refetch (authn.rs) ---------------------------------------------------------------

/// The first reading 0 ns, every later one 5 s + 1 ns: an entry fetched at the first is stale at the second.
struct Stepping(AtomicU64);
impl MonotonicClock for Stepping {
    fn boottime_ns(&self) -> u64 {
        if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
            0
        } else {
            5_000_000_001
        }
    }
}

/// A C2 front answering the owner's key with each secret of `secrets` in turn (an `Err` a refusal).
struct Scripted(std::sync::Mutex<Vec<Result<&'static str, nv_stx_errors::ErrorCode>>>);
impl crate::signing::CredentialFetch for Scripted {
    async fn fetch(
        &self,
        req: &LookupCredential,
        _: &NamespaceScope,
    ) -> Result<CredentialAnswer, crate::signing::FetchError> {
        let next = self.0.lock().unwrap().remove(0);
        let secret = next.map_err(|c| NvStxError::builder(c).build())?;
        Ok(CredentialAnswer {
            k_signing: SigningKey::new(double::k_signing(
                secret,
                std::str::from_utf8(&req.date).unwrap(),
                &req.region,
            )),
            credential: CredentialRef {
                id: CredentialId::from_bytes(double::cred_id(OWNER_KEY)).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            principal: PrincipalId::from_bytes(OWNER).unwrap(),
            namespace_id: NamespaceId::from_bytes(A).unwrap(),
            restriction: None,
            not_after_ms: double::NOT_AFTER_MS,
            principal_kind: nv_stx_types::principal::PrincipalKind::LocalUser,
            principal_home: nv_stx_types::principal::PrincipalHome::System,
            membership: nv_stx_metadata::lb_adapter::MembershipFact::Active,
            principal_mirror_generation: core::num::NonZeroU64::MIN,
        })
    }
}

fn host_now() -> QualifiedNow {
    let ms = i64::try_from(crate::admission::system_now_ms().unwrap()).unwrap();
    QualifiedNow::new(
        UnixMillis::from_millis(ms - 1_000),
        UnixMillis::from_millis(ms + 1_000),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        node(),
    )
    .unwrap()
}

fn authenticate_with<C: MonotonicClock>(
    clock: C,
    fetch: &Scripted,
) -> Result<nv_stx_s3::op::VerifiedRequestEvidence, S3Error> {
    authenticate_head(clock, fetch, &get_own(), |_, _, r| r)
}

/// `head` parsed by CP-021 and authenticated through [`authn::authenticate`]; `then` sees the adapter, the parsed
/// request and the verdict.
fn authenticate_head<C: MonotonicClock, R>(
    clock: C,
    fetch: &Scripted,
    head: &[u8],
    then: impl FnOnce(
        &Cp021Adapter,
        &ParsedRequest<'_>,
        Result<nv_stx_s3::op::VerifiedRequestEvidence, S3Error>,
    ) -> R,
) -> R {
    let dir = directory(NAME);
    let ep = dir.lookup(NAME).unwrap().clone();
    let adapter = Cp021Adapter::new(ArtifactDigest([7; 32]), NonZeroU64::MIN);
    let ctx = ConnectionContext {
        sni_host: NAME.as_bytes(),
        endpoint_alias: ep.alias.as_bytes(),
        endpoint: ep.binding,
        signing_region: &ep.region,
        state: ep.state,
        transport: TransportFacts { resumed: false },
        source: SourceAddr::V4([127, 0, 0, 1], 1),
        request_id: mint(),
    };
    let p: ParsedRequest<'_> = adapter.parse_head(&ctx, head).expect("parsed");
    let keys = LbSigningKeyProvider::new(authn::CacheOnly, clock);
    let verdict = crate::session::tests::rt().block_on(authn::authenticate(
        &adapter,
        &keys,
        fetch,
        &p,
        &ctx,
        &host_now(),
        Duration::from_secs(1),
    ));
    then(&adapter, &p, verdict.map(|v| v.evidence))
}

#[test]
fn a_grant_aging_past_5_s_between_the_fetch_and_verify_still_verifies() {
    // the grant is fetched at 0 ns and verify runs when the cache would call it stale (5 s + 1 ns): the pinned grant
    // answers it, never the cache (which would miss and give a valid request ERR_INTERNAL)
    let fetch = Scripted(std::sync::Mutex::new(vec![Ok(SECRET)]));
    let ev = authenticate_with(Stepping(AtomicU64::new(0)), &fetch)
        .expect("PRESERVE: verified with the pinned grant");
    assert_eq!(ev.principal, PrincipalId::from_bytes(OWNER).unwrap());
}

/// The c32 500 on the bed (`the S3 front end's grant cache was asked for a synchronous lookup`): a PUT's body validator
/// asked the grant cache for the key after authentication. An entry served to authn near its 5 s age (or one fetched
/// before a slow authorization read under load) is stale by then, and the cache's synchronous path is `ERR_INTERNAL`.
/// The lb now fetches the grant again on the asynchronous front (`authn::body_grant`, SEAM-07 §3.9 "Body") and hands
/// the validator that grant, pinned.
#[test]
fn the_body_validator_gets_a_grant_fetched_again_never_the_stale_cache() {
    // PRESERVE: the re-fetch answers the same credential, and the body validates under it
    let (old, new) = body_case(vec![Ok(SECRET), Ok(SECRET)]);
    assert_eq!(
        old,
        Err(err::ERR_INTERNAL),
        "DENY (the defect): the cache, as the relay passed it, misses and its synchronous path is a 500"
    );
    assert_eq!(new, Ok(()), "PRESERVE: the re-fetched grant validates");
    // DENY: a credential revoked since verify is refused at the body (the re-fetch's code passes through)
    let (_, revoked) = body_case(vec![Ok(SECRET), Err(auz::AUZ_CREDENTIAL_REVOKED)]);
    assert_eq!(revoked, Err(auz::AUZ_CREDENTIAL_REVOKED));
}

/// #800's rule for the pilot multipart bodies: an UploadPart's part and a Complete's part list are read by the same
/// body validator, so the pipeline fetches their grant again too ([`relay::takes_body`]) and the validator gets that
/// pinned grant, never the stale cache. DENY: the cache is the 500; a credential revoked since verify is refused at the
/// body. PRESERVE: the re-fetched grant validates.
#[test]
fn multipart_bodies_get_a_grant_fetched_again_never_the_stale_cache() {
    let up = "uploadId=up_0123456789abcdefghjkmnpqrs";
    let part = format!("partNumber=1&{up}");
    for (method, query) in [("PUT", part.as_str()), ("POST", up)] {
        let head = || {
            signed_query_at(
                method,
                NAME,
                "/own/k",
                query,
                &[("content-length", "5")],
                OWNER_KEY,
                SECRET,
                0,
            )
        };
        let (old, new) = body_case_for(head(), vec![Ok(SECRET), Ok(SECRET)]);
        assert_eq!(
            old,
            Err(err::ERR_INTERNAL),
            "{method} {query}: the cache is the 500"
        );
        assert_eq!(
            new,
            Ok(()),
            "{method} {query}: the re-fetched grant validates"
        );
        let (_, revoked) =
            body_case_for(head(), vec![Ok(SECRET), Err(auz::AUZ_CREDENTIAL_REVOKED)]);
        assert_eq!(
            revoked,
            Err(auz::AUZ_CREDENTIAL_REVOKED),
            "{method} {query}"
        );
    }
    // the pipeline re-fetches the grant for exactly the served operations whose body the validator reads
    let with_body: Vec<S3OperationId> = SERVED
        .into_iter()
        .filter(|op| relay::takes_body(*op))
        .collect();
    assert_eq!(
        with_body,
        vec![
            S3OperationId::PutObjectTagging,
            S3OperationId::PutObject,
            S3OperationId::PutBucketVersioning,
            S3OperationId::UploadPart,
            S3OperationId::CompleteMultipartUpload,
            S3OperationId::PutBucketPolicy,
            S3OperationId::PutObjectLegalHold,
            S3OperationId::PutObjectRetention,
            S3OperationId::PutBucketLimits,
            // S4.6 Object Lock slice 2: its configuration document is read by the body validator too
            S3OperationId::PutObjectLockConfiguration,
            // S4.7 (WP-D3-07): a folder's security descriptor likewise
            S3OperationId::PutFolderSecurity
        ]
    );
}

/// A PUT authenticated with its grant fetched at 0 ns, then, 5 s + 1 ns later (the cache calls the entry stale): the
/// body validator handed the cache (the old wiring), and the one handed `authn::body_grant`'s re-fetch (the C2 front
/// answering `answers` in turn: the first for `verify`, the second for the re-fetch).
fn body_case(
    answers: Vec<Result<&'static str, nv_stx_errors::ErrorCode>>,
) -> (
    Result<(), nv_stx_errors::ErrorCode>,
    Result<(), nv_stx_errors::ErrorCode>,
) {
    body_case_for(signed("PUT", "/own/k", &[("content-length", "5")]), answers)
}

/// [`body_case`] for any signed request head with a body.
fn body_case_for(
    head: Vec<u8>,
    answers: Vec<Result<&'static str, nv_stx_errors::ErrorCode>>,
) -> (
    Result<(), nv_stx_errors::ErrorCode>,
    Result<(), nv_stx_errors::ErrorCode>,
) {
    let fetch = Scripted(std::sync::Mutex::new(answers));
    let dir = directory(NAME);
    let ep = dir.lookup(NAME).unwrap().clone();
    let adapter = Cp021Adapter::new(ArtifactDigest([7; 32]), NonZeroU64::MIN);
    let ctx = ConnectionContext {
        sni_host: NAME.as_bytes(),
        endpoint_alias: ep.alias.as_bytes(),
        endpoint: ep.binding,
        signing_region: &ep.region,
        state: ep.state,
        transport: TransportFacts { resumed: false },
        source: SourceAddr::V4([127, 0, 0, 1], 1),
        request_id: mint(),
    };
    let p: ParsedRequest<'_> = adapter.parse_head(&ctx, &head).expect("parsed");
    // the grant is fetched at 0 ns; every later reading is 5 s + 1 ns, when the cache calls the entry stale
    let keys = LbSigningKeyProvider::new(authn::CacheOnly, Stepping(AtomicU64::new(0)));
    let v = crate::session::tests::rt()
        .block_on(authn::authenticate(
            &adapter,
            &keys,
            &fetch,
            &p,
            &ctx,
            &host_now(),
            Duration::from_secs(1),
        ))
        .expect("verified");
    let code = |r: Result<Box<dyn nv_stx_s3::adapter::BodyValidator>, S3Error>| {
        r.map(|_| ()).map_err(|e| e.error().code())
    };
    let old = code(adapter.body_validator(&p, &v.evidence, &keys));
    let new = crate::session::tests::rt()
        .block_on(authn::body_grant(&keys, &fetch, &p, &ctx, &host_now()))
        .map_err(|e| e.error().code())
        .and_then(|k| code(adapter.body_validator(&p, &v.evidence, &k)));
    assert!(fetch.0.lock().unwrap().is_empty(), "exactly two C2 reads");
    (old, new)
}

#[test]
fn a_mismatch_refetches_once_and_verifies_with_the_refetched_grant_or_its_refusal() {
    // PRESERVE: the cached grant is an old secret's; the refetch returns the rotated one, which verifies
    let rotated = Scripted(std::sync::Mutex::new(vec![Ok("an-old-secret"), Ok(SECRET)]));
    assert!(
        authenticate_with(BoottimeClock, &rotated).is_ok(),
        "verified with the refetched grant"
    );
    // DENY: the refetch answers revoked: 403 InvalidAccessKeyId, never SignatureDoesNotMatch
    let revoked = Scripted(std::sync::Mutex::new(vec![
        Ok("an-old-secret"),
        Err(auz::AUZ_CREDENTIAL_REVOKED),
    ]));
    let e = authenticate_with(BoottimeClock, &revoked).expect_err("refused");
    assert_eq!(e.error().code(), auz::AUZ_CREDENTIAL_REVOKED);
    // DENY: a second mismatch after the refetch is SignatureDoesNotMatch, with no third read
    let wrong = Scripted(std::sync::Mutex::new(vec![
        Ok("an-old-secret"),
        Ok("still-wrong"),
    ]));
    let e = authenticate_with(BoottimeClock, &wrong).expect_err("refused");
    assert_eq!(e.error().code(), nv_stx_errors::s3::S3_SIGNATURE_MISMATCH);
    assert!(wrong.0.lock().unwrap().is_empty(), "exactly two reads");
}

// ---- the endpoint directory -----------------------------------------------------------------------------------

/// CT-S3-50 (SEAM-07 §3.5 steps 2 and 4): an exact alias beats the one-label-under match in either file order.
#[test]
fn ct_s3_50_an_exact_alias_wins_over_the_label_under_match_in_either_file_order() {
    let inner = format!("x.{NAME}");
    let outer_file = endpoint_file(NAME, A);
    let inner_file = endpoint_file(&inner, B);
    // the second file's `[[endpoint]]` table, appended under the first file's schema line
    let table = |f: &str| f[f.find("[[endpoint]]").expect("a table")..].to_owned();
    let ns = |d: &EndpointDirectory, sni: &str| d.lookup(sni).map(|e| e.binding.scope.namespace);
    let a = Some(NamespaceId::from_bytes(A).unwrap());
    let b = Some(NamespaceId::from_bytes(B).unwrap());
    for (order, text) in [
        (
            "outer first",
            format!("{outer_file}\n{}", table(&inner_file)),
        ),
        (
            "inner first",
            format!("{inner_file}\n{}", table(&outer_file)),
        ),
    ] {
        let d = EndpointDirectory::parse(&text).expect("two endpoints load");
        assert_eq!(d.len(), 2, "{order}");
        // DENY: the inner alias never resolves to the outer namespace
        assert_ne!(ns(&d, &inner), a, "{order}: {inner} captured by {NAME}");
        // PRESERVE: each name resolves to its own binding
        assert_eq!(ns(&d, &inner), b, "{order}: {inner}");
        assert_eq!(ns(&d, NAME), a, "{order}: {NAME}");
        assert_eq!(
            ns(&d, &format!("bucket.{NAME}")),
            a,
            "{order}: bucket.{NAME}"
        );
        assert_eq!(
            ns(&d, &format!("bucket.{inner}")),
            b,
            "{order}: bucket.{inner}"
        );
    }
}

#[test]
fn the_endpoint_file_is_strict() {
    let good = endpoint_file(NAME, A);
    let d = EndpointDirectory::parse(&good).expect("PRESERVE: the fixture");
    assert_eq!(d.len(), 1);
    assert!(d.lookup(NAME).is_some());
    assert!(d.lookup("LB.BED.INVALID").is_some(), "matched in lowercase");
    assert!(
        d.lookup(&format!("bucket.{NAME}")).is_some(),
        "one label under the alias"
    );
    assert!(
        d.lookup(&format!("a.b.{NAME}")).is_none(),
        "two labels under it"
    );
    assert!(
        d.lookup("xlb.bed.invalid").is_none(),
        "a suffix that is no label boundary"
    );
    for (what, bad) in [
        (
            "no schema line",
            good.replace("schema = \"nv-stx.lb-endpoints.v1\"\n", ""),
        ),
        (
            "an unknown key",
            good.replace("state = \"active\"", "state = \"active\"\nport = 443"),
        ),
        (
            "a repeated key",
            good.replace("generation = 1", "generation = 1\ngeneration = 2"),
        ),
        (
            "a zero generation",
            good.replace("generation = 1", "generation = 0"),
        ),
        (
            "an inline comment",
            good.replace("generation = 1", "generation = 1 # one"),
        ),
        ("an unknown state", good.replace("\"active\"", "\"live\"")),
        (
            "an id of another kind",
            good.replace(
                &EndpointId::from_bytes(EP).unwrap().to_string(),
                &TenantId::from_bytes(T).unwrap().to_string(),
            ),
        ),
        (
            "a duplicate alias",
            format!(
                "{good}[[endpoint]]{}",
                good.split_once("[[endpoint]]").unwrap().1
            ),
        ),
        // SECURITY re-run LOW-1: an empty alias would take every one-label SNI, an empty label is no DNS name
        ("an empty alias", endpoint_file("", A)),
        ("an empty label", endpoint_file("lb..bed.invalid", A)),
        ("a leading dot", endpoint_file(".lb.bed.invalid", A)),
        ("a trailing dot", endpoint_file("lb.bed.invalid.", A)),
        (
            "a 64-byte label",
            endpoint_file(&format!("{}.bed.invalid", "a".repeat(64)), A),
        ),
    ] {
        assert!(EndpointDirectory::parse(&bad).is_err(), "DENY: {what}");
    }
    // PRESERVE: a 63-byte label is a DNS label
    assert!(
        EndpointDirectory::parse(&endpoint_file(
            &format!("{}.bed.invalid", "a".repeat(63)),
            A
        ))
        .is_ok(),
        "PRESERVE: a 63-byte label"
    );
    // DENY: a non-dev trust domain refuses the file before it is read (OD-MD-29)
    let p = std::env::temp_dir().join(format!("nvlb-ep-{}.toml", std::process::id()));
    std::fs::write(&p, &good).unwrap();
    assert!(EndpointDirectory::load(&p, "prod-x").is_err());
    let _ = std::fs::remove_file(&p);
}

// ---- the connection loop (real TLS) ---------------------------------------------------------------------------

/// One response read off `s`: its head and body (`Content-Length`, none for HEAD); `None` at EOF or a failed read.
async fn response(
    s: &mut tokio_rustls::client::TlsStream<TcpStream>,
    head_only: bool,
) -> Option<(String, Vec<u8>)> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await {
            Ok(Ok(1)) => head.push(b[0]),
            _ => return None,
        }
    }
    let head = String::from_utf8(head).unwrap();
    let len = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .map_or(0, |v| v.trim().parse::<usize>().unwrap());
    let mut body = vec![0u8; if head_only { 0 } else { len }];
    s.read_exact(&mut body).await.ok()?;
    Some((head, body))
}

/// A later request on a kept-alive connection reached the authorized stage: the 503 that keeps the connection, never
/// a parse refusal (which closes) or nothing.
fn assert_authorized_503(r: Option<&(String, Vec<u8>)>, what: &str) {
    let Some((h, body)) = r else {
        panic!("{what}: no response");
    };
    assert!(h.starts_with("HTTP/1.1 503 "), "{what}: {h}");
    assert!(!h.contains("Connection: close"), "{what}: {h}");
    // the authorized stage's 503 (SEAM-20's registered DEP_NOT_READY message), not another 503 (time, evaluator)
    let want = nv_stx_errors::registry::lookup(nv_stx_errors::dep::DEP_NOT_READY)
        .expect("registered")
        .message();
    let body = String::from_utf8_lossy(body);
    assert!(
        body.contains(&format!("<Message>{want}</Message>")),
        "{what}: {body}"
    );
}

fn request_id_of(head: &str) -> String {
    head.lines()
        .find_map(|l| l.strip_prefix("x-amz-request-id: "))
        .expect("x-amz-request-id")
        .to_owned()
}

/// Whether the connection ends with nothing more to read within 3 s.
async fn closes(s: &mut tokio_rustls::client::TlsStream<TcpStream>) -> bool {
    let mut b = [0u8; 64];
    matches!(
        tokio::time::timeout(Duration::from_secs(3), s.read(&mut b)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// Runs `client` against one front-end connection served under `limits`, on a pipeline over `d`.
fn over_tls<T>(
    tag: &str,
    d: Double,
    limits: Limits,
    client: impl AsyncFnOnce(tokio_rustls::client::TlsStream<TcpStream>) -> T,
) -> (T, connection::ConnOutcome) {
    let d = Arc::new(d);
    let (c, storage) = case(tag);
    let sc = script(&storage, &d);
    let (out, _, _) = with_streams(&c, storage, sc, async move |session| {
        let p = Arc::new(pipeline(directory(NAME), true, session));
        let (acc, issuer) = acceptor();
        let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, peer) = l.accept().await.unwrap();
            let gate = Gate::new(limits);
            let permit = gate.admit(peer.ip()).unwrap();
            connection::connection(tcp, peer, acc, gate, limits, permit, Entropy::new(), p).await
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let s = connector(&issuer).connect(name(), tcp).await.expect("TLS");
        let out = client(s).await;
        (out, server.await.unwrap())
    });
    out
}

#[test]
fn ct_s3_50_keep_alive_serves_pipelined_and_sequential_requests_with_their_own_ids() {
    let ((ids, closed), o) = over_tls("t-keep", world(), Limits::s3(), async |mut s| {
        // two body-less GETs pipelined in one write (one TLS record)
        let mut two = get_own();
        two.extend(get_own());
        s.write_all(&two).await.unwrap();
        let (h1, _) = response(&mut s, false).await.expect("the first");
        let (head2, _) = response(&mut s, false).await.expect("the second");
        // a third, sent after the two were read, with Connection: close
        s.write_all(&signed("GET", "/own/k", &[("connection", "close")]))
            .await
            .unwrap();
        let third = response(&mut s, false).await;
        let closed = closes(&mut s).await;
        ((h1, head2, third), closed)
    });
    let ((h1, head2, third), closed) = (ids, closed);
    let Some((h3, _)) = third else {
        panic!("the third: none; the connection ended {o:?}; h1 {h1}; head2 {head2}");
    };
    for h in [&h1, &head2, &h3] {
        assert!(h.starts_with("HTTP/1.1 503 "), "{h}");
    }
    assert!(!h1.contains("Connection: close") && !head2.contains("Connection: close"));
    assert!(h3.contains("Connection: close"), "{h3}");
    let ids = [
        request_id_of(&h1),
        request_id_of(&head2),
        request_id_of(&h3),
    ];
    assert!(
        ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2],
        "{ids:?}"
    );
    assert!(closed, "closed after Connection: close");
    assert_eq!(
        o,
        connection::ConnOutcome::Closed {
            requests: 3,
            why: "not_keep_alive"
        }
    );
}

/// SEAM-02 INV-DM-24 (SEAM-07 INV-S3-40): every request's id is minted, never a counter: the first requests of two
/// connections carry different ids (a per-connection counter would repeat), each a canonical `rq_` RequestId.
#[test]
fn ct_s3_50_request_ids_are_minted_never_counted_across_connections() {
    let first = |tag: &str| {
        over_tls(tag, world(), Limits::s3(), async |mut s| {
            s.write_all(&get_own()).await.unwrap();
            request_id_of(&response(&mut s, false).await.expect("served").0)
        })
        .0
    };
    let (a, b) = (first("t-id-a"), first("t-id-b"));
    for id in [&a, &b] {
        let parsed: RequestId = id.parse().expect("a RequestId");
        assert_eq!(&parsed.to_string(), id, "canonical spelling");
    }
    assert_ne!(
        a, b,
        "DENY: two connections' first requests never share an id"
    );
}

#[test]
fn ct_s3_50_a_body_request_or_a_parse_failure_closes_after_its_response() {
    for (tag, head) in [
        (
            "t-body",
            signed("PUT", "/own/k", &[("content-length", "5")]),
        ),
        (
            "t-chunked",
            signed("PUT", "/own/k", &[("transfer-encoding", "chunked")]),
        ),
        (
            "t-parse",
            format!("GET /own/k HTTP/1.1\r\nHost: {NAME}\r\n\r\n").into_bytes(),
        ),
    ] {
        let ((h, closed), _) = over_tls(tag, world(), Limits::s3(), async |mut s| {
            s.write_all(&head).await.unwrap();
            let (h, _) = response(&mut s, false).await.expect("a response");
            (h, closes(&mut s).await)
        });
        assert!(h.contains("Connection: close"), "DENY {tag}: {h}");
        assert!(closed, "DENY {tag}: closed after the response");
    }
}

#[test]
fn ct_s3_50_every_head_is_read_within_the_held_bytes_bound() {
    let limits = Limits {
        held_below: 4_096,
        ..Limits::s3()
    };
    // DENY: the second head in one record of about 6 KiB: closed with nothing rendered
    let pad = "p".repeat(6_000);
    let ((first, second), o) = over_tls("t-held", world(), limits, async |mut s| {
        s.write_all(&get_own()).await.unwrap();
        let first = response(&mut s, false).await;
        s.write_all(&signed("GET", "/own/k", &[("x-pad", &pad)]))
            .await
            .unwrap();
        (first.is_some(), response(&mut s, false).await)
    });
    assert!(first, "harness: the first head is served under the bound");
    assert!(second.is_none(), "DENY: no response to the second head");
    assert_eq!(
        o,
        connection::ConnOutcome::Closed {
            requests: 1,
            why: "head_held_bytes"
        }
    );
    // PRESERVE: a second head under the bound is served
    let (second, _) = over_tls("t-held-ok", world(), limits, async |mut s| {
        s.write_all(&get_own()).await.unwrap();
        response(&mut s, false).await.expect("first");
        s.write_all(&get_own()).await.unwrap();
        response(&mut s, false).await
    });
    assert_authorized_503(second.as_ref(), "PRESERVE: the second head is served");
}

#[test]
fn ct_s3_50_the_idle_deadline_closes_with_nothing_rendered() {
    let limits = Limits {
        idle: Duration::from_millis(300),
        ..Limits::s3()
    };
    let (late, o) = over_tls("t-idle", world(), limits, async |mut s| {
        s.write_all(&get_own()).await.unwrap();
        response(&mut s, false).await.expect("first");
        tokio::time::sleep(Duration::from_millis(900)).await;
        let _ = s.write_all(&get_own()).await;
        response(&mut s, false).await
    });
    assert!(
        late.is_none(),
        "DENY: nothing rendered after the idle deadline"
    );
    assert_eq!(
        o,
        connection::ConnOutcome::Closed {
            requests: 1,
            why: "idle_timeout"
        }
    );
    let (early, _) = over_tls("t-idle-ok", world(), limits, async |mut s| {
        s.write_all(&get_own()).await.unwrap();
        response(&mut s, false).await.expect("first");
        tokio::time::sleep(Duration::from_millis(50)).await;
        s.write_all(&get_own()).await.unwrap();
        response(&mut s, false).await
    });
    assert_authorized_503(
        early.as_ref(),
        "PRESERVE: a request inside the idle deadline is served",
    );
}

#[test]
fn ct_s3_50_the_request_cap_closes_after_its_last_request() {
    let limits = Limits {
        requests_per_connection: 3,
        ..Limits::s3()
    };
    let ((heads, closed), o) = over_tls("t-cap", world(), limits, async |mut s| {
        let mut heads = Vec::new();
        for _ in 0..3 {
            s.write_all(&get_own()).await.unwrap();
            match response(&mut s, false).await {
                Some((h, _)) => heads.push(h),
                None => break,
            }
        }
        let _ = s.write_all(&get_own()).await;
        (heads, closes(&mut s).await)
    });
    assert_eq!(
        heads.len(),
        3,
        "PRESERVE: 3 served; the connection ended {o:?}"
    );
    assert!(
        !heads[0].contains("Connection: close") && !heads[1].contains("Connection: close"),
        "PRESERVE"
    );
    assert!(
        heads[2].contains("Connection: close"),
        "the cap's last response says so"
    );
    assert!(closed, "DENY: request cap + 1 is never served");
    assert_eq!(
        o,
        connection::ConnOutcome::Closed {
            requests: 3,
            why: "request_cap"
        }
    );
}

#[test]
fn ct_s3_50_a_head_request_gets_no_body_and_keeps_the_connection() {
    // a non-owner's HEAD is an error (the status alone); the owner's is served (its length, no body)
    let other = signed_at("HEAD", NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0);
    let ((h, served, next), _) = over_tls(
        "t-head",
        world().serving_plan(),
        Limits::s3(),
        async |mut s| {
            s.write_all(&other).await.unwrap();
            let (h, body) = response(&mut s, true).await.expect("head");
            assert!(body.is_empty());
            s.write_all(&signed("HEAD", "/own/k", &[])).await.unwrap();
            let (served, body) = response(&mut s, true).await.expect("served head");
            assert!(body.is_empty());
            s.write_all(&get_own()).await.unwrap();
            (h, served, response(&mut s, false).await)
        },
    );
    assert!(h.starts_with("HTTP/1.1 403 "), "{h}");
    assert!(
        !h.contains("Content-Length"),
        "a HEAD error is the status alone: {h}"
    );
    assert!(
        served.starts_with("HTTP/1.1 200 ") && served.contains("\r\nContent-Length: 5\r\n"),
        "a served HEAD carries the object's length once and no body: {served}"
    );
    assert_eq!(served.matches("Content-Length").count(), 1, "{served}");
    assert_authorized_503(next.as_ref(), "the connection serves the next request");
}

// ---- DeleteObjects ---------------------------------------------------------------------------------------------

/// Two keys, as `aws s3 rm --recursive` sends them (no declaration).
const DEL_BODY: &[u8] =
    b"<Delete><Object><Key>k1</Key></Object><Object><Key>k2</Key></Object></Delete>";
/// Python: `base64.b64encode(hashlib.md5(DEL_BODY).digest())`.
const DEL_MD5: &str = "CmeVhOioywlUL5daLcZJ+w==";

/// A signed `POST /{bucket}?delete` carrying `body` with `Content-MD5: md5`.
fn delete_objects(bucket: &str, akid: &str, secret: &str, body: &[u8], md5: &str) -> Vec<u8> {
    let len = body.len().to_string();
    signed_query_at(
        "POST",
        NAME,
        &format!("/{bucket}"),
        "delete",
        &[("content-length", len.as_str()), ("content-md5", md5)],
        akid,
        secret,
        0,
    )
}

/// A signed CopyObject of `src` (the `x-amz-copy-source` value) onto `dst` (the request path).
fn copy_head(akid: &str, secret: &str, src: &str, dst: &str) -> Vec<u8> {
    signed_at(
        "PUT",
        NAME,
        dst,
        &[("content-length", "0"), ("x-amz-copy-source", src)],
        akid,
        secret,
        0,
    )
}

/// The probe's accepted pair lists, one per accepted decision.
type AcceptedPairs = Vec<Vec<(nv_stx_types::PolicyGuardKey, u64)>>;

/// The answers to `reqs` (head, body), in order, each on its own connection carrying its body, on one pipeline over a
/// real session served by `d`; with the probe's accepted pair lists.
fn answers_with_bodies(
    tag: &str,
    d: Double,
    reqs: Vec<(Vec<u8>, Vec<u8>)>,
) -> (Vec<Answer>, Arc<Double>, AcceptedPairs) {
    let d = Arc::new(d);
    let (c, storage) = case(tag);
    let sc = script(&storage, &d);
    let ((out, accepted), _, _) = with_streams(&c, storage, sc, async move |client| {
        let p = pipeline(directory(NAME), true, client);
        let mut out = Vec::new();
        for (head, body) in reqs {
            let mut conn = tokio::io::join(&body[..], Vec::new());
            let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
            out.push(
                Box::pin(p.answer(
                    &facts(NAME),
                    &head,
                    Root::unsampled(mint()),
                    deadline,
                    false,
                    &mut conn,
                ))
                .await,
            );
        }
        let accepted = p.probe.accepted.lock().unwrap().clone();
        (out, accepted)
    });
    (out, d, accepted)
}

/// DeleteObjects tenancy (XO task, 6 November 2026; SEAM-07 INV-S3-15, INV-S3-14). The first key's decision gates the
/// whole request.
/// PRESERVE: the bucket owner's request passes its body checks and the first key's decision (`s3:DeleteObject` on the
/// object, at that key's policy stripe) and is accepted; with no EXEC client that is the not-ready 503 at
/// `Stage::Authorized`, which only an accepted decision reaches.
/// DENY: a member who does not own the bucket is `403 AccessDenied` for the whole request, and a bucket of another
/// namespace (`b`, only in B) is `404 NoSuchBucket` for the whole request, byte for byte as a bucket that exists
/// nowhere; neither is a `200` listing a refusal per key.
#[test]
fn delete_objects_another_owner_is_403_another_namespace_404_and_the_owner_is_accepted() {
    let body = DEL_BODY.to_vec();
    let (a, d, accepted) = answers_with_bodies(
        "p-dobj",
        world(),
        vec![
            (
                delete_objects("own", OWNER_KEY, SECRET, DEL_BODY, DEL_MD5),
                body.clone(),
            ),
            (
                delete_objects("own", OTHER_KEY, OTHER_SECRET, DEL_BODY, DEL_MD5),
                body.clone(),
            ),
            (
                delete_objects("b", OWNER_KEY, SECRET, DEL_BODY, DEL_MD5),
                body.clone(),
            ),
            (
                delete_objects("nowhere", OWNER_KEY, SECRET, DEL_BODY, DEL_MD5),
                body,
            ),
        ],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].code, a[0].op),
        (
            503,
            Stage::Authorized,
            dep::DEP_NOT_READY.into(),
            Some(S3OperationId::DeleteObjects)
        ),
        "PRESERVE the owner: accepted, got {:?}",
        a[0].code.name()
    );
    // the owner's first key was decided at its own stripe, as a key DELETE of `k1` would be
    use nv_stx_types::PolicyGuardKey as K;
    let own = double::bucket_id(&A, b"own");
    let stripe = authz::stripe_of(&nv_stx_types::id::BucketId::from_bytes(own).unwrap(), b"k1");
    assert_eq!(accepted.len(), 1, "one accepted decision: {accepted:?}");
    assert!(
        accepted[0]
            .iter()
            .any(|(k, _)| *k == K::NsPolicy { stripe }),
        "the first key's stripe {stripe}: {accepted:?}"
    );
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "another member's request on the owner's bucket",
    );
    assert_eq!(a[1].code, auz::AUZ_DENIED);
    assert_eq!(a[1].stage, Stage::Authz);
    for (x, what) in [
        (&a[2], "a bucket of namespace B"),
        (&a[3], "a bucket that exists nowhere"),
    ] {
        assert_refused(x, 404, "NoSuchBucket", what);
        assert_eq!(x.code, err::ERR_CONCEALED_NOT_FOUND, "{what}");
        assert!(!String::from_utf8_lossy(&x.response.body).contains("DeleteResult"));
    }
    assert_eq!(
        masked(&a[2]),
        masked(&a[3]),
        "a foreign bucket answers as an absent one"
    );
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope carries the endpoint's namespace"
    );
}

/// DeleteObjects' body checks (SEAM-07 §3.14, §3.3), each paired with the owner's accepted request above.
/// DENY: no digest is `400 InvalidDigest` before any lookup; a `Content-MD5` that does not match the body is `400
/// BadDigest` and 1,001 keys `400 MalformedXML`, both after authentication and before any decision.
#[test]
fn delete_objects_body_refusals_come_before_any_decision() {
    let no_digest = signed_query_at(
        "POST",
        NAME,
        "/own",
        "delete",
        &[("content-length", "77")],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, d) = one("p-dobj-nodigest", world(), no_digest);
    assert_refused(&a, 400, "InvalidDigest", "no Content-MD5 and no checksum");
    assert_eq!(a.stage, Stage::Parse);
    assert!(d.seen.lock().unwrap().is_empty(), "no META call");
    let many: Vec<u8> = {
        let mut s = b"<Delete>".to_vec();
        for i in 0..1001 {
            s.extend_from_slice(format!("<Object><Key>k{i}</Key></Object>").as_bytes());
        }
        s.extend_from_slice(b"</Delete>");
        s
    };
    let (a, d, accepted) = answers_with_bodies(
        "p-dobj-body",
        world(),
        vec![
            (
                // the empty body's MD5 (RFC 1321 test suite) over a non-empty body
                delete_objects(
                    "own",
                    OWNER_KEY,
                    SECRET,
                    DEL_BODY,
                    "1B2M2Y8AsgTpgAmY7PhCfg==",
                ),
                DEL_BODY.to_vec(),
            ),
            (
                // Python: base64.b64encode(hashlib.md5(many).digest())
                delete_objects("own", OWNER_KEY, SECRET, &many, "qH4RsE4XBX79uAjxcaE8IQ=="),
                many.clone(),
            ),
        ],
    );
    assert_refused(&a[0], 400, "BadDigest", "a Content-MD5 of other bytes");
    assert_refused(&a[1], 400, "MalformedXML", "1,001 keys");
    assert!(a.iter().all(|x| x.stage == Stage::Parse));
    assert!(accepted.is_empty(), "no decision for a refused body");
    assert!(
        d.policy_keys.lock().unwrap().is_empty(),
        "no ReadPolicyState for a refused body"
    );
}

/// [`script`], also answering the EXEC service as storage answers a key DELETE (`nv-stx-storage` `exec/serve.rs`):
/// `ReserveCredits` gets SEAM-08's golden `response-credit-grant`, and a `Dispatch` whose target is a `DeleteTarget`
/// gets, after `delay` (slept on the acceptor's thread, as a worker's commit takes time), an OK `Completed` holding
/// `Committed` for the dispatched generation (no public version, no ETag, storage's own commit) with `AuditEvidence {
/// required: false }`. Each deleted key is recorded in `deleted`; any other EXEC request is refused `ERR_UNSUPPORTED`.
/// META requests go to the double. With `marker` (S4.6 slice 2), the `Committed` is a delete marker's: `delete_marker`
/// set and the marker's public version as `public_version_id`, as storage answers on an Enabled or Suspended bucket.
fn delete_script(
    s: &StorageId,
    d: &Arc<Double>,
    delay: Duration,
    deleted: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    marker: Option<Vec<u8>>,
) -> Script {
    use nv_stx_rpc::proto::{self, exec as px};
    use prost::Message as _;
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
                (_, Some(px::target_identity::Kind::Delete(t))) => {
                    std::thread::sleep(delay);
                    deleted.lock().unwrap().push(t.key.clone());
                    proto::ResponseEnvelope {
                        status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                        error: None,
                        required: None,
                        body: Some(proto::response_envelope::Body::Completed(px::Completed {
                            outcome: Some(px::Outcome {
                                kind: Some(px::outcome::Kind::Committed(px::CommittedOutcome {
                                    internal_generation: t.generation,
                                    public_version_id: marker.clone().unwrap_or_default(),
                                    etag: Vec::new(),
                                    commit_id: vec![0x7D; 16],
                                    delete_marker: marker.is_some(),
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

/// `heads` through one pipeline with an EXEC pool whose storage answers as [`delete_script`] (with `marker`).
fn exec_answers(tag: &str, d: Double, marker: Option<Vec<u8>>, heads: Vec<Vec<u8>>) -> Vec<Answer> {
    exec_answers_with(tag, &Arc::new(d), marker, true, &Arc::default(), heads)
}

/// [`exec_answers`] over `d` (kept, for its call counts), with storage offering bit 22 `exec.delete-version` only when
/// `delete_version`, and the key of every DELETE storage received pushed to `deleted`.
fn exec_answers_with(
    tag: &str,
    d: &Arc<Double>,
    marker: Option<Vec<u8>>,
    delete_version: bool,
    deleted: &Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    heads: Vec<Vec<u8>>,
) -> Vec<Answer> {
    let (c, storage) = case(tag);
    let mut sc = delete_script(&storage, d, Duration::ZERO, Arc::clone(deleted), marker);
    sc.delete_version = delete_version;
    let (a, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            for head in heads {
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        &head,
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
    a
}

/// [`exec_answers_with`] for requests that carry a body (DeleteObjects): each `(head, body)` on its own connection.
fn exec_answers_bodies(
    tag: &str,
    d: &Arc<Double>,
    deleted: &Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    reqs: Vec<(Vec<u8>, Vec<u8>)>,
) -> Vec<Answer> {
    let (c, storage) = case(tag);
    let sc = delete_script(&storage, d, Duration::ZERO, Arc::clone(deleted), None);
    let (a, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            for (head, body) in reqs {
                let mut conn = tokio::io::join(&body[..], Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        &head,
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
    a
}

/// `base64(md5(body))`, the `Content-MD5` a DeleteObjects body needs (RFC 4648 standard alphabet, padded; checked against
/// Python's `base64.b64encode(hashlib.md5(DEL_BODY).digest())` = `DEL_MD5` below).
fn content_md5(body: &[u8]) -> String {
    use md5::Digest as _;
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let d: [u8; 16] = md5::Md5::digest(body).into();
    let mut out = String::new();
    for c in d.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// S4.6 (WP-D3-06, the dated slice "DeleteObjects VersionId"), security-relevant: an entry naming a `VersionId` is
/// decided as `s3:DeleteObjectVersion` and removes exactly that version, as `DELETE ?versionId=` does.
/// ALLOW: the owner's entry naming a versioned ID is resolved under that selector, deleted, and reported `Deleted` with
/// its `VersionId`; an entry whose `VersionId` is not canonical is that entry's `<Error>` (`InvalidArgument`, with its
/// `VersionId`), never resolved and never a current-version delete; a named delete marker is reported with
/// `DeleteMarker` and `DeleteMarkerVersionId`.
/// DENY: a key restricted to `s3:DeleteObject` is refused a version entry: as the first entry the whole request is `403`
/// with no read and no DELETE; after an accepted key entry, that version entry alone is `AccessDenied`.
/// PRESERVE: the same key's key entry is still deleted.
#[test]
fn delete_objects_version_entries_are_decided_as_delete_object_version_and_remove_only_that_version()
 {
    use nv_stx_types::version::{PublicVersionId, PublicVersionSelector, VersionToken};
    assert_eq!(
        content_md5(DEL_BODY),
        DEL_MD5,
        "harness: the Content-MD5 encoder"
    );
    let t =
        VersionToken::of(nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap());
    let v = PublicVersionId::Versioned(t).to_string();
    let req = |akid: &str, secret: &str, body: &str| {
        let body = body.as_bytes().to_vec();
        let md5 = content_md5(&body);
        (delete_objects("own", akid, secret, &body, &md5), body)
    };
    let delete_only = || {
        let mut d = world().serving_plan();
        d.restrictions[0].2 = vec!["s3:DeleteObject".into()];
        d
    };
    let doc = |a: &Answer| String::from_utf8(a.response.body.clone()).unwrap();
    // ALLOW: the owner's version entry and a malformed one
    let d = Arc::new(world().serving_plan());
    let deleted = Arc::default();
    let a = exec_answers_bodies(
        "p-dovid",
        &d,
        &deleted,
        vec![req(
            OWNER_KEY,
            SECRET,
            &format!(
                "<Delete><Object><Key>k</Key><VersionId>{v}</VersionId></Object>\
                 <Object><Key>k</Key><VersionId>bad</VersionId></Object></Delete>"
            ),
        )],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage),
        (200, Stage::Served),
        "{:?} {}",
        a[0].code.name(),
        s3_code(&a[0])
    );
    let x = doc(&a[0]);
    assert!(
        x.contains(&format!(
            "<Deleted><Key>k</Key><VersionId>{v}</VersionId></Deleted>"
        )),
        "{x}"
    );
    assert!(
        x.contains("<Error><Key>k</Key><VersionId>bad</VersionId><Code>InvalidArgument</Code>"),
        "{x}"
    );
    assert_eq!(
        *d.resolved_versions.lock().unwrap(),
        vec![PublicVersionSelector::Id(t)],
        "only the canonical version was resolved"
    );
    assert_eq!(*deleted.lock().unwrap(), vec![b"k".to_vec()], "one DELETE");
    // ALLOW: a named delete marker is reported as one
    let mut marked = world().serving_delete_marker();
    marked.versioning = Some(nv_stx_metadata::records::policy_state::Versioning::Enabled);
    let a = exec_answers_bodies(
        "p-dovid-marker",
        &Arc::new(marked),
        &Arc::default(),
        vec![req(
            OWNER_KEY,
            SECRET,
            &format!("<Delete><Object><Key>k</Key><VersionId>{v}</VersionId></Object></Delete>"),
        )],
    );
    assert_eq!(a[0].response.status, 200, "{}", s3_code(&a[0]));
    assert!(
        doc(&a[0]).contains(&format!(
            "<Deleted><Key>k</Key><VersionId>{v}</VersionId><DeleteMarker>true</DeleteMarker>\
             <DeleteMarkerVersionId>{v}</DeleteMarkerVersionId></Deleted>"
        )),
        "{}",
        doc(&a[0])
    );
    // DENY: s3:DeleteObject alone, a version entry first: the whole request, nothing read or deleted
    let d = Arc::new(delete_only());
    let deleted = Arc::default();
    let a = exec_answers_bodies(
        "p-dovid-deny",
        &d,
        &deleted,
        vec![req(
            GET_ONLY_KEY,
            SECRET,
            &format!("<Delete><Object><Key>k</Key><VersionId>{v}</VersionId></Object></Delete>"),
        )],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].code),
        (403, Stage::Authz, auz::AUZ_DENIED.into())
    );
    assert_eq!(d.calls(double::RESOLVE_READ), 0, "no read");
    assert!(deleted.lock().unwrap().is_empty(), "no DELETE");
    // PRESERVE + DENY: that key's key entry is deleted; its version entry after it is that entry's AccessDenied
    let d = Arc::new(delete_only());
    let deleted = Arc::default();
    let a = exec_answers_bodies(
        "p-dovid-mixed",
        &d,
        &deleted,
        vec![req(
            GET_ONLY_KEY,
            SECRET,
            &format!(
                "<Delete><Object><Key>k</Key></Object>\
                 <Object><Key>k</Key><VersionId>{v}</VersionId></Object></Delete>"
            ),
        )],
    );
    assert_eq!(a[0].response.status, 200, "{}", s3_code(&a[0]));
    let x = doc(&a[0]);
    assert!(x.contains("<Deleted><Key>k</Key></Deleted>"), "{x}");
    assert!(
        x.contains(&format!(
            "<Error><Key>k</Key><VersionId>{v}</VersionId><Code>AccessDenied</Code>"
        )),
        "{x}"
    );
    assert_eq!(
        *deleted.lock().unwrap(),
        vec![b"k".to_vec()],
        "the key entry only"
    );
}

/// S4.6 slice 3c (SEAM-05 §3.19 "Permanent version deletion"), security-relevant: a DELETE naming a version
/// (`?versionId=`) is decided as `s3:DeleteObjectVersion` and removes exactly that version.
/// ALLOW: the owner's DELETE of a versioned ID and of `null` is resolved under the request's selector, dispatched with an
/// ObjectDelete capability for that generation, and answered `204` naming the removed version in `x-amz-version-id`; a
/// removed delete marker is also marked `x-amz-delete-marker: true`.
/// DENY: a key restricted to `s3:DeleteObject`, and a member who does not own the bucket, are 403 at authorization with
/// no read and no DELETE sent; a storage that does not offer bit 22 `exec.delete-version` gets no DELETE and the client
/// 501 (never a key DELETE in its place); a version CP-019 does not find is 404 `NoSuchVersion`.
/// PRESERVE: the `s3:DeleteObject` key's DELETE of the current version is still served.
#[test]
fn a_named_version_delete_is_decided_as_delete_object_version_and_removes_only_it() {
    use nv_stx_types::version::{PublicVersionId, PublicVersionSelector, VersionToken};
    let t =
        VersionToken::of(nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap());
    let v = PublicVersionId::Versioned(t).to_string();
    let id_q = format!("versionId={v}");
    let del = |akid: &str, secret: &str, q: &str| {
        signed_query_at("DELETE", NAME, "/own/k", q, &[], akid, secret, 0)
    };
    // the GET-only key, restricted to s3:DeleteObject instead
    let delete_only = || {
        let mut d = world().serving_plan();
        d.restrictions[0].2 = vec!["s3:DeleteObject".into()];
        d
    };
    // ALLOW: a versioned ID, then `null`
    for (q, selector, named) in [
        (id_q.as_str(), PublicVersionSelector::Id(t), v.as_str()),
        ("versionId=null", PublicVersionSelector::Null, "null"),
    ] {
        let d = Arc::new(world().serving_plan());
        let deleted = Arc::default();
        let a = exec_answers_with(
            "p-vdel",
            &d,
            None,
            true,
            &deleted,
            vec![del(OWNER_KEY, SECRET, q)],
        );
        assert_eq!(
            (a[0].response.status, a[0].stage, a[0].op),
            (204, Stage::Served, Some(S3OperationId::DeleteObject)),
            "{q}: got {:?} {}",
            a[0].code.name(),
            s3_code(&a[0])
        );
        assert_eq!(a[0].response.header("x-amz-version-id"), Some(named));
        assert_eq!(a[0].response.header("x-amz-delete-marker"), None);
        assert_eq!(*d.resolved_versions.lock().unwrap(), vec![selector]);
        assert_eq!(*deleted.lock().unwrap(), vec![b"k".to_vec()], "{q}");
    }
    // ALLOW: a named delete marker is removable, and the answer says it was one
    let mut marked = world().serving_delete_marker();
    marked.versioning = Some(nv_stx_metadata::records::policy_state::Versioning::Enabled);
    let a = exec_answers(
        "p-vdel-marker",
        marked,
        None,
        vec![del(OWNER_KEY, SECRET, &id_q)],
    );
    assert_eq!(a[0].response.status, 204, "{}", s3_code(&a[0]));
    assert_eq!(a[0].response.header("x-amz-delete-marker"), Some("true"));
    assert_eq!(a[0].response.header("x-amz-version-id"), Some(v.as_str()));
    // DENY: s3:DeleteObject alone, and a member who does not own the bucket
    for (akid, secret, d, what) in [
        (
            GET_ONLY_KEY,
            SECRET,
            delete_only(),
            "the s3:DeleteObject key",
        ),
        (
            OTHER_KEY,
            OTHER_SECRET,
            world().serving_plan(),
            "a member who does not own the bucket",
        ),
    ] {
        let d = Arc::new(d);
        let deleted = Arc::default();
        let a = exec_answers_with(
            "p-vdel-deny",
            &d,
            None,
            true,
            &deleted,
            vec![del(akid, secret, &id_q)],
        );
        assert_eq!(
            (a[0].response.status, a[0].stage, a[0].code),
            (403, Stage::Authz, auz::AUZ_DENIED.into()),
            "{what}"
        );
        assert_eq!(d.calls(double::RESOLVE_READ), 0, "{what}: no read");
        assert!(deleted.lock().unwrap().is_empty(), "{what}: no DELETE");
    }
    // PRESERVE: that key still deletes the current version
    let d = Arc::new(delete_only());
    let deleted = Arc::default();
    let a = exec_answers_with(
        "p-vdel-key",
        &d,
        None,
        true,
        &deleted,
        vec![del(GET_ONLY_KEY, SECRET, "")],
    );
    assert_eq!(a[0].response.status, 204, "{}", s3_code(&a[0]));
    assert_eq!(*deleted.lock().unwrap(), vec![b"k".to_vec()]);
    // DENY (version skew): a storage without bit 22 would run it as a key DELETE; 501, and nothing is sent or read
    let d = Arc::new(world().serving_plan());
    let deleted = Arc::default();
    let a = exec_answers_with(
        "p-vdel-skew",
        &d,
        None,
        false,
        &deleted,
        vec![del(OWNER_KEY, SECRET, &id_q)],
    );
    assert_refused(
        &a[0],
        501,
        "NotImplemented",
        "a version DELETE over a storage without bit 22",
    );
    assert_eq!(d.calls(double::RESOLVE_READ), 0);
    assert!(deleted.lock().unwrap().is_empty());
    // DENY: a version CP-019 does not find
    let mut d = world().serving_plan();
    d.resolve_refusals = vec![(0, err::ERR_CONCEALED_NOT_FOUND)];
    let a = exec_answers("p-vdel-miss", d, None, vec![del(OWNER_KEY, SECRET, &id_q)]);
    assert_refused(
        &a[0],
        404,
        "NoSuchVersion",
        "the DELETE of a version CP-019 does not find",
    );
}

/// [`exec_answers_with`] over a storage offering bit 22, also returning, per accepted decision, whether it carries an
/// allowed GOVERNANCE bypass (the pipeline's probe).
fn vdel_bypass(tag: &str, d: Double, heads: Vec<Vec<u8>>) -> (Vec<Answer>, Vec<bool>) {
    let d = Arc::new(d);
    let deleted = Arc::default();
    let (c, storage) = case(tag);
    let mut sc = delete_script(&storage, &d, Duration::ZERO, deleted, None);
    sc.delete_version = true;
    let ((a, bypass), held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            let mut out = Vec::new();
            for head in heads {
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(NAME),
                        &head,
                        Root::unsampled(mint()),
                        deadline,
                        false,
                        &mut conn,
                    ))
                    .await,
                );
            }
            let bypass = p.probe.bypass.lock().unwrap().clone();
            (out, bypass)
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    (a, bypass)
}

/// S4.6 (SEAM-06 §3.14.2; the XO's both halves at the lb), security-relevant: `x-amz-bypass-governance-retention:
/// true` on a DELETE naming a version asks SEAM-14 for `s3:BypassGovernanceRetention` on the same snapshot, and only an
/// allowed second decision lets the relay ask the kernel for `DELETE | RETENTION_BYPASS` (storage lifts a GOVERNANCE
/// retention only for that bit; object-io's `a_governance_version_is_removed_only_with_the_bypass_and_compliance_never`).
/// DENY: owner-only authorization never allows the bypass, so the header alone carries none; with CP-018 granting it, a
/// version DELETE without the header carries none; a key DELETE with the header asks for none and is `501`.
/// ALLOW: CP-018 granting the owner the action, a version DELETE with the header carries the bypass. Each version DELETE
/// is still served (`204`; this storage double holds no retention).
#[test]
fn a_version_delete_asks_for_the_governance_bypass_only_with_the_header_and_the_permission() {
    let v =
        nv_stx_types::version::PublicVersionId::Versioned(nv_stx_types::version::VersionToken::of(
            nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap(),
        ))
        .to_string();
    let q = format!("versionId={v}");
    const BYPASS: (&str, &str) = ("x-amz-bypass-governance-retention", "true");
    let del = |q: &str, h: &[(&str, &str)]| {
        signed_query_at("DELETE", NAME, "/own/k", q, h, OWNER_KEY, SECRET, 0)
    };
    // DENY: owner-only, header sent
    let (a, bypass) = vdel_bypass(
        "p-vdel-byp-owner",
        world().serving_plan(),
        vec![del(&q, &[BYPASS])],
    );
    assert_eq!(a[0].response.status, 204, "{}", s3_code(&a[0]));
    assert_eq!(bypass, vec![false], "owner-only never allows the bypass");
    // CP-018 granting the owner s3:BypassGovernanceRetention
    assert!(authz::admit_cp018(double::cp018_release()));
    let owner = nv_stx_types::id::PrincipalId::from_bytes(OWNER)
        .unwrap()
        .to_text();
    let granted = || {
        let mut w = world().serving_plan();
        w.selection = Sel::Cp018;
        w.policy_document = Some(
            format!(
                r#"{{"version":"nv-stx-bucket-policy/1","statements":[{{"effect":"allow","principals":[{{"principal":"{owner}"}}],"actions":["s3:BypassGovernanceRetention"],"resources":[{{"prefix":""}}]}}]}}"#
            )
            .into_bytes(),
        );
        w
    };
    let (a, bypass) = vdel_bypass(
        "p-vdel-byp-grant",
        granted(),
        vec![del(&q, &[BYPASS]), del(&q, &[])],
    );
    for (i, x) in a.iter().enumerate() {
        assert_eq!(x.response.status, 204, "{i}: {}", s3_code(x));
    }
    assert_eq!(
        bypass,
        vec![true, false],
        "ALLOW with the header and the permission; DENY without the header"
    );
    // DENY: a key DELETE with the header can lift nothing: decided without a bypass, then 501 at normalisation
    let (a, bypass) = vdel_bypass("p-vdel-byp-key", granted(), vec![del("", &[BYPASS])]);
    assert_refused(
        &a[0],
        501,
        "NotImplemented",
        "the bypass header on a key DELETE",
    );
    assert_eq!(
        bypass,
        vec![false],
        "a key DELETE never asks for the bypass"
    );
}

/// S4.6 slice 2, the XO's fail-closed rows on the lb: a DELETE storage answers with a delete marker is `204` with
/// `x-amz-delete-marker: true` and the marker's version; a GET or HEAD whose current version is a marker is `404
/// NoSuchKey` with `x-amz-delete-marker: true` and no body bytes.
/// PRESERVE: an unversioned DELETE is `204` with neither header; an Enabled bucket's live version is still served (HEAD).
/// DENY: the marker's GET is refused at the lb's own `ResolveRead` (storage would answer it as an absent key, without the
/// header), so it never reaches a read dispatch.
#[test]
fn a_delete_marker_is_named_on_its_delete_and_its_get_and_head_are_404_marked() {
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let g = nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap();
    let version = PublicVersionId::Versioned(VersionToken::of(g)).to_string();
    let versioned = |v| {
        let mut d = world().serving_plan();
        d.versioning = Some(v);
        d
    };
    let a = exec_answers(
        "p-marker-delete",
        versioned(Versioning::Enabled),
        Some(version.clone().into_bytes()),
        vec![signed("DELETE", "/own/k", &[])],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].op),
        (204, Stage::Served, Some(S3OperationId::DeleteObject)),
        "the marker's DELETE: got {:?} {}",
        a[0].code.name(),
        s3_code(&a[0])
    );
    assert_eq!(a[0].response.header("x-amz-delete-marker"), Some("true"));
    assert_eq!(
        a[0].response.header("x-amz-version-id"),
        Some(version.as_str())
    );
    let a = exec_answers(
        "p-marker-delete-unv",
        world().serving_plan(),
        None,
        vec![signed("DELETE", "/own/k", &[])],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage),
        (204, Stage::Served),
        "PRESERVE an unversioned DELETE"
    );
    assert_eq!(a[0].response.header("x-amz-delete-marker"), None);
    assert_eq!(a[0].response.header("x-amz-version-id"), None);

    let mut marked = world().serving_delete_marker();
    marked.versioning = Some(Versioning::Enabled);
    let a = exec_answers(
        "p-marker-get",
        marked,
        None,
        vec![signed("GET", "/own/k", &[])],
    );
    assert_refused(&a[0], 404, "NoSuchKey", "the GET of a current marker");
    assert_eq!(a[0].response.header("x-amz-delete-marker"), Some("true"));
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let mut marked = world().serving_delete_marker();
        marked.versioning = Some(v);
        let (x, d) = one("p-marker-head", marked, signed("HEAD", "/own/k", &[]));
        assert_eq!(
            (x.response.status, x.head_only),
            (404, true),
            "the HEAD of a current marker ({v:?})"
        );
        assert_eq!(x.response.header("x-amz-delete-marker"), Some("true"));
        assert!(x.response.body.is_empty() || x.head_only);
        assert_eq!(d.calls(double::RESOLVE_READ), 1);
    }
    let (x, _) = one(
        "p-marker-head-live",
        versioned(Versioning::Enabled),
        signed("HEAD", "/own/k", &[]),
    );
    assert_head_served(&x, "PRESERVE an Enabled bucket's live version");
    assert_eq!(x.response.header("x-amz-delete-marker"), None);
}

/// S4.6 slice 3a: a GET or HEAD naming a version (`?versionId=`) is decided as `s3:GetObjectVersion` and reads exactly
/// that version: the lb's ResolveRead carries the request's selector (CP-019 looks it up under this exact key,
/// `version_reads_resolve_under_the_exact_key_only`).
/// ALLOW: the owner's HEAD of a versioned ID and of `null` is served from the resolved plan, `null` named in
/// `x-amz-version-id`; the GET-only key's HEAD of the current version is still served.
/// DENY: the GET-only key (restricted to `s3:GetObject`) and a member who does not own the bucket are 403 at authorization
/// with no ResolveRead; a malformed, empty or repeated `versionId` is 400 `InvalidArgument`; a version CP-019 does not
/// find is 404 `NoSuchVersion`; a named delete marker is 404 `NoSuchVersion` marked `x-amz-delete-marker: true` (S3's
/// 405 awaits its §3.23 code).
#[test]
fn a_named_version_is_read_as_get_object_version_and_only_that_version() {
    use nv_stx_types::version::{PublicVersionId, PublicVersionSelector, VersionToken};
    let t =
        VersionToken::of(nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap());
    let v = PublicVersionId::Versioned(t).to_string();
    let head = |akid: &str, secret: &str, q: &str| {
        signed_query_at("HEAD", NAME, "/own/k", q, &[], akid, secret, 0)
    };
    let id_q = format!("versionId={v}");
    let selectors =
        |d: &Double| -> Vec<PublicVersionSelector> { d.resolved_versions.lock().unwrap().clone() };
    // ALLOW: a versioned ID and `null`
    let (x, d) = one(
        "p-ver-id",
        world().serving_plan(),
        head(OWNER_KEY, SECRET, &id_q),
    );
    assert_head_served(&x, "the owner's HEAD of a named version");
    assert_eq!(x.op, Some(S3OperationId::HeadObject));
    assert_eq!(selectors(&d), vec![PublicVersionSelector::Id(t)]);
    let (x, d) = one(
        "p-ver-null",
        world().serving_plan(),
        head(OWNER_KEY, SECRET, "versionId=null"),
    );
    assert_head_served(&x, "the owner's HEAD of the null version");
    assert_eq!(selectors(&d), vec![PublicVersionSelector::Null]);
    // DENY: a key restricted to s3:GetObject, and a member who does not own the bucket
    for (akid, secret, what) in [
        (GET_ONLY_KEY, SECRET, "the GET-only key"),
        (
            OTHER_KEY,
            OTHER_SECRET,
            "a member who does not own the bucket",
        ),
    ] {
        let (x, d) = one(
            "p-ver-deny",
            world().serving_plan(),
            head(akid, secret, &id_q),
        );
        assert_eq!(
            (x.response.status, x.stage, x.code),
            (403, Stage::Authz, auz::AUZ_DENIED.into()),
            "{what}"
        );
        assert_eq!(d.calls(double::RESOLVE_READ), 0, "{what}: no read");
    }
    // PRESERVE: the GET-only key still reads the current version
    let (x, _) = one(
        "p-ver-getonly",
        world().serving_plan(),
        head(GET_ONLY_KEY, SECRET, ""),
    );
    assert_head_served(&x, "the GET-only key's HEAD of the current version");
    // DENY: a malformed, an empty and a repeated versionId, before any read
    for q in [
        "versionId=1abc",
        "versionId=",
        "versionId=NULL",
        "versionId=null&versionId=null",
    ] {
        let (x, d) = one(
            "p-ver-bad",
            world().serving_plan(),
            head(OWNER_KEY, SECRET, q),
        );
        assert_eq!(x.response.status, 400, "{q}");
        assert_eq!(x.code, dm::DM_INVALID_ID, "{q}");
        assert_eq!(d.calls(double::RESOLVE_READ), 0, "{q}: no read");
    }
    // DENY: a version CP-019 does not find, and a named delete marker
    let mut d = world().serving_plan();
    d.resolve_refusals = vec![(0, err::ERR_CONCEALED_NOT_FOUND)];
    let (x, _) = one("p-ver-miss", d, head(OWNER_KEY, SECRET, &id_q));
    // a HEAD's refusal carries the status alone (no body to name the code), so the code is read from the answer
    assert_eq!(
        (x.response.status, x.code),
        (404, err::ERR_CONCEALED_NOT_FOUND.into()),
        "a version CP-019 does not find"
    );
    // the GET's body names it: NoSuchVersion, never NoSuchKey (the request named a version)
    let mut d = world().serving_plan();
    d.resolve_refusals = vec![(0, err::ERR_CONCEALED_NOT_FOUND)];
    let a = exec_answers(
        "p-ver-miss-get",
        d,
        None,
        vec![signed_query_at(
            "GET",
            NAME,
            "/own/k",
            &id_q,
            &[],
            OWNER_KEY,
            SECRET,
            0,
        )],
    );
    assert_refused(
        &a[0],
        404,
        "NoSuchVersion",
        "the GET of a version CP-019 does not find",
    );
    // ALLOW (review H1): a GET of a version CP-019 finds gets its ObjectRead capability and is dispatched to storage.
    // The stand-in answers every read `ERR_UNSUPPORTED`, so that code (never `AUZ_CAPABILITY_INVALID`, the kernel's
    // refusal at issue) proves the capability for the named generation was issued and sent
    for q in [id_q.as_str(), "versionId=null"] {
        let a = exec_answers(
            "p-ver-get",
            world().serving_plan(),
            None,
            vec![signed_query_at(
                "GET",
                NAME,
                "/own/k",
                q,
                &[],
                OWNER_KEY,
                SECRET,
                0,
            )],
        );
        assert!(
            a[0].code == err::ERR_UNSUPPORTED,
            "the GET {q} reached storage dispatch: stage {:?}, err {:?}",
            a[0].stage,
            a[0].code.name()
        );
    }
    assert_eq!(x.response.header("x-amz-delete-marker"), None);
    let (x, _) = one(
        "p-ver-marker",
        world().serving_delete_marker(),
        head(OWNER_KEY, SECRET, &id_q),
    );
    assert_eq!(x.response.status, 404, "a named delete marker");
    assert_eq!(x.response.header("x-amz-delete-marker"), Some("true"));
}

/// S4.6 slice 2 (XO Q6): GetBucketVersioning renders the bucket's real state from the policy answer (field 7). S4.6
/// slice 3b: ListObjectVersions on an Enabled or Suspended bucket asks CP-019 for its versions page (never a listing of
/// heads that hides noncurrent versions and markers) and renders each version's ID, `IsLatest` and delete markers.
/// PRESERVE: `Enabled` and `Suspended` render their `Status`; an Unversioned bucket keeps the empty configuration and
/// its head listing (no versions mode).
#[test]
fn get_bucket_versioning_reads_the_state_and_list_versions_lists_a_versioned_buckets_versions() {
    use nv_stx_metadata::records::policy_state::Versioning;
    let q = |query| {
        signed_query_at(
            "GET",
            NAME,
            "/own",
            query,
            &[("content-length", "0")],
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    for (v, status) in [
        (Versioning::Enabled, "Enabled"),
        (Versioning::Suspended, "Suspended"),
    ] {
        let mut d = world();
        d.versioning = Some(v);
        let (x, _) = one("p-ver-state", d, q("versioning"));
        assert_eq!((x.response.status, x.stage), (200, Stage::Served), "{v:?}");
        let body = String::from_utf8(x.response.body.clone()).unwrap();
        assert!(
            body.contains(&format!("<Status>{status}</Status>")),
            "{v:?}: {body}"
        );
        let mut d = world();
        d.versioning = Some(v);
        let g = |b: u8| nv_stx_types::id::InternalGenerationId::from_bytes([b; 16]).unwrap();
        let entry =
            |n: u8, latest: bool, delete_marker: bool| nv_stx_metadata::lb_adapter::ListEntry {
                key: b"k".to_vec(),
                logical_length: if delete_marker { 0 } else { 5 },
                etag: if delete_marker {
                    Vec::new()
                } else {
                    double::PLAN_ETAG.as_bytes().to_vec()
                },
                last_modified_ms: 1_762_000_000_000,
                version: Some(nv_stx_metadata::lb_adapter::EntryVersion {
                    generation: g(n),
                    null: false,
                    latest,
                    delete_marker,
                }),
            };
        d.list_script =
            std::sync::Mutex::new(vec![nv_stx_metadata::lb_adapter::ListObjectsAnswer {
                entries: vec![entry(0x63, true, true), entry(0x62, false, false)],
                common_prefixes: Vec::new(),
                is_truncated: false,
                next_continuation: None,
            }]);
        let (x, d) = one("p-ver-list", d, q("versions"));
        assert_eq!(x.op, Some(S3OperationId::ListObjectVersions));
        assert_eq!((x.response.status, x.stage), (200, Stage::Served), "{v:?}");
        assert_eq!(
            *d.list_versions_mode.lock().unwrap(),
            [true],
            "{v:?}: the versions page, never the head scan"
        );
        let body = String::from_utf8(x.response.body.clone()).unwrap();
        let id = |b: u8| {
            nv_stx_types::version::PublicVersionId::Versioned(
                nv_stx_types::version::VersionToken::of(g(b)),
            )
            .to_string()
        };
        assert!(
            body.contains(&format!(
                "<DeleteMarker><Key>k</Key><VersionId>{}</VersionId><IsLatest>true</IsLatest>",
                id(0x63)
            )),
            "{v:?}: {body}"
        );
        assert!(
            body.contains(&format!(
                "<Version><Key>k</Key><VersionId>{}</VersionId><IsLatest>false</IsLatest>",
                id(0x62)
            )),
            "{v:?}: {body}"
        );
    }
    let mut d = world();
    d.versioning = Some(Versioning::Unversioned);
    let (x, _) = one("p-ver-unv", d, q("versioning"));
    assert_eq!(x.response.status, 200);
    assert!(
        !String::from_utf8(x.response.body.clone())
            .unwrap()
            .contains("<Status>"),
        "PRESERVE Unversioned renders no Status"
    );
    // DENY (review H2, version skew): a storage that does not offer bit 21 `meta.list-versions` would answer a head
    // page, which renders hidden versions as null and latest; a versioned bucket's ListObjectVersions is then 501
    // NotImplemented, as before slice 3b, and no ListObjects is sent
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let mut d = world();
        d.versioning = Some(v);
        d.no_list_versions = true;
        d.list_entry = true;
        let (x, d) = one("p-ver-old-storage", d, q("versions"));
        assert_refused(
            &x,
            501,
            "NotImplemented",
            "ListObjectVersions over a storage without bit 21",
        );
        assert_eq!(d.calls(double::LIST_OBJECTS), 0, "{v:?}: nothing sent");
    }
    // PRESERVE on the same storage: an Unversioned bucket still lists (no bit needed for the head page)
    let mut d = world();
    d.versioning = Some(Versioning::Unversioned);
    d.no_list_versions = true;
    d.list_entry = true;
    let (x, _) = one("p-ver-old-storage-unv", d, q("versions"));
    assert_eq!(x.response.status, 200);
    // PRESERVE: an Unversioned bucket's ListObjectVersions is the head page, each object its null latest version
    let mut d = world();
    d.versioning = Some(Versioning::Unversioned);
    d.list_entry = true;
    let (x, d) = one("p-ver-unv-list", d, q("versions"));
    assert_eq!(x.response.status, 200);
    assert_eq!(*d.list_versions_mode.lock().unwrap(), [false]);
    assert!(
        String::from_utf8(x.response.body.clone())
            .unwrap()
            .contains("<VersionId>null</VersionId><IsLatest>true</IsLatest>")
    );
}

/// The defect (warp's 1,000-key cleanup on the card, 7 November 2026): DeleteObjects ran every entry under the
/// request's one deadline, so a large batch spent it part way through and its tail keys failed
/// (`ERR_DEADLINE_TOO_SHORT`, `ERR_DEADLINE_EXCEEDED`), leaving those objects behind. Each entry has its own budget:
/// the budget the request had left when the batch started, counted from the entry's start, as if each key were its
/// own `DELETE`.
/// The owner's 1,000-key DeleteObjects runs through the pipeline over a real session with an EXEC pool. Every key
/// resolves to a released version, and storage answers each key's `Dispatch` after 3 ms, so the batch takes at least
/// 3 s against a 1 s request deadline.
/// ALLOW: `200`, a `DeleteResult` of 1,000 `<Deleted>` entries in document order and no `<Error>`, and storage
/// received exactly one delete `Dispatch` per key, each key once, on 1,001 `ReadPolicyState` calls (the bucket hint).
#[test]
fn delete_objects_of_1000_keys_deletes_every_key_each_under_its_own_budget() {
    const KEYS: usize = 1000;
    const DELAY: Duration = Duration::from_millis(3);
    const DEADLINE: Duration = Duration::from_millis(1000);
    // Python: base64.b64encode(hashlib.md5(body).digest()) over the body built here
    const MD5: &str = "TqEveoONs5Lcx1Oir9s+nw==";
    let keys: Vec<String> = (0..KEYS).map(|i| format!("k{i:04}")).collect();
    let mut body = b"<Delete>".to_vec();
    for k in &keys {
        body.extend_from_slice(format!("<Object><Key>{k}</Key></Object>").as_bytes());
    }
    body.extend_from_slice(b"</Delete>");
    assert_eq!(
        body.len(),
        33_017,
        "harness: the body the MD5 was computed over"
    );
    assert!(
        DELAY * u32::try_from(KEYS).unwrap() >= DEADLINE * 5 / 2,
        "harness: the batch outlasts one request deadline"
    );
    let head = delete_objects("own", OWNER_KEY, SECRET, &body, MD5);
    let d = Arc::new(world().serving_plan());
    let deleted: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::default();
    let (c, storage) = case("p-dobj-1000");
    let sc = delete_script(&storage, &d, DELAY, Arc::clone(&deleted), None);
    let started = Instant::now();
    let ((a, peak), held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut conn = tokio::io::join(&body[..], Vec::new());
            let deadline = Deadline::after(Instant::now(), DEADLINE);
            let a = Box::pin(p.answer(
                &facts(NAME),
                &head,
                Root::unsampled(mint()),
                deadline,
                false,
                &mut conn,
            ))
            .await;
            (
                a,
                p.probe
                    .entries_peak
                    .load(std::sync::atomic::Ordering::SeqCst),
            )
        });
    let took = started.elapsed();
    // #1855 (the card's ~30 s DeleteObjects, review L2): through the real request path, more than one entry is in flight
    // at once and never more than the window; a handler back on a serial loop peaks at 1 (or 0, past `delete_entry`)
    assert!(
        peak > 1 && peak <= super::delete_objects::ENTRY_WINDOW,
        "DeleteObjects entries in flight at once: {peak} (window {})",
        super::delete_objects::ENTRY_WINDOW
    );
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    assert_eq!(
        (a.response.status, a.stage, a.op),
        (200, Stage::Served, Some(S3OperationId::DeleteObjects)),
        "the owner's DeleteObjects: got {:?} {}",
        a.code.name(),
        s3_code(&a)
    );
    let doc = String::from_utf8(a.response.body.clone()).unwrap();
    let errors: Vec<&str> = doc.split("<Error>").skip(1).collect();
    // each refusal's (S3 code, message): the message is the nv-stx code's registered text, so it names the cause
    let mut codes: Vec<((String, String), usize)> = Vec::new();
    for e in &errors {
        let field = |tag: &str| {
            e.split_once(&format!("<{tag}>"))
                .and_then(|(_, r)| r.split_once(&format!("</{tag}>")))
                .map(|(c, _)| c.to_owned())
                .unwrap_or_default()
        };
        let code = (field("Code"), field("Message"));
        match codes.iter_mut().find(|(c, _)| *c == code) {
            Some((_, n)) => *n += 1,
            None => codes.push((code, 1)),
        }
    }
    assert!(
        errors.is_empty(),
        "every key deleted: {} of {KEYS} entries are <Error> (codes {codes:?}; first {:?})",
        errors.len(),
        errors
            .first()
            .map(|e| e.split_once("</Key>").map_or(*e, |(k, _)| k))
    );
    let listed: Vec<&str> = doc
        .split("<Deleted><Key>")
        .skip(1)
        .filter_map(|r| r.split_once("</Key></Deleted>").map(|(k, _)| k))
        .collect();
    assert_eq!(
        listed,
        keys.iter().map(String::as_str).collect::<Vec<_>>(),
        "1,000 <Deleted> entries, in document order"
    );
    let deleted = deleted.lock().unwrap();
    assert_eq!(deleted.len(), KEYS, "one delete Dispatch per key");
    let mut distinct = deleted.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(
        distinct,
        keys.iter()
            .map(|k| k.as_bytes().to_vec())
            .collect::<Vec<_>>(),
        "each key dispatched once"
    );
    // nv-stx2's card profile (10 November 2026: two serial policy reads per key): the first entry's reads #1 and #2,
    // then one read per later entry on the bucket hint
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        KEYS + 1,
        "ReadPolicyState calls for {KEYS} keys"
    );
    // checked last, so a run of the shared-deadline defect reports its failed keys first
    assert!(
        took >= DEADLINE * 5 / 2,
        "harness: the batch outlasts the request's deadline, took {took:?}"
    );
}

/// (S6.23 D2-3) One dispatched DELETE as storage saw it: (key, generation, capability length).
type BlindDispatch = (Vec<u8>, Vec<u8>, usize);
/// (S6.23 D2-3) Every dispatched DELETE of a run.
type BlindSeen = Arc<std::sync::Mutex<Vec<BlindDispatch>>>;

/// (S6.23 D2-3) [`script`], answering the EXEC service as storage answers a key DELETE: `ReserveCredits` the golden
/// grant; a `DeleteTarget` with no generation (a blind DELETE, withdraw-only at storage) `FAILED` `IO_NOT_FOUND`, as
/// storage's `withdraw_only` answers whether or not it withdrew; one with a generation `Completed` for it. Each
/// dispatched (key, generation, capability length) is recorded in `seen`.
fn blind_delete_script(s: &StorageId, d: &Arc<Double>, seen: BlindSeen) -> Script {
    use nv_stx_rpc::proto::{self, exec as px};
    use prost::Message as _;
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
            let dispatch = match &e.body {
                Some(proto::envelope::Body::Dispatch(x)) => Some(x.clone()),
                _ => None,
            };
            let target = dispatch
                .as_ref()
                .and_then(|x| x.target.as_ref().and_then(|t| t.kind.clone()));
            match (&e.body, target) {
                (Some(proto::envelope::Body::ReserveCredits(_)), _) => {
                    crate::session::tests::acceptor::golden_exec("response-credit-grant")
                }
                (_, Some(px::target_identity::Kind::Delete(t))) => {
                    let cap = dispatch.map_or(0, |x| x.capability.len());
                    seen.lock()
                        .unwrap()
                        .push((t.key.clone(), t.generation.clone(), cap));
                    if t.generation.is_empty() {
                        return proto::ResponseEnvelope {
                            status: nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
                            error: Some(
                                NvStxError::builder(nv_stx_errors::io::IO_NOT_FOUND)
                                    .build()
                                    .to_status()
                                    .into(),
                            ),
                            required: None,
                            body: None,
                        }
                        .encode_to_vec();
                    }
                    proto::ResponseEnvelope {
                        status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                        error: None,
                        required: None,
                        body: Some(proto::response_envelope::Body::Completed(px::Completed {
                            outcome: Some(px::Outcome {
                                kind: Some(px::outcome::Kind::Committed(px::CommittedOutcome {
                                    internal_generation: t.generation,
                                    public_version_id: Vec::new(),
                                    etag: Vec::new(),
                                    commit_id: vec![0x7D; 16],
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
                _ => panic!("harness: an unexpected EXEC request"),
            }
        },
    ));
    sc
}

/// One request through the pipeline over a real session with an EXEC pool answered by [`blind_delete_script`]: the
/// answer and every dispatched DELETE.
fn blind_delete_run(tag: &str, d: Double, head: Vec<u8>) -> (Answer, Vec<BlindDispatch>) {
    let d = Arc::new(d);
    let seen: BlindSeen = Arc::default();
    let (c, storage) = case(tag);
    let sc = blind_delete_script(&storage, &d, Arc::clone(&seen));
    let (a, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut conn = tokio::io::join(&[][..], Vec::new());
            let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
            Box::pin(p.answer(
                &facts(NAME),
                &head,
                Root::unsampled(mint()),
                deadline,
                false,
                &mut conn,
            ))
            .await
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    let seen = seen.lock().unwrap().clone();
    (a, seen)
}

/// S6.23 D2-3 (shape A; XO GO, SEAM-14 owner's OK, 10 November 2026). ALLOW: the owner's DELETE of a key with no current
/// version (a `ResolveRead` miss) and of a key whose current version is a delete marker each still dispatch one blind
/// DELETE, an empty generation under a capability, so storage can withdraw the key's given-up one-sync records, and
/// answer 204 on storage's `IO_NOT_FOUND`. PRESERVE: a key with a released current version dispatches its generation
/// and answers 204 on `Committed`. DENY (the SEAM-14 owner's condition 1): a non-owner's DELETE of the missing key is
/// 403 `AUZ_DENIED` and dispatches nothing: authorization runs before the blind dispatch.
#[test]
fn d23_a_delete_with_no_current_version_still_dispatches_blind_and_answers_204() {
    let miss = || {
        let d = world();
        d.resolve_codes
            .lock()
            .unwrap()
            .push(err::ERR_CONCEALED_NOT_FOUND);
        d
    };
    for (tag, d) in [
        ("p-d23-miss", miss()),
        ("p-d23-marker", world().serving_marker()),
    ] {
        let (a, seen) = blind_delete_run(tag, d, signed("DELETE", "/own/k", &[]));
        assert_eq!(
            (a.response.status, a.op),
            (204, Some(S3OperationId::DeleteObject)),
            "{tag}: got {:?} {}",
            a.code.name(),
            s3_code(&a)
        );
        assert_eq!(seen.len(), 1, "{tag}: one blind dispatch");
        assert_eq!(seen[0].0, b"k".to_vec(), "{tag}");
        assert!(seen[0].1.is_empty(), "{tag}: no generation");
        assert!(seen[0].2 > 0, "{tag}: under a capability");
    }
    let (a, seen) = blind_delete_run(
        "p-d23-current",
        world().serving_plan(),
        signed("DELETE", "/own/k", &[]),
    );
    assert_eq!(a.response.status, 204, "{:?}", a.code.name());
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1.len(), 16, "the resolved generation");
    let (a, seen) = blind_delete_run(
        "p-d23-deny",
        miss(),
        signed_at("DELETE", NAME, "/own/k", &[], OTHER_KEY, OTHER_SECRET, 0),
    );
    assert_refused(&a, 403, "AccessDenied", "a non-owner DELETE");
    assert_eq!(a.code, auz::AUZ_DENIED);
    assert!(seen.is_empty(), "nothing dispatched for a refused DELETE");
}

/// The defect (nv-stx2's card run, 10 November 2026): DeleteObjects ran its 1,000 entries one after another, each ~32 ms
/// of round trips, so every warp cleanup call took ~30 s (lb span p50 29.8 s). DENY of the serial shape: 1,000 entries of
/// 20 ms through the entries' runner finish in well under the serial 20 s, with more than one and at most
/// [`super::delete_objects::ENTRY_WINDOW`] in flight. ALLOW: every entry's output lands at its own index (the
/// `DeleteResult` stays in document order), each entry run once.
#[test]
fn delete_objects_entries_run_a_window_at_a_time_in_document_order() {
    use super::delete_objects::{ENTRY_WINDOW, windowed};
    use std::sync::atomic::{AtomicUsize, Ordering};
    const N: usize = 1000;
    const DELAY: Duration = Duration::from_millis(20);
    let live = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let runs = Arc::new(AtomicUsize::new(0));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let started = Instant::now();
    let out = rt.block_on(windowed(N, ENTRY_WINDOW, |i| {
        let (live, peak, runs) = (Arc::clone(&live), Arc::clone(&peak), Arc::clone(&runs));
        Box::pin(async move {
            runs.fetch_add(1, Ordering::SeqCst);
            let now = live.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(DELAY).await;
            live.fetch_sub(1, Ordering::SeqCst);
            i
        })
    }));
    let took = started.elapsed();
    assert_eq!(out, (0..N).map(Some).collect::<Vec<_>>(), "document order");
    assert_eq!(runs.load(Ordering::SeqCst), N, "each entry run once");
    let peak = peak.load(Ordering::SeqCst);
    assert!(
        peak > 1 && peak <= ENTRY_WINDOW,
        "in flight at once: {peak} (window {ENTRY_WINDOW})"
    );
    let serial = DELAY * u32::try_from(N).unwrap();
    assert!(
        took < serial / 4,
        "{N} entries of {DELAY:?} took {took:?}; one at a time takes {serial:?}"
    );
}

fn resolve_calls(d: &Double) -> usize {
    d.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| *m == double::RESOLVE_READ)
        .count()
}

/// CopyObject (S1.13, SEAM-07 INV-S3-16): the source read (`s3:GetObject`) and the destination write (`s3:PutObject`)
/// are decided separately, both buckets inside the endpoint's namespace, and the source is resolved only after both.
/// DENY: a non-owner (its source read), another principal's source bucket, another principal's destination bucket, a key
/// restricted to `s3:GetObject` (its destination write), and a source bucket of another namespace, which answers 404
/// byte for byte as a bucket that exists nowhere. None of them resolves the source. PRESERVE: the owner's copy across
/// its two buckets is authorized: both decisions pass, the source resolves once, and the request reaches the EXEC
/// step (the 503 of no storage session in this harness).
#[test]
fn ct_s3_16_copy_decides_source_and_destination_separately_in_the_endpoints_namespace() {
    let mut d = world().serving_plan();
    d.buckets.push((A, b"theirs".to_vec(), OTHER));
    // the caller's own bucket in namespace B (a valid name, so the copy source passes its form check)
    d.buckets.push((B, b"inb".to_vec(), OWNER));
    let (a, d) = answers(
        "p-copy",
        d,
        directory(NAME),
        true,
        vec![
            (
                NAME,
                copy_head(OTHER_KEY, OTHER_SECRET, "/own/src", "/own/dst"),
            ),
            (
                NAME,
                copy_head(OWNER_KEY, SECRET, "/theirs/src", "/own/dst"),
            ),
            (
                NAME,
                copy_head(OWNER_KEY, SECRET, "/own/src", "/theirs/dst"),
            ),
            (
                NAME,
                copy_head(GET_ONLY_KEY, SECRET, "/own/src", "/own/dst"),
            ),
            (NAME, copy_head(OWNER_KEY, SECRET, "/inb/src", "/own/dst")),
            (
                NAME,
                copy_head(OWNER_KEY, SECRET, "/nowhere/src", "/own/dst"),
            ),
            (NAME, copy_head(OWNER_KEY, SECRET, "/own/src", "/own2/dst")),
        ],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner's source read");
    assert_refused(&a[1], 403, "AccessDenied", "another principal's source");
    assert_refused(
        &a[2],
        403,
        "AccessDenied",
        "another principal's destination",
    );
    assert_refused(
        &a[3],
        403,
        "AccessDenied",
        "a GetObject-only key's destination write",
    );
    for denied in &a[..4] {
        assert_eq!(denied.code, auz::AUZ_DENIED);
    }
    assert_eq!(a[4].code, err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(a[4].response.status, 404);
    assert_eq!(
        masked(&a[4]),
        masked(&a[5]),
        "a source bucket of another namespace answers as an absent one"
    );
    assert_authorized(&a[6], "the owner's copy within its namespace");
    assert_eq!(
        resolve_calls(&d),
        1,
        "only the allowed copy resolves its source"
    );
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope binds A"
    );
}

/// An UploadPartCopy request: part 1 of an upload of `dst`, copied from `src`, with an `x-amz-copy-source-range` if
/// given.
fn part_copy_head(akid: &str, secret: &str, src: &str, dst: &str, range: Option<&str>) -> Vec<u8> {
    let mut extra = vec![("content-length", "0"), ("x-amz-copy-source", src)];
    if let Some(r) = range {
        extra.push(("x-amz-copy-source-range", r));
    }
    signed_query_at(
        "PUT",
        NAME,
        dst,
        "partNumber=1&uploadId=up_0123456789abcdefghjkmnpqrs",
        &extra,
        akid,
        secret,
        0,
    )
}

/// UploadPartCopy (S4.6, pilot) decides its source read (`s3:GetObject`) and its part write (the upload's
/// `s3:PutObject`) separately, in the endpoint's namespace, as CopyObject does. DENY: a non-owner (its source read),
/// another principal's destination, a key restricted to `s3:GetObject` (its part write), a source bucket of another
/// namespace (404, byte for byte as a bucket that exists nowhere), a range past the source's end (400 InvalidArgument
/// after the source resolves, before any transfer, as AWS answers), and a range of another form (400 before any lookup).
/// None of the first four
/// resolves the source. PRESERVE: the owner's part copy, whole and with a range inside the source, is authorized and
/// reaches the EXEC step (the 503 of no storage session in this harness).
#[test]
fn ct_s3_16_upload_part_copy_decides_source_and_part_separately_in_the_endpoints_namespace() {
    let mut d = world().serving_plan();
    d.buckets.push((A, b"theirs".to_vec(), OTHER));
    d.buckets.push((B, b"inb".to_vec(), OWNER));
    let (a, d) = answers(
        "p-part-copy",
        d,
        directory(NAME),
        true,
        vec![
            (
                NAME,
                part_copy_head(OTHER_KEY, OTHER_SECRET, "/own/src", "/own/dst", None),
            ),
            (
                NAME,
                part_copy_head(OWNER_KEY, SECRET, "/own/src", "/theirs/dst", None),
            ),
            (
                NAME,
                part_copy_head(GET_ONLY_KEY, SECRET, "/own/src", "/own/dst", None),
            ),
            (
                NAME,
                part_copy_head(OWNER_KEY, SECRET, "/inb/src", "/own/dst", None),
            ),
            (
                NAME,
                part_copy_head(OWNER_KEY, SECRET, "/nowhere/src", "/own/dst", None),
            ),
            (
                NAME,
                part_copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst", None),
            ),
            (
                NAME,
                part_copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst", Some("bytes=1-4")),
            ),
            (
                NAME,
                part_copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst", Some("bytes=0-5")),
            ),
        ],
    );
    assert_refused(&a[0], 403, "AccessDenied", "a non-owner's source read");
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "another principal's destination",
    );
    assert_refused(
        &a[2],
        403,
        "AccessDenied",
        "a GetObject-only key's part write",
    );
    for denied in &a[..3] {
        assert_eq!(denied.code, auz::AUZ_DENIED);
        assert_eq!(denied.op, Some(S3OperationId::UploadPartCopy));
    }
    assert_eq!(a[3].code, err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(a[3].response.status, 404);
    assert_eq!(
        masked(&a[3]),
        masked(&a[4]),
        "a source bucket of another namespace answers as an absent one"
    );
    assert_authorized(&a[5], "the owner's whole-source part copy");
    assert_authorized(&a[6], "the owner's part copy of a range inside the source");
    // the golden version is 5 bytes long: byte 5 is past its end
    assert_refused(
        &a[7],
        400,
        "InvalidArgument",
        "a range past the source's end",
    );
    assert_eq!(a[7].code, s3_codes::S3_COPY_SOURCE_RANGE_INVALID);
    assert_eq!(
        resolve_calls(&d),
        3,
        "only the owner's three part copies resolve their source"
    );
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every envelope binds A"
    );
    for (range, what) in [
        ("bytes=1-", "an open range"),
        ("bytes=4-1", "a reversed range"),
    ] {
        let (a, d) = one(
            "p-part-copy-form",
            world().serving_plan(),
            part_copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst", Some(range)),
        );
        assert_refused(&a, 400, "InvalidArgument", what);
        assert_eq!(a.code, s3_codes::S3_COPY_SOURCE_RANGE_INVALID, "{what}");
        assert_eq!(a.stage, Stage::Parse, "{what}");
        assert!(d.seen.lock().unwrap().is_empty(), "{what}: no META call");
    }
    // `x-amz-copy-source-if-match` (aws-cli sends the source's ETag on every part): PRESERVE the source's own ETag is
    // authorized; DENY another is 412 against the version pinned, before any transfer
    let with_if_match = |etag: &str| {
        signed_query_at(
            "PUT",
            NAME,
            "/own/dst",
            "partNumber=1&uploadId=up_0123456789abcdefghjkmnpqrs",
            &[
                ("content-length", "0"),
                ("x-amz-copy-source", "/own/src"),
                ("x-amz-copy-source-range", "bytes=0-4"),
                ("x-amz-copy-source-if-match", etag),
            ],
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    let (a, _) = one(
        "p-part-copy-if",
        world().serving_plan(),
        with_if_match(double::PLAN_ETAG),
    );
    assert_authorized(&a, "the source's own ETag");
    let (a, _) = one(
        "p-part-copy-if-412",
        world().serving_plan(),
        with_if_match("\"0123456789abcdef0123456789abcdee\""),
    );
    assert_refused(&a, 412, "PreconditionFailed", "another ETag");
    assert_eq!(a.code, nv_stx_errors::io::IO_PRECONDITION_FAILED);
}

/// WP-M0-20 4c slice 2b, narrowed by S4.10d (SEAM-05 INV-IO-09; nv-stx5's SEAM-05 ruling Q1-Q3 of 22 November 2026).
/// DENY: the pairs a copy still does not serve are refused with the one named code `ERR_UNSUPPORTED` (501
/// NotImplemented) at `Stage::Relay`, after both decisions and before the source is resolved, so no storage call is made
/// and nothing is read or written: CopyObject out of an encrypted bucket into a raw one; UploadPartCopy from an
/// encrypted source, into an encrypted destination, and between two encrypted buckets; CopyObject into a bucket both
/// encrypted and compressed, from a raw and from an encrypted source. ALLOW (the re-seal copy): CopyObject from a raw
/// bucket into an encrypted one and between two encrypted buckets is authorized and resolves its source (it reaches the
/// EXEC step: the 503 of no storage session in this harness; storage's sealing of that write is `put_tests`'
/// `s410d_*` and `cp011_e2e`'s `cp011_e2e_s410d_*`). PRESERVE: a raw-to-raw CopyObject and UploadPartCopy are
/// authorized and resolve their source.
#[test]
fn s410d_a_copy_into_encrypted_is_served_and_unserved_pairs_are_refused_before_storage() {
    let mut d = world().serving_plan();
    d.buckets.push((A, b"enc".to_vec(), OWNER));
    d.buckets.push((A, b"enc2".to_vec(), OWNER));
    d.buckets.push((A, b"enclz".to_vec(), OWNER));
    d.encrypted = vec![b"enc".to_vec(), b"enc2".to_vec(), b"enclz".to_vec()];
    d.compressed = vec![b"enclz".to_vec()];
    let denied = [
        (
            copy_head(OWNER_KEY, SECRET, "/enc/src", "/own/dst"),
            "CopyObject encrypted to raw",
        ),
        (
            part_copy_head(OWNER_KEY, SECRET, "/enc/src", "/own/dst", None),
            "UploadPartCopy from an encrypted source",
        ),
        (
            part_copy_head(OWNER_KEY, SECRET, "/own/src", "/enc/dst", None),
            "UploadPartCopy into an encrypted destination",
        ),
        (
            part_copy_head(OWNER_KEY, SECRET, "/enc/src", "/enc2/dst", None),
            "UploadPartCopy encrypted to encrypted",
        ),
        (
            copy_head(OWNER_KEY, SECRET, "/own/src", "/enclz/dst"),
            "CopyObject raw into encrypted and compressed",
        ),
        (
            copy_head(OWNER_KEY, SECRET, "/enc/src", "/enclz/dst"),
            "CopyObject encrypted into encrypted and compressed",
        ),
    ];
    let allowed = [
        (
            copy_head(OWNER_KEY, SECRET, "/own/src", "/enc/dst"),
            "CopyObject raw to encrypted",
        ),
        (
            copy_head(OWNER_KEY, SECRET, "/enc/src", "/enc2/dst"),
            "CopyObject encrypted to encrypted",
        ),
        (
            copy_head(OWNER_KEY, SECRET, "/own/src", "/own2/dst"),
            "a raw-to-raw CopyObject",
        ),
        (
            part_copy_head(OWNER_KEY, SECRET, "/own/src", "/own2/dst", None),
            "a raw-to-raw UploadPartCopy",
        ),
    ];
    let reqs: Vec<(&str, Vec<u8>)> = denied
        .iter()
        .chain(&allowed)
        .map(|(h, _)| (NAME, h.clone()))
        .collect();
    let (a, d) = answers("p-copy-enc", d, directory(NAME), true, reqs);
    for (answer, (_, what)) in a.iter().zip(&denied) {
        assert_refused(answer, 501, "NotImplemented", what);
        assert_eq!(answer.code, err::ERR_UNSUPPORTED, "{what}");
        assert_eq!(answer.stage, Stage::Relay, "{what}");
    }
    for (answer, (_, what)) in a[denied.len()..].iter().zip(&allowed) {
        assert_authorized(answer, what);
    }
    assert_eq!(
        resolve_calls(&d),
        allowed.len(),
        "only the served copies resolve their source: no refused copy reaches a read"
    );
}

/// WP-M0-20 4c slice 2b (SEAM-05 INV-IO-09): multipart into an encrypted bucket is not served, so its
/// CreateMultipartUpload is refused `ERR_UNSUPPORTED` (501) after its decision, before any storage call. PRESERVE: a raw
/// bucket's CreateMultipartUpload is authorized (it reaches the EXEC step: the 503 of no storage session here).
#[test]
fn create_multipart_upload_on_an_encrypted_bucket_is_refused_and_a_raw_one_is_authorized() {
    let mut d = world();
    d.buckets.push((A, b"enc".to_vec(), OWNER));
    d.encrypted = vec![b"enc".to_vec()];
    let cmu =
        |path: &str| signed_query_at("POST", NAME, path, "uploads", &[], OWNER_KEY, SECRET, 0);
    let (a, _) = answers(
        "p-cmu-enc",
        d,
        directory(NAME),
        true,
        vec![(NAME, cmu("/enc/k")), (NAME, cmu("/own/k"))],
    );
    assert_refused(&a[0], 501, "NotImplemented", "CMU on an encrypted bucket");
    assert_eq!(a[0].code, err::ERR_UNSUPPORTED);
    assert_eq!(a[0].op, Some(S3OperationId::CreateMultipartUpload));
    assert_authorized(&a[1], "CMU on a raw bucket");
}

/// S4.8 task 3 (SEAM-05 INV-IO-09): a copy INTO a compressed bucket is refused `ERR_UNSUPPORTED` (501) after both
/// decisions and before the source is resolved, so nothing is read or written. DENY: CopyObject and UploadPartCopy into
/// a compressed destination. PRESERVE: a CopyObject out of a compressed bucket into a raw one is authorized and
/// resolves its source (its GET decodes; its PUT is a raw bucket's).
#[test]
fn s48_a_copy_into_a_compressed_bucket_is_refused_before_any_storage_call() {
    let mut d = world().serving_plan();
    d.buckets.push((A, b"lzc".to_vec(), OWNER));
    d.compressed = vec![b"lzc".to_vec()];
    let reqs = vec![
        (NAME, copy_head(OWNER_KEY, SECRET, "/own/src", "/lzc/dst")),
        (
            NAME,
            part_copy_head(OWNER_KEY, SECRET, "/own/src", "/lzc/dst", None),
        ),
        (NAME, copy_head(OWNER_KEY, SECRET, "/lzc/src", "/own/dst")),
    ];
    let (a, d) = answers("p-copy-lz", d, directory(NAME), true, reqs);
    for (answer, what) in a.iter().zip([
        "CopyObject into compressed",
        "UploadPartCopy into compressed",
    ]) {
        assert_refused(answer, 501, "NotImplemented", what);
        assert_eq!(answer.code, err::ERR_UNSUPPORTED, "{what}");
    }
    assert_authorized(&a[2], "a CopyObject out of a compressed bucket");
    assert_eq!(
        resolve_calls(&d),
        1,
        "only the copy out of the compressed bucket resolves its source"
    );
}

/// S4.8 task 3 (SEAM-05 INV-IO-09): multipart into a compressed bucket is not served, so its CreateMultipartUpload is
/// refused `ERR_UNSUPPORTED` (501) after its decision, before any storage call. PRESERVE: a raw bucket's is authorized.
#[test]
fn s48_create_multipart_upload_on_a_compressed_bucket_is_refused() {
    let mut d = world();
    d.buckets.push((A, b"lzc".to_vec(), OWNER));
    d.compressed = vec![b"lzc".to_vec()];
    let cmu =
        |path: &str| signed_query_at("POST", NAME, path, "uploads", &[], OWNER_KEY, SECRET, 0);
    let (a, _) = answers(
        "p-cmu-lz",
        d,
        directory(NAME),
        true,
        vec![(NAME, cmu("/lzc/k")), (NAME, cmu("/own/k"))],
    );
    assert_refused(&a[0], 501, "NotImplemented", "CMU on a compressed bucket");
    assert_eq!(a[0].code, err::ERR_UNSUPPORTED);
    assert_eq!(a[0].op, Some(S3OperationId::CreateMultipartUpload));
    assert_authorized(&a[1], "CMU on a raw bucket");
}

/// CopyObject's source counts only when signed (XO, #818; SEAM-07 INV-S3-02). DENY: a validly signed copy whose
/// `x-amz-copy-source` was added after signing (outside `SignedHeaders`, as a proxy could inject it) is 403
/// SignatureDoesNotMatch at the op gate, with no credential lookup, no decision and no resolution. PRESERVE: the same
/// copy with the source signed is authorized.
#[test]
fn ct_s3_16_an_unsigned_copy_source_is_refused_before_any_lookup() {
    let mut unsigned = signed_at(
        "PUT",
        NAME,
        "/own/dst",
        &[("content-length", "0")],
        OWNER_KEY,
        SECRET,
        0,
    );
    let at = unsigned.len() - 2;
    unsigned.splice(at..at, b"x-amz-copy-source: /own/src\r\n".iter().copied());
    let (a, d) = one("p-copy-unsigned", world().serving_plan(), unsigned);
    assert_refused(&a, 403, "SignatureDoesNotMatch", "an unsigned copy source");
    assert_eq!(a.code, s3_codes::S3_SIGNATURE_MISMATCH);
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        0,
        "refused before any lookup"
    );
    assert_eq!(d.calls(double::READ_POLICY_STATE), 0);
    assert_eq!(resolve_calls(&d), 0);
    let (a, d) = one(
        "p-copy-signed",
        world().serving_plan(),
        copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst"),
    );
    assert_authorized(&a, "a signed copy source");
    assert_eq!(resolve_calls(&d), 1);
}

/// UploadPartCopy's source, range and source condition count only when signed (SEAM-07 INV-S3-02; #1063 review MED-1).
/// DENY: a validly signed part copy with `x-amz-copy-source`, `x-amz-copy-source-range` or
/// `x-amz-copy-source-if-match` added after signing (outside `SignedHeaders`, as a proxy could inject it, to name other
/// bytes or pin another version) is 403 SignatureDoesNotMatch at the op gate, with no credential lookup, no decision
/// and no resolution. PRESERVE: the same part copy with every header signed is authorized.
#[test]
fn ct_s3_16_an_unsigned_part_copy_source_range_or_condition_is_refused_before_any_lookup() {
    const QUERY: &str = "partNumber=1&uploadId=up_0123456789abcdefghjkmnpqrs";
    let signed_with = |extra: &[(&str, &str)]| {
        let mut h = vec![("content-length", "0")];
        h.extend_from_slice(extra);
        signed_query_at("PUT", NAME, "/own/dst", QUERY, &h, OWNER_KEY, SECRET, 0)
    };
    let source = ("x-amz-copy-source", "/own/src");
    for (signed, added, what) in [
        (
            vec![],
            "x-amz-copy-source: /own/src\r\n",
            "an unsigned copy source",
        ),
        (
            vec![source],
            "x-amz-copy-source-range: bytes=0-4\r\n",
            "an unsigned copy-source range",
        ),
        (
            vec![source],
            "x-amz-copy-source-if-match: *\r\n",
            "an unsigned copy-source condition",
        ),
    ] {
        let mut head = signed_with(&signed);
        let at = head.len() - 2;
        head.splice(at..at, added.bytes());
        let (a, d) = one("p-part-copy-unsigned", world().serving_plan(), head);
        assert_refused(&a, 403, "SignatureDoesNotMatch", what);
        assert_eq!(a.code, s3_codes::S3_SIGNATURE_MISMATCH, "{what}");
        assert_eq!(a.op, Some(S3OperationId::UploadPartCopy), "{what}");
        assert_eq!(
            d.calls(double::LOOKUP_CREDENTIAL),
            0,
            "{what}: refused before any lookup"
        );
        assert_eq!(d.calls(double::READ_POLICY_STATE), 0, "{what}");
        assert_eq!(resolve_calls(&d), 0, "{what}");
    }
    let (a, d) = one(
        "p-part-copy-signed",
        world().serving_plan(),
        signed_with(&[
            source,
            ("x-amz-copy-source-range", "bytes=0-4"),
            ("x-amz-copy-source-if-match", "*"),
        ]),
    );
    assert_authorized(
        &a,
        "a part copy with its source, range and condition signed",
    );
    assert_eq!(resolve_calls(&d), 1);
}

/// CopyObject's source is resolved from metadata alone: DENY a missing source key is 404 `NoSuchKey` (no EXEC session
/// needed, as a HEAD's miss); PRESERVE the same copy of a released source is authorized.
#[test]
fn ct_s3_16_a_missing_copy_source_is_no_such_key() {
    let d = world();
    d.resolve_codes
        .lock()
        .unwrap()
        .push(err::ERR_CONCEALED_NOT_FOUND);
    let (a, _) = one(
        "p-copy-miss",
        d,
        copy_head(OWNER_KEY, SECRET, "/own/gone", "/own/dst"),
    );
    assert_refused(&a, 404, "NoSuchKey", "a missing source key");
    let (a, d) = one(
        "p-copy-ok",
        world().serving_plan(),
        copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst"),
    );
    assert_authorized(&a, "a released source");
    assert_eq!(resolve_calls(&d), 1);
}

/// An empty object's GET (main answered 501): no Range is `200` with the stored ETag and no body, every Range form is
/// `416` (no byte exists to name, as on S3), and a version with bytes is not answered here (it is read and streamed).
/// Oracle for the ETag: the MD5 of zero bytes, `d41d8cd98f00b204e9800998ecf8427e` (RFC 1321 test suite).
#[test]
fn an_empty_object_get_is_200_with_its_etag_and_any_range_is_416() {
    use nv_stx_metadata::lb_adapter::wire;
    use nv_stx_s3::op::RangeSpec;
    let adapter = Cp021Adapter::new(ArtifactDigest([7; 32]), NonZeroU64::MIN);
    let mut plan = wire::decode_lb_read_plan(&double::md_golden("lb-read-plan"), 4).unwrap();
    plan.logical_length = 0;
    plan.etag = b"\"d41d8cd98f00b204e9800998ecf8427e\"".to_vec();
    let rid = mint();
    let whole = super::relay::empty_object(&adapter, &plan, None, &rid)
        .expect("an empty object is answered from its plan")
        .expect("200");
    assert_eq!(whole.status, 200);
    assert!(whole.body.is_empty());
    assert_eq!(
        whole.header("etag"),
        Some("\"d41d8cd98f00b204e9800998ecf8427e\"")
    );
    assert_eq!(whole.header("content-range"), None);
    for spec in [
        RangeSpec::FromTo(0, 0),
        RangeSpec::From(0),
        RangeSpec::Suffix(1),
    ] {
        let refused = super::relay::empty_object(&adapter, &plan, Some(spec), &rid)
            .expect("answered from the plan")
            .expect_err("416");
        assert_eq!(refused.error().code(), nv_stx_errors::dm::DM_RANGE_INVALID);
        let rendered = adapter.render_error(
            &refused,
            nv_stx_s3::adapter::ErrorTarget {
                head_only: false,
                op: Some(S3OperationId::GetObject),
                version_selected: false,
            },
            &rid,
        );
        assert_eq!(rendered.status, 416, "{spec:?}");
    }
    // PRESERVE: a version with bytes goes on to the read
    plan.logical_length = 5;
    assert!(super::relay::empty_object(&adapter, &plan, None, &rid).is_none());
    assert!(super::relay::empty_object(&adapter, &plan, Some(RangeSpec::From(0)), &rid).is_none());
}

/// Records every direct write it is asked for (WP RDMA R1).
struct DirectRecorder(std::sync::Mutex<Vec<(u64, usize)>>);

impl nv_stx_transport::cuobject::DirectClientWriter for DirectRecorder {
    fn write(
        &self,
        _: &nv_stx_transport::cuobject::Descriptor,
        offset: u64,
        bytes: Vec<u8>,
    ) -> nv_stx_transport::cuobject::WriteFuture {
        self.0.lock().unwrap().push((offset, bytes.len()));
        Box::pin(async { Ok(()) })
    }
}

/// [`one`] on a pipeline holding the direct writer `w` and a CP-021 that admits a signed cuObject GET.
fn one_direct(tag: &str, w: Arc<DirectRecorder>, head: Vec<u8>) -> Answer {
    let d = Arc::new(world());
    let (c, storage) = case(tag);
    let sc = script(&storage, &d);
    let (a, _, _) = with_streams(&c, storage, sc, async move |client| {
        let mut p = pipeline(directory(NAME), true, client);
        p.adapter = p.adapter.with_cuobject_get();
        p.direct = Some(w);
        let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
        Box::pin(p.answer(
            &facts(NAME),
            &head,
            Root::unsampled(mint()),
            deadline,
            false,
            &mut conn,
        ))
        .await
    });
    a
}

/// RDMA R3: a reader that serves a deterministic pattern and records every read it was asked for.
struct ReadRecorder(std::sync::Mutex<Vec<(u64, u32)>>);

impl nv_stx_transport::cuobject::DirectClientReader for ReadRecorder {
    fn read(
        &self,
        _: &nv_stx_transport::cuobject::Descriptor,
        offset: u64,
        len: u32,
    ) -> nv_stx_transport::cuobject::ReadFuture {
        self.0.lock().unwrap().push((offset, len));
        let bytes: Vec<u8> = (offset..offset + u64::from(len))
            .map(|i| (i % 251) as u8)
            .collect();
        Box::pin(async move { Ok(bytes) })
    }
}

/// [`one`] on a pipeline holding the direct reader `rd` and a CP-021 that admits a signed cuObject PUT.
fn one_direct_put(tag: &str, rd: Arc<ReadRecorder>, head: Vec<u8>) -> Answer {
    let d = Arc::new(world());
    let (c, storage) = case(tag);
    let sc = script(&storage, &d);
    let (a, _, _) = with_streams(&c, storage, sc, async move |client| {
        let mut p = pipeline(directory(NAME), true, client);
        p.adapter = p.adapter.with_cuobject_put();
        p.direct_read = Some(rd);
        let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
        Box::pin(p.answer(
            &facts(NAME),
            &head,
            Root::unsampled(mint()),
            deadline,
            false,
            &mut conn,
        ))
        .await
    });
    a
}

/// RDMA R3, development-only cuObject PUT admission (the XO's ruling (a) and the SEAM-07 owner's dev row of
/// 7 November 2026), on the owner's PUT:
/// - DENY: no provider is `501 S3_CUOBJECT_NOT_QUALIFIED`; with one, an unsigned token is `403`; a missing, zero or
///   unsigned `x-amz-decoded-content-length` is refused; a wire body is `S3_RDMA_WRONG_OPERATION`; a forged
///   (malformed) descriptor is `400`; a length past the descriptor's region is `DM_RANGE_INVALID`; none issues a read.
/// - PRESERVE: a signed token and a signed length that fits, with `Content-Length: 0`, is admitted (the authorized
///   not-ready 503 of this build, which has no EXEC client).
#[test]
fn a_cuobject_put_needs_a_provider_signed_token_and_length_no_wire_body_and_a_region_that_fits() {
    const TOKEN: &str =
        "00007f0000001000:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";
    let put = |extra: &[(&str, &str)]| signed("PUT", "/own/k", extra);
    let ok: [(&str, &str); 3] = [
        ("x-amz-rdma-token", TOKEN),
        ("x-amz-decoded-content-length", "4096"),
        ("content-length", "0"),
    ];
    let (a, _) = one("rdma-put-none", world(), put(&ok));
    assert_eq!(a.response.status, 501, "{:?}", a.code.name());
    assert_eq!(a.code, nv_stx_errors::s3::S3_CUOBJECT_NOT_QUALIFIED);
    let rd = Arc::new(ReadRecorder(std::sync::Mutex::new(Vec::new())));
    // an extra header spliced in after signing (outside SignedHeaders)
    let splice = |mut head: Vec<u8>, line: &str| {
        let at = head
            .windows(15)
            .position(|x| x == b"Authorization: ")
            .unwrap();
        head.splice(at..at, line.as_bytes().to_vec());
        head
    };
    let unsigned_token = splice(
        put(&[
            ("x-amz-decoded-content-length", "4096"),
            ("content-length", "0"),
        ]),
        &format!("x-amz-rdma-token: {TOKEN}\r\n"),
    );
    let a = one_direct_put("rdma-put-unsigned-token", rd.clone(), unsigned_token);
    assert_refused(&a, 403, "SignatureDoesNotMatch", "an unsigned token");
    let unsigned_len = splice(
        put(&[("x-amz-rdma-token", TOKEN), ("content-length", "0")]),
        "x-amz-decoded-content-length: 4096\r\n",
    );
    let a = one_direct_put("rdma-put-unsigned-len", rd.clone(), unsigned_len);
    assert_refused(&a, 403, "SignatureDoesNotMatch", "an unsigned length");
    let a = one_direct_put(
        "rdma-put-no-len",
        rd.clone(),
        put(&[("x-amz-rdma-token", TOKEN), ("content-length", "0")]),
    );
    assert_eq!(
        a.code,
        nv_stx_errors::s3::S3_MISSING_CONTENT_LENGTH,
        "no length"
    );
    let a = one_direct_put(
        "rdma-put-zero",
        rd.clone(),
        put(&[
            ("x-amz-rdma-token", TOKEN),
            ("x-amz-decoded-content-length", "0"),
            ("content-length", "0"),
        ]),
    );
    assert_eq!(
        a.code,
        nv_stx_errors::s3::S3_MISSING_CONTENT_LENGTH,
        "length 0"
    );
    let a = one_direct_put(
        "rdma-put-body",
        rd.clone(),
        put(&[
            ("x-amz-rdma-token", TOKEN),
            ("x-amz-decoded-content-length", "4096"),
            ("content-length", "5"),
        ]),
    );
    assert_eq!(
        a.code,
        nv_stx_errors::s3::S3_RDMA_WRONG_OPERATION,
        "a wire body"
    );
    let forged = TOKEN.replacen(":1:", ":2:", 1);
    let a = one_direct_put(
        "rdma-put-forged",
        rd.clone(),
        put(&[
            ("x-amz-rdma-token", &forged),
            ("x-amz-decoded-content-length", "4096"),
            ("content-length", "0"),
        ]),
    );
    assert_eq!(
        a.response.status,
        400,
        "a forged descriptor: {:?}",
        a.code.name()
    );
    assert_eq!(a.code, nv_stx_errors::err::ERR_MALFORMED_MESSAGE);
    let a = one_direct_put(
        "rdma-put-oversize",
        rd.clone(),
        put(&[
            ("x-amz-rdma-token", TOKEN),
            ("x-amz-decoded-content-length", "1048577"),
            ("content-length", "0"),
        ]),
    );
    assert_eq!(
        a.code,
        nv_stx_errors::dm::DM_RANGE_INVALID,
        "past the region"
    );
    assert!(
        rd.0.lock().unwrap().is_empty(),
        "no refused request issued a read"
    );
    // PRESERVE: admitted
    let a = one_direct_put("rdma-put-ok", rd.clone(), put(&ok));
    assert_authorized(&a, "a signed token and length that fit, no wire body");
}

/// RDMA R3: the PUT body comes out of the region in windows at running offsets, exactly the declared length, and a
/// hex `x-amz-content-sha256` is checked over the bytes read (the SEAM-07 owner's rule): DENY a mismatch with
/// `S3_CONTENT_SHA256_MISMATCH`; PRESERVE the matching hash and `UNSIGNED-PAYLOAD`.
#[test]
fn a_cuobject_put_body_is_read_in_windows_and_a_hex_payload_hash_must_match() {
    const TOKEN: &str =
        "00007f0000001000:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";
    let region = nv_stx_transport::cuobject::Descriptor::parse(TOKEN.as_bytes()).unwrap();
    let declared = 2 * super::exec::INLINE_WINDOW as u64 + 17;
    let want: Vec<u8> = (0..declared).map(|i| (i % 251) as u8).collect();
    let sha: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &want)
        .as_ref()
        .try_into()
        .unwrap();
    let md5: [u8; 16] = {
        use md5::Digest as _;
        md5::Md5::digest(&want).into()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    for (expected, expected_md5) in [(None, None), (Some(sha), Some(md5))] {
        let rd = ReadRecorder(std::sync::Mutex::new(Vec::new()));
        let mut buf = Vec::new();
        let (got_md5, got_sha) = rt
            .block_on(Pipeline::<super::BoottimeClock>::pull_direct(
                &rd,
                &region,
                declared,
                expected,
                expected_md5,
                super::relay::Sink::Buf(&mut buf, usize::MAX),
            ))
            .unwrap();
        assert_eq!(buf, want, "exactly the declared bytes, in order");
        assert_eq!(
            (got_md5, got_sha),
            (md5, sha),
            "the ETag's MD5 is the bytes read"
        );
        let reads = rd.0.lock().unwrap().clone();
        assert_eq!(reads.len(), 3);
        assert_eq!(
            reads[1].0,
            super::exec::INLINE_WINDOW as u64,
            "running offsets"
        );
        assert_eq!(reads[2].1, 17);
    }
    for (expected, expected_md5, want_code, why) in [
        (
            Some([0u8; 32]),
            None,
            "S3_CONTENT_SHA256_MISMATCH",
            "a hex payload hash that does not match the bytes read",
        ),
        (
            None,
            Some([0u8; 16]),
            "S3_CONTENT_MD5_MISMATCH",
            "a Content-MD5 that does not match the bytes read (BadDigest)",
        ),
    ] {
        let rd = ReadRecorder(std::sync::Mutex::new(Vec::new()));
        let mut buf = Vec::new();
        let r = rt.block_on(Pipeline::<super::BoottimeClock>::pull_direct(
            &rd,
            &region,
            declared,
            expected,
            expected_md5,
            super::relay::Sink::Buf(&mut buf, usize::MAX),
        ));
        assert_eq!(r.err().map(|e| e.code_name()), Some(want_code), "{why}");
    }
}

/// RDMA R4 (XO, 8 November 2026): on the vport_rdma rx of about 2.1x the credited bytes in the 64 MiB c8 and 1 GiB
/// N-RDMA PUT windows, the lb's pull reads each body byte exactly once: a 1 GiB body, and eight 64 MiB bodies pulled
/// concurrently, each read as contiguous, non-overlapping windows that sum to the body length, every byte landing in
/// the sink once.
#[test]
fn a_cuobject_put_pulls_each_body_byte_once_at_1gib_and_64mib_c8() {
    // a region of 1 GiB (0x40000000), so the descriptor holds the largest body
    const TOKEN: &str =
        "00007f0000001000:40000000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";
    let region = nv_stx_transport::cuobject::Descriptor::parse(TOKEN.as_bytes()).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let check = |rd: &ReadRecorder, buf: &[u8], declared: u64| {
        let reads = rd.0.lock().unwrap().clone();
        let mut next = 0u64;
        for (off, len) in &reads {
            assert_eq!(*off, next, "contiguous and never re-read");
            next += u64::from(*len);
        }
        assert_eq!(next, declared, "the reads sum to the body length");
        assert_eq!(buf.len() as u64, declared, "every byte landed once");
    };
    async fn pull(
        rd: &ReadRecorder,
        region: &nv_stx_transport::cuobject::Descriptor,
        buf: &mut Vec<u8>,
        declared: u64,
    ) -> bool {
        Pipeline::<super::BoottimeClock>::pull_direct(
            rd,
            region,
            declared,
            None,
            None,
            super::relay::Sink::Buf(buf, usize::MAX),
        )
        .await
        .is_ok()
    }
    // 1 GiB, c1
    let gib = 1u64 << 30;
    let rd = ReadRecorder(std::sync::Mutex::new(Vec::new()));
    let mut buf = Vec::new();
    assert!(rt.block_on(pull(&rd, &region, &mut buf, gib)));
    check(&rd, &buf, gib);
    drop(buf);
    // 64 MiB, c8: eight bodies in flight together
    let mib64 = 64u64 << 20;
    let rds: Vec<ReadRecorder> = (0..8)
        .map(|_| ReadRecorder(std::sync::Mutex::new(Vec::new())))
        .collect();
    let mut bufs: Vec<Vec<u8>> = (0..8).map(|_| Vec::new()).collect();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = &mut bufs[..] else {
        unreachable!()
    };
    let got = rt.block_on(async {
        tokio::join!(
            pull(&rds[0], &region, b0, mib64),
            pull(&rds[1], &region, b1, mib64),
            pull(&rds[2], &region, b2, mib64),
            pull(&rds[3], &region, b3, mib64),
            pull(&rds[4], &region, b4, mib64),
            pull(&rds[5], &region, b5, mib64),
            pull(&rds[6], &region, b6, mib64),
            pull(&rds[7], &region, b7, mib64),
        )
    });
    assert_eq!(got, (true, true, true, true, true, true, true, true));
    for (rd, buf) in rds.iter().zip(&bufs) {
        check(rd, buf, mib64);
    }
}

/// WP RDMA R1, development-only cuObject GET admission (SEAM-07 OD-S3-24/29; XO ruling, 7 November 2026), on the
/// owner's GET:
/// - DENY: with no provider, a signed token is CP-021's `501 S3_CUOBJECT_NOT_QUALIFIED`, as before; with a provider,
///   a token outside `SignedHeaders` is `403 SignatureDoesNotMatch` (an injected header never redirects a body), a
///   malformed descriptor (P-5) is `400`, and a request carrying `x-amz-rdma-reply` is refused; none issues a write.
/// - PRESERVE: a signed, well-formed token with a provider is admitted (it reaches the authorized not-ready 503 of
///   this build, which has no EXEC client).
#[test]
fn a_cuobject_get_needs_a_provider_a_signed_token_and_a_well_formed_descriptor() {
    const TOKEN: &str =
        "00007f0000001000:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";
    let token = [("x-amz-rdma-token", TOKEN)];
    // no provider: today's 501
    let (a, _) = one("rdma-none", world(), signed("GET", "/own/k", &token));
    assert_eq!(a.response.status, 501, "{:?}", a.code.name());
    assert_eq!(a.code, nv_stx_errors::s3::S3_CUOBJECT_NOT_QUALIFIED);
    let w = Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    // the token outside the signature: added after signing
    let mut unsigned = get_own();
    let at = unsigned
        .windows(15)
        .position(|x| x == b"Authorization: ")
        .unwrap();
    unsigned.splice(
        at..at,
        format!("x-amz-rdma-token: {TOKEN}\r\n").into_bytes(),
    );
    let a = one_direct("rdma-unsigned", w.clone(), unsigned);
    assert_refused(&a, 403, "SignatureDoesNotMatch", "an unsigned token");
    let bad = TOKEN.replacen(":1:", ":2:", 1);
    let a = one_direct(
        "rdma-bad",
        w.clone(),
        signed("GET", "/own/k", &[("x-amz-rdma-token", &bad)]),
    );
    assert_eq!(
        a.response.status,
        400,
        "a malformed descriptor: {:?}",
        a.code.name()
    );
    assert_eq!(a.code, nv_stx_errors::err::ERR_MALFORMED_MESSAGE);
    let reply = [("x-amz-rdma-token", TOKEN), ("x-amz-rdma-reply", "1")];
    let a = one_direct("rdma-reply", w.clone(), signed("GET", "/own/k", &reply));
    assert_eq!(a.code, nv_stx_errors::s3::S3_RDMA_WRONG_OPERATION);
    assert!(
        w.0.lock().unwrap().is_empty(),
        "no refused request issued a write"
    );
    // PRESERVE: admitted
    let a = one_direct("rdma-ok", w.clone(), signed("GET", "/own/k", &token));
    assert_authorized(&a, "a signed, well-formed token with a provider");
}

/// The object a served GET reads: the plan-serving [`Double`]'s released 5-byte version.
const SERVED_BYTES: &[u8; 5] = b"hello";

/// The EXEC half of a storage that serves one GET: for a read `Dispatch`, `Accepted` (the head names the generation the
/// target names, or a fixed one for an unresolved read, the plan's length and ETag), one inline window of
/// [`SERVED_BYTES`] and `StreamEnd`; the RESPONSE is `Completed(ReadDone)`. Everything else goes to `d`.
fn get_serving_script(s: &StorageId, d: &Arc<Double>) -> Script {
    get_serving_script_moving(s, d, None)
}

/// [`get_serving_script`], except that the read `Dispatch` numbered `moved` (0-based), when set, is refused before
/// `Accepted` as a node holding none of the version's records refuses it: SEAM-08 `SOURCE_MOVED`, `ERR_NOT_AVAILABLE`
/// (E4 (a), storage's `GetError::NotLocal`).
fn get_serving_script_moving(s: &StorageId, d: &Arc<Double>, moved: Option<usize>) -> Script {
    use nv_stx_rpc::proto::{self, exec as px};
    use nv_stx_transport::local_ipc::channel::{Crc32c, WindowCrc as _};
    use prost::Message as _;
    let d = Arc::clone(d);
    // S3.5 slice 3b-i: the version is a derived one, which storage reads only pinned (`get.rs` `lineage_check`): an
    // unresolved read is refused EXT_LINEAGE_DENIED before Accepted, nothing posted
    let lineage = d.plan_lineage;
    let unpinned = move |read: &px::ReadTarget| lineage && read.generation.is_empty();
    let mut sc = Script::meta(s, Vec::new());
    sc.policy_state = true;
    sc.reserve_inline = true;
    // S4.7 task 3: a storage before the ResolveRead pin offers no bit 24
    sc.resolve_pin = !d.no_resolve_pin;
    let read_of = |m: &crate::session::tests::acceptor::MetaSeen| {
        let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
        let target = match &e.body {
            Some(proto::envelope::Body::Dispatch(x)) => x.target.clone(),
            _ => None,
        };
        let read = match target.and_then(|t| t.kind) {
            Some(px::target_identity::Kind::Read(r)) => Some(r),
            _ => None,
        };
        (e, read)
    };
    let event_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let answer_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    sc.events = Some(Arc::new(move |m| {
        let (e, Some(read)) = read_of(m) else {
            return Vec::new();
        };
        let n = event_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if moved == Some(n) || unpinned(&read) {
            return Vec::new();
        }
        let generation = if read.generation.is_empty() {
            vec![0x5A; 16]
        } else {
            read.generation.clone()
        };
        let namespace = e.scope.map(|s| s.namespace).unwrap_or_default();
        let ev = |event| px::StreamEvent { event: Some(event) }.encode_to_vec();
        let len = SERVED_BYTES.len() as u64;
        // S5.13: an unresolved read's range is served as the worker serves it, its bytes only
        let (first, end) = served_of(&read);
        let bytes = &SERVED_BYTES[first as usize..end as usize];
        let served = read.range_spec.as_ref().map(|_| px::ByteRange {
            start: first,
            end_exclusive: end,
        });
        vec![
            ev(px::stream_event::Event::Accepted(px::Accepted {
                exec: Some(px::ExecutionRef {
                    worker: vec![0x99; 16],
                    instance_generation: 3,
                    execution_generation: 41,
                }),
                head: Some(px::HeadConfirm {
                    internal_generation: generation,
                    length: len,
                    etag: crate::pipeline::double::PLAN_ETAG.as_bytes().to_vec(),
                    last_modified_ms: 1_700_000_000_000,
                    served,
                    ..px::HeadConfirm::default()
                }),
                payload_bind: Some(px::PayloadChannelToken {
                    namespace,
                    token: vec![0xAB; 32],
                    ttl_ms: 10_000,
                }),
                ..px::Accepted::default()
            })),
            ev(px::stream_event::Event::WindowPosted(px::WindowPosted {
                seq: 0,
                // the object offset of the window's first byte (a range's `first`)
                logical_offset: first,
                len: bytes.len() as u32,
                window: bytes.to_vec(),
                crc32c: Crc32c.crc32c(bytes),
            })),
            ev(px::stream_event::Event::StreamEnd(px::StreamEnd {
                total_len: end - first,
            })),
        ]
    }));
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, _| {
            let (e, read) = read_of(m);
            if e.service != nv_stx_rpc::exec::service::EXEC {
                d.record_envelope(&m.request_id, &m.trace);
                return d.respond(m.method, &m.namespace, &m.body);
            }
            let Some(read) = read else {
                panic!("harness: only a read Dispatch is served");
            };
            let (first, end) = served_of(&read);
            let n = answer_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if unpinned(&read) {
                return proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::Failed.to_wire(),
                    error: Some(
                        NvStxError::builder(nv_stx_errors::ext::EXT_LINEAGE_DENIED)
                            .build()
                            .to_status()
                            .into(),
                    ),
                    required: None,
                    body: None,
                }
                .encode_to_vec();
            }
            if moved == Some(n) {
                return proto::ResponseEnvelope {
                    status: nv_stx_rpc::status::RpcStatus::SourceMoved.to_wire(),
                    error: Some(
                        NvStxError::builder(err::ERR_NOT_AVAILABLE)
                            .build()
                            .to_status()
                            .into(),
                    ),
                    required: None,
                    body: None,
                }
                .encode_to_vec();
            }
            proto::ResponseEnvelope {
                status: nv_stx_rpc::status::RpcStatus::Ok.to_wire(),
                error: None,
                required: None,
                body: Some(proto::response_envelope::Body::Completed(px::Completed {
                    outcome: Some(px::Outcome {
                        kind: Some(px::outcome::Kind::ReadDone(px::ReadDone {
                            bytes_sent: end - first,
                            checksum_verified: true,
                        })),
                    }),
                    audit: Some(px::AuditEvidence {
                        required: false,
                        persisted: vec![],
                    }),
                })),
            }
            .encode_to_vec()
        },
    ));
    sc
}

/// S5.13: the bytes `[first, end)` of [`SERVED_BYTES`] the scripted worker serves for `read`: an unresolved read's
/// `range_spec` resolved as the worker resolves it (`last` inclusive and clipped to the length; a suffix), else (S3.5
/// slice 3b-i) a resolved read's `range` clipped to the length, else all.
fn served_of(read: &nv_stx_rpc::proto::exec::ReadTarget) -> (u64, u64) {
    let len = SERVED_BYTES.len() as u64;
    if read.range_spec.is_none()
        && let Some(r) = &read.range
    {
        return (r.start.min(len), r.end_exclusive.min(len));
    }
    match read.range_spec {
        Some(nv_stx_rpc::proto::exec::RangeSpec {
            first: Some(first),
            last,
            ..
        }) => (first, last.map_or(len, |l| (l + 1).min(len))),
        Some(nv_stx_rpc::proto::exec::RangeSpec {
            suffix_len: Some(n),
            ..
        }) => (len.saturating_sub(n), len),
        _ => (0, len),
    }
}

/// S5.13: a direct writer that lands each write's bytes at its offset, so a test reads back exactly what the client's
/// region received.
struct DirectLanded(std::sync::Mutex<Vec<u8>>);

impl nv_stx_transport::cuobject::DirectClientWriter for DirectLanded {
    fn write(
        &self,
        _: &nv_stx_transport::cuobject::Descriptor,
        offset: u64,
        bytes: Vec<u8>,
    ) -> nv_stx_transport::cuobject::WriteFuture {
        let mut region = self.0.lock().unwrap();
        let at = offset as usize;
        if region.len() < at + bytes.len() {
            region.resize(at + bytes.len(), 0);
        }
        region[at..at + bytes.len()].copy_from_slice(&bytes);
        Box::pin(async { Ok(()) })
    }
}

/// One GET `head` on a pipeline whose storage serves it end to end ([`get_serving_script`]), holding the direct writer
/// `w` and a CP-021 that admits a signed cuObject GET: the answer, the double, and the bytes written on the connection.
fn one_served_get(
    tag: &str,
    w: Arc<dyn nv_stx_transport::cuobject::DirectClientWriter>,
    head: Vec<u8>,
) -> (Answer, Arc<Double>, Vec<u8>) {
    one_served_get_on(tag, world().serving_plan(), w, head)
}

/// [`one_served_get`] over the double `d` (S3.5 slice 3a: a lineage or zero-length version).
fn one_served_get_on(
    tag: &str,
    d: Double,
    w: Arc<dyn nv_stx_transport::cuobject::DirectClientWriter>,
    head: Vec<u8>,
) -> (Answer, Arc<Double>, Vec<u8>) {
    let d = Arc::new(d);
    let (c, storage) = case(tag);
    let sc = get_serving_script(&storage, &d);
    let ((a, written), _, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            p.adapter = p.adapter.with_cuobject_get();
            p.direct = Some(w);
            let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
            let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
            let a = Box::pin(p.answer(
                &facts(NAME),
                &head,
                Root::unsampled(mint()),
                deadline,
                false,
                &mut conn,
            ))
            .await;
            (a, conn.into_inner().1)
        });
    (a, d, written)
}

/// The warp-mixed fix, end to end through capability issuance and the EXEC read (pilot review HIGH-1: the kernel mints a
/// resolved-generation read only under a `Current` context, so a `Null` context refused every such GET as 403).
/// ALLOW: the owner's `GET ?versionId=null` resolves once with `Null`, gets its capability, and is served 200 with the
/// object's bytes inline. PRESERVE: a plain GET takes the unresolved read (no ResolveRead).
#[test]
fn a_get_of_the_null_version_is_served_through_its_capability() {
    let w = Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    let head = signed_query_at(
        "GET",
        NAME,
        "/own/k",
        "versionId=null",
        &[],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, d, written) = one_served_get("get-null", w.clone(), head);
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert!(
        written.ends_with(SERVED_BYTES),
        "the body inline: {written:?}"
    );
    assert_eq!(d.calls(crate::pipeline::double::RESOLVE_READ), 1);
    assert_eq!(
        *d.resolve_versions.lock().unwrap(),
        vec![nv_stx_types::PublicVersionSelector::Null]
    );
    assert!(w.0.lock().unwrap().is_empty(), "no RDMA write");
    let (a, d, _) = one_served_get("get-current", w, get_own());
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert_eq!(d.calls(crate::pipeline::double::RESOLVE_READ), 0);
}

#[test]
fn a_signed_cuobject_get_is_written_by_rdma_and_a_plain_get_streams_inline() {
    // WP RDMA R1 after B3 (main, 8 November 2026): the unresolved-GET branch ran before the cuObject check, so a signed
    // cuObject GET was served inline over the connection, a transport its client did not ask for (SEAM-07 §3.20)
    const TOKEN: &str =
        "00007f0000001000:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";
    // ALLOW: the signed cuObject GET takes the unresolved read (S5.13: no C2 ResolveRead, the worker resolves it), its
    // bytes go into the client's region through the provider, and the reply is the head with `x-amz-rdma-reply` and no
    // body on the connection
    let w = Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    let (a, d, written) = one_served_get(
        "rdma-served",
        w.clone(),
        signed("GET", "/own/k", &[("x-amz-rdma-token", TOKEN)]),
    );
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    let writes = w.0.lock().unwrap().clone();
    assert_eq!(
        writes.iter().map(|(_, n)| n).sum::<usize>(),
        SERVED_BYTES.len(),
        "every byte by RDMA: {writes:?}"
    );
    assert_eq!(writes.first().map(|(at, _)| *at), Some(0));
    assert!(
        a.response
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("x-amz-rdma-reply")),
        "{:?}",
        a.response.headers
    );
    assert!(
        a.response
            .headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("Content-Length") && v == "0")
    );
    assert!(
        !written
            .windows(SERVED_BYTES.len())
            .any(|x| x == SERVED_BYTES),
        "no object byte on the connection"
    );
    // S5.13: the RDMA path never resolves first (r4b block A: the lb's ResolveRead was 5.87 ms of an 11 ms c1 GET)
    assert_eq!(
        d.calls(crate::pipeline::double::RESOLVE_READ),
        0,
        "a cuObject GET of the current version pays no C2 ResolveRead"
    );
    // PRESERVE: a GET with no token takes the unresolved read (no ResolveRead), no RDMA write, its body inline
    let w = Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    let (a, d, written) = one_served_get("rdma-plain", w.clone(), get_own());
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert!(w.0.lock().unwrap().is_empty(), "no RDMA write");
    assert!(
        !a.response
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("x-amz-rdma-reply"))
    );
    assert!(
        written.ends_with(SERVED_BYTES),
        "the body inline: {:?}",
        String::from_utf8_lossy(&written)
    );
    assert_eq!(d.calls(crate::pipeline::double::RESOLVE_READ), 0);
}

/// S5.13 (XO GO, 12 November 2026): a cuObject GET takes the unresolved read, and the client's region is checked against
/// the length the worker confirms (the scripted worker serves [`SERVED_BYTES`], a range as the worker resolves it):
/// - ALLOW: the whole object lands byte-exact in a region that holds it exactly; a range the region holds lands as the
///   range's bytes at the region's start (206); neither pays a C2 `ResolveRead`.
/// - DENY: the whole object into a region one byte short, and a range longer than the region, are `416` with no byte
///   posted to the region and no object byte on the connection.
#[test]
fn s513_a_cuobject_get_lands_byte_exact_unresolved_and_a_region_too_small_is_416_before_any_byte() {
    // a well-formed P-5 descriptor whose region is `size` bytes (8 hex digits)
    let get = |size: &str, range: Option<&str>| {
        let token = format!(
            "00007f0000001000:{size}:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201"
        );
        let mut extra = vec![("x-amz-rdma-token", token.as_str())];
        extra.extend(range.map(|r| ("range", r)));
        signed("GET", "/own/k", &extra)
    };
    let header = |a: &Answer, name: &str| {
        a.response
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    // ALLOW: the whole object, byte-exact, into a region of exactly its length
    let w = Arc::new(DirectLanded(std::sync::Mutex::new(Vec::new())));
    let (a, d, written) = one_served_get("s513-whole", w.clone(), get("00000005", None));
    assert_eq!(a.response.status, 200, "{:?}", a.code.name());
    assert_eq!(w.0.lock().unwrap().as_slice(), SERVED_BYTES, "byte-exact");
    assert_eq!(header(&a, "x-amz-rdma-reply").as_deref(), Some("5"));
    assert_eq!(header(&a, "Content-Length").as_deref(), Some("0"));
    assert!(
        !written
            .windows(SERVED_BYTES.len())
            .any(|x| x == SERVED_BYTES),
        "no object byte on the connection"
    );
    assert_eq!(d.calls(crate::pipeline::double::RESOLVE_READ), 0);
    // ALLOW: a range the region holds: its bytes only, at the region's start
    let w = Arc::new(DirectLanded(std::sync::Mutex::new(Vec::new())));
    let (a, d, _) = one_served_get("s513-range", w.clone(), get("00000003", Some("bytes=1-3")));
    assert_eq!(a.response.status, 206, "{:?}", a.code.name());
    assert_eq!(
        w.0.lock().unwrap().as_slice(),
        &SERVED_BYTES[1..4],
        "the range's bytes"
    );
    assert_eq!(header(&a, "x-amz-rdma-reply").as_deref(), Some("3"));
    assert_eq!(d.calls(crate::pipeline::double::RESOLVE_READ), 0);
    // DENY: the whole object into a region one byte short; a range longer than the region
    for (tag, size, range) in [
        ("s513-short", "00000004", None),
        ("s513-range-short", "00000002", Some("bytes=0-3")),
    ] {
        let w = Arc::new(DirectLanded(std::sync::Mutex::new(Vec::new())));
        let (a, _, written) = one_served_get(tag, w.clone(), get(size, range));
        assert_eq!(a.response.status, 416, "{tag}: {:?}", a.code.name());
        assert_eq!(a.code, dm::DM_RANGE_INVALID, "{tag}");
        assert!(
            w.0.lock().unwrap().is_empty(),
            "{tag}: no byte posted to the region"
        );
        assert!(header(&a, "x-amz-rdma-reply").is_none(), "{tag}");
        assert!(
            !written
                .windows(SERVED_BYTES.len())
                .any(|x| x == SERVED_BYTES),
            "{tag}: no object byte on the connection"
        );
    }
}

/// nv-stx2's card profile (10 November 2026), the DeleteObjects bucket hint: the hint decides nothing.
/// PRESERVE: the owner's first DeleteObjects is decided on two reads (discovery, decision) and accepted (with no EXEC
/// client, the not-ready 503 at `Stage::Authorized`), which writes the hint.
/// DENY: the bucket's owner changes before the owner's second DeleteObjects; its first entry takes the hint (one read,
/// the 3rd ReadPolicyState), sees the new owner in that read's own answer and the whole request is 403, never accepted
/// on the first request's facts.
#[test]
fn delete_objects_on_a_bucket_hint_is_refused_when_the_owner_changed() {
    let mut changed = world();
    // the second request's one hinted read (the 3rd ReadPolicyState) answers the bucket owned by another principal
    changed.tweaks = vec![(2, double::Tweak::Owner(OTHER))];
    let req = || {
        (
            delete_objects("own", OWNER_KEY, SECRET, DEL_BODY, DEL_MD5),
            DEL_BODY.to_vec(),
        )
    };
    let (a, d, _) = answers_with_bodies("p-dobj-hint", changed, vec![req(), req()]);
    assert_eq!(
        (a[0].response.status, a[0].stage),
        (503, Stage::Authorized),
        "PRESERVE the owner's first request: accepted, got {:?}",
        a[0].code.name()
    );
    assert_refused(
        &a[1],
        403,
        "AccessDenied",
        "the DeleteObjects after the owner changed",
    );
    assert_eq!(a[1].code, auz::AUZ_DENIED);
    assert_eq!(a[1].stage, Stage::Authz);
    assert_eq!(
        d.calls(double::READ_POLICY_STATE),
        3,
        "2 for the first request, then 1 on the hint"
    );
}

/// E4 (a), the lb's per-key holder hint on a multi-target pool (the XO's pick of 10 November 2026). Three GETs of one key,
/// on a pool whose one session sits at target 1 of 2 (so the lb routes as on a two-node bed), its storage the golden
/// plan's holder:
/// - the first GET has no hint: one C2 `ResolveRead`, routed to the plan's holder, served, and the hint written;
/// - DENY (a stale hint): the second GET goes to the hinted node on the B3 path, which refuses it `SOURCE_MOVED` before
///   `Accepted` (the key's records moved to another node); the hint is dropped and the GET routed by `ResolveRead`,
///   and the answer is `200` with the version's bytes, never a 404, a 5xx or another version's bytes;
/// - PRESERVE: the third GET takes the re-written hint: served with no `ResolveRead` at all.
#[test]
fn e4_a_stale_holder_hint_falls_back_to_resolve_read_and_serves_the_right_bytes() {
    let d = Arc::new(world().serving_plan());
    let (c, storage) = case("e4-holder-hint");
    // the second read Dispatch (index 1) is the stale hint's
    let sc = get_serving_script_moving(&storage, &d, Some(1));
    let golden = nv_stx_metadata::lb_adapter::wire::decode_lb_read_plan(
        &crate::pipeline::double::md_golden("lb-read-plan"),
        4,
    )
    .expect("harness: the golden plan");
    let holder =
        super::relay::plan_holder(&golden).expect("harness: the golden plan names a holder");
    let (out, _, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, mut peer| {
            peer.storage.instance = holder;
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::with_targets(vec![(
                1,
                super::exec::ExecClient::new(client, peer),
            )]);
            assert!(
                p.exec.as_ref().is_some_and(|x| x.targets() == 2),
                "harness: two targets"
            );
            let mut out = Vec::new();
            for _ in 0..3 {
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                let a = Box::pin(p.answer(
                    &facts(NAME),
                    &signed("GET", "/own/k", &[]),
                    Root::unsampled(mint()),
                    deadline,
                    false,
                    &mut conn,
                ))
                .await;
                out.push((
                    a,
                    conn.into_inner().1,
                    d.calls(crate::pipeline::double::RESOLVE_READ),
                ));
            }
            out
        });
    for (i, (a, written, _)) in out.iter().enumerate() {
        assert_eq!(a.response.status, 200, "GET {i}: {:?}", a.code.name());
        assert!(
            written
                .windows(SERVED_BYTES.len())
                .any(|x| x == SERVED_BYTES),
            "GET {i}: the version's bytes on the connection"
        );
    }
    let resolves: Vec<usize> = out.iter().map(|(_, _, r)| *r).collect();
    assert_eq!(
        resolves,
        [1, 2, 2],
        "ResolveRead: the first GET, the stale hint's fallback, none for the re-hinted third"
    );
}

/// E4 (a) seeded at the write (run 6): a hint a PutObject seeded is used, and when it is stale it falls back as any hint.
/// A first GET writes the key's slot; the hint is then re-seeded as a 2xx PutObject on a node with no session here would
/// seed it (the key "moved" to a node this lb cannot reach), and as a 2xx PutObject on the pool's own node would:
/// - DENY (stale, unreachable node): the GET drops the seeded hint and is routed by `ResolveRead`, `200` with the
///   version's bytes, never a 503 or 404;
/// - DENY (stale, refused): the re-seeded node refuses the read `SOURCE_MOVED` before `Accepted`; the GET falls back to
///   `ResolveRead` and serves the right bytes;
/// - PRESERVE: the seed itself is taken (a fresh seed on the holder serves with no `ResolveRead`).
#[test]
fn e4_a_a_stale_put_seeded_hint_falls_back_and_serves_the_right_bytes() {
    let d = Arc::new(world().serving_plan());
    let (c, storage) = case("e4-seeded-hint");
    // read Dispatches: 0 the first GET, 1 the unreachable seed's fallback, 2 the refused seed (moved), 3 its fallback,
    // 4 the fresh seed's GET
    let sc = get_serving_script_moving(&storage, &d, Some(2));
    let golden = nv_stx_metadata::lb_adapter::wire::decode_lb_read_plan(
        &crate::pipeline::double::md_golden("lb-read-plan"),
        4,
    )
    .expect("harness: the golden plan");
    let holder =
        super::relay::plan_holder(&golden).expect("harness: the golden plan names a holder");
    let elsewhere = nv_stx_types::topology::InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes([0xE4; 16]).unwrap(),
        generation: nv_stx_types::generation::InstanceGeneration::new(1).unwrap(),
    };
    assert_ne!(elsewhere, holder, "harness: another node");
    let stored = Ok(super::relay::Relayed::Response(
        nv_stx_s3::adapter::S3Response {
            status: 200,
            headers: Vec::new(),
            meta_headers: Vec::new(),
            body: Vec::new(),
        },
    ));
    let (out, _, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, mut peer| {
            peer.storage.instance = holder;
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::with_targets(vec![(
                1,
                super::exec::ExecClient::new(client, peer),
            )]);
            let mut out = Vec::new();
            for seed in [None, Some(elsewhere), Some(holder), Some(holder)] {
                if let Some(node) = seed {
                    let slots = p.holder_hints.slots();
                    assert_eq!(slots.len(), 1, "harness: one key's slot");
                    p.holder_hints.seed_put(slots[0], node, &stored);
                }
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                let a = Box::pin(p.answer(
                    &facts(NAME),
                    &signed("GET", "/own/k", &[]),
                    Root::unsampled(mint()),
                    deadline,
                    false,
                    &mut conn,
                ))
                .await;
                out.push((
                    a,
                    conn.into_inner().1,
                    d.calls(crate::pipeline::double::RESOLVE_READ),
                ));
            }
            out
        });
    for (i, (a, written, _)) in out.iter().enumerate() {
        assert_eq!(a.response.status, 200, "GET {i}: {:?}", a.code.name());
        assert!(
            written
                .windows(SERVED_BYTES.len())
                .any(|x| x == SERVED_BYTES),
            "GET {i}: the version's bytes on the connection"
        );
    }
    let resolves: Vec<usize> = out.iter().map(|(_, _, r)| *r).collect();
    assert_eq!(
        resolves,
        [1, 2, 3, 3],
        "ResolveRead: the first GET, both stale seeds' fallbacks, none for the fresh seed"
    );
}

/// E4 (a) tenancy (#1957 review M1): a holder hint is keyed by the request's authorized scope (tenant, namespace) and
/// decided bucket, through the lb's own GET path (`relay_pooled`). Every hint below names the pool's own node, so a hint
/// that were taken would serve with no `ResolveRead`:
/// - DENY: hints for the same key under another tenant, another namespace and another bucket are never taken; the GET
///   pays its `ResolveRead`, and the hint it writes is the request's own scope's slot;
/// - ALLOW: a hint written under the request's own tenant, namespace and bucket is taken: served with no `ResolveRead`.
#[test]
fn e4_a_a_hint_under_another_tenant_namespace_or_bucket_is_never_taken() {
    use super::holder_hint::slot;
    use nv_stx_types::scope::NamespaceScope;
    let scope = |t: [u8; 16], n: [u8; 16]| NamespaceScope {
        tenant: TenantId::from_bytes(t).unwrap(),
        namespace: NamespaceId::from_bytes(n).unwrap(),
    };
    let bucket = |name: &[u8]| {
        nv_stx_types::id::BucketId::from_bytes(crate::pipeline::double::bucket_id(&A, name))
            .unwrap()
    };
    let own = slot(&scope(T, A), &bucket(b"own"), b"k");
    let foreign = [
        slot(&scope([0x12; 16], A), &bucket(b"own"), b"k"),
        slot(&scope(T, B), &bucket(b"own"), b"k"),
        slot(&scope(T, A), &bucket(b"other"), b"k"),
    ];
    let d = Arc::new(world().serving_plan());
    let (c, storage) = case("e4-hint-scope");
    let sc = get_serving_script_moving(&storage, &d, None);
    let golden = nv_stx_metadata::lb_adapter::wire::decode_lb_read_plan(
        &crate::pipeline::double::md_golden("lb-read-plan"),
        4,
    )
    .expect("harness: the golden plan");
    let holder =
        super::relay::plan_holder(&golden).expect("harness: the golden plan names a holder");
    let (out, _, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, mut peer| {
            peer.storage.instance = holder;
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.exec = super::exec::ExecPool::with_targets(vec![(
                1,
                super::exec::ExecClient::new(client, peer),
            )]);
            let mut out = Vec::new();
            for own_hinted in [false, true] {
                // the own slot is cleared first, so it cannot drop a foreign hint that were the same slot
                p.holder_hints.forget(&own);
                for s in foreign {
                    p.holder_hints.put(s, holder);
                }
                if own_hinted {
                    p.holder_hints.put(own, holder);
                }
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                let a = Box::pin(p.answer(
                    &facts(NAME),
                    &signed("GET", "/own/k", &[]),
                    Root::unsampled(mint()),
                    deadline,
                    false,
                    &mut conn,
                ))
                .await;
                out.push((
                    a.response.status,
                    d.calls(crate::pipeline::double::RESOLVE_READ),
                    p.holder_hints.get(&own),
                ));
            }
            out
        });
    let (status, resolves, written) = out[0];
    assert_eq!(status, 200);
    assert_eq!(
        resolves, 1,
        "DENY: no hint of another tenant, namespace or bucket was taken"
    );
    assert_eq!(
        written,
        Some(holder),
        "the GET's own hint is its authorized scope's slot"
    );
    let (status, resolves, _) = out[1];
    assert_eq!(status, 200);
    assert_eq!(
        resolves, 1,
        "ALLOW: the own tenant, namespace and bucket's hint was taken"
    );
}

/// D503: one exec place of a two-node pool. `Live`: node A's one scripted session (it serves the GET). `Dead(i)`: a
/// session of a node that is down, as storage instance `i` (every open is lost before any answer).
#[derive(Clone, Copy)]
enum D503Place {
    Live,
    Dead(nv_stx_types::topology::InstanceRef),
}

/// D503: what a run of GETs on a two-node pool saw.
struct D503Run {
    /// Each GET's answer and the bytes on its connection.
    answers: Vec<(Answer, Vec<u8>)>,
    /// The opens the dead exec sessions saw (each GET attempt on one is one open).
    dead_opens: usize,
    /// The opens the down node's META session saw.
    meta_dead_opens: usize,
    /// The ResolveRead calls storage answered.
    resolves: usize,
}

/// D503: another storage instance than the golden plan's holder (node B when A holds the key, or the reverse).
fn d503_other_instance() -> nv_stx_types::topology::InstanceRef {
    nv_stx_types::topology::InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes([0xB0; 16]).unwrap(),
        generation: nv_stx_types::generation::InstanceGeneration::new(1).unwrap(),
    }
}

/// D503: the golden plan's holder.
fn d503_holder() -> nv_stx_types::topology::InstanceRef {
    let golden = nv_stx_metadata::lb_adapter::wire::decode_lb_read_plan(
        &crate::pipeline::double::md_golden("lb-read-plan"),
        4,
    )
    .expect("harness: the golden plan");
    super::relay::plan_holder(&golden).expect("harness: the golden plan names a holder")
}

/// D503: `gets` GETs of `/own/k` on a pool of `places` (target, place), in that order, node A's live session admitted
/// as `live`. META runs over [the down node's session (target 1), the live session (target 0)], the down node's first
/// in turn. Nothing is marked lost unless `mark` names places to mark (`(place, ended)`: ended or suspect), so by
/// default this is the window before the old supervisor's sweep. `hint`: a holder hint for the key, written first.
fn d503_run(
    tag: &str,
    d: Arc<Double>,
    live: nv_stx_types::topology::InstanceRef,
    places: Vec<(usize, D503Place)>,
    mark: Vec<(usize, bool)>,
    hint: Option<nv_stx_types::topology::InstanceRef>,
    gets: usize,
) -> D503Run {
    d503_run_with(tag, d, live, places, mark, hint, gets, 2, |sc| sc)
}

/// [`d503_run`] on a pool of `targets` nodes, the live session's script changed by `tweak` (S4.32 S3).
#[allow(
    clippy::too_many_arguments,
    reason = "the harness's inputs, each its own"
)]
fn d503_run_with(
    tag: &str,
    d: Arc<Double>,
    live: nv_stx_types::topology::InstanceRef,
    places: Vec<(usize, D503Place)>,
    mark: Vec<(usize, bool)>,
    hint: Option<nv_stx_types::topology::InstanceRef>,
    gets: usize,
    targets: usize,
    tweak: impl FnOnce(Script) -> Script,
) -> D503Run {
    let (c, storage) = case(tag);
    let sc = tweak(get_serving_script(&storage, &d));
    let slot = super::holder_hint::slot(
        &NamespaceScope {
            tenant: TenantId::from_bytes(T).unwrap(),
            namespace: NamespaceId::from_bytes(A).unwrap(),
        },
        &nv_stx_types::id::BucketId::from_bytes(crate::pipeline::double::bucket_id(&A, b"own"))
            .unwrap(),
        b"k",
    );
    let dd = Arc::clone(&d);
    let (run, _, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, mut peer| {
            use crate::session::streams::Client;
            peer.storage.instance = live;
            let features = client.features();
            let mut dead = Vec::new();
            let mut members: Vec<(usize, Option<super::exec::ExecClient>)> = Vec::new();
            for (target, place) in &places {
                members.push((
                    *target,
                    match place {
                        D503Place::Dead(i) => {
                            let (dc, n) = Client::lost(features);
                            dead.push(n);
                            Some(super::exec::ExecClient::new(dc, peer.twin(*i)))
                        }
                        D503Place::Live => None,
                    },
                ));
            }
            let mut peer = Some(peer);
            let members = members
                .into_iter()
                .map(|(t, m)| {
                    (
                        t,
                        m.unwrap_or_else(|| {
                            super::exec::ExecClient::new(
                                client.clone(),
                                peer.take().expect("harness: one live place"),
                            )
                        }),
                    )
                })
                .collect();
            let (meta_dead, meta_n) = Client::lost(features);
            let mut p = pipeline(directory(NAME), true, client.clone());
            p.meta = crate::meta::MetaClient::over_targets(vec![(1, meta_dead), (0, client)])
                .expect("harness: META");
            p.exec = super::exec::ExecPool::with_targets(members);
            let pool = p.exec.clone().expect("harness: an EXEC pool");
            assert_eq!(pool.targets(), targets, "harness: the pool's nodes");
            for (i, ended) in mark {
                if ended {
                    pool.mark_lost(i);
                } else {
                    pool.mark_suspect(i);
                }
            }
            if let Some(h) = hint {
                p.holder_hints.put(slot, h);
            }
            let mut answers = Vec::new();
            for _ in 0..gets {
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                let a = Box::pin(p.answer(
                    &facts(NAME),
                    &get_own(),
                    Root::unsampled(mint()),
                    deadline,
                    false,
                    &mut conn,
                ))
                .await;
                answers.push((a, conn.into_inner().1));
            }
            D503Run {
                answers,
                dead_opens: dead.iter().map(|n| n.load(Ordering::SeqCst)).sum(),
                meta_dead_opens: meta_n.load(Ordering::SeqCst),
                resolves: dd.calls(crate::pipeline::double::RESOLVE_READ),
            }
        });
    run
}

fn d503_served(run: &D503Run, what: &str) {
    for (i, (a, written)) in run.answers.iter().enumerate() {
        assert_eq!(
            a.response.status,
            200,
            "{what}, GET {i}: {:?} at {:?}",
            a.code.name(),
            a.stage
        );
        assert!(
            written
                .windows(SERVED_BYTES.len())
                .any(|x| x == SERVED_BYTES),
            "{what}, GET {i}: the version's bytes on the connection"
        );
    }
}

/// D503 ALLOW (S5.6 3a: with node B down the lb answered 503 for keys whose holder, node A, was up). Node B is down and
/// none of its sessions is marked yet (the window that lasted up to 10 s under the old supervisor), META goes to node
/// B's session first in turn, and B's exec place is first in the pool's rotation:
/// - a key node A holds (the plan names A) answers 200 with its bytes: every authn/authz/ResolveRead META call that
///   lands on node B's session is sent once more on node A's, and succeeds;
/// - an inline key (the plan names no holder) answers 200: a GET routed to node B's dead session is lost before any
///   answer and runs once on node A's;
/// - the same with B's places marked (ended): the GETs go straight to node A.
#[test]
fn d503_with_node_b_down_keys_on_node_a_and_inline_keys_answer_200_before_any_sweep() {
    let a = d503_holder();
    let b = d503_other_instance();
    // held by node A: no GET dispatch ever reaches node B
    let run = d503_run(
        "d503-a-held",
        Arc::new(world().serving_plan()),
        a,
        vec![(1, D503Place::Dead(b)), (0, D503Place::Live)],
        Vec::new(),
        None,
        3,
    );
    d503_served(&run, "a key node A holds");
    assert_eq!(run.dead_opens, 0, "no GET of a key A holds goes to node B");
    assert!(
        run.meta_dead_opens >= 1,
        "harness: a META call landed on node B's session and was retried ({})",
        run.meta_dead_opens
    );
    // inline: the plan names no holder, and node B's place is first in turn
    let run = d503_run(
        "d503-inline",
        Arc::new(world().serving_plan_holderless()),
        a,
        vec![(1, D503Place::Dead(b)), (0, D503Place::Live)],
        Vec::new(),
        None,
        4,
    );
    d503_served(&run, "an inline key");
    assert!(
        (1..=4).contains(&run.dead_opens),
        "a GET routed to node B ran once more on node A, at most once per GET ({})",
        run.dead_opens
    );
    // PRESERVE: B's place marked as the supervisor now marks it at once: no GET is routed to node B at all
    let run = d503_run(
        "d503-inline-marked",
        Arc::new(world().serving_plan_holderless()),
        a,
        vec![(1, D503Place::Dead(b)), (0, D503Place::Live)],
        vec![(0, true)],
        None,
        3,
    );
    d503_served(&run, "an inline key, B marked");
    assert_eq!(run.dead_opens, 0);
}

/// D503 DENY: a key held only on the down node still answers 503 with today's code (`ERR_TRANSPORT_LOST`), never another
/// node's read and never a 404, whether node B's places are marked or not. And the retry is bounded: with every place
/// failing, a GET answers 503 after exactly one retry (two opens), never a loop.
#[test]
fn d503_a_key_held_only_on_the_down_node_still_answers_503_after_at_most_one_retry() {
    let a = d503_other_instance();
    let b = d503_holder();
    let refused = |run: &D503Run, what: &str| {
        for (i, (x, written)) in run.answers.iter().enumerate() {
            assert_eq!(
                x.response.status,
                503,
                "{what}, GET {i}: {:?}",
                x.code.name()
            );
            assert_eq!(x.code, err::ERR_TRANSPORT_LOST, "{what}, GET {i}");
            assert!(
                !written
                    .windows(SERVED_BYTES.len())
                    .any(|w| w == SERVED_BYTES),
                "{what}, GET {i}: no object byte"
            );
        }
    };
    // node B (the holder) has one place, unmarked: one attempt, no other place of the holder to retry on
    let run = d503_run(
        "d503-b-held",
        Arc::new(world().serving_plan()),
        a,
        vec![(1, D503Place::Dead(b)), (0, D503Place::Live)],
        Vec::new(),
        None,
        2,
    );
    refused(&run, "B holds the key, unmarked");
    // GET 1: the routed attempt only (no other place of the holder); GET 2 carries the hint GET 1's plan wrote (node
    // B): the hint's attempt, then its one fallback (ResolveRead, routed to B again), then the answer
    assert_eq!(
        run.dead_opens, 3,
        "1 + 2 attempts, never node A's read, never more"
    );
    // marked (ended): the same answer
    let run = d503_run(
        "d503-b-held-marked",
        Arc::new(world().serving_plan()),
        a,
        vec![(1, D503Place::Dead(b)), (0, D503Place::Live)],
        vec![(0, true)],
        None,
        2,
    );
    refused(&run, "B holds the key, marked");
    // the holder's only place is still tried once per GET; GET 2's hint (node B, no live session) is skipped
    assert_eq!(run.dead_opens, 2, "one attempt per GET");
    // the holder has two places, both dead and unmarked: exactly one retry per GET (two opens), then 503
    let run = d503_run(
        "d503-b-held-two",
        Arc::new(world().serving_plan()),
        a,
        vec![
            (1, D503Place::Dead(b)),
            (1, D503Place::Dead(b)),
            (0, D503Place::Live),
        ],
        Vec::new(),
        None,
        1,
    );
    refused(&run, "B holds the key on two dead places");
    assert_eq!(run.dead_opens, 2, "exactly one retry, then the answer");
    // both nodes failing for an inline key: node B's session and node A's other session are dead and unmarked, and the
    // live one is passed over (marked): exactly one retry, then 503
    let run = d503_run(
        "d503-both-down",
        Arc::new(world().serving_plan_holderless()),
        a,
        vec![
            (1, D503Place::Dead(b)),
            (0, D503Place::Dead(d503_other_instance())),
            (0, D503Place::Live),
        ],
        vec![(2, true)],
        None,
        1,
    );
    refused(&run, "an inline key with both nodes failing");
    assert_eq!(run.dead_opens, 2, "exactly one retry, then the answer");
}

/// D503: the holder hint path. A PUT-time hint naming node B, which is down:
/// - unmarked, its Dispatch is lost before any answer: treated as a hint that did not hold (dropped, routed by
///   ResolveRead), so the key node A holds answers 200; the next GET takes no hint and never reaches B;
/// - marked (B has no live session): the hint is skipped, nothing is sent to B, and the GET answers 200.
#[test]
fn d503_a_holder_hint_naming_a_down_node_falls_back_to_resolve_read() {
    let a = d503_holder();
    let b = d503_other_instance();
    let run = d503_run(
        "d503-hint-lost",
        Arc::new(world().serving_plan()),
        a,
        vec![(1, D503Place::Dead(b)), (0, D503Place::Live)],
        Vec::new(),
        Some(b),
        2,
    );
    d503_served(&run, "a hint naming down node B");
    assert_eq!(
        run.dead_opens, 1,
        "the hint's one Dispatch, then never B again"
    );
    assert_eq!(
        run.resolves, 1,
        "only the hint's fallback resolves; the second GET takes the re-written hint (node A) with no ResolveRead"
    );
    let run = d503_run(
        "d503-hint-skipped",
        Arc::new(world().serving_plan()),
        a,
        vec![(1, D503Place::Dead(b)), (0, D503Place::Live)],
        vec![(0, false)],
        Some(b),
        1,
    );
    d503_served(&run, "a hint naming node B, B marked");
    assert_eq!(
        run.dead_opens, 0,
        "a hint whose node has no live session is skipped"
    );
}

/// D503, the XO's bound (one transport-loss retry per request, never stacked): a hint naming the holder whose first two
/// places are lost before any answer, with a third, live place of the same holder. A GET may make at most two exec
/// Dispatches: the hint's, then its one ResolveRead fallback; it never re-picks a third time. Whatever order the pool
/// picks in: a 200 means at most one lost Dispatch before the serving one, and a 503 means exactly two.
#[test]
fn d503_a_hint_fallback_is_the_requests_one_retry_and_no_get_repick_stacks_on_it() {
    let h = d503_holder();
    let other = d503_other_instance();
    let run = d503_run(
        "d503-no-stack",
        Arc::new(world().serving_plan()),
        h,
        vec![
            (0, D503Place::Dead(h)),
            (0, D503Place::Dead(h)),
            (0, D503Place::Live),
            (1, D503Place::Dead(other)),
        ],
        Vec::new(),
        Some(h),
        1,
    );
    let (a, _) = &run.answers[0];
    match a.response.status {
        200 => assert!(
            run.dead_opens <= 1,
            "a served GET made at most two Dispatches ({} lost before the serving one)",
            run.dead_opens
        ),
        503 => {
            assert_eq!(a.code, err::ERR_TRANSPORT_LOST);
            assert_eq!(
                run.dead_opens, 2,
                "the hint's Dispatch and its one fallback, never a third"
            );
        }
        s => panic!("unexpected status {s}: {:?}", a.code.name()),
    }
}

/// S4.32 S3: a storage instance for the read-candidate walk's tests (not the golden plan's holder).
fn s432_instance(b: u8) -> nv_stx_types::topology::InstanceRef {
    nv_stx_types::topology::InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes([b; 16]).unwrap(),
        generation: nv_stx_types::generation::InstanceGeneration::new(1).unwrap(),
    }
}

/// S4.32 S3 ALLOW: a GET whose plan names three holders, the first with no live session (its storage refused the
/// session at connect, so the lb has it marked lost, or the lb has no session of it at all), is served by the second.
/// Nothing is sent to the first or the third, and the next GET's hint names the second (no second ResolveRead).
/// A first holder whose session is not yet known lost is still tried first. S4.32 S3b (closing #3624 review M1): its
/// Dispatch is lost before any answer, so the GET advances to the second holder, which serves it; the first is sent
/// one Dispatch only. (Before S3b this case answered the first holder's 503.)
#[test]
fn s432_s3_a_get_walks_past_a_dead_first_holder_to_the_second() {
    let (holder1, holder2, holder3) = (
        s432_instance(0xC1),
        s432_instance(0xC2),
        s432_instance(0xC3),
    );
    let plan = || Arc::new(world().serving_plan_holders(vec![holder1, holder2, holder3]));
    // the first holder refused at connect: its one place is marked lost (ended)
    let run = d503_run_with(
        "s432-walk-lost",
        plan(),
        holder2,
        vec![
            (1, D503Place::Dead(holder1)),
            (0, D503Place::Live),
            (2, D503Place::Dead(holder3)),
        ],
        vec![(0, true)],
        None,
        2,
        3,
        |sc| sc,
    );
    d503_served(&run, "the first holder lost: served by the second");
    assert_eq!(
        run.dead_opens, 0,
        "nothing sent to the first or third holder"
    );
    assert_eq!(
        run.resolves, 1,
        "the second GET takes the hint naming the second holder, with no ResolveRead"
    );
    // the first holder is no session of this lb at all
    let run = d503_run_with(
        "s432-walk-absent",
        plan(),
        holder2,
        vec![(0, D503Place::Live), (1, D503Place::Dead(holder3))],
        Vec::new(),
        None,
        1,
        2,
        |sc| sc,
    );
    d503_served(&run, "the first holder absent: served by the second");
    assert_eq!(run.dead_opens, 0, "nothing sent to the third holder");
    // the first holder's session is not yet marked: it is tried once. S4.32 S3b (#3624 review M1, the one changed
    // expectation of this test): its loss before any answer advances the GET to the second holder, which serves it
    // (was: today's 503 ERR_TRANSPORT_LOST, never the second holder's read)
    let run = d503_run_with(
        "s432-walk-unmarked",
        plan(),
        holder2,
        vec![(1, D503Place::Dead(holder1)), (0, D503Place::Live)],
        Vec::new(),
        None,
        1,
        2,
        |sc| sc,
    );
    d503_served(&run, "the first holder lost at send: served by the second");
    assert_eq!(
        run.dead_opens, 1,
        "one Dispatch to the first holder, never a second"
    );
}

/// S4.32 S3 DENY: when no read candidate has a live session, a GET answers the 503 it answers today, with the same code
/// and the same single attempt on page 0's first candidate as a plan naming that holder alone; never another node's
/// read. And a plan whose candidates are no session of this lb at all answers today's `DEP_NOT_READY` 503.
#[test]
fn s432_s3_no_live_read_candidate_answers_todays_503() {
    let (holder1, holder2, holder3) = (
        s432_instance(0xC1),
        s432_instance(0xC2),
        s432_instance(0xC3),
    );
    let other = d503_other_instance();
    let all_lost = |tag: &str, holders: Vec<nv_stx_types::topology::InstanceRef>| {
        d503_run_with(
            tag,
            Arc::new(world().serving_plan_holders(holders)),
            other,
            vec![
                (1, D503Place::Dead(holder1)),
                (2, D503Place::Dead(holder2)),
                (3, D503Place::Dead(holder3)),
                (0, D503Place::Live),
            ],
            vec![(0, true), (1, true), (2, true)],
            None,
            1,
            4,
            |sc| sc,
        )
    };
    let three = all_lost("s432-all-lost", vec![holder1, holder2, holder3]);
    let alone = all_lost("s432-all-lost-alone", vec![holder1]);
    let (a, written) = &three.answers[0];
    assert_eq!(a.response.status, 503, "{:?}", a.code.name());
    assert_eq!(a.code, err::ERR_TRANSPORT_LOST);
    assert!(
        !written
            .windows(SERVED_BYTES.len())
            .any(|w| w == SERVED_BYTES)
    );
    let (b, _) = &alone.answers[0];
    assert_eq!(
        (a.response.status, a.code.name(), three.dead_opens),
        (b.response.status, b.code.name(), alone.dead_opens),
        "three dead holders answer as the first alone does today"
    );
    assert_eq!(
        three.dead_opens, 1,
        "page 0's first candidate once, never the others"
    );
    // no candidate is a session of this lb
    let run = d503_run_with(
        "s432-none-here",
        Arc::new(world().serving_plan_holders(vec![holder1, holder2, holder3])),
        other,
        vec![(1, D503Place::Dead(d503_holder())), (0, D503Place::Live)],
        Vec::new(),
        None,
        1,
        2,
        |sc| sc,
    );
    let (a, written) = &run.answers[0];
    assert_eq!(a.response.status, 503, "{:?}", a.code.name());
    assert_eq!(a.code, nv_stx_errors::dep::DEP_NOT_READY);
    assert!(
        !written
            .windows(SERVED_BYTES.len())
            .any(|w| w == SERVED_BYTES)
    );
    assert_eq!(run.dead_opens, 0);
}

/// S4.32 S3 (nv-stx5 LOW-b, SEAM-07 INV-S3-19): the walk ends at the first response byte. The first holder sends the
/// 200 head and part of the body, then its stream fails (`StreamEnd` short of the head's length): the connection is
/// aborted short, and the second holder, with an unmarked session, is never sent anything (no holder is spliced in
/// after the head).
#[test]
fn s432_s3_a_failure_after_the_head_never_moves_to_the_next_holder() {
    use nv_stx_rpc::proto::exec as px;
    use nv_stx_transport::local_ipc::channel::{Crc32c, WindowCrc as _};
    use prost::Message as _;
    let (holder1, holder2) = (s432_instance(0xC1), s432_instance(0xC2));
    let run = d503_run_with(
        "s432-mid-stream",
        Arc::new(world().serving_plan_holders(vec![holder1, holder2])),
        holder1,
        vec![(0, D503Place::Live), (1, D503Place::Dead(holder2))],
        Vec::new(),
        None,
        1,
        2,
        |mut sc| {
            let inner = sc.events.take().expect("harness: the GET's events");
            sc.events = Some(Arc::new(move |m| {
                // the five bytes go as two windows of three and one (the lb holds the newest window, so the second
                // puts the head and the first on the connection); StreamEnd still says five
                let window = |seq: u32, at: usize, len: usize| {
                    let bytes = SERVED_BYTES[at..at + len].to_vec();
                    px::StreamEvent {
                        event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                            seq,
                            logical_offset: at as u64,
                            len: len as u32,
                            crc32c: Crc32c.crc32c(&bytes),
                            window: bytes,
                        })),
                    }
                    .encode_to_vec()
                };
                inner(m)
                    .into_iter()
                    .flat_map(|bytes| {
                        let e = px::StreamEvent::decode(bytes.as_slice())
                            .expect("harness: a StreamEvent");
                        match e.event {
                            Some(px::stream_event::Event::WindowPosted(_)) => {
                                vec![window(0, 0, 3), window(1, 3, 1)]
                            }
                            _ => vec![bytes],
                        }
                    })
                    .collect()
            }));
            sc
        },
    );
    let (a, written) = &run.answers[0];
    assert_eq!(a.response.status, 200, "the head went out");
    assert_ne!(
        a.code.name(),
        Some("OK"),
        "the body stopped short: {:?}",
        a.stage
    );
    assert!(!a.keep_alive, "the connection is aborted");
    assert!(
        !written
            .windows(SERVED_BYTES.len())
            .any(|w| w == SERVED_BYTES),
        "the client never sees the whole body"
    );
    assert_eq!(
        run.dead_opens, 0,
        "the second holder is never sent anything after the head"
    );
}

/// S4.32 S3b: page 0 naming `holders`, in that order.
fn s432b_plan(holders: Vec<nv_stx_types::topology::InstanceRef>) -> Arc<Double> {
    Arc::new(world().serving_plan_holders(holders))
}

/// S4.32 S3b: a 503 `ERR_TRANSPORT_LOST` with no object byte on the connection (today's answer of a lost GET).
fn s432b_lost(run: &D503Run, what: &str) {
    for (i, (a, written)) in run.answers.iter().enumerate() {
        assert_eq!(
            a.response.status,
            503,
            "{what}, GET {i}: {:?}",
            a.code.name()
        );
        assert_eq!(a.code, err::ERR_TRANSPORT_LOST, "{what}, GET {i}");
        assert!(
            !written
                .windows(SERVED_BYTES.len())
                .any(|w| w == SERVED_BYTES),
            "{what}, GET {i}: no object byte"
        );
    }
}

/// S4.32 S3b ALLOW: the first read candidate's session is lost before storage answers anything of the GET (its stream
/// cannot open; the lb does not yet know the session lost). The GET advances to the second candidate, which serves it
/// (200, the version's bytes). The first is sent one Dispatch, the third nothing, and the next GET's hint names the
/// second (served with no second ResolveRead).
#[test]
fn s432_s3b_a_pre_first_byte_loss_on_holder_1_advances_to_holder_2() {
    let (holder1, holder2, holder3) = (
        s432_instance(0xC1),
        s432_instance(0xC2),
        s432_instance(0xC3),
    );
    let run = d503_run_with(
        "s432b-advance-one",
        s432b_plan(vec![holder1, holder2, holder3]),
        holder2,
        vec![
            (1, D503Place::Dead(holder1)),
            (0, D503Place::Live),
            (2, D503Place::Dead(holder3)),
        ],
        Vec::new(),
        None,
        2,
        3,
        |sc| sc,
    );
    d503_served(&run, "holder 1 lost before any answer: served by holder 2");
    assert_eq!(
        run.dead_opens, 1,
        "one Dispatch to holder 1, never again; nothing to holder 3"
    );
    assert_eq!(
        run.resolves, 1,
        "the second GET takes the hint naming holder 2, with no ResolveRead"
    );
}

/// S4.32 S3b ALLOW: holders 1 and 2 are both lost before any answer; the GET advances twice, in page-0 order, and
/// holder 3 serves it. Each lost holder is sent exactly one Dispatch.
#[test]
fn s432_s3b_holders_1_and_2_lost_before_any_answer_holder_3_serves() {
    let (holder1, holder2, holder3) = (
        s432_instance(0xC1),
        s432_instance(0xC2),
        s432_instance(0xC3),
    );
    let run = d503_run_with(
        "s432b-advance-two",
        s432b_plan(vec![holder1, holder2, holder3]),
        holder3,
        vec![
            (1, D503Place::Dead(holder1)),
            (2, D503Place::Dead(holder2)),
            (0, D503Place::Live),
        ],
        Vec::new(),
        None,
        1,
        3,
        |sc| sc,
    );
    d503_served(&run, "holders 1 and 2 lost: served by holder 3");
    assert_eq!(run.dead_opens, 2, "one Dispatch each to holders 1 and 2");
}

/// S4.32 S3b (design owner's rule): the hinted holder's attempt counts as that holder's one attempt. The hint names
/// holder 1, whose session is lost before any answer; the GET is routed by ResolveRead, whose walk passes holder 1
/// over (never tried again) and takes holder 2, which serves it. Holder 3 is never sent anything.
#[test]
fn s432_s3b_a_hinted_holder_lost_before_any_answer_is_one_attempt_and_never_tried_again() {
    let (holder1, holder2, holder3) = (
        s432_instance(0xC1),
        s432_instance(0xC2),
        s432_instance(0xC3),
    );
    let run = d503_run_with(
        "s432b-hint",
        s432b_plan(vec![holder1, holder2, holder3]),
        holder2,
        vec![
            (1, D503Place::Dead(holder1)),
            (0, D503Place::Live),
            (2, D503Place::Dead(holder3)),
        ],
        Vec::new(),
        Some(holder1),
        1,
        3,
        |sc| sc,
    );
    d503_served(&run, "the hinted holder 1 lost: served by holder 2");
    assert_eq!(
        run.dead_opens, 1,
        "the hint's one Dispatch to holder 1; the walk never sends to it again, nor to holder 3"
    );
    assert_eq!(run.resolves, 1, "the hint's fallback resolves once");
}

/// S4.32 S3b DENY (bounded): every read candidate is lost before any answer. The GET answers today's 503
/// (`ERR_TRANSPORT_LOST`, no object byte), never a node's read that is not a candidate, after exactly one Dispatch per
/// candidate plus at most D503's one same-holder re-pick:
/// - one place each: 3 Dispatches (the last holder has no other place, so no re-pick);
/// - the last holder with a second place: 4 (three candidates, then the one re-pick), never more;
/// - with the hint naming holder 1: 3 (the hint's attempt is holder 1's one).
#[test]
fn s432_s3b_every_candidate_lost_before_any_answer_answers_503_after_one_attempt_each() {
    let (holder1, holder2, holder3) = (
        s432_instance(0xC1),
        s432_instance(0xC2),
        s432_instance(0xC3),
    );
    let other = d503_other_instance();
    let holders = || vec![holder1, holder2, holder3];
    let one_each = || {
        vec![
            (1, D503Place::Dead(holder1)),
            (2, D503Place::Dead(holder2)),
            (3, D503Place::Dead(holder3)),
            (0, D503Place::Live),
        ]
    };
    let run = d503_run_with(
        "s432b-all-lost",
        s432b_plan(holders()),
        other,
        one_each(),
        Vec::new(),
        None,
        1,
        4,
        |sc| sc,
    );
    s432b_lost(&run, "every candidate lost, one place each");
    assert_eq!(run.dead_opens, 3, "one Dispatch per candidate, no more");
    let run = d503_run_with(
        "s432b-all-lost-two",
        s432b_plan(holders()),
        other,
        vec![
            (1, D503Place::Dead(holder1)),
            (2, D503Place::Dead(holder2)),
            (3, D503Place::Dead(holder3)),
            (3, D503Place::Dead(holder3)),
            (0, D503Place::Live),
        ],
        Vec::new(),
        None,
        1,
        4,
        |sc| sc,
    );
    s432b_lost(&run, "every candidate lost, holder 3 on two places");
    assert_eq!(
        run.dead_opens, 4,
        "one Dispatch per candidate, then D503's one re-pick on holder 3's other place"
    );
    let run = d503_run_with(
        "s432b-all-lost-hint",
        s432b_plan(holders()),
        other,
        one_each(),
        Vec::new(),
        Some(holder1),
        1,
        4,
        |sc| sc,
    );
    s432b_lost(&run, "every candidate lost, the hint naming holder 1");
    assert_eq!(
        run.dead_opens, 3,
        "the hint's attempt is holder 1's one; one Dispatch each to holders 2 and 3"
    );
}

/// S4.32 S3b PRESERVE: a plan naming one holder keeps D503's behaviour. The holder's two places are both lost before
/// any answer: exactly one re-pick on its other place, then today's 503; the live session of another node is never
/// read from.
#[test]
fn s432_s3b_a_single_holder_plan_keeps_d503s_one_same_holder_retry() {
    let holder1 = s432_instance(0xC1);
    let run = d503_run_with(
        "s432b-single",
        s432b_plan(vec![holder1]),
        d503_other_instance(),
        vec![
            (1, D503Place::Dead(holder1)),
            (1, D503Place::Dead(holder1)),
            (0, D503Place::Live),
        ],
        Vec::new(),
        None,
        1,
        2,
        |sc| sc,
    );
    s432b_lost(&run, "the single holder lost on both places");
    assert_eq!(
        run.dead_opens, 2,
        "the first attempt and D503's one re-pick"
    );
}

/// S4.32 S3b PRESERVE and DENY: only a GET lost before storage answered anything may go to another candidate. A
/// PutObject, a key DELETE or any other operation never advances, even with the same failure, and a GET's transport
/// loss without the before-any-answer mark (a loss after an answer byte) never does.
#[test]
fn s432_s3b_only_a_get_lost_before_any_answer_may_advance() {
    use super::relay::{LOST_BEFORE_ANSWER_ORIGIN, may_advance};
    let lost = S3Error::new(
        NvStxError::builder(err::ERR_TRANSPORT_LOST)
            .origin(LOST_BEFORE_ANSWER_ORIGIN)
            .build(),
    );
    let after = S3Error::new(NvStxError::builder(err::ERR_TRANSPORT_LOST).build());
    assert!(may_advance(S3OperationId::GetObject, &lost), "ALLOW: a GET");
    for op in [
        S3OperationId::PutObject,
        S3OperationId::DeleteObject,
        S3OperationId::CopyObject,
        S3OperationId::UploadPart,
        S3OperationId::HeadObject,
    ] {
        assert!(!may_advance(op, &lost), "{op:?} never advances");
    }
    assert!(
        !may_advance(S3OperationId::GetObject, &after),
        "a loss after an answer byte never advances"
    );
}

/// S4.32 S3b: [`d503_run_with`]'s tweak for the INV-S3-19 tests: the live holder serves the version in windows of
/// `lens` bytes (their sum is the object's length, as `StreamEnd` still says), and its connection is cut right after
/// window `cut_after` (0-based) is sent: storage lost mid-stream, after the lb has put bytes on the client connection.
fn s432b_cut(lens: &'static [usize], cut_after: u32) -> impl FnOnce(Script) -> Script {
    use nv_stx_rpc::proto::exec as px;
    use nv_stx_transport::local_ipc::channel::{Crc32c, WindowCrc as _};
    use prost::Message as _;
    move |mut sc| {
        let inner = sc.events.take().expect("harness: the GET's events");
        sc.events = Some(Arc::new(move |m| {
            let windows = || {
                let mut at = 0;
                lens.iter()
                    .enumerate()
                    .map(|(seq, &len)| {
                        let bytes = SERVED_BYTES[at..at + len].to_vec();
                        let w = px::StreamEvent {
                            event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                                seq: seq as u32,
                                logical_offset: at as u64,
                                len: len as u32,
                                crc32c: Crc32c.crc32c(&bytes),
                                window: bytes,
                            })),
                        }
                        .encode_to_vec();
                        at += len;
                        w
                    })
                    .collect::<Vec<_>>()
            };
            inner(m)
                .into_iter()
                .flat_map(|bytes| {
                    let e =
                        px::StreamEvent::decode(bytes.as_slice()).expect("harness: a StreamEvent");
                    match e.event {
                        Some(px::stream_event::Event::WindowPosted(_)) => windows(),
                        _ => vec![bytes],
                    }
                })
                .collect()
        }));
        // the events sent: Accepted, then the windows up to and including `cut_after`
        sc.cut_after_events = Some(cut_after + 2);
        sc
    }
}

/// S4.32 S3b: the run's one answer ended after the head with exactly `body` on the connection: status 200 (the head
/// went out), the stream aborted (terminated, not completed) with the transport loss, the connection not reused, and
/// no byte after `body` (no other holder's bytes spliced in); holder 2 was never sent anything.
fn s432b_terminated_after(run: &D503Run, body: &[u8], what: &str) {
    let (a, written) = &run.answers[0];
    assert_eq!(a.response.status, 200, "{what}: the head went out");
    assert_eq!(
        a.streamed,
        Some(Streamed::Aborted { client_gone: false }),
        "{what}: the stream is terminated, not completed"
    );
    assert_eq!(
        a.code,
        err::ERR_TRANSPORT_LOST,
        "{what}: the loss is surfaced"
    );
    assert!(!a.keep_alive, "{what}: the connection is aborted");
    let head_end = written
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap_or_else(|| panic!("{what}: a response head on the connection"));
    assert_eq!(
        &written[head_end..],
        body,
        "{what}: exactly holder 1's bytes so far after the head, nothing spliced after them"
    );
    assert_eq!(
        run.dead_opens, 0,
        "{what}: holder 2 is never sent anything after the first byte"
    );
}

/// S4.32 S3b DENY (SEAM-07 INV-S3-19, case a): holder 1's session is lost right after the 200 head went to the client
/// (with the first window, the earliest the lb writes the head). No advance: the response ends there, holder 2 (an
/// unmarked session, so it would be picked) is never opened, and no other holder's bytes follow.
#[test]
fn s432_s3b_a_transport_loss_right_after_the_head_never_advances() {
    let (holder1, holder2) = (s432_instance(0xC1), s432_instance(0xC2));
    // windows of 1 and 4 bytes, cut after the second: the lb wrote the head and the first window when it arrived
    let run = d503_run_with(
        "s432b-after-head",
        s432b_plan(vec![holder1, holder2]),
        holder1,
        vec![(0, D503Place::Live), (1, D503Place::Dead(holder2))],
        Vec::new(),
        None,
        1,
        2,
        s432b_cut(&[1, 4], 1),
    );
    s432b_terminated_after(&run, &SERVED_BYTES[..1], "lost right after the head");
}

/// S4.32 S3b DENY (SEAM-07 INV-S3-19, case b): holder 1's session is lost mid-body, after three body bytes went to the
/// client. No advance and no splice: the response ends short, holder 2 is never opened, and nothing follows the three
/// bytes.
#[test]
fn s432_s3b_a_transport_loss_mid_body_never_advances() {
    let (holder1, holder2) = (s432_instance(0xC1), s432_instance(0xC2));
    // windows of 2, 1, 1 and 1 bytes, cut after the third: the lb wrote the head and the first two windows
    let run = d503_run_with(
        "s432b-mid-body",
        s432b_plan(vec![holder1, holder2]),
        holder1,
        vec![(0, D503Place::Live), (1, D503Place::Dead(holder2))],
        Vec::new(),
        None,
        1,
        2,
        s432b_cut(&[2, 1, 1, 1], 2),
    );
    s432b_terminated_after(&run, &SERVED_BYTES[..3], "lost mid-body");
}

/// S2.7 B3 (OD-EXT-04 (a)): the lb's pool is its own slots only. DENY: root, every storage slot and the uids next to
/// the lb range have no unit, so no systemctl call is ever made for them. ALLOW: both edges name their
/// `nvstx-lbworker@` unit and a broker socket under `/run/nv-stx/lbworkers`.
#[cfg(feature = "dev-worker")]
#[test]
fn the_lb_worker_pool_is_the_lb_slots_only() {
    use crate::pipeline::put_admit::LB_POOL;
    for uid in [0, 1_000_000, 1_001_023, 1_065_535, 1_069_632, u32::MAX] {
        assert_eq!(LB_POOL.unit(uid), None, "{uid}");
    }
    for uid in [1_065_536_u32, 1_069_631] {
        assert_eq!(
            LB_POOL.unit(uid),
            Some(format!("nvstx-lbworker@{uid}.service"))
        );
        assert_eq!(
            LB_POOL.socket(uid),
            std::path::PathBuf::from(format!("/run/nv-stx/lbworkers/{uid}.sock"))
        );
    }
}

/// WP-D3-20 task 1: `reqs` answered on one pipeline carrying `metering`, then one cut of it; the answers, the double
/// and the sealed checkpoints' series as (bucket, principal, meter ordinal, delta), read back through
/// `evidence::decode`.
#[allow(clippy::type_complexity)]
fn answers_metered(
    tag: &str,
    d: Double,
    metering: Arc<super::metering::LbMetering>,
    reqs: Vec<Vec<u8>>,
) -> (
    Vec<Answer>,
    Arc<Double>,
    Vec<(NamespaceId, Vec<(Vec<u8>, Vec<u8>, u32, u64)>)>,
) {
    let d = Arc::new(d);
    let (c, storage) = case(tag);
    let sc = script(&storage, &d);
    let m = Arc::clone(&metering);
    let (out, _, _) = with_streams(&c, storage, sc, async move |client| {
        let mut p = pipeline(directory(NAME), true, client);
        p.metering = super::metering::MeterSlot::fixed(Some(m));
        let mut out = Vec::new();
        let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
        for head in reqs {
            let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
            out.push(
                Box::pin(p.answer(
                    &facts(NAME),
                    &head,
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
    let sealed = metering
        .cut(false, true)
        .into_iter()
        .map(|s| {
            let series = s
                .parts
                .iter()
                .flat_map(
                    |b| match nv_stx_billing::evidence::decode(b).expect("decodes").body {
                        Some(nv_stx_billing::evidence::Body::Counter(c)) => c.series,
                        other => panic!("{other:?}"),
                    },
                )
                .map(|x| (x.bucket_id, x.principal_id, x.meter_ordinal, x.delta))
                .collect();
            (s.namespace, series)
        })
        .collect();
    (out, d, sealed)
}

fn metered(tag: &str) -> Arc<super::metering::LbMetering> {
    let dir = std::env::temp_dir().join(format!("nvstx-lb-pmeter-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let m = crate::config::MeteringConfig {
        producer_id: nv_stx_types::id::ProducerId::from_bytes([0x3C; 16]).unwrap(),
        producer_index: 0,
    };
    Arc::new(super::metering::LbMetering::open(m, &dir, None).expect("producer"))
}

/// CT-BIL-25 (unit part, SEAM-25 §3.7) through `Pipeline::answer`: the owner's HeadBucket (200) and HeadBucket of an
/// absent bucket (an authenticated 404) count once each under `requests.other`, attributed to namespace A, the owner and
/// (for the 200) the bucket authorization resolved. DENY: a wrong signature (403 before SigV4 verified), another
/// member's refused HeadBucket (403 at authorization) and an authorized GET answered 503 (no EXEC client) count nothing.
/// One RequestId is one add although answering it took several META calls (an internal re-dispatch is never counted).
#[test]
fn ct_bil_25_requests_are_counted_once_at_the_terminal_response() {
    let m = metered("rule");
    let (a, d, sealed) = answers_metered(
        "p-meter-rule",
        world(),
        Arc::clone(&m),
        vec![
            signed("HEAD", "/own", &[]),
            signed_at("HEAD", NAME, "/own", &[], OWNER_KEY, "not-the-secret", 0),
            signed_at("HEAD", NAME, "/own", &[], OTHER_KEY, OTHER_SECRET, 0),
            signed("HEAD", "/nowhere", &[]),
            signed("GET", "/own/k", &[]),
        ],
    );
    assert_eq!((a[0].response.status, a[0].stage), (200, Stage::Served));
    assert_eq!(a[1].response.status, 403);
    assert_eq!((a[2].response.status, a[2].stage), (403, Stage::Authz));
    assert_eq!((a[3].response.status, a[3].stage), (404, Stage::Authz));
    assert_eq!(a[4].response.status, 503);
    drop(d);
    let ns_a = NamespaceId::from_bytes(A).unwrap();
    assert_eq!(sealed.len(), 1, "one checkpoint, namespace A's: {sealed:?}");
    let (ns, mut series) = sealed.into_iter().next().unwrap();
    assert_eq!(ns, ns_a);
    series.sort();
    let other = u32::from(nv_stx_billing::request_class::OTHER.0);
    let mut want = vec![
        (Vec::new(), OWNER.to_vec(), other, 1),
        (
            double::bucket_id(&A, b"own").to_vec(),
            OWNER.to_vec(),
            other,
            1,
        ),
    ];
    want.sort();
    assert_eq!(series, want, "two counted responses, each once");

    // one request, several internal META calls, one add
    let m = metered("one");
    let (a, d, sealed) = answers_metered(
        "p-meter-one",
        world(),
        Arc::clone(&m),
        vec![signed("HEAD", "/own", &[])],
    );
    assert_eq!(a[0].response.status, 200);
    assert!(
        d.seen.lock().unwrap().len() >= 2,
        "harness: the request took several META calls"
    );
    assert_eq!(sealed.len(), 1);
    assert_eq!(
        sealed[0].1.iter().map(|s| s.3).sum::<u64>(),
        1,
        "one add per RequestId"
    );
}

/// S4.20 slice 1, the lb half of `AppendMeterCheckpoint` end to end (XO Q8; the storage half replays the same golden in
/// nv-stx-storage `meta_host/tests_meter.rs`): a real signed HeadBucket is counted by the producer on the pipeline,
/// cut, and flushed by the appender over a real session to the in-process storage double, which negotiated bit 14 with
/// the lb's HELLO (the lb offers it because its producer appends). The double captures the exact method-7 request body
/// and answers `Committed`; the test asserts the acknowledge, and that the captured body BYTE-EQUALS the pinned golden
/// `append-meter-checkpoint-lb-capture`, laid by the independent reference `tools/fixture-ref/md_lb_adapter.py` from
/// the field values alone. Deterministic: producer 0x4D at index 7, epoch (5 << 32) | 0x1234abcd, seq 1, the pinned
/// clock (1,800,000,000,000 ms qualified at open, one period later at the cut, 60,000 monotonic ms).
#[test]
fn s420_the_lb_appends_a_counted_request_as_the_pinned_golden() {
    let d = Arc::new(world());
    let (mut c, storage) = case("p-meter-append");
    c.inputs = c.inputs.with_meter_checkpoint();
    let mut sc = script(&storage, &d);
    sc.meter_checkpoint = true;
    let t0: i64 = 1_800_000_000_000;
    let pinned: super::metering::Pinned = Arc::new(std::sync::Mutex::new((t0, 1, 0)));
    let m = Arc::new(
        super::metering::LbMetering::open_pinned(
            crate::config::MeteringConfig {
                producer_id: nv_stx_types::id::ProducerId::from_bytes([0x4D; 16]).unwrap(),
                producer_index: 7,
            },
            nv_stx_billing::producer::ProducerEpoch {
                boot_seq: 5,
                boot_nonce: 0x1234_ABCD,
            },
            Arc::clone(&pinned),
        )
        .expect("producer"),
    );
    let mm = Arc::clone(&m);
    let pin = Arc::clone(&pinned);
    let ((status, sealed, flushed), _, report) =
        with_streams(&c, storage, sc, async move |client| {
            let mut p = pipeline(directory(NAME), true, client);
            assert!(mm.attach_manual(
                Arc::new(super::metering::append::MetaSink {
                    meta: p.meta.clone(),
                    endpoints: p.endpoints.clone(),
                    config_generation: p.config_generation,
                }),
                tokio::runtime::Handle::current(),
            ));
            p.metering = super::metering::MeterSlot::fixed(Some(Arc::clone(&mm)));
            let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
            let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
            let a = Box::pin(p.answer(
                &facts(NAME),
                &signed("HEAD", "/own", &[]),
                Root::unsampled(mint()),
                deadline,
                false,
                &mut conn,
            ))
            .await;
            // one period later on the pinned clock
            *pin.lock().unwrap() = (t0 + 60_000, 1, 60_000);
            let sealed = mm.cut(false, true);
            let flushed = mm.flush().await;
            (a.response.status, sealed, flushed)
        });
    assert_eq!(status, 200, "the HeadBucket is served and counted");
    assert_eq!(sealed.len(), 1, "one checkpoint, namespace A's");
    assert_eq!(
        (flushed.committed, flushed.kept, flushed.rejected),
        (1, 0, 0)
    );
    let ns_a = NamespaceId::from_bytes(A).unwrap();
    assert!(
        m.set().unappended(ns_a).is_empty(),
        "acknowledged after Committed"
    );
    let bodies = d.meter_bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1, "one method-7 request");
    // the envelope bound the checkpoint's own namespace and declared bit 14 required (the acceptor's own decode)
    let seen: Vec<_> = report.meta.iter().filter(|s| s.method == 7).collect();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].namespace, A.to_vec());
    assert_eq!(
        seen[0].refused, None,
        "the acceptor's validate_meta_envelope"
    );
    assert!(
        seen[0]
            .required
            .is_some_and(|r| r.contains(nv_stx_rpc::features::Feature::META_METER_CHECKPOINT)),
        "bit 14 declared required"
    );
    let golden = double::md_golden("append-meter-checkpoint-lb-capture");
    assert_eq!(
        bodies[0],
        golden,
        "the lb's captured body is the pinned golden byte for byte; captured hex: {}",
        bodies[0]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
}

// ---- S4.21 5b-2b: the product wiring (`metering::own::start`) over a real session to the storage double -------------

/// Fast pacing: 10 ms doubling to 40 ms, watched every 5 ms, a lasting refusal 3 in a row over 30 ms.
const OWN_FAST: super::metering::own::Timing = super::metering::own::Timing {
    first: Duration::from_millis(10),
    max: Duration::from_millis(40),
    watch: Duration::from_millis(5),
    refusals: 3,
    refusal_span: Duration::from_millis(30),
};

/// Waits (bounded, 10 s) until `cond` holds.
async fn own_until(what: &str, mut cond: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(
            std::time::Instant::now() < end,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// One signed HeadBucket of the owner through `p`: its status.
async fn own_head(p: &Pipeline) -> u16 {
    let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
    let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
    Box::pin(p.answer(
        &facts(NAME),
        &signed("HEAD", "/own", &[]),
        Root::unsampled(mint()),
        deadline,
        false,
        &mut conn,
    ))
    .await
    .response
    .status
}

/// The producer state directory of one test.
fn own_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nvstx-lb-pown-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// S4.21 5b-2b, fail closed: the product wiring over a storage that keeps answering method 15 `BIL_EVIDENCE_REJECTED`
/// (the lb is not assigned yet): no producer is installed, the owner's HeadBucket is still served 200 (no request
/// waits on metering), and no checkpoint is appended. Every method-15 envelope passed the acceptor's own
/// `validate_meta_envelope` (no scope).
#[test]
fn s421_product_wiring_no_answer_no_metering_and_s3_still_served() {
    let d = Arc::new(world());
    let (mut c, storage) = case("p-own-none");
    c.inputs = c.inputs.with_meter_checkpoint();
    let mut sc = script(&storage, &d);
    sc.meter_checkpoint = true;
    let dd = Arc::clone(&d);
    let dir = own_dir("none");
    let ((status, installed), _, report) = with_streams(&c, storage, sc, async move |client| {
        let mut p = pipeline(directory(NAME), true, client);
        p.metering = super::metering::own::start(
            p.meta.clone(),
            p.endpoints.clone(),
            p.config_generation,
            None,
            dir,
            true,
            OWN_FAST,
        );
        own_until("two asks", || dd.calls(double::OWN_METER_PRODUCER) >= 2).await;
        let status = own_head(&p).await;
        (status, p.metering.get().is_some())
    });
    assert_eq!(status, 200, "served without a producer");
    assert!(!installed, "no producer before an answer");
    assert_eq!(
        d.calls(double::APPEND_METER_CHECKPOINT),
        0,
        "nothing appended"
    );
    let asks: Vec<_> = report.meta.iter().filter(|s| s.method == 15).collect();
    assert!(asks.len() >= 2);
    assert!(asks.iter().all(|s| s.refused.is_none()), "{asks:?}");
}

/// S4.21 5b-2b, the S4.20 gate (XO, 17 November 2026; `metering.append` off, the default): the product wiring still
/// asks method 15 and installs the answered producer, which counts the owner's HeadBucket (its cut seals one checkpoint
/// of namespace A), but sends no method 7: the checkpoint is sealed, inspected and discarded (owner ruling B1).
#[test]
fn s421_product_wiring_with_append_off_counts_but_never_appends() {
    let d = Arc::new(world());
    d.own_answers.lock().unwrap().push(Ok(([0x5D; 16], 2)));
    let (mut c, storage) = case("p-own-off");
    c.inputs = c.inputs.with_meter_checkpoint();
    let mut sc = script(&storage, &d);
    sc.meter_checkpoint = true;
    let dir = own_dir("off");
    let ((status, id, appends, sealed), _, _) =
        with_streams(&c, storage, sc, async move |client| {
            let mut p = pipeline(directory(NAME), true, client);
            p.metering = super::metering::own::start(
                p.meta.clone(),
                p.endpoints.clone(),
                p.config_generation,
                None,
                dir,
                false,
                OWN_FAST,
            );
            own_until("the producer", || p.metering.get().is_some()).await;
            let m = p.metering.get().unwrap();
            let status = own_head(&p).await;
            let sealed = m.cut(false, true);
            // a flush, were one attached, runs on the runtime: give it the chance
            tokio::time::sleep(Duration::from_millis(50)).await;
            (
                status,
                *m.producer_id().as_bytes(),
                m.appends(),
                sealed
                    .iter()
                    .map(|s| (s.namespace, s.series))
                    .collect::<Vec<_>>(),
            )
        });
    assert_eq!(status, 200);
    assert_eq!(id, [0x5D; 16], "the answered producer");
    assert!(!appends, "no appender with metering.append off");
    assert_eq!(
        sealed,
        vec![(NamespaceId::from_bytes(A).unwrap(), 1)],
        "the request was counted"
    );
    assert_eq!(
        d.calls(double::OWN_METER_PRODUCER),
        1,
        "asked once, answered"
    );
    assert_eq!(d.calls(double::APPEND_METER_CHECKPOINT), 0, "no method 7");
}

/// S4.21 5b-2b end to end over the product wiring: method 15 refused once (not assigned yet), then answered producer
/// 0x5E at index 3. A counted HeadBucket's checkpoint is appended with that producer (kind `LbRelay`). The double then
/// refuses 0x5E's appends `BIL_EVIDENCE_REJECTED` (superseded by a racing storage node): after three refusals over the
/// refusal span the lb asks again, is answered 0x5F at index 4, and the next checkpoint goes out with 0x5F.
#[test]
fn s421_product_wiring_appends_with_the_answered_producer_and_switches_on_lasting_refusals() {
    use nv_stx_metadata::lb_adapter::wire::decode_append_meter_checkpoint;
    let d = Arc::new(world());
    d.own_answers.lock().unwrap().extend([
        Err(nv_stx_errors::bil::BIL_EVIDENCE_REJECTED),
        Ok(([0x5E; 16], 3)),
        Ok(([0x5F; 16], 4)),
    ]);
    let (mut c, storage) = case("p-own-switch");
    c.inputs = c.inputs.with_meter_checkpoint();
    let mut sc = script(&storage, &d);
    sc.meter_checkpoint = true;
    let dd = Arc::clone(&d);
    let dir = own_dir("switch");
    let ((statuses, accepted), _, report) = with_streams(&c, storage, sc, async move |client| {
        let bodies = || dd.meter_bodies.lock().unwrap().len();
        let mut p = pipeline(directory(NAME), true, client);
        p.metering = super::metering::own::start(
            p.meta.clone(),
            p.endpoints.clone(),
            p.config_generation,
            None,
            dir,
            true,
            OWN_FAST,
        );
        own_until("the first producer", || p.metering.get().is_some()).await;
        let first = p.metering.get().unwrap();
        // 0x5E's first append is accepted ...
        let mut statuses = vec![own_head(&p).await];
        first.cut(false, true);
        own_until("the first append", || bodies() >= 1).await;
        own_until("its acknowledge", || {
            first
                .set()
                .unappended(NamespaceId::from_bytes(A).unwrap())
                .is_empty()
        })
        .await;
        let accepted = !first.refused_long(1, Duration::ZERO);
        // ... then refused: three in a row over the span
        dd.meter_refused.lock().unwrap().push([0x5E; 16]);
        for n in 2..=4 {
            statuses.push(own_head(&p).await);
            first.cut(false, true);
            own_until("a refused append", || bodies() >= n).await;
            tokio::time::sleep(Duration::from_millis(16)).await;
        }
        own_until("the new producer", || {
            p.metering
                .get()
                .is_some_and(|m| m.producer_id().as_bytes() == &[0x5F; 16])
        })
        .await;
        drop(first);
        let second = p.metering.get().unwrap();
        statuses.push(own_head(&p).await);
        let before = bodies();
        second.cut(false, true);
        own_until("the new producer's append", || bodies() > before).await;
        (statuses, accepted)
    });
    assert!(statuses.iter().all(|s| *s == 200), "{statuses:?}");
    assert!(accepted, "the first append was accepted");
    let sent: Vec<_> = d
        .meter_bodies
        .lock()
        .unwrap()
        .iter()
        .map(|b| decode_append_meter_checkpoint(b).expect("an append"))
        .collect();
    let lb_relay = nv_stx_billing::producer::ProducerKind::LbRelay.code();
    assert!(sent.iter().all(|r| r.producer_kind == lb_relay));
    let by = |id: u8| -> Vec<u16> {
        sent.iter()
            .filter(|r| r.producer_id.as_bytes() == &[id; 16])
            .map(|r| r.producer_index)
            .collect()
    };
    assert!(by(0x5E).len() >= 4, "{sent:?}");
    assert!(by(0x5E).iter().all(|i| *i == 3), "the answered index");
    let last = sent.last().unwrap();
    assert_eq!(
        (last.producer_id.as_bytes(), last.producer_index),
        (&[0x5F; 16], 4),
        "the appends switched to the new producer"
    );
    assert_eq!(
        d.calls(double::OWN_METER_PRODUCER),
        3,
        "refused, answered, re-asked"
    );
    assert!(
        report
            .meta
            .iter()
            .filter(|s| s.method == 15)
            .all(|s| s.refused.is_none() && s.namespace.is_empty()),
        "every method-15 envelope unscoped and valid"
    );
}

/// B3 (SEAM-25 §3.22.1 row 2, §3.22.4) through `Pipeline::answer`: with namespace A's counter reserve full, the owner's
/// HeadBucket is still served 200 (never refused while metering is disabled), and namespace A's existing series keep
/// counting. B2: the same request on a pipeline with no producer is served alike and nothing exists to count it.
#[test]
fn b3_a_full_reserve_never_refuses_a_request() {
    let m = metered("full");
    let ns_a = NamespaceId::from_bytes(A).unwrap();
    let owner = PrincipalId::from_bytes(OWNER).unwrap();
    for b in
        0..u16::try_from(nv_stx_billing::producer::CounterLimits::DEFAULT.per_namespace).unwrap()
    {
        let [hi, lo] = b.to_be_bytes();
        let mut id = [0x77u8; 16];
        id[0] = hi;
        id[1] = lo;
        m.count(
            &super::metering::MeterFacts {
                namespace: Some(ns_a),
                principal: Some(owner),
                bucket: Some(nv_stx_types::id::BucketId::from_bytes(id).unwrap()),
            },
            Some(S3OperationId::GetObject),
            Stage::Served,
            200,
        );
    }
    let (a, _, _) = answers_metered(
        "p-meter-full",
        world(),
        Arc::clone(&m),
        vec![signed("HEAD", "/own", &[])],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage),
        (200, Stage::Served),
        "PRESERVE: served although the reserve is full"
    );
    // B2: no producer, the same answer
    let (b, _) = one("p-meter-none", world(), signed("HEAD", "/own", &[]));
    assert_eq!((b.response.status, b.stage), (200, Stage::Served));
}

// ---- S4.22 task 2 slice 1a: per-namespace S3 request metrics (SEAM-18 §3.11) ---------------------------------------

/// The owner's bucket in namespace B in [`answers_measured`].
const B_BUCKET: &str = "bee";

/// The alias of namespace B in [`two_namespaces`].
fn alias_b() -> String {
    format!("x.{NAME}")
}

/// A directory binding [`NAME`] to namespace A and [`alias_b`] to namespace B.
fn two_namespaces() -> EndpointDirectory {
    let a = endpoint_file(NAME, A);
    let b = endpoint_file(&alias_b(), B);
    let table = &b[b.find("[[endpoint]]").expect("a table")..];
    let d = EndpointDirectory::parse(&format!("{a}\n{table}")).expect("two endpoints load");
    assert_eq!(d.len(), 2, "harness: two endpoints");
    d
}

/// `reqs` (SNI, head) answered in order on one pipeline over [`two_namespaces`], with an EXEC pool whose storage serves
/// a GET ([`get_serving_script`]) and namespace B also holds the owner's bucket [`B_BUCKET`] (a valid S3 name, unlike
/// the fixture's `b`); the answers and the pipeline's S3 request metric snapshot after the last.
fn answers_measured(
    tag: &str,
    reqs: Vec<(String, Vec<u8>)>,
) -> (Vec<Answer>, super::s3_metrics::Snapshot) {
    let mut w = world().serving_plan();
    w.buckets.push((B, B_BUCKET.as_bytes().to_vec(), OWNER));
    let d = Arc::new(w);
    let (c, storage) = case(tag);
    let sc = get_serving_script(&storage, &d);
    let ((a, snap), held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(two_namespaces(), true, client.clone());
            p.exec = super::exec::ExecPool::new(vec![super::exec::ExecClient::new(client, peer)]);
            assert!(p.exec.is_some(), "harness: an EXEC pool");
            let mut out = Vec::new();
            for (sni, head) in reqs {
                let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
                let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
                out.push(
                    Box::pin(p.answer(
                        &facts(&sni),
                        &head,
                        Root::unsampled(mint()),
                        deadline,
                        false,
                        &mut conn,
                    ))
                    .await,
                );
            }
            (out, p.s3_metrics.snapshot())
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    (a, snap)
}

/// Every sample of `n`'s one family as ((op, outcome), count, sum).
fn measured(n: &super::s3_metrics::NamespaceSnapshot) -> Vec<((String, String), u64, f64)> {
    assert_eq!(n.families.len(), 1);
    n.families[0]
        .samples
        .iter()
        .map(|s| {
            assert_eq!(s.scope, n.scope(), "every sample in its namespace's scope");
            let label = |k: &str| {
                s.labels
                    .iter()
                    .find(|(x, _)| *x == k)
                    .map(|(_, v)| v.clone())
                    .unwrap()
            };
            match &s.value {
                nv_stx_telemetry::export::prometheus::Value::Histogram { buckets, sum } => {
                    ((label("op"), label("outcome")), buckets.iter().sum(), *sum)
                }
                other => panic!("{other:?}"),
            }
        })
        .collect()
}

/// S4.22 task 2 slice 1a through `Pipeline::answer`: the owner's served GetObject in namespace A is A's
/// `{op=GetObject,outcome=ok}` with `_count` 1 and a positive sum; namespace B's HeadBucket moves only B; another
/// member's HeadBucket refused at authorization (403, namespace verified) is A's `denied`. Not recorded: a wrong
/// signature (403 before SigV4 verified: no namespace) and an SNI no endpoint binds (421). A's snapshot renders under
/// `Namespace(A)` with no B sample, and B's family is refused there.
#[test]
fn s422_requests_are_recorded_per_namespace_with_op_and_outcome() {
    use nv_stx_telemetry::export::prometheus::{ExportScope, RenderError, render};
    let (a, snap) = answers_measured(
        "p-s3-metrics",
        vec![
            (NAME.to_owned(), get_own()),
            (
                alias_b(),
                signed_at(
                    "HEAD",
                    &alias_b(),
                    &format!("/{B_BUCKET}"),
                    &[],
                    FOREIGN_KEY,
                    SECRET,
                    0,
                ),
            ),
            (
                NAME.to_owned(),
                signed_at("GET", NAME, "/own/k", &[], OWNER_KEY, "not-the-secret", 0),
            ),
            (
                NAME.to_owned(),
                signed_at("HEAD", NAME, "/own", &[], OTHER_KEY, OTHER_SECRET, 0),
            ),
            ("nowhere.invalid".to_owned(), get_own()),
        ],
    );
    assert_eq!(
        (a[0].response.status, a[0].stage, a[0].op),
        (200, Stage::Served, Some(S3OperationId::GetObject)),
        "harness: the owner's GET is served: {:?}",
        a[0].code.name()
    );
    assert_eq!(
        (a[1].response.status, a[1].op),
        (200, Some(S3OperationId::HeadBucket)),
        "harness: B's HeadBucket is served: {:?} {:?}",
        a[1].stage,
        a[1].code.name()
    );
    assert_eq!(
        (a[2].response.status, a[2].stage),
        (403, Stage::Authn),
        "harness: the wrong signature is refused before SigV4 verified"
    );
    assert_eq!(
        (a[3].response.status, a[3].stage),
        (403, Stage::Authz),
        "harness: the member's HeadBucket is refused after it verified"
    );
    assert_eq!((a[4].response.status, a[4].stage), (421, Stage::Endpoint));

    let ns_a = NamespaceId::from_bytes(A).unwrap();
    let ns_b = NamespaceId::from_bytes(B).unwrap();
    let held: Vec<NamespaceId> = snap.namespaces.iter().map(|n| n.namespace).collect();
    assert_eq!(held, vec![ns_a, ns_b], "only the two verified namespaces");
    assert_ne!(snap.epoch, 0, "the snapshot carries its epoch");

    // A: the served GET (ok) and the member's refusal (denied); the wrong signature and the 421 nowhere
    let mut got_a = measured(&snap.namespaces[0]);
    got_a.sort_by(|x, y| x.0.cmp(&y.0));
    let keys_a: Vec<_> = got_a.iter().map(|x| (x.0.clone(), x.1)).collect();
    assert_eq!(
        keys_a,
        vec![
            (("GetObject".to_owned(), "ok".to_owned()), 1),
            (("HeadBucket".to_owned(), "denied".to_owned()), 1),
        ]
    );
    assert!(
        got_a.iter().all(|x| x.2 > 0.0),
        "each sum is the request's positive duration: {got_a:?}"
    );
    // B: its HeadBucket only
    let got_b = measured(&snap.namespaces[1]);
    assert_eq!(got_b.len(), 1, "{got_b:?}");
    assert_eq!(
        (got_b[0].0.clone(), got_b[0].1),
        (("HeadBucket".to_owned(), "ok".to_owned()), 1)
    );

    // A's exposition: rendered under A only, holding A's series and none of B's
    let scope_a = ExportScope::Namespace(ns_a.to_text());
    assert_eq!(snap.namespaces[0].scope(), scope_a);
    let text = render(&scope_a, &snap.namespaces[0].families).unwrap();
    assert!(
        text.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 1\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"HeadBucket\",outcome=\"denied\"} 1\n"
        ),
        "{text}"
    );
    assert!(
        !text.contains("op=\"HeadBucket\",outcome=\"ok\""),
        "no B series: {text}"
    );
    // DENY: B's family under A's scope is refused as a whole
    assert_eq!(
        render(&scope_a, &snap.namespaces[1].families),
        Err(RenderError::ForeignScope {
            metric: nv_stx_telemetry::metric::metrics::S3_REQUEST_DURATION_SECONDS.name
        })
    );
}

/// S4.22 task 2 slice 1b end to end, in process: a real served GetObject in namespace A and a HeadBucket in namespace B
/// through `Pipeline::answer` → the recorder's snapshot → the lb's SCC session (`crate::scc`) → the agent's session code
/// (`SccSession::namespace_metrics`, the registry rebuild) → A renders its `_count` 1 and no B series.
#[test]
fn s422_slice1b_a_served_request_reaches_the_agent_over_the_scc() {
    use nv_stx_mgmt_api::scc::{Role, SccSession};
    use nv_stx_telemetry::export::prometheus::{ExportScope, render};
    let (a, snap) = answers_measured(
        "p-s3-metrics-scc",
        vec![
            (NAME.to_owned(), get_own()),
            (
                alias_b(),
                signed_at(
                    "HEAD",
                    &alias_b(),
                    &format!("/{B_BUCKET}"),
                    &[],
                    FOREIGN_KEY,
                    SECRET,
                    0,
                ),
            ),
        ],
    );
    assert_eq!(
        (a[0].response.status, a[1].response.status),
        (200, 200),
        "harness"
    );
    let launch = crate::scc::tests::launch();
    let mut bridge = crate::scc::tests::Bridge::new(&launch, &snap);
    let mut s = SccSession::open(&mut bridge, &crate::scc::tests::token(), Role::Lb).unwrap();
    let got = s.namespace_metrics([0x51; 16]).unwrap();
    assert_eq!(got.epoch, snap.epoch);
    let (ns_a, ns_b) = (
        NamespaceId::from_bytes(A).unwrap(),
        NamespaceId::from_bytes(B).unwrap(),
    );
    let text = render(
        &ExportScope::Namespace(ns_a.to_text()),
        &got.namespaces[&ns_a],
    )
    .unwrap();
    assert!(
        text.contains(
            "nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 1\n"
        ),
        "{text}"
    );
    assert!(!text.contains("HeadBucket"), "no B series: {text}");
    assert!(got.namespaces.contains_key(&ns_b), "B crossed too, under B");
}

// ---- S3.5 slice 3a: lineage versions fail closed on every lb read path (SEAM-16 INV-EXT-27) -----------------------

/// DENY the refusal: `EXT_LINEAGE_DENIED` rendered 403, with the S3 code `AccessDenied` where there is a body.
fn assert_lineage_denied(a: &Answer, what: &str) {
    assert_eq!(
        (
            a.response.status,
            a.code == nv_stx_errors::ext::EXT_LINEAGE_DENIED
        ),
        (403, true),
        "DENY {what}: got {:?}",
        a.code.name()
    );
}

/// HEAD. DENY: a lineage version's HEAD is 403 with no body (its plan's length, ETag and metadata never rendered).
/// ALLOW: an ordinary version's HEAD is served. Both ResolveReads were lineage-aware.
#[test]
fn s35_a_lineage_versions_head_is_403_and_an_ordinary_head_is_served() {
    let (a, d) = one(
        "lin-head",
        world().serving_lineage_plan(false),
        signed("HEAD", "/own/k", &[]),
    );
    assert_lineage_denied(&a, "a lineage version's HEAD");
    assert!(a.head_only && a.response.body.is_empty());
    assert_eq!(a.response.header("etag"), None, "nothing from the plan");
    assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true]);
    let (a, d) = one(
        "lin-head-ok",
        world().serving_plan(),
        signed("HEAD", "/own/k", &[]),
    );
    assert_head_served(&a, "ALLOW an ordinary HEAD");
    assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true]);
}

/// GET from the plan (`versionId=null` takes the resolved path). DENY: a lineage version's zero-length GET (answered
/// from the plan alone, never reaching storage) and its GET with bytes are 403 `AccessDenied`, no object byte written.
/// ALLOW: an ordinary zero-length GET is 200 with an empty body, and an ordinary GET is served its bytes.
#[test]
fn s35_a_lineage_versions_get_is_403_and_an_ordinary_get_is_served() {
    let get = || {
        signed_query_at(
            "GET",
            NAME,
            "/own/k",
            "versionId=null",
            &[],
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    let w = || Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    for (empty, what) in [(true, "zero-length"), (false, "5-byte")] {
        let d = world().serving_lineage_plan(empty);
        let (a, _, written) = one_served_get_on("lin-get", d, w(), get());
        assert_lineage_denied(&a, what);
        assert_eq!(s3_code(&a), "AccessDenied", "{what}");
        assert!(!written.ends_with(SERVED_BYTES), "{what}: no object byte");
    }
    let (a, _, _) = one_served_get_on("lin-get-empty-ok", world().serving_empty_plan(), w(), get());
    assert_eq!(a.response.status, 200, "ALLOW: {:?}", a.code.name());
    assert!(a.response.body.is_empty());
    let (a, _, written) = one_served_get_on("lin-get-ok", world().serving_plan(), w(), get());
    assert_eq!(a.response.status, 200, "ALLOW: {:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES));
}

/// COPY source. DENY: a lineage source, zero-length or not, is 403 `AccessDenied` at its resolution, before any read.
/// ALLOW: an ordinary source is authorized (this harness has no EXEC session, so it stops at 503 after the resolution).
#[test]
fn s35_a_lineage_copy_source_is_403_and_an_ordinary_source_is_authorized() {
    for empty in [true, false] {
        let (a, d) = one(
            "lin-copy",
            world().serving_lineage_plan(empty),
            copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst"),
        );
        assert_lineage_denied(&a, "a lineage COPY source");
        assert_refused(&a, 403, "AccessDenied", "a lineage COPY source");
        assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true]);
    }
    let (a, _) = one(
        "lin-copy-ok",
        world().serving_plan(),
        copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst"),
    );
    assert_authorized(&a, "ALLOW an ordinary COPY source");
}

/// DELETE is not a read: a lineage version's key DELETE and its named-version DELETE are dispatched and answered 204,
/// on a plan CP-019 gave because the lb asked lineage-aware.
#[test]
fn s35_a_lineage_versions_delete_is_not_blocked() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let t =
        VersionToken::of(nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap());
    let q = format!("versionId={}", PublicVersionId::Versioned(t));
    for head in [
        signed("DELETE", "/own/k", &[]),
        signed_query_at("DELETE", NAME, "/own/k", &q, &[], OWNER_KEY, SECRET, 0),
    ] {
        let d = Arc::new(world().serving_lineage_plan(false));
        let deleted = Arc::default();
        let a = exec_answers_with("lin-del", &d, None, true, &deleted, vec![head]);
        assert_eq!(
            (a[0].response.status, a[0].stage),
            (204, Stage::Served),
            "got {:?}",
            a[0].code.name()
        );
        assert_eq!(*deleted.lock().unwrap(), vec![b"k".to_vec()]);
        assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true]);
    }
}

// ---- S3.5 slice 3b-i: the real lineage read guard (SEAM-16 INV-EXT-27) ------------------------------------------------

/// The bucket the denied source sits in: in the caller's namespace, owned by another principal.
const THEIRS: &[u8] = b"theirs";
/// The denied source's key: never in any answer.
const SECRET_SOURCE_KEY: &str = "hidden/src-raw.tif";

/// One lineage source in bucket `name` of namespace A (its id the double's), at `key`, current or `version`; its
/// generation (S4.7 task 3, the lineage pin) is the named version's own, else [`current_source_generation`].
fn lineage_source(
    name: &[u8],
    key: &str,
    version: Option<nv_stx_types::version::PublicVersionId>,
) -> nv_stx_metadata::lb_adapter::LineageSource {
    let generation = match version {
        Some(nv_stx_types::version::PublicVersionId::Versioned(t)) => t.generation(),
        _ => current_source_generation(),
    };
    nv_stx_metadata::lb_adapter::LineageSource {
        bucket: nv_stx_types::id::BucketId::from_bytes(double::bucket_id(&A, name)).unwrap(),
        bucket_name: name.to_vec(),
        key: key.as_bytes().to_vec(),
        version_id: version,
        generation,
    }
}

/// (S4.7 task 3, the lineage pin) The generation a current (or `null`) lineage source carries: the version the plan's
/// snapshot found Released.
fn current_source_generation() -> nv_stx_types::id::InternalGenerationId {
    nv_stx_types::id::InternalGenerationId::from_bytes([0x44; 16]).unwrap()
}

/// A named version of a source (its generation's `Versioned` id).
fn source_version() -> nv_stx_types::version::PublicVersionId {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    PublicVersionId::Versioned(VersionToken::of(
        nv_stx_types::id::InternalGenerationId::from_bytes([0x43; 16]).unwrap(),
    ))
}

/// [`world`] with bucket [`THEIRS`] (owned by [`OTHER`]), serving the derived version `/own/k` whose plan carries
/// `sources`.
fn lineage_world(sources: Vec<nv_stx_metadata::lb_adapter::LineageSource>) -> Double {
    let mut d = world();
    d.buckets.push((A, THEIRS.to_vec(), OTHER));
    d.serving_lineage_sources(sources)
}

/// Two sources the owner may read: one current in `own`, one a named version in `own2`.
fn readable_sources() -> Vec<nv_stx_metadata::lb_adapter::LineageSource> {
    vec![
        lineage_source(b"own", "src/a.jpg", None),
        lineage_source(b"own2", "src/b.tif", Some(source_version())),
    ]
}

/// [`readable_sources`] plus one in [`THEIRS`], which the owner may not read (its read revoked, or never granted).
fn revoked_sources() -> Vec<nv_stx_metadata::lb_adapter::LineageSource> {
    let mut s = readable_sources();
    s.push(lineage_source(THEIRS, SECRET_SOURCE_KEY, None));
    s
}

/// DENY, and the denial names no source: 403 `EXT_LINEAGE_DENIED` (`AccessDenied` where there is a body) whose wire
/// bytes carry neither the denied source's bucket nor its key, nor any other source's.
fn assert_lineage_denied_quietly(a: &Answer, what: &str) {
    assert_lineage_denied(a, what);
    let wire = String::from_utf8_lossy(&render::frame(&a.response, a.head_only, !a.keep_alive))
        .into_owned();
    for name in [
        "theirs",
        SECRET_SOURCE_KEY,
        "hidden",
        "src/a.jpg",
        "src/b.tif",
    ] {
        assert!(
            !wire.contains(name),
            "DENY {what}: the answer names a source ({name}): {wire}"
        );
    }
}

/// GET. ALLOW: a derived version whose every source the owner may read is served its bytes, whole (the unresolved
/// read storage refuses unpinned, then resolved, guarded and read pinned: one ResolveRead), by `versionId=null` (the
/// resolved path), and as a range (206, the range's bytes only).
/// DENY: one source the owner may not read makes each of those 403 with no object byte and no source named.
#[test]
fn s35_a_derived_get_is_served_only_when_every_source_is_readable() {
    let w = || Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    let null = || {
        signed_query_at(
            "GET",
            NAME,
            "/own/k",
            "versionId=null",
            &[],
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    // ALLOW: whole, the unresolved GET falling back to the guarded pinned read
    let (a, d, written) = one_served_get_on(
        "lin3-get",
        lineage_world(readable_sources()),
        w(),
        signed("GET", "/own/k", &[]),
    );
    assert_eq!(a.response.status, 200, "ALLOW: {:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES), "the version's bytes");
    assert_eq!(
        d.calls(double::RESOLVE_READ),
        1,
        "resolved once, then pinned"
    );
    assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true]);
    // ALLOW: versionId=null (the resolved path)
    let (a, _, written) = one_served_get_on(
        "lin3-get-null",
        lineage_world(readable_sources()),
        w(),
        null(),
    );
    assert_eq!(a.response.status, 200, "ALLOW null: {:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES));
    // ALLOW: a range
    let (a, _, written) = one_served_get_on(
        "lin3-get-range",
        lineage_world(readable_sources()),
        w(),
        signed("GET", "/own/k", &[("range", "bytes=1-3")]),
    );
    assert_eq!(a.response.status, 206, "ALLOW range: {:?}", a.code.name());
    assert!(written.ends_with(&SERVED_BYTES[1..4]), "the range's bytes");
    assert!(!written.ends_with(SERVED_BYTES));
    // DENY: the same three with one source the owner may not read
    for (tag, head) in [
        ("lin3-get-deny", signed("GET", "/own/k", &[])),
        ("lin3-get-null-deny", null()),
        (
            "lin3-get-range-deny",
            signed("GET", "/own/k", &[("range", "bytes=1-3")]),
        ),
    ] {
        let (a, _, written) = one_served_get_on(tag, lineage_world(revoked_sources()), w(), head);
        assert_lineage_denied_quietly(&a, tag);
        assert_eq!(s3_code(&a), "AccessDenied", "{tag}");
        assert!(
            !written.ends_with(SERVED_BYTES) && !written.ends_with(&SERVED_BYTES[1..4]),
            "{tag}: no object byte"
        );
    }
}

/// HEAD. ALLOW: a derived version whose sources the owner may read is served its head. DENY: one source the owner may
/// not read is 403 with no body and nothing from the plan; and a plan with `lineage_ref` and no source (CP-019 refused
/// the lineage) is 403 too.
#[test]
fn s35_a_derived_head_is_served_only_when_every_source_is_readable() {
    let (a, d) = one(
        "lin3-head",
        lineage_world(readable_sources()),
        signed("HEAD", "/own/k", &[]),
    );
    assert_head_served(&a, "ALLOW a derived HEAD with readable sources");
    assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true]);
    let (a, _) = one(
        "lin3-head-deny",
        lineage_world(revoked_sources()),
        signed("HEAD", "/own/k", &[]),
    );
    assert_lineage_denied_quietly(&a, "a derived HEAD with an unreadable source");
    assert!(a.head_only && a.response.body.is_empty());
    assert_eq!(a.response.header("etag"), None, "nothing from the plan");
    // DENY: lineage_ref with no source
    let (a, _) = one(
        "lin3-head-none",
        lineage_world(Vec::new()),
        signed("HEAD", "/own/k", &[]),
    );
    assert_lineage_denied_quietly(&a, "a derived HEAD with no source");
}

/// COPY source. ALLOW: a derived source whose own sources the owner may read is authorized (this harness has no EXEC
/// session: 503 after the resolution). DENY: one unreadable source, or none at all, is 403 before any read, naming no
/// source.
#[test]
fn s35_a_derived_copy_source_is_authorized_only_when_every_source_is_readable() {
    let copy = || copy_head(OWNER_KEY, SECRET, "/own/src", "/own/dst");
    let (a, _) = one("lin3-copy", lineage_world(readable_sources()), copy());
    assert_authorized(&a, "ALLOW a derived COPY source with readable sources");
    for (tag, sources) in [
        ("lin3-copy-deny", revoked_sources()),
        ("lin3-copy-none", Vec::new()),
    ] {
        let (a, _) = one(tag, lineage_world(sources), copy());
        assert_lineage_denied_quietly(&a, tag);
        assert_refused(&a, 403, "AccessDenied", tag);
    }
}

/// Each source is decided as the caller's own direct read of it, with the caller's restriction: `GET_ONLY_KEY` (its
/// grant restricted to bucket `own` and `s3:GetObject`) may read a derived version whose source is the current version
/// of a key in `own` (ALLOW), but not one whose source is a named version there (`s3:GetObjectVersion`, DENY), nor
/// one whose source sits in `own2` (outside its restriction, DENY).
#[test]
fn s35_a_source_is_decided_as_the_callers_own_get_object_version() {
    let w = || Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    let get = || signed_at("GET", NAME, "/own/k", &[], GET_ONLY_KEY, SECRET, 0);
    let (a, _, written) = one_served_get_on(
        "lin3-gov-ok",
        lineage_world(vec![lineage_source(b"own", "src/a.jpg", None)]),
        w(),
        get(),
    );
    assert_eq!(a.response.status, 200, "ALLOW: {:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES));
    for (tag, source) in [
        (
            "lin3-gov-version",
            lineage_source(b"own", "src/a.jpg", Some(source_version())),
        ),
        (
            "lin3-gov-bucket",
            lineage_source(b"own2", "src/a.jpg", None),
        ),
    ] {
        let (a, _, _) = one_served_get_on(tag, lineage_world(vec![source]), w(), get());
        assert_lineage_denied(&a, tag);
    }
}

/// CT-AUZ-34 (operator Q11), lineage across buckets (SEAM-16 CT-EXT-32): a derived output published into bucket `own`
/// (the grant's second bucket) from a source in `own2` (the source bucket of the same namespace) carries that source.
/// ALLOW: the owner, who may read the source in `own2`, is served the output's GET and HEAD in `own`. DENY: a reader
/// who may read `own` but not the source's bucket (`GET_ONLY_KEY`, restricted to `own`) is refused both, 403
/// `EXT_LINEAGE_DENIED`, with no object byte and no source named.
#[test]
fn ct_auz_34_a_reader_who_cannot_read_the_source_bucket_is_denied_the_output_in_the_second_bucket()
{
    let w = || Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    let from_source_bucket = || vec![lineage_source(b"own2", "src/a.jpg", None)];
    // ALLOW: the owner reads the source's bucket
    let (a, _, written) = one_served_get_on(
        "ctauz34-owner-get",
        lineage_world(from_source_bucket()),
        w(),
        signed("GET", "/own/k", &[]),
    );
    assert_eq!(a.response.status, 200, "ALLOW: {:?}", a.code.name());
    assert!(written.ends_with(SERVED_BYTES));
    let (a, _) = one(
        "ctauz34-owner-head",
        lineage_world(from_source_bucket()),
        signed("HEAD", "/own/k", &[]),
    );
    assert_head_served(
        &a,
        "ALLOW the owner's HEAD of the output in the second bucket",
    );
    // DENY: a reader of the output's bucket only
    let (a, _, written) = one_served_get_on(
        "ctauz34-reader-get",
        lineage_world(from_source_bucket()),
        w(),
        signed_at("GET", NAME, "/own/k", &[], GET_ONLY_KEY, SECRET, 0),
    );
    assert_lineage_denied_quietly(&a, "a reader without the source bucket: GET");
    assert!(!written.ends_with(SERVED_BYTES), "no object byte");
    let (a, _) = one(
        "ctauz34-reader-head",
        lineage_world(from_source_bucket()),
        signed_at("HEAD", NAME, "/own/k", &[], GET_ONLY_KEY, SECRET, 0),
    );
    assert_lineage_denied_quietly(&a, "a reader without the source bucket: HEAD");
}

/// DENY: a source whose bucket name now names another bucket (the id the plan carries is not the one the name answers)
/// is refused, though the caller owns the named bucket.
#[test]
fn s35_a_source_whose_bucket_name_moved_is_denied() {
    let mut moved = lineage_source(b"own", "src/a.jpg", None);
    moved.bucket = nv_stx_types::id::BucketId::from_bytes(double::bucket_id(&A, b"own2")).unwrap();
    let (a, _) = one(
        "lin3-moved",
        lineage_world(vec![moved]),
        signed("HEAD", "/own/k", &[]),
    );
    assert_lineage_denied(&a, "a source whose name moved");
}

// ---- S3.5 slice 3b-ii: the M1 bound on the lineage guard's policy reads (SEAM-16 INV-EXT-35) ----------------------

/// The owner's HEAD of the derived `/own/k` in `d`: its status and every `ReadPolicyState` the request made (its own
/// and the guard's).
fn lineage_head_reads(tag: &str, d: Double) -> (Answer, usize) {
    let (a, d) = one(tag, d, signed("HEAD", "/own/k", &[]));
    let n = d.calls(double::READ_POLICY_STATE);
    (a, n)
}

/// [`lineage_world`] with `n` more buckets of namespace A the owner owns (`own-l0`, `own-l1`, …) and one readable source
/// in each.
fn lineage_bucket_spread(n: usize) -> Double {
    let names: Vec<Vec<u8>> = (0..n).map(|i| format!("own-l{i}").into_bytes()).collect();
    let sources = names
        .iter()
        .map(|b| lineage_source(b, "src/a.jpg", None))
        .collect();
    let mut d = lineage_world(sources);
    d.buckets.extend(names.into_iter().map(|b| (A, b, OWNER)));
    d
}

/// ALLOW, one read per bucket: a derived version with 64 sources in one bucket (one folder) is served after exactly
/// the one policy read (`ReadPolicyState` #1 and #2) a single source costs, and each further distinct bucket costs one
/// more read; two sources in one bucket under different folders are two reads (each key's own folder chain is read,
/// never another key's).
#[test]
fn s35_b_sixty_four_sources_in_one_bucket_cost_one_policy_read() {
    let (a, one_source) = lineage_head_reads(
        "lin4-one",
        lineage_world(vec![lineage_source(b"own", "src/a0.jpg", None)]),
    );
    assert_head_served(&a, "ALLOW one source");
    let many = (0..64)
        .map(|i| lineage_source(b"own", &format!("src/a{i}.jpg"), None))
        .collect();
    let (a, sixty_four) = lineage_head_reads("lin4-64", lineage_world(many));
    assert_head_served(&a, "ALLOW 64 sources in one bucket");
    assert_eq!(
        sixty_four, one_source,
        "64 sources in one bucket: the one bucket's policy read, once"
    );
    let (a, two_buckets) = lineage_head_reads("lin4-two", lineage_world(readable_sources()));
    assert_head_served(&a, "ALLOW two buckets");
    assert_eq!(
        two_buckets,
        one_source + 2,
        "a second bucket is one more read (#1 and #2)"
    );
    let (a, two_folders) = lineage_head_reads(
        "lin4-folders",
        lineage_world(vec![
            lineage_source(b"own", "src/a.jpg", None),
            lineage_source(b"own", "other/b.jpg", None),
        ]),
    );
    assert_head_served(&a, "ALLOW two folders in one bucket");
    assert_eq!(
        two_folders,
        one_source + 2,
        "another folder of the same bucket is its own read"
    );
}

/// The cap is one named constant: 8 distinct source buckets.
#[test]
fn s35_b_the_source_bucket_cap_is_eight() {
    assert_eq!(
        nv_stx_metadata::records::derived_artifact::MAX_LINEAGE_SOURCE_BUCKETS,
        8
    );
}

/// ALLOW at the cap: 8 distinct source buckets are each read once and the version served. DENY over it: 9 are refused
/// 403 `EXT_LINEAGE_DENIED`, naming no source, before any source's policy is read (never a partial evaluation).
#[test]
fn s35_b_nine_source_buckets_are_refused_and_eight_are_evaluated() {
    let (a, one_source) = lineage_head_reads("lin4-cap-1", lineage_bucket_spread(1));
    assert_head_served(&a, "ALLOW one bucket");
    let (a, eight) = lineage_head_reads("lin4-cap-8", lineage_bucket_spread(8));
    assert_head_served(&a, "ALLOW 8 source buckets");
    assert_eq!(eight, one_source + 2 * 7, "each of the 8 buckets read once");
    let (a, nine) = lineage_head_reads("lin4-cap-9", lineage_bucket_spread(9));
    assert_lineage_denied_quietly(&a, "9 source buckets");
    assert!(a.head_only && a.response.body.is_empty());
    assert_eq!(
        nine,
        one_source - 2,
        "refused before any source's policy read"
    );
}

/// The M1 bound across folders (SEAM-05 owner's ruling, 13 November 2026): ALLOW at 16 distinct (bucket, folder chain)
/// evaluations, each read once; DENY at 17, refused 403 `EXT_LINEAGE_DENIED` before any source's policy read, however
/// few buckets they span.
#[test]
fn s35_b_seventeen_source_folders_are_refused_and_sixteen_are_evaluated() {
    assert_eq!(super::lineage::MAX_LINEAGE_POLICY_READS, 16);
    let folders = |n: usize| {
        lineage_world(
            (0..n)
                .map(|i| lineage_source(b"own", &format!("f{i}/a.jpg"), None))
                .collect(),
        )
    };
    let (a, one_source) = lineage_head_reads("lin4-fold-1", folders(1));
    assert_head_served(&a, "ALLOW one folder");
    let (a, sixteen) = lineage_head_reads("lin4-fold-16", folders(16));
    assert_head_served(&a, "ALLOW 16 folders in one bucket");
    assert_eq!(
        sixteen,
        one_source + 2 * 15,
        "each of the 16 folders read once"
    );
    let (a, seventeen) = lineage_head_reads("lin4-fold-17", folders(17));
    assert_lineage_denied_quietly(&a, "17 source folders");
    assert_eq!(
        seventeen,
        one_source - 2,
        "refused before any source's policy read"
    );
}

/// GetObjectTagging reads the version: ALLOW with readable sources (200, its TagSet), DENY with an unreadable one or
/// none (403, no TagSet, no source named).
#[test]
fn s35_a_derived_versions_tagging_is_guarded() {
    let tagging = || signed_query_at("GET", NAME, "/own/k", "tagging", &[], OWNER_KEY, SECRET, 0);
    let (a, _) = one("lin3-tag", lineage_world(readable_sources()), tagging());
    assert_eq!(
        (a.response.status, a.op),
        (200, Some(S3OperationId::GetObjectTagging)),
        "ALLOW: {:?}",
        a.code.name()
    );
    assert!(String::from_utf8_lossy(&a.response.body).contains("<TagSet>"));
    for (tag, sources) in [
        ("lin3-tag-deny", revoked_sources()),
        ("lin3-tag-none", Vec::new()),
    ] {
        let (a, _) = one(tag, lineage_world(sources), tagging());
        assert_lineage_denied_quietly(&a, tag);
        assert!(!String::from_utf8_lossy(&a.response.body).contains("<TagSet>"));
    }
}

/// DELETE is not a read: a derived version whose source the caller may not read is still deleted (204), by key and by
/// named version.
#[test]
fn s35_a_derived_versions_delete_is_not_blocked_by_its_sources() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let t =
        VersionToken::of(nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap());
    let q = format!("versionId={}", PublicVersionId::Versioned(t));
    for head in [
        signed("DELETE", "/own/k", &[]),
        signed_query_at("DELETE", NAME, "/own/k", &q, &[], OWNER_KEY, SECRET, 0),
    ] {
        let d = Arc::new(lineage_world(revoked_sources()));
        let deleted = Arc::default();
        let a = exec_answers_with("lin3-del", &d, None, true, &deleted, vec![head]);
        assert_eq!(
            (a[0].response.status, a[0].stage),
            (204, Stage::Served),
            "got {:?}",
            a[0].code.name()
        );
        assert_eq!(*deleted.lock().unwrap(), vec![b"k".to_vec()]);
    }
}

/// SEAM-03 owner's condition 2(i): a derived version whose source's row is gone. CP-019 then plans it with
/// `lineage_ref` set and NO source (`lineage_sources` empty, `lb_adapter_resolve.rs` `lineage_sources`), which is this
/// double's lineage plan with no source. DENY: its GET (unresolved, falling back to the guarded pinned read), its GET by
/// `versionId=null`, its range GET, its HEAD, and its use as a CopyObject or UploadPartCopy source are each 403
/// `EXT_LINEAGE_DENIED`, no object byte written (`lineage.rs` `guard_lineage`: no source is a refusal). PRESERVE: the
/// same version's DELETE, by key and by named version, is dispatched and answered 204.
#[test]
fn s35_a_derived_version_whose_source_row_is_gone_is_unreadable_and_deletable() {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    let gone = || lineage_world(Vec::new());
    let w = || Arc::new(DirectRecorder(std::sync::Mutex::new(Vec::new())));
    let null = |extra: &[(&str, &str)]| {
        signed_query_at(
            "GET",
            NAME,
            "/own/k",
            "versionId=null",
            extra,
            OWNER_KEY,
            SECRET,
            0,
        )
    };
    for (tag, head) in [
        ("lin3-gone-get", signed("GET", "/own/k", &[])),
        ("lin3-gone-get-null", null(&[])),
        (
            "lin3-gone-get-range",
            signed("GET", "/own/k", &[("range", "bytes=1-3")]),
        ),
        ("lin3-gone-get-null-range", null(&[("range", "bytes=1-3")])),
    ] {
        let (a, d, written) = one_served_get_on(tag, gone(), w(), head);
        assert_lineage_denied_quietly(&a, tag);
        assert_eq!(s3_code(&a), "AccessDenied", "{tag}");
        assert!(
            !written.ends_with(SERVED_BYTES) && !written.ends_with(&SERVED_BYTES[1..4]),
            "{tag}: no object byte"
        );
        assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true], "{tag}");
    }
    let (a, _) = answers(
        "lin3-gone-reads",
        gone(),
        directory(NAME),
        true,
        vec![
            (NAME, signed("HEAD", "/own/k", &[])),
            (NAME, copy_head(OWNER_KEY, SECRET, "/own/k", "/own/dst")),
            (
                NAME,
                part_copy_head(OWNER_KEY, SECRET, "/own/k", "/own/dst", None),
            ),
            (
                NAME,
                part_copy_head(OWNER_KEY, SECRET, "/own/k", "/own/dst", Some("bytes=1-3")),
            ),
        ],
    );
    for (x, what) in a.iter().zip([
        "HEAD",
        "CopyObject source",
        "UploadPartCopy source",
        "UploadPartCopy source range",
    ]) {
        assert_lineage_denied_quietly(x, what);
    }
    assert!(a[0].head_only && a[0].response.body.is_empty());
    for x in &a[1..] {
        assert_eq!(s3_code(x), "AccessDenied");
    }
    assert_eq!(a[2].op, Some(S3OperationId::UploadPartCopy));
    // PRESERVE: the DELETE, by key and by named version
    let t =
        VersionToken::of(nv_stx_types::id::InternalGenerationId::from_bytes([0x42; 16]).unwrap());
    let q = format!("versionId={}", PublicVersionId::Versioned(t));
    for head in [
        signed("DELETE", "/own/k", &[]),
        signed_query_at("DELETE", NAME, "/own/k", &q, &[], OWNER_KEY, SECRET, 0),
    ] {
        let d = Arc::new(gone());
        let deleted = Arc::default();
        let a = exec_answers_with("lin3-gone-del", &d, None, true, &deleted, vec![head]);
        assert_eq!(
            (a[0].response.status, a[0].stage),
            (204, Stage::Served),
            "PRESERVE the DELETE: got {:?}",
            a[0].code.name()
        );
        assert_eq!(*deleted.lock().unwrap(), vec![b"k".to_vec()]);
        assert_eq!(*d.lineage_aware.lock().unwrap(), vec![true]);
    }
}
