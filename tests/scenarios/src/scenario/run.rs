//! The `scenario run` driver: pre probes, the steps in order, post probes, then one `nv-stx.evidence.run.v1` record
//! (per SEAM-01 §3.19-§3.20).
//!
//! It reuses the D36 client parts unchanged: verified TLS from [`crate::s3load::tls`], SigV4 from [`crate::sigv4`]
//! (`UNSIGNED-PAYLOAD`, as `s3-load` signs), heads and bodies from [`crate::s3load::http1`] and the seeded bytes of
//! [`crate::s3load::data`]. Each step opens its own connection, so a server that closes after a body (nv-stx-lb, SEAM-07
//! §3.2) costs nothing.
//!
//! The outcome, in the testkit's five classes ([`Outcome`]):
//! - any pre or post probe not `Healthy` is `NoData` (per SEAM-01 §3.20), whatever the steps did; a failed pre probe
//!   runs no step;
//! - the steps stop at the first one whose result is not its `expect`:
//!   - answered `501` (or an S3 `NotImplemented` error) when it expected something else: `Unsupported` (OQ-D1-03);
//!   - the endpoint could not be reached for that step (connect or TLS failed): `HarnessFailure`, the step named in
//!     `harness_failure`;
//!   - any other status, a body that is not the PUT's, or an exchange that broke after the TLS session was up (an
//!     unparsable answer, a reset, no answer within the step timeout): `ProductFailure`, the step named in its failed
//!     assertion;
//! - every step as expected: `Pass`.
//!
//! Each run step is one positive assertion `step-<n>-<op>` (or its `id`). An `Unsupported` or unreachable step records
//! no assertion, because the testkit rules forbid a failed assertion on those outcomes; the per-step detail of every
//! step, run or not, is in the raw result `steps.json.raw` the record lists.
//!
//! A step with `negative` is one negative assertion (SEAM-01 INV-WS-25, -26): its pairing, the paired step's assertion
//! ID, `expected_guard` = its `guard` and `observed_guard` = the answer's S3 error `<Code>` (else its
//! `x-nv-stx-error-code`). Any 2xx answer is [`OBSERVED_ACCEPTED`]: the forbidden request succeeded, a failed assertion
//! and `ProductFailure`, never NO DATA (an empty-bodied 2xx, a DELETE's 204, is a success of the forbidden request too).
//! The expected status with the expected guard passes; the expected guard with another status fails
//! (`ProductFailure`); another code, none, or no answer leaves the guard unproven, which the testkit rules make
//! `NoData` ([`StepResult::GuardUnproven`]).
//!
//! Actors (`[[actor]]`, [`run_actors`]): each actor is bound to its own endpoint and credentials. A step is sent to its
//! `via` actor's endpoint (address, SNI/Host, bucket) signed with its own actor's credentials; the probes run once per
//! distinct endpoint (address and name); cleanup sends each left key's `DELETE` the way its `put` went.
//!
//! Cleanup: a run never silently leaves an object behind, and never deletes one it did not write. A key is live from
//! a `put` that answered 2xx until a `delete` of it answers 2xx. A `put` answered 4xx wrote nothing, so its key is not
//! live: an object already there belongs to someone else. A sent `put` with an ambiguous outcome (5xx, another status,
//! a broken exchange or a timeout) makes its key "left, unverified": recorded, never deleted. After the steps and
//! before the post probes, the driver sends one `DELETE` per key still live, best effort, each bounded like a step
//! (connect and exchange each within the step timeout). Each attempt is a [`CleanupReport`] in `steps.json.raw` under `cleanup` (run-record.v1 has no field
//! for it; the record pins that file in `raw_results`). Cleanup is recorded, never judged: it adds no assertion and
//! never changes the outcome. A scenario that deletes its keys, run to `Pass`, has an empty `cleanup`.

use super::{
    BodyExpect, NegativeFalsification, NegativePairing, Op, Probe, Scenario, object_index_for,
};
use crate::s3load::{data as gen_data, driver::amz_date, http1};
use crate::sigv4::{Credentials, Payload, Request, SigningParams, UriMode, sign};
use nv_stx_testkit::evidence::{
    AssertionRecord, BlobRef, Falsification, FixtureRef, HealthProbe, Level, NodeRef,
    OBSERVED_ACCEPTED, Outcome, Pairing, Polarity, ProbeRecord, ProbeResult, Purpose, RUN_RECORD,
    RunRecord, Timestamps,
};
use serde::Serialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncWriteExt, BufStream};
use tokio::net::TcpStream;

/// The block a PUT body is generated and written in.
const BLOCK: usize = 1 << 20;
/// The most of an error body kept to look for an S3 error code.
const ERROR_BODY_KEPT: usize = 4096;
/// The largest body read for a step with no body expectation (a LIST page, an error document).
const MAX_OTHER_BODY: u64 = 64 << 20;
/// The raw result's file name in the run directory.
pub const STEPS_RAW: &str = "steps.json.raw";
/// The record's file name in the run directory (`nv_stx_testkit::publish`'s name).
pub const RECORD_FILE: &str = "run-record.json";
/// What a scenario run qualifies (per SEAM-01 §3.20 "Run purpose"): it claims no CT.
pub const QUALIFIES: &str = "WP-D1-09";

/// The S3 endpoint and how to reach it.
#[derive(Clone)]
pub struct Endpoint {
    pub addr: SocketAddr,
    /// The TLS server name and the `Host` header.
    pub host: String,
    /// From [`crate::s3load::tls::client`]: verifies the server against the given CAs only; there is no plain or
    /// no-verify path.
    pub tls: Arc<rustls::ClientConfig>,
    pub bucket: String,
    pub region: String,
    pub creds: Credentials,
}

/// A declared `[[actor]]` bound to its endpoint and credentials (`--actor`).
#[derive(Clone)]
pub struct ActorEndpoint {
    pub name: String,
    pub endpoint: Endpoint,
}

/// Refuses actor bindings that are not exactly the scenario's declared actors, each once.
pub fn check_actors<'a>(
    sc: &Scenario,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    let mut bound = std::collections::BTreeSet::new();
    for n in names {
        if !bound.insert(n) {
            return Err(format!("actor `{n}` is bound twice"));
        }
    }
    let declared: std::collections::BTreeSet<&str> =
        sc.actors.iter().map(|a| a.name.as_str()).collect();
    if declared.is_empty() {
        return Err(
            "the scenario declares no [[actor]]: run it with the single-endpoint flags".to_owned(),
        );
    }
    if bound != declared {
        return Err(format!(
            "the bound actors {bound:?} are not the scenario's declared actors {declared:?}"
        ));
    }
    Ok(())
}

/// What the record says about where the run happened, which the driver cannot observe itself.
#[derive(Debug, Clone)]
pub struct Options {
    pub level: Level,
    /// The git commit of the source under test (40 lower-case hex).
    pub source_revision: String,
    /// Registered `dev_limitations` that hold for this run.
    pub dev_limitations: Vec<String>,
    /// Bounds each connect, and separately each step's exchange.
    pub step_timeout: Duration,
}

/// A step's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepResult {
    /// The answer was the step's `expect`.
    AsExpected,
    /// Another status, or a body that is not the PUT's.
    Mismatch,
    /// `501` or `NotImplemented` where something else was expected.
    Unsupported,
    /// The connect or the TLS handshake for this step failed: the request never reached the endpoint.
    NotReached,
    /// The exchange broke after the TLS session was up.
    Broken,
    /// A negative step was refused, but not by its expected guard (another error code, or none): the guard is
    /// unproven, so the run is `NoData` (SEAM-01 INV-WS-25).
    GuardUnproven,
    /// Not run: a probe or an earlier step stopped the run.
    NotRun,
}

/// One step's line in `steps.json.raw`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepReport {
    /// 1-based.
    pub step: usize,
    pub op: &'static str,
    pub key: String,
    pub expected_status: u16,
    pub expected_body: Option<&'static str>,
    pub observed_status: Option<u16>,
    pub observed_body_bytes: Option<u64>,
    pub result: StepResult,
    pub detail: Option<String>,
    /// The step's actor and, when another, the actor whose endpoint carried it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The step's assertion ID when the scenario names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// A negative step's guard, and the guard its answer showed ([`OBSERVED_ACCEPTED`] for a 2xx).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_guard: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_guard: Option<String>,
}

/// One cleanup `DELETE`, a line of `steps.json.raw`'s `cleanup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CleanupReport {
    pub key: String,
    /// The actor whose `put` left the key, when `[[actor]]` is declared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// The `DELETE` answered 2xx.
    pub deleted: bool,
    /// The key's `put` had an ambiguous outcome (5xx, a broken exchange or a timeout): it is recorded as left,
    /// unverified, and no `DELETE` is sent, because an object there may not be this run's.
    pub unverified: bool,
    /// The `DELETE`'s status, if it got an answer.
    pub status: Option<u16>,
    /// Why it was not deleted (no answer, or a non-2xx status).
    pub detail: Option<String>,
}

/// A finished run.
#[derive(Debug, Clone)]
pub struct RunOutput {
    pub record: RunRecord,
    pub steps: Vec<StepReport>,
    /// One entry per key the steps left live, in first-`put` order; empty when nothing was left.
    pub cleanup: Vec<CleanupReport>,
    /// The bytes of `steps.json.raw`, which `record.raw_results` pins.
    pub steps_raw: Vec<u8>,
}

impl RunOutput {
    /// The keys a cleanup `DELETE` did not remove: left behind on the endpoint.
    pub fn left_behind(&self) -> impl Iterator<Item = &CleanupReport> {
        self.cleanup.iter().filter(|c| !c.deleted)
    }

    /// The 1-based step that decided a non-`Pass` outcome, if a step did.
    pub fn deciding_step(&self) -> Option<&StepReport> {
        self.steps
            .iter()
            .find(|s| !matches!(s.result, StepResult::AsExpected | StepResult::NotRun))
    }
}

type Conn = BufStream<tokio_rustls::client::TlsStream<TcpStream>>;

async fn connect(ep: &Endpoint) -> Result<Conn, String> {
    let tcp = TcpStream::connect(ep.addr)
        .await
        .map_err(|e| format!("connect {}: {e}", ep.addr))?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(ep.host.clone())
        .map_err(|e| format!("server name: {e}"))?;
    let s = tokio_rustls::TlsConnector::from(ep.tls.clone())
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS handshake with {}: {e}", ep.host))?;
    Ok(BufStream::new(s))
}

/// [`Probe::S3EndpointReachable`]: a TCP connect and a TLS handshake that verifies the server, within the timeout.
pub struct S3EndpointReachable<'a> {
    pub endpoint: &'a Endpoint,
    pub timeout: Duration,
}

impl HealthProbe for S3EndpointReachable<'_> {
    fn name(&self) -> &'static str {
        "s3-endpoint-reachable"
    }

    #[allow(clippy::manual_async_fn)] // the trait's signature is `impl Future + Send`
    fn probe(&self) -> impl std::future::Future<Output = ProbeResult> + Send {
        async move {
            match tokio::time::timeout(self.timeout, connect(self.endpoint)).await {
                Ok(Ok(mut c)) => {
                    let _ = c.shutdown().await;
                    ProbeResult::Healthy {}
                }
                Ok(Err(e)) => ProbeResult::Unreachable { transport: e },
                Err(_) => ProbeResult::Unreachable {
                    transport: format!("no TLS session within {:?}", self.timeout),
                },
            }
        }
    }
}

/// Runs every probe against each endpoint in `eps`: (actor name, endpoint), the name `None` for the implicit actor.
/// An actor's probe is recorded as `<probe>:<actor>`.
async fn probes(
    sc: &Scenario,
    eps: &[(Option<&str>, &Endpoint)],
    timeout: Duration,
) -> Vec<ProbeRecord> {
    let mut out = Vec::new();
    for (actor, ep) in eps {
        for p in &sc.health.probes {
            let probe = match p {
                Probe::S3EndpointReachable => S3EndpointReachable {
                    endpoint: ep,
                    timeout,
                },
            };
            out.push(ProbeRecord {
                name: match actor {
                    None => probe.name().to_owned(),
                    Some(a) => format!("{}:{a}", probe.name()),
                },
                result: probe.probe().await,
            });
        }
    }
    out
}

/// The signed request head: the request line and its headers (`UNSIGNED-PAYLOAD`, every header signed).
fn request_head(
    ep: &Endpoint,
    method: &str,
    key: Option<&str>,
    query: &str,
    len: Option<u64>,
) -> Result<(String, Vec<(String, String)>), String> {
    let path = match key {
        Some(k) => format!("/{}/{k}", ep.bucket),
        None => format!("/{}", ep.bucket),
    };
    let mut headers = vec![("host".to_owned(), ep.host.clone())];
    if let Some(n) = len {
        headers.push(("content-length".into(), n.to_string()));
    }
    // x-amz-date is the S3 client's own wall clock by definition (SigV4): the server judges the skew, this test
    // client decides nothing with it (as `s3load::driver` reasons)
    #[allow(clippy::disallowed_methods)]
    let date = amz_date(SystemTime::now());
    let p = SigningParams {
        region: &ep.region,
        service: "s3",
        amz_date: &date,
        uri_mode: UriMode::S3,
        content_sha256_header: true,
        omit_session_token: false,
    };
    let s = sign(
        &Request {
            method,
            path: &path,
            query,
            headers: &headers,
            payload: Payload::Unsigned,
        },
        &p,
        &ep.creds,
    )
    .map_err(|e| format!("sign: {e}"))?;
    headers.extend(s.added_headers);
    headers.push(("authorization".into(), s.authorization_header));
    let target = if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    };
    Ok((format!("{method} {target} HTTP/1.1"), headers))
}

/// What came back for one step.
struct Answer {
    status: u16,
    body_bytes: u64,
    body_sha256: [u8; 32],
    /// The answer is an S3 `NotImplemented` error document.
    not_implemented: bool,
    /// A non-2xx answer's S3 error `<Code>`, else its `x-nv-stx-error-code` header.
    code: Option<String>,
}

/// Why a step got no answer.
enum Fault {
    NotReached(String),
    Broken(String),
}

/// One step's exchange on a fresh connection. `body` is the PUT body's (seed, [`object_index_for`]).
async fn exchange(
    ep: &Endpoint,
    body: (u64, u64),
    op: Op,
    key: &str,
    size: Option<u64>,
    want_len: Option<u64>,
    timeout: Duration,
) -> Result<Answer, Fault> {
    let mut c = match tokio::time::timeout(timeout, connect(ep)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return Err(Fault::NotReached(e)),
        Err(_) => {
            return Err(Fault::NotReached(format!(
                "no TLS session within {timeout:?}"
            )));
        }
    };
    tokio::time::timeout(timeout, talk(&mut c, ep, body, op, key, size, want_len))
        .await
        .map_err(|_| Fault::Broken(format!("no complete answer within {timeout:?}")))?
        .map_err(Fault::Broken)
}

async fn talk(
    c: &mut Conn,
    ep: &Endpoint,
    (seed, i): (u64, u64),
    op: Op,
    key: &str,
    size: Option<u64>,
    want_len: Option<u64>,
) -> Result<Answer, String> {
    let e = |x: std::io::Error| x.to_string();
    let (method, obj, query) = match op {
        Op::Put => ("PUT", Some(key), String::new()),
        Op::Get => ("GET", Some(key), String::new()),
        Op::Head => ("HEAD", Some(key), String::new()),
        Op::Delete => ("DELETE", Some(key), String::new()),
        // a key is unreserved characters and `/` (`valid_key`); `/` is encoded in a query value (SigV4)
        Op::List => (
            "GET",
            None,
            format!("list-type=2&prefix={}", key.replace('/', "%2F")),
        ),
    };
    let body_len = if op == Op::Put { size } else { None };
    let (first, headers) = request_head(ep, method, obj, &query, body_len)?;
    http1::write_head(c, &first, &headers).await.map_err(e)?;
    if let Some(n) = body_len {
        let mut buf = vec![0u8; BLOCK.min(usize::try_from(n).unwrap_or(BLOCK))];
        let mut off = 0u64;
        while off < n {
            let k = (n - off).min(buf.len() as u64) as usize;
            gen_data::fill(seed, i, off, &mut buf[..k]);
            c.write_all(&buf[..k]).await.map_err(e)?;
            off += k as u64;
        }
    }
    c.flush().await.map_err(e)?;
    let head = http1::read_head(c)
        .await
        .map_err(e)?
        .ok_or("connection closed before an answer")?;
    let r = http1::parse_response(&head).map_err(e)?;
    let no_body = op == Op::Head || r.status < 200 || r.status == 204 || r.status == 304;
    let fr = http1::framing(&r.headers, no_body).map_err(e)?;
    let max = want_len.map_or(MAX_OTHER_BODY, |n| n.max(64 << 10));
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut kept = Vec::new();
    let body_bytes = http1::read_body(c, fr, max, |b| {
        ctx.update(b);
        let room = ERROR_BODY_KEPT.saturating_sub(kept.len());
        kept.extend_from_slice(&b[..room.min(b.len())]);
    })
    .await
    .map_err(e)?;
    let mut body_sha256 = [0u8; 32];
    body_sha256.copy_from_slice(ctx.finish().as_ref());
    let not_implemented =
        r.status >= 300 && String::from_utf8_lossy(&kept).contains("<Code>NotImplemented</Code>");
    let code = if (200..300).contains(&r.status) {
        None
    } else {
        let text = String::from_utf8_lossy(&kept);
        text.split_once("<Code>")
            .and_then(|(_, rest)| rest.split_once("</Code>"))
            .map(|(c, _)| c.trim().to_owned())
            .filter(|c| !c.is_empty())
            .or_else(|| http1::header(&r.headers, "x-nv-stx-error-code").map(str::to_owned))
    };
    Ok(Answer {
        status: r.status,
        body_bytes,
        body_sha256,
        not_implemented,
        code,
    })
}

/// Judges one step's answer against its expectation.
fn judge(
    expected_status: u16,
    want_body: Option<(u64, [u8; 32])>,
    a: &Answer,
) -> (StepResult, Option<String>) {
    if a.status != expected_status {
        if a.status == 501 || a.not_implemented {
            return (
                StepResult::Unsupported,
                Some(format!(
                    "answered {} NotImplemented, expected {expected_status}",
                    a.status
                )),
            );
        }
        return (
            StepResult::Mismatch,
            Some(format!("status {}, expected {expected_status}", a.status)),
        );
    }
    match want_body {
        Some((len, sha)) if a.body_bytes != len || a.body_sha256 != sha => (
            StepResult::Mismatch,
            Some(format!(
                "body of {} bytes is not the {len}-byte object the put wrote (length or SHA-256 differs)",
                a.body_bytes
            )),
        ),
        _ => (StepResult::AsExpected, None),
    }
}

/// Judges a negative step's answer: (result, detail, observed guard). See the module docs.
fn judge_negative(
    expected_status: u16,
    guard: &str,
    a: &Answer,
) -> (StepResult, Option<String>, Option<String>) {
    if (200..300).contains(&a.status) {
        return (
            StepResult::Mismatch,
            Some(format!(
                "answered {} with {} body bytes: the forbidden request was accepted, expected {expected_status} \
                 {guard}",
                a.status, a.body_bytes
            )),
            Some(OBSERVED_ACCEPTED.to_owned()),
        );
    }
    if a.status != expected_status && (a.status == 501 || a.not_implemented) {
        return (
            StepResult::Unsupported,
            Some(format!(
                "answered {} NotImplemented, expected {expected_status}",
                a.status
            )),
            a.code.clone(),
        );
    }
    match a.code.as_deref() {
        Some(c) if c == guard && a.status == expected_status => {
            (StepResult::AsExpected, None, a.code.clone())
        }
        Some(c) if c == guard => (
            StepResult::Mismatch,
            Some(format!(
                "status {} {c}, expected {expected_status}",
                a.status
            )),
            a.code.clone(),
        ),
        other => (
            StepResult::GuardUnproven,
            Some(format!(
                "status {} refused by {}, not by the expected guard {guard}",
                a.status,
                other.unwrap_or("no error code")
            )),
            a.code.clone(),
        ),
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for `t`, from [`amz_date`]'s `YYYYMMDDTHHMMSSZ`.
fn utc(t: SystemTime) -> String {
    let d = amz_date(t);
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &d[0..4],
        &d[4..6],
        &d[6..8],
        &d[9..11],
        &d[11..13],
        &d[13..15]
    )
}

/// Runs `sc`, a scenario without `[[actor]]`, against `ep` and builds its record. Never fails: every problem is a
/// recorded outcome. A scenario with `[[actor]]` runs through [`run_actors`] (the CLI refuses the mix).
pub async fn run(sc: &Scenario, ep: &Endpoint, opts: &Options) -> RunOutput {
    run_bound(sc, &[(None, ep.clone())], opts).await
}

/// Runs `sc` with each declared `[[actor]]` bound to its endpoint and credentials. Refuses, before any request,
/// bindings that are not exactly the scenario's actors ([`check_actors`]); otherwise never fails, like [`run`].
pub async fn run_actors(
    sc: &Scenario,
    actors: &[ActorEndpoint],
    opts: &Options,
) -> Result<RunOutput, String> {
    check_actors(sc, actors.iter().map(|a| a.name.as_str()))?;
    let bound: Vec<(Option<&str>, Endpoint)> = actors
        .iter()
        .map(|a| (Some(a.name.as_str()), a.endpoint.clone()))
        .collect();
    Ok(run_bound(sc, &bound, opts).await)
}

/// The run over `bound`: (actor name, endpoint), one `(None, ep)` entry for the implicit actor.
async fn run_bound(sc: &Scenario, bound: &[(Option<&str>, Endpoint)], opts: &Options) -> RunOutput {
    // a step's actor's binding; the implicit actor (no name) has the only one
    let idx = |name: Option<&str>| bound.iter().position(|(n, _)| *n == name).unwrap_or(0);
    let name = |i: usize| bound[i].0.map(str::to_owned);
    // a request of actor `a` carried by actor `v`'s endpoint: v's address, name, TLS and bucket, a's credentials
    let endpoint = |a: usize, v: usize| Endpoint {
        creds: bound[a].1.creds.clone(),
        ..bound[v].1.clone()
    };
    // the probes run once per distinct endpoint (address and name)
    let mut probed: Vec<(Option<&str>, &Endpoint)> = Vec::new();
    for (n, ep) in bound {
        if !probed
            .iter()
            .any(|(_, p)| p.addr == ep.addr && p.host == ep.host)
        {
            probed.push((*n, ep));
        }
    }
    #[allow(clippy::disallowed_methods)]
    // the driver clock of the record (per SEAM-01 §3.20 `driver_clock`)
    let started = SystemTime::now();
    let health_pre = probes(sc, &probed, opts.step_timeout).await;
    let pre_ok = health_pre
        .iter()
        .all(|p| matches!(p.result, ProbeResult::Healthy {}));
    let mut steps: Vec<StepReport> = sc
        .steps
        .iter()
        .enumerate()
        .map(|(i, s)| StepReport {
            step: i + 1,
            op: s.op.as_str(),
            key: s.key.clone(),
            expected_status: s.expected_status(),
            expected_body: s.expected_body().map(|_| "same-as-put"),
            observed_status: None,
            observed_body_bytes: None,
            result: StepResult::NotRun,
            detail: None,
            actor: s.actor.clone(),
            via: s.via.clone().filter(|v| Some(v) != s.actor.as_ref()),
            id: s.id.clone(),
            expected_guard: s.negative.as_ref().map(|n| n.guard.clone()),
            observed_guard: None,
        })
        .collect();
    // (actor, endpoint actor, key) a 2xx `put` created and no 2xx `delete` through the same endpoint has removed, in
    // first-`put` order: cleanup deletes these
    let mut live: Vec<(usize, usize, String)> = Vec::new();
    // what a sent `put` with an ambiguous outcome may have created: recorded as left, unverified, never deleted
    let mut unverified: Vec<(usize, usize, String)> = Vec::new();
    if pre_ok {
        for (i, s) in sc.steps.iter().enumerate() {
            let (ai, vi) = (idx(s.actor.as_deref()), idx(s.endpoint_actor()));
            let ep = endpoint(ai, vi);
            let oi = object_index_for(s.actor.as_deref(), &s.key);
            let want_body = match s.expected_body() {
                Some(BodyExpect::SameAsPut) => sc
                    .put_size_before(i, &s.key)
                    .map(|n| (n, gen_data::sha256(sc.seed, oi, n))),
                None => None,
            };
            let r = &mut steps[i];
            match exchange(
                &ep,
                (sc.seed, oi),
                s.op,
                &s.key,
                s.size,
                want_body.map(|w| w.0),
                opts.step_timeout,
            )
            .await
            {
                Ok(a) => {
                    let (result, detail) = match &s.negative {
                        None => judge(r.expected_status, want_body, &a),
                        Some(neg) => {
                            let (result, detail, observed) =
                                judge_negative(r.expected_status, &neg.guard, &a);
                            r.observed_guard = observed;
                            (result, detail)
                        }
                    };
                    r.observed_status = Some(a.status);
                    r.observed_body_bytes = Some(a.body_bytes);
                    r.result = result;
                    r.detail = detail;
                }
                Err(Fault::NotReached(d)) => {
                    r.result = StepResult::NotReached;
                    r.detail = Some(d);
                }
                Err(Fault::Broken(d)) => {
                    r.result = StepResult::Broken;
                    r.detail = Some(d);
                }
            }
            // a key's object lives in the namespace of the endpoint that carried its `put`
            let here = |(_, v, k): &(usize, usize, String)| *v == vi && *k == s.key;
            match (s.op, r.observed_status) {
                // a 2xx `put` wrote the object: this run owns it, so cleanup may delete it
                (Op::Put, Some(st)) if (200..300).contains(&st) => {
                    unverified.retain(|e| !here(e));
                    if !live.iter().any(here) {
                        live.push((ai, vi, s.key.clone()));
                    }
                }
                // a definite 4xx wrote nothing: an object already at that key is not this run's (XO-raised HIGH)
                (Op::Put, Some(st)) if (400..500).contains(&st) => {}
                // sent, with an ambiguous outcome (5xx, another status, a broken exchange or a timeout): the object
                // may or may not exist, and if it does it may not be this run's, so it is recorded, never deleted
                (Op::Put, _) if r.result != StepResult::NotReached => {
                    if !live.iter().any(here) && !unverified.iter().any(here) {
                        unverified.push((ai, vi, s.key.clone()));
                    }
                }
                (Op::Delete, Some(st)) if (200..300).contains(&st) => {
                    live.retain(|e| !here(e));
                    unverified.retain(|e| !here(e));
                }
                _ => {}
            }
            if r.result != StepResult::AsExpected {
                break;
            }
        }
    }
    // best effort and bounded, recorded and never judged: see the module docs
    let mut cleanup = Vec::with_capacity(live.len() + unverified.len());
    for (ai, _, key) in unverified {
        cleanup.push(CleanupReport {
            key,
            actor: name(ai),
            deleted: false,
            unverified: true,
            status: None,
            detail: Some(
                "left, unverified: the put's outcome was ambiguous, so it is never deleted"
                    .to_owned(),
            ),
        });
    }
    for (ai, vi, key) in live {
        let actor = name(ai);
        let ep = endpoint(ai, vi);
        let report = match exchange(
            &ep,
            (sc.seed, 0),
            Op::Delete,
            &key,
            None,
            None,
            opts.step_timeout,
        )
        .await
        {
            Ok(a) if (200..300).contains(&a.status) => CleanupReport {
                key,
                actor,
                deleted: true,
                unverified: false,
                status: Some(a.status),
                detail: None,
            },
            Ok(a) => CleanupReport {
                key,
                actor,
                deleted: false,
                unverified: false,
                status: Some(a.status),
                detail: Some(format!("DELETE answered {}", a.status)),
            },
            Err(Fault::NotReached(d) | Fault::Broken(d)) => CleanupReport {
                key,
                actor,
                deleted: false,
                unverified: false,
                status: None,
                detail: Some(d),
            },
        };
        cleanup.push(report);
    }
    let health_post = probes(sc, &probed, opts.step_timeout).await;
    #[allow(clippy::disallowed_methods)] // the driver clock of the record
    let ended = SystemTime::now();
    let post_ok = health_post
        .iter()
        .all(|p| matches!(p.result, ProbeResult::Healthy {}));

    let stop = steps
        .iter()
        .find(|s| !matches!(s.result, StepResult::AsExpected | StepResult::NotRun));
    // per SEAM-01 §3.20: an unhealthy probe before or after makes the run NoData, whatever the steps did
    let (outcome, harness_failure) = if !pre_ok || !post_ok {
        (Outcome::NoData, None)
    } else {
        match stop.map(|s| (s.result, s)) {
            None => (Outcome::Pass, None),
            Some((StepResult::Unsupported, _)) => (Outcome::Unsupported, None),
            // a negative step whose guard was not shown (another code, none, or no answer): the testkit's NoData
            // reasons (SEAM-01 INV-WS-25), never a product verdict
            Some((StepResult::GuardUnproven, _)) => (Outcome::NoData, None),
            Some((StepResult::Broken, s)) if s.expected_guard.is_some() => (Outcome::NoData, None),
            Some((StepResult::NotReached, s)) => (
                Outcome::HarnessFailure,
                Some(format!(
                    "step {} ({} {}): the endpoint was not reached: {}",
                    s.step,
                    s.op,
                    s.key,
                    s.detail.as_deref().unwrap_or("")
                )),
            ),
            Some(_) => (Outcome::ProductFailure, None),
        }
    };
    let assertions = steps
        .iter()
        .zip(&sc.steps)
        .filter_map(|(r, s)| {
            let passed = match r.result {
                StepResult::AsExpected => true,
                StepResult::Mismatch | StepResult::Broken | StepResult::GuardUnproven => false,
                StepResult::Unsupported | StepResult::NotReached | StepResult::NotRun => {
                    return None;
                }
            };
            let id = s.assertion_id(r.step);
            Some(match &s.negative {
                None => AssertionRecord {
                    id,
                    polarity: Polarity::Positive,
                    pairing: None,
                    paired_positive: None,
                    expected_guard: None,
                    observed_guard: None,
                    falsified_by: None,
                    passed,
                },
                Some(neg) => AssertionRecord {
                    id,
                    polarity: Polarity::Negative,
                    pairing: Some(match neg.pairing {
                        NegativePairing::DeniedVsPermittedSameFixture => {
                            Pairing::DeniedVsPermittedSameFixture
                        }
                    }),
                    // the paired step's `id` is its assertion ID (`Step::assertion_id`)
                    paired_positive: Some(neg.paired_positive.clone()),
                    expected_guard: Some(neg.guard.clone()),
                    observed_guard: r.observed_guard.clone(),
                    falsified_by: Some(match neg.falsified_by {
                        NegativeFalsification::KnownInvalid => Falsification::KnownInvalid,
                        NegativeFalsification::DeliberateOmission => {
                            Falsification::DeliberateOmission
                        }
                    }),
                    passed,
                },
            })
        })
        .collect();
    let run_id = format!("{}.{}.{}", sc.code, sc.name, amz_date(started));
    // the endpoint by role only: its address or name may be a lab IP, which evidence never carries
    let endpoint_raw = match bound {
        [(None, ep)] => serde_json::json!({ "bucket": ep.bucket, "region": ep.region }),
        _ => serde_json::json!({
            "region": bound.first().map(|(_, ep)| ep.region.as_str()),
            "actors": bound
                .iter()
                .map(|(n, ep)| serde_json::json!({ "name": n, "bucket": ep.bucket }))
                .collect::<Vec<_>>(),
        }),
    };
    let raw = serde_json::json!({
        "kind": "nv-stx-scenarios.steps",
        "scenario": { "code": sc.code, "name": sc.name, "seed": sc.seed, "purpose": sc.purpose },
        "endpoint": endpoint_raw,
        "steps": steps,
        "cleanup": cleanup,
    });
    let mut steps_raw = serde_json::to_vec_pretty(&raw).unwrap_or_default();
    steps_raw.push(b'\n');
    let record = RunRecord {
        schema: RUN_RECORD.to_owned(),
        run_id: run_id.clone(),
        ct_ids: Vec::new(),
        purpose: Purpose::Qualification,
        qualifies: vec![QUALIFIES.to_owned()],
        level: opts.level,
        outcome,
        source_revision: opts.source_revision.clone(),
        artifacts: Vec::new(),
        target: None,
        dev_limitations: opts.dev_limitations.clone(),
        labels: Vec::new(),
        topology: vec![NodeRef {
            card: "s3-endpoint".to_owned(),
            role: "s3-endpoint".to_owned(),
            fabric: None,
        }],
        health_pre,
        health_post,
        fixtures: vec![FixtureRef {
            id: format!("scenario:{}/{}", sc.code, sc.name),
            seed: Some(sc.seed.to_string()),
        }],
        fault_injection: None,
        assertions,
        raw_results: vec![BlobRef {
            path: format!("evidence/runs/{run_id}/{STEPS_RAW}"),
            sha256: nv_stx_testkit::runner::sha256_hex(&steps_raw),
            bytes: steps_raw.len() as u64,
        }],
        secrets_removed: true,
        driver_clock: Timestamps {
            started_utc: utc(started),
            ended_utc: utc(ended),
        },
        card_clock: None,
        harness_failure,
        ip_accounting: Default::default(),
    };
    RunOutput {
        record,
        steps,
        cleanup,
        steps_raw,
    }
}

/// Writes `run-record.json` and `steps.json.raw` into `out`, the layout of `evidence/runs/<run_id>/`. Refuses to
/// replace either file: a record is never rewritten (M0 F76). Returns the record's path.
pub fn write(out: &Path, o: &RunOutput) -> Result<PathBuf, String> {
    use std::io::Write;
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut body = serde_json::to_vec_pretty(&o.record).map_err(|e| e.to_string())?;
    body.push(b'\n');
    let record = out.join(RECORD_FILE);
    for (path, bytes) in [(out.join(STEPS_RAW), &o.steps_raw), (record.clone(), &body)] {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| f.write_all(bytes))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(record)
}
