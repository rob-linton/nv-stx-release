//! CP-006's R2 audit delivery (S4.22 S4; SEAM-18 §3.7 R2, §3.8 "Audit acknowledgment contract", §3.29; owner rulings
//! Q6, Q8; nv-stx6's C2-C4).
//!
//! - **Configuration.** The agent's `CONFIG_APPLY` carries the R2 sinks apart from the export sinks; they are re-checked
//!   with `SinkSet::configure`, and an R2 sink is built only from an `AuditSinkGrant` ([`AuditDelivery::apply`],
//!   SEAM-18 INV-TEL-06). DEV-3 delivers to `siem` sinks only; `worm_s3` and `nvstx_cluster` are configured but not
//!   delivered to (logged). Each gets one E-10 egress grant for exactly its endpoint, as the metrics sinks do.
//! - **Source.** Audit comes only from the host: the host method `audit_batches` returns the exact stored J1 batch
//!   bytes after the host's journalled cursor. CP-006 never reads, holds or orders audit itself, and audit never enters
//!   the metrics spool (the spool refuses the plane; nothing here touches it). It keeps no batch past one round.
//! - **Delivery** ([`deliver_audit`]): one HTTPS `POST` of each batch's exact bytes to the sink's endpoint path, under
//!   the sink's grant only, oldest first. The answer is classified by ruling Q6: a `200` whose JSON body
//!   `{batch_digest, receipt, retained_until}` echoes the exact digest of the batch sent, with a receipt of at most
//!   512 bytes, is `Durable`; any other `2xx` is `Received`; a `4xx` is `Rejected`; everything else (and a failed
//!   connection) is retried after the sink's backoff (1 s to 5 min, jittered) with no ack.
//! - **Ack.** `Durable`, `Received` and `Rejected` are reported with the host method `audit_ack`. Only the host moves
//!   the cursor, and only on `Durable` for the digest it sent; the next batch is sent only after a `Durable` that
//!   advanced it, so a sink never sees a batch out of order.
//!
//! Development only: a sink's acknowledgment is not qualification (§3.8; M2), so `independent_copy` stays
//! `unavailable` on the host.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nv_stx_net::egress::{EgressGrant, EgressPurpose, ServerIdentity, Target};
use nv_stx_net::plane::NetworkPlane;
use nv_stx_provider_sdk::nvpv::Requester;
use nv_stx_telemetry::audit::batch::decode_batch;
use nv_stx_telemetry::export::channel;
use nv_stx_telemetry::export::r2::{
    self, AckOutcome, AuditAckRequest, AuditAckResponse, AuditBatchesRequest, AuditBatchesResponse,
    AuditPosition, MAX_RECEIPT_BYTES, MAX_RETAINED_UNTIL_BYTES,
};
use nv_stx_telemetry::export::sink::SinkKind;
use nv_stx_types::generation::ConfigGeneration;
use prost::Message as _;

use crate::export::{
    self, ExportEnv, OWNER, PostFailure, RetrySchedule, TRUST_ANCHOR, parse_endpoint_with,
    post_under_grant,
};
use crate::http;

/// The `Content-Type` of a posted batch: the `AuditBatch` v1 protobuf bytes.
pub const CONTENT_TYPE: &str = "application/x-protobuf";
/// How many batches one round asks the host for, per sink.
pub const BATCHES_PER_ROUND: u32 = 8;
/// How long a host-method request may wait for its answer.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

/// One R2 sink's delivery, derived from its `AuditSinkGrant` at apply.
struct AuditSinkRt {
    name: String,
    grant: EgressGrant,
    target: Target,
    authority: String,
    path: String,
    retry: RetrySchedule,
    /// The host's cursor as its last answer reported it (advisory in the next request).
    cursor: AuditPosition,
}

/// The R2 delivery state, shared by the session (configuration) and the export thread.
#[derive(Default)]
pub struct AuditDelivery {
    generation: u64,
    sinks: Vec<AuditSinkRt>,
}

impl std::fmt::Debug for AuditDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditDelivery")
            .field("generation", &self.generation)
            .field("sinks", &self.sinks.len())
            .finish()
    }
}

fn lock(m: &Mutex<AuditDelivery>) -> MutexGuard<'_, AuditDelivery> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl AuditDelivery {
    /// Applies a `CONFIG_APPLY` of `generation` with `body`: older is refused, the same is a no-op, a newer one replaces
    /// every R2 sink; a newer body that does not decode drops every sink (fail closed). Returns the sinks delivered to.
    pub fn apply(&mut self, generation: u64, body: &[u8]) -> usize {
        if generation <= self.generation {
            return self.sinks.len();
        }
        self.generation = generation;
        self.sinks.clear();
        let (Ok(set), Some(enabled_by)) = (
            channel::decode_config(body),
            ConfigGeneration::new(generation),
        ) else {
            tracing::warn!(
                generation,
                "audit delivery: configuration refused; no R2 sink"
            );
            return 0;
        };
        // SEAM-18 INV-TEL-06: an R2 sink exists only from an AuditSinkGrant, a sink that passed S2
        for g in set.audit_grants() {
            if g.kind() != SinkKind::Siem {
                tracing::warn!(
                    sink = %g.name(),
                    kind = g.kind().as_str(),
                    "audit delivery: only siem sinks are delivered to in DEV-3; this one is not"
                );
                continue;
            }
            let Some(p) = parse_endpoint_with(g.endpoint(), "") else {
                tracing::warn!(sink = %g.name(), "audit delivery: the endpoint has no grant form");
                continue;
            };
            // SEAM-12 INV-NET-28: one E-10 grant per sink, exactly its scheme, host and port, enabled by this generation
            let mut grant = EgressGrant::new(
                None,
                OWNER,
                EgressPurpose::E10,
                NetworkPlane::External,
                p.destination,
                ServerIdentity {
                    dns_name: p.identity,
                    trust_anchor: TRUST_ANCHOR.to_owned(),
                },
                enabled_by,
            );
            grant.config_name = Some(g.name().to_owned());
            self.sinks.push(AuditSinkRt {
                name: g.name().to_owned(),
                grant,
                target: p.target,
                authority: p.authority,
                path: p.path,
                retry: RetrySchedule::new(&export::Backoff::PROFILE_V1),
                cursor: AuditPosition::default(),
            });
        }
        self.sinks.len()
    }

    /// The R2 sinks delivered to, by name.
    #[must_use]
    pub fn sink_names(&self) -> Vec<String> {
        self.sinks.iter().map(|s| s.name.clone()).collect()
    }

    fn admits(&self, grant: &EgressGrant) -> bool {
        self.sinks.iter().any(|s| s.grant == *grant)
    }
}

/// The host's two R2 methods, as CP-006 calls them: the session's [`Requester`], or a test's host.
pub trait AuditHost {
    /// `audit_batches`.
    ///
    /// # Errors
    /// The host's status, or why no answer came.
    fn batches(&self, req: &AuditBatchesRequest) -> Result<AuditBatchesResponse, String>;
    /// `audit_ack`.
    ///
    /// # Errors
    /// The host's status, or why no answer came.
    fn ack(&self, req: &AuditAckRequest) -> Result<AuditAckResponse, String>;
}

impl AuditHost for Requester {
    fn batches(&self, req: &AuditBatchesRequest) -> Result<AuditBatchesResponse, String> {
        let r = self
            .request(
                export::FAMILY_INDEX,
                r2::METHOD_AUDIT_BATCHES,
                &req.encode_to_vec(),
                REQUEST_DEADLINE,
            )
            .map_err(|e| format!("{e:?}"))?;
        if !r.status.is_empty() {
            return Err(r.status);
        }
        AuditBatchesResponse::decode(r.body.as_slice()).map_err(|_| "malformed".to_owned())
    }

    fn ack(&self, req: &AuditAckRequest) -> Result<AuditAckResponse, String> {
        let r = self
            .request(
                export::FAMILY_INDEX,
                r2::METHOD_AUDIT_ACK,
                &req.encode_to_vec(),
                REQUEST_DEADLINE,
            )
            .map_err(|e| format!("{e:?}"))?;
        if !r.status.is_empty() {
            return Err(r.status);
        }
        AuditAckResponse::decode(r.body.as_slice()).map_err(|_| "malformed".to_owned())
    }
}

/// What one `POST` of a batch got (ruling Q6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivered {
    /// A `200` echoing the exact digest, with its receipt and `retained_until`.
    Durable {
        /// The receipt's bytes (at most 512).
        receipt: Vec<u8>,
        /// `retained_until`, RFC 3339.
        retained_until: String,
    },
    /// Any other `2xx`: received, not durable.
    Received,
    /// A `4xx`.
    Rejected,
    /// Anything else, or no answer: retried after the backoff, never acknowledged.
    Retry(Option<Duration>),
    /// Never sent (the grant refused the dial, or no trust anchor): the reason; retried after the backoff.
    NotSent(&'static str),
}

/// Lowercase hex.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Classifies a sink's answer to the batch whose digest is `digest` (ruling Q6).
#[must_use]
pub fn classify(r: &http::Response, digest: &[u8]) -> Delivered {
    match r.status {
        200 => match receipt_of(&r.body) {
            // SEAM-18 INV-TEL-06: durable only for the exact digest sent, with a bounded receipt
            Some((d, receipt, retained_until)) if d == hex(digest) => Delivered::Durable {
                receipt,
                retained_until,
            },
            _ => Delivered::Received,
        },
        201..=299 => Delivered::Received,
        400..=499 => Delivered::Rejected,
        _ => Delivered::Retry(r.retry_after_s.map(Duration::from_secs)),
    }
}

/// The Q6 receipt body: one JSON object whose members `batch_digest` (64 lowercase hex), `receipt` (at most 512
/// bytes) and `retained_until` (RFC 3339 text) are strings. Any other shape is no receipt.
fn receipt_of(body: &[u8]) -> Option<(String, Vec<u8>, String)> {
    let members = json::flat_object(std::str::from_utf8(body).ok()?)?;
    let get = |k: &str| members.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let digest = get("batch_digest")?;
    let receipt = get("receipt")?.into_bytes();
    let retained_until = get("retained_until")?;
    let rfc3339 = retained_until.len() >= 20
        && retained_until.len() <= MAX_RETAINED_UNTIL_BYTES
        && retained_until.as_bytes().get(4) == Some(&b'-')
        && retained_until.as_bytes().get(10) == Some(&b'T');
    (digest.len() == 64
        && digest
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        && !receipt.is_empty()
        && receipt.len() <= MAX_RECEIPT_BYTES
        && rfc3339)
        .then_some((digest, receipt, retained_until))
}

/// A strict reader of one flat JSON object of string members (the Q6 receipt): no nesting, no other value type, no
/// duplicate member, nothing after the object but whitespace.
mod json {
    pub(super) fn flat_object(s: &str) -> Option<Vec<(String, String)>> {
        let mut p = P {
            b: s.as_bytes(),
            i: 0,
        };
        p.ws();
        p.eat(b'{')?;
        let mut out: Vec<(String, String)> = Vec::new();
        p.ws();
        if p.peek() == Some(b'}') {
            p.i += 1;
        } else {
            loop {
                p.ws();
                let k = p.string()?;
                p.ws();
                p.eat(b':')?;
                p.ws();
                let v = p.string()?;
                if out.iter().any(|(n, _)| *n == k) {
                    return None;
                }
                out.push((k, v));
                p.ws();
                match p.next()? {
                    b',' => {}
                    b'}' => break,
                    _ => return None,
                }
            }
        }
        p.ws();
        (p.i == p.b.len()).then_some(out)
    }

    struct P<'a> {
        b: &'a [u8],
        i: usize,
    }

    impl P<'_> {
        fn peek(&self) -> Option<u8> {
            self.b.get(self.i).copied()
        }
        fn next(&mut self) -> Option<u8> {
            let c = self.peek()?;
            self.i += 1;
            Some(c)
        }
        fn eat(&mut self, c: u8) -> Option<()> {
            (self.next()? == c).then_some(())
        }
        fn ws(&mut self) {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.i += 1;
            }
        }
        fn string(&mut self) -> Option<String> {
            self.eat(b'"')?;
            let mut out = Vec::new();
            loop {
                match self.next()? {
                    b'"' => break,
                    b'\\' => match self.next()? {
                        c @ (b'"' | b'\\' | b'/') => out.push(c),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let h = std::str::from_utf8(self.b.get(self.i..self.i + 4)?).ok()?;
                            self.i += 4;
                            let c = char::from_u32(u32::from_str_radix(h, 16).ok()?)?;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return None,
                    },
                    c if c < 0x20 => return None,
                    c => out.push(c),
                }
            }
            String::from_utf8(out).ok()
        }
    }
}

/// What one sink's turn did, for the log and the tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SinkRound {
    /// The sink.
    pub sink: String,
    /// Batches the host acknowledged as moving its cursor.
    pub advanced: u64,
    /// The outcome that ended the turn, if any (`None`: nothing left to send).
    pub stopped: Option<Delivered>,
}

/// One delivery round over every R2 sink whose retry is due at `env`'s monotonic now: ask the host for the batches
/// after its cursor, post each oldest first, report each outcome with `audit_ack`, and go on only after a `Durable` the
/// host accepted. A sink's turn ends at its first other outcome; a retryable one puts it in backoff.
pub fn deliver_audit(
    state: &Mutex<AuditDelivery>,
    host: &dyn AuditHost,
    env: &ExportEnv,
) -> Vec<SinkRound> {
    let now = (env.mono)();
    let (generation, jobs) = {
        let st = lock(state);
        let jobs: Vec<(String, EgressGrant, Target, String, String, AuditPosition)> = st
            .sinks
            .iter()
            .filter(|s| s.retry.due(now))
            .map(|s| {
                (
                    s.name.clone(),
                    s.grant.clone(),
                    s.target.clone(),
                    s.authority.clone(),
                    s.path.clone(),
                    s.cursor.clone(),
                )
            })
            .collect();
        (st.generation, jobs)
    };
    let mut out = Vec::new();
    for (name, grant, target, authority, path, cursor) in jobs {
        let mut round = SinkRound {
            sink: name.clone(),
            advanced: 0,
            stopped: None,
        };
        let answer = match host.batches(&AuditBatchesRequest {
            sink: name.clone(),
            cursor: Some(cursor),
            max_count: BATCHES_PER_ROUND,
        }) {
            Ok(a) => a,
            Err(status) => {
                tracing::warn!(sink = %name, status = %status, "audit delivery: audit_batches not answered");
                out.push(round);
                continue;
            }
        };
        if let Some(c) = answer.cursor.clone() {
            set_cursor(state, generation, &name, c);
        }
        for bytes in &answer.batches {
            // the bytes are posted exactly as the host stored them; decoding only reads seq and digest
            let Ok(b) = decode_batch(bytes) else {
                tracing::error!(sink = %name, "audit delivery: the host sent a batch that does not decode");
                round.stopped = Some(Delivered::NotSent("malformed_batch"));
                break;
            };
            // SEAM-12 INV-NET-28: a grant a newer generation replaced is never dialled under again
            if !lock(state).admits(&grant) {
                round.stopped = Some(Delivered::NotSent("revoked"));
                break;
            }
            let delivered = match post_under_grant(
                &grant,
                &target,
                &authority,
                &path,
                CONTENT_TYPE,
                bytes,
                env,
            ) {
                Ok(r) => classify(&r, &b.batch_digest),
                Err(PostFailure::Refused(why)) => Delivered::NotSent(why),
                Err(PostFailure::Unreachable) => Delivered::Retry(None),
            };
            let outcome = match &delivered {
                Delivered::Durable { .. } => AckOutcome::Durable,
                Delivered::Received => AckOutcome::Received,
                Delivered::Rejected => AckOutcome::Rejected,
                Delivered::Retry(_) | Delivered::NotSent(_) => {
                    back_off(state, generation, &name, env, &delivered);
                    round.stopped = Some(delivered);
                    break;
                }
            };
            let (receipt, retained_until) = match &delivered {
                Delivered::Durable {
                    receipt,
                    retained_until,
                } => (receipt.clone(), retained_until.clone()),
                _ => (Vec::new(), String::new()),
            };
            // Durable: the echoed digest is the one classify compared, the batch's own
            let ack = AuditAckRequest {
                sink: name.clone(),
                batch_seq: b.batch_seq,
                batch_digest: b.batch_digest.clone(),
                outcome: outcome as i32,
                receipt,
                retained_until,
            };
            match host.ack(&ack) {
                Ok(a) => {
                    if let Some(c) = a.cursor.clone() {
                        set_cursor(state, generation, &name, c);
                    }
                    if a.advanced {
                        round.advanced = round.advanced.saturating_add(1);
                        reset(state, generation, &name, env);
                        continue;
                    }
                    tracing::warn!(sink = %name, batch_seq = b.batch_seq, hold = %a.hold, "audit delivery: not durable");
                }
                Err(status) => {
                    tracing::warn!(sink = %name, status = %status, "audit delivery: audit_ack not answered");
                }
            }
            back_off(state, generation, &name, env, &delivered);
            round.stopped = Some(delivered);
            break;
        }
        out.push(round);
    }
    out
}

fn with_sink(
    state: &Mutex<AuditDelivery>,
    generation: u64,
    name: &str,
    f: impl FnOnce(&mut AuditSinkRt),
) {
    let mut st = lock(state);
    if st.generation != generation {
        return;
    }
    if let Some(s) = st.sinks.iter_mut().find(|s| s.name == name) {
        f(s);
    }
}

fn set_cursor(state: &Mutex<AuditDelivery>, generation: u64, name: &str, c: AuditPosition) {
    with_sink(state, generation, name, |s| s.cursor = c);
}

fn reset(state: &Mutex<AuditDelivery>, generation: u64, name: &str, env: &ExportEnv) {
    with_sink(state, generation, name, |s| s.retry.reset(&env.backoff));
}

fn back_off(
    state: &Mutex<AuditDelivery>,
    generation: u64,
    name: &str,
    env: &ExportEnv,
    why: &Delivered,
) {
    let after = match why {
        Delivered::Retry(a) => *a,
        _ => None,
    };
    let now = (env.mono)();
    let seed = (env.wall_ns)();
    with_sink(state, generation, name, |s| {
        let wait = s.retry.fail(&env.backoff, now, seed, after);
        tracing::warn!(
            grant = %s.grant.log_id(),
            wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            outcome = ?why,
            "audit delivery: backing off"
        );
    });
}

/// The shared handle the session and the export thread hold.
pub type Shared = Arc<Mutex<AuditDelivery>>;

// the tests share the TLS collector doubles of `export::tests` and live there (`deliver_audit_*`)
