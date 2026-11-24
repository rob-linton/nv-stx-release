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
//! Probes: `s3-endpoint-reachable` runs once per distinct S3 endpoint ([`S3EndpointReachable`]);
//! `mgmt-endpoint-reachable` once per management binding ([`MgmtEndpointReachable`]: TCP and a verified TLS
//! handshake, nothing sent), recorded `mgmt-endpoint-reachable` or `mgmt-endpoint-reachable:<actor>`. A scenario with
//! no S3 step may run with no S3 binding through [`run_mgmt_only`]: it then lists only `mgmt-endpoint-reachable`
//! ([`check_probes`]), cleans up nothing (no S3 key exists) and its record's `topology` is `mgmt-endpoint` (card and
//! role), its raw `endpoint` null.
//!
//! Management steps (`op = "mgmt"`): each is one request through [`crate::mgmt::HttpsClient`] to the management
//! endpoint bound to its actor ([`MgmtBinding`], `--mgmt` or `--mgmt-actor`), on its own connection, with the bearer
//! token read from a 0600 file. Before anything is sent, its placeholders are filled from `--var` ([`Options::vars`])
//! and earlier `save`s; a placeholder with no value, or a step with no bound endpoint, sends nothing and is
//! `HarnessFailure` ([`StepResult::NotSent`]). A connect or TLS failure is `HarnessFailure`; an exchange that broke
//! after the TLS session was up is `ProductFailure`, as for S3. A `501` where something else was expected is
//! `Unsupported`; otherwise the expected status, then `expect.code` (the problem's `code`), `expect.pointer` (in the
//! problem's `field_errors[].pointer`), `expect.json` and every `save` pointer must hold, else `ProductFailure`. A
//! negative `mgmt` step is judged as an S3 one, its observed guard the problem's `code`. `steps.json.raw` records the
//! path as written (placeholders unfilled), the status, the problem `code` and `field_errors[].pointer`s, and the
//! names a `save` set; never a request or response body, a filled value or the token. Cleanup never undoes a `mgmt`
//! step: a scenario deletes what it creates.
//!
//! A `mgmt` step's `precondition` (S3.3) is judged only once the step held (its status, problem code, `expect.json` and
//! `save` pointers; a step that failed any of them keeps that result). A required value that is not in the answer, or
//! a pointer that is absent, makes the step [`StepResult::PreconditionFailed`]: the run stops there as
//! `HarnessFailure`, its `harness_failure` naming the step and the precondition's `reason` (or `absent`) and pointer,
//! never a value. Like any stop, every later step is `not-run` and nothing more is sent (no S3 request); the step
//! records no assertion, its `save`s are not taken, and cleanup runs as always. A `precondition.missing` refusal
//! (S3.11: that status with that problem `detail_code`) is judged before the step's `expect` and stops the run the same
//! way, its `harness_failure` naming the step, the `reason`, the status and the code.
//!
//! Lock steps (`op = "lock"`, S5.12): one `POST /{bucket}/{key}?x-nv-stx-lock-<lock>` with `Content-Length: 0`, sent
//! and judged as an S3 step. Its `lock_token`, `expected_counter` and `reason` (and a `put`'s `lock_token`) are filled
//! from the placeholders first and sent as `x-nv-stx-lock-*` headers, each in SigV4's `SignedHeaders` (SEAM-07
//! INV-S3-25: an unsigned `x-nv-stx-*` header is refused before lookup); a placeholder with no value sends nothing
//! and is `HarnessFailure` ([`StepResult::NotSent`]). A lock step answered as expected takes each `save` from the
//! answer's `<WriterLockResult>` element of that name, else `ProductFailure`. `steps.json.raw` records the names a
//! `save` set, never a token or any other filled value. On any S3 step, `expect.retry_after` is checked once the
//! status and guard (or body) held: a `Retry-After` header present when it says `false`, or absent when `true`, is
//! `ProductFailure`. Wait steps (`op = "wait"`) sleep `ms` and record no assertion.
//!
//! Multipart steps (`mpu-*`, S5.12 slice 2) are sent and judged as S3 steps, signed like a put (`UNSIGNED-PAYLOAD`).
//! Their `upload_id` and `parts` are filled from the placeholders first, each 1-1,024 printable ASCII bytes once
//! filled, else nothing is sent (`HarnessFailure`, [`StepResult::NotSent`]); the upload ID is percent-encoded in the
//! query. `mpu-create` and `mpu-complete`'s bodies: none (`Content-Length: 0`) and a `<CompleteMultipartUpload>` of
//! the parts in order, numbered 1..=n, each ETag XML-escaped. `mpu-part` sends `size` seeded bytes
//! ([`super::part_index_for`]). A step answered as expected takes its `save`s: `mpu-create` from the answer's
//! `<InitiateMultipartUploadResult>`, `mpu-part` its `ETag` header, else `ProductFailure`. For cleanup a 2xx
//! `mpu-complete` makes its key live as a 2xx `put` does, a 4xx leaves it as it was and an ambiguous outcome makes it
//! "left, unverified"; an upload a scenario does not complete is its own `mpu-abort` step's to remove, never cleanup's.
//!
//! A step's `unsigned_headers` are sent with their values but kept out of the headers given to the signer, so they
//! are absent from `SignedHeaders` (the SEAM-07 INV-S3-25 refusal test); the signed-head builder refuses, before
//! signing, any unsigned header whose name is not `x-nv-stx-*`, whatever the parser let through. `steps.json.raw`
//! lists their names as `unsigned_headers`, never a value.
//!
//! A put's `meta` (S3.3): each entry's placeholders are filled and the limits checked again, then it is sent as
//! `x-amz-meta-<key>` in SigV4's `SignedHeaders`, like the lock headers; a placeholder with no value, or a filled value
//! over a limit, sends nothing and is `HarnessFailure` ([`StepResult::NotSent`]). The body is unchanged. Its
//! `steps.json.raw` line lists the key names as `meta`, never a value.
//!
//! Fault steps (`op = "fault"`, `class = "tier-b"`; WP-D4-02 task 3): run through the external lab fault controller
//! bound with [`Options::fault_controller`] (`--fault-controller <path>`), never through the product: precheck, action
//! only on a matching precheck, postcheck ([`super::fault`] module docs). A fault step records no assertion; its
//! `steps.json.raw` line carries `fault` ([`FaultReport`]: the precheck's command, expected and observed state and
//! `ok`, the action's command, exit status and times, the postcheck, `dry_run` and `fired`). The outcome rules:
//! - no controller bound: nothing is fired, `HarnessFailure` ([`StepResult::NotSent`]);
//! - a precheck whose observed state is not `positive_precheck.state` fires nothing and is `HarnessFailure`
//!   ([`StepResult::PrecheckFailed`]): the lab is not in the state the scenario needs, so the run shows nothing about
//!   the product; never `NoData`, which the testkit reserves for health and guard reasons it can check;
//! - the controller failing (not started, killed at the step timeout, a non-zero exit, no recognised state, or a
//!   postcheck that does not show the action's state) is `HarnessFailure` ([`StepResult::ControllerFailed`]);
//! - a fault verified by its postcheck is fired; a later step that then fails is `ProductFailure`, as always. The
//!   record's `fault_injection` names every fired fault (`<controller> <action> <target>`, `; `-joined) and, as its
//!   `positive_precheck`, the first fired fault's `positive_precheck.step` (SEAM-01 INV-WS-43); without a fired fault
//!   it is absent.
//!
//! A dry run ([`Options::dry_run_faults`], `--dry-run-faults`) runs every precheck and fires nothing: each fault
//! step is [`StepResult::DryRun`] with `fault.dry_run = true`, `steps.json.raw` says `"fault_dry_run": true`, and the
//! run goes on. A dry run is never `Pass`: when nothing else decided the outcome it is `HarnessFailure` (NO DATA
//! weight), its `harness_failure` saying it was a dry run and no fault fired, and the record has no `fault_injection`.
//! A product failure, an unsupported step, an unhealthy probe or a failed precheck in a dry run keeps its own outcome.
//! Whatever the outcome, a dry run's record carries the registered label [`FAULT_DRY_RUN_LABEL`] (XO, 17 Nov 2026),
//! so the record itself, not only `steps.json.raw`, says that no fault fired.
//! Under `class = "tier-b"` a `mgmt` path filled at run time is checked again ([`super::tier_b_path_refusal`]); a
//! refused one sends nothing (`HarnessFailure`). The driver never undoes a fault on its own: a scenario restores what
//! it faults with a later fault step (`start` after `stop`), and a run stopped between the two leaves the target as
//! the last fired fault left it, recorded in `steps.json.raw`.
//!
//! A fault step's `inflight` request (S5.10, CT-TR-12's storage half): the driver starts that S3 request on its own
//! task and connection, as the implicit actor, and paces it: a `put` sends `fire_after_bytes` seeded body bytes and
//! flushes them, a `get` reads `fire_after_bytes` of a `Content-Length` body; then the request pauses and the fault
//! step runs (precheck, action, postcheck, as above). Only once the fault fired is the request released, to finish
//! or break within the step timeout. Its line is the step's `inflight` in `steps.json.raw` ([`InflightReport`]:
//! `bytes_at_fire`, the observed status and body length, the result and how it ended, never a body). Its assertion
//! `<step id>-inflight` passes when the request did not succeed across the fault (a `put` with no 2xx; a `get` that
//! is not a `200` with the whole, byte-identical body of the earlier put): a transport error, a timeout or a
//! non-2xx is the pass. A request that succeeded fails its assertion and makes the run `ProductFailure`, which no
//! later harness failure or unsupported step relabels; the run still goes on, so the scenario can restore the target.
//! A request that ends or stalls before its mark (answered early, broken, a `get` body that is chunked or shorter)
//! fires nothing and is `HarnessFailure` ([`StepResult::InflightEnded`]; not reached: [`StepResult::NotReached`]);
//! a fault that does not fire abandons the request (its connection closed) unjudged. A dry run never starts it. A
//! sent in-flight `put` leaves its key as any `put` does (cleanup, below).
//!
//! A `mgmt` step's `inflight` put (CP-001 / S4.23 T2 (b) P2) runs the same way around the management request instead
//! of a fault: paused at its mark, the mgmt step sent and judged as any mgmt step, then the put released. Its assertion
//! `<step id>-inflight` comes after the step's and is "never half-written": a 2xx put must read back byte-exact; one
//! with no 2xx must read back absent (404, refused) or byte-exact (committed, then stopped before the answer: the XO's
//! item 4 (iii)); wrong bytes or a partial object fail. The read-back `GET` is retried a second apart until it
//! answers 200 or 404 (within four step timeouts; none is `NotReached`, never a pass). A mgmt step that did not hold
//! abandons the put unjudged; a dry run never starts it. With a `hold` (the XO's item 4 (ii)), the put is not
//! released at the mgmt answer: it stays inside its body, writing [`TRICKLE_BYTES`] every [`TRICKLE_EVERY`] (never
//! its last byte, so it cannot complete), while the node's audit list is read a second apart ([`AUDIT_PATH`], each
//! look continuing from the page the last one ended on) until the hold's event is in it, or `within_ms` passes. Only
//! then is it released and judged; a hold whose event was not seen is `NotReached` whatever the judge said, unless
//! the judge found a mismatch. Its record names the event's position, the wait and the body bytes on the wire at the
//! release (`held`, `bytes_at_release`).
//!
//! A `mgmt` step's `audit` scan: after the step's own `GET` of [`AUDIT_PATH`] held, the list is read from its start,
//! [`AUDIT_PAGE`] events a page, following `next_cursor` to the end (at most [`AUDIT_MAX_PAGES`] pages, else
//! `NotReached`). A `mark` saves the last position (`0` when empty); a `kind` needs one event of that kind name, with
//! its `outcome.result` when `result` is set, at a position above the filled `after`: none is a mismatch.
//!
//! `ctl` steps (`op = "ctl"`, `class = "tier-b"`; WP-D4-02 task 3): one allowlisted nv-stxctl command run by the
//! program bound with [`Options::nvstxctl`] (`--nvstxctl <path>`), with the run's [`Options::nvstxctl_args`]
//! (`--nvstxctl-arg`, its target and session, never written in a scenario) after the command words and before the
//! step's own arguments; judged on its exit code ([`super::ctl`] module docs). Its arguments' placeholders are filled
//! and checked again before anything runs. No program bound, a placeholder with no value or a filled argument tier B
//! refuses runs nothing and is `HarnessFailure` ([`StepResult::NotSent`]); nv-stxctl not starting, a usage exit (2),
//! a kill at the step timeout or a signal is `HarnessFailure` ([`StepResult::CtlFailed`]); exit 13 (transport failure,
//! nothing done) is `HarnessFailure` ([`StepResult::NotReached`]); exit 9 where another was expected is `Unsupported`;
//! any other unexpected exit is `ProductFailure`. A ctl step is a positive assertion. Its `steps.json.raw` line keeps
//! the words as its `key` and carries `ctl` ([`CtlReport`]: the words, the argument counts, the expected and observed
//! exit and the times), never an argument value, a bound argument, the program's path, stdout or stderr.
//! A ctl S3 command with `actor` (S2.19 slice 15 (iii)) runs over the S3 connection of its `via` actor's endpoint with
//! its own actor's credentials file and the run's [`Options::ca_file`]; an actor with no file, or a run with no CA
//! file, runs nothing (`NotSent`). A negative ctl step is one negative assertion, its observed guard the S3 `<Code>`
//! of nv-stxctl's refusal line (exit 0: [`OBSERVED_ACCEPTED`], `ProductFailure`; the guard unproven: `NoData`), and a
//! positive one's `save`s join the placeholders as a `mgmt` step's do (`saved` names them).
//!
//! Cleanup:a run never silently leaves an object behind, and never deletes one it did not write. A key is live from
//! a `put` that answered 2xx until a `delete` of it answers 2xx. A `put` answered 4xx wrote nothing, so its key is not
//! live: an object already there belongs to someone else. A sent `put` with an ambiguous outcome (5xx, another status,
//! a broken exchange or a timeout) makes its key "left, unverified": recorded, never deleted. After the steps and
//! before the post probes, the driver sends one `DELETE` per key still live, best effort, each bounded like a step
//! (connect and exchange each within the step timeout). Each attempt is a [`CleanupReport`] in `steps.json.raw` under `cleanup` (run-record.v1 has no field
//! for it; the record pins that file in `raw_results`). Cleanup is recorded, never judged: it adds no assertion and
//! never changes the outcome. A scenario that deletes its keys, run to `Pass`, has an empty `cleanup`.

use super::ctl::CtlReport;
use super::fault::FaultReport;
use super::{
    AUDIT_PATH, BodyExpect, Class, Inflight, InflightOp, LockAction, MAX_MPU_TEXT_BYTES,
    MAX_TOKEN_TEXT_BYTES, NegativeFalsification, NegativePairing, Op, Probe, Scenario, Step,
    UNSIGNED_PREFIX, fill, fill_json, meta_header, meta_limit_refusal, object_index_for,
    part_index_for, tier_b_path_refusal, valid_header_text,
};
use crate::mgmt::HttpsClient;
use crate::s3load::{data as gen_data, driver::amz_date, http1};
use crate::sigv4::{Credentials, Payload, Request, SigningParams, UriMode, presign, sign};
use nv_stx_testkit::evidence::{
    AssertionRecord, BlobRef, Falsification, FaultRecord, FixtureRef, HealthProbe, Level, NodeRef,
    OBSERVED_ACCEPTED, Outcome, Pairing, Polarity, ProbeRecord, ProbeResult, Purpose, RUN_RECORD,
    RunRecord, TargetProfile, Timestamps,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufStream};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// The run label of a `--dry-run-faults` record (registered in the testkit's `LABELS`).
pub const FAULT_DRY_RUN_LABEL: &str = "fault-dry-run";

/// The block a PUT body is generated and written in.
const BLOCK: usize = 1 << 20;
/// The most of an error body kept to look for an S3 error code.
const ERROR_BODY_KEPT: usize = 4096;
/// The largest body read for a step with no body expectation (a LIST page, an error document).
const MAX_OTHER_BODY: u64 = 64 << 20;
/// A held in-flight put's body bytes per trickle (module docs, a `mgmt` step's `hold`).
pub const TRICKLE_BYTES: u64 = 16 << 10;
/// How often a held in-flight put trickles.
pub const TRICKLE_EVERY: Duration = Duration::from_millis(200);
/// The events an `audit` scan asks for per page (the route's largest `page_size`).
pub const AUDIT_PAGE: u32 = 500;
/// The most pages one `audit` scan reads.
pub const AUDIT_MAX_PAGES: usize = 400;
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
    /// The 0600 file `creds` was read from (`--actor`, `--creds`): a `ctl` S3 step with `actor` hands nv-stxctl this
    /// path, never the secret (S2.19 slice 15 (iii)); `None` when the credentials were not read from a file.
    pub creds_file: Option<PathBuf>,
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

/// A management endpoint and its session token, bound to a declared `[[actor]]` (`None`: the implicit actor).
#[derive(Debug, Clone)]
pub struct MgmtBinding {
    pub actor: Option<String>,
    /// Its `Debug` never shows the token.
    pub client: Arc<HttpsClient>,
}

/// Refuses management bindings that name an undeclared actor (or any actor when none is declared, or the implicit
/// one when some are), bind one twice, or leave a `mgmt` step's actor unbound.
pub fn check_mgmt<'a>(
    sc: &Scenario,
    names: impl IntoIterator<Item = Option<&'a str>>,
) -> Result<(), String> {
    let mut bound = std::collections::BTreeSet::new();
    for n in names {
        let shown = n.unwrap_or("(the implicit actor)");
        match n {
            None if !sc.actors.is_empty() => {
                return Err(
                    "the scenario declares [[actor]]: bind each mgmt actor with --mgmt-actor"
                        .to_owned(),
                );
            }
            Some(a) if !sc.actors.iter().any(|d| d.name == a) => {
                return Err(format!("mgmt actor `{a}` is not a declared [[actor]]"));
            }
            _ => {}
        }
        if !bound.insert(n) {
            return Err(format!("the mgmt endpoint of {shown} is bound twice"));
        }
    }
    for (i, s) in sc.steps.iter().enumerate() {
        if s.op == Op::Mgmt && !bound.contains(&s.actor.as_deref()) {
            return Err(format!(
                "step {}: no management endpoint is bound for {}",
                i + 1,
                s.actor.as_deref().unwrap_or("the scenario (--mgmt)")
            ));
        }
    }
    Ok(())
}

/// What the record says about where the run happened, which the driver cannot observe itself, and what `mgmt` steps
/// need.
#[derive(Debug, Clone)]
pub struct Options {
    pub level: Level,
    /// The record's `target`: `None` for the card and unit levels (as before); at `generic-host`, the host facts the
    /// operator states (`--host-class`, `--instance-type`, `--virtualization`, `--write-cache`; SEAM-01 §3.22), which
    /// the S3 driver cannot observe itself.
    pub target: Option<TargetProfile>,
    /// The git commit of the source under test (40 lower-case hex).
    pub source_revision: String,
    /// Registered `dev_limitations` that hold for this run.
    pub dev_limitations: Vec<String>,
    /// Bounds each connect, and separately each step's exchange.
    pub step_timeout: Duration,
    /// `--var`: the placeholder values the run starts with; each `save` adds to them.
    pub vars: BTreeMap<String, String>,
    /// The management endpoints `mgmt` steps go to, at most one per actor ([`check_mgmt`]).
    pub mgmt: Vec<MgmtBinding>,
    /// `--probes <config.toml>` (WP-D3-01 task 5): the standard health probes, run before and after the scenario
    /// beside its own endpoint probes; `None` runs only the scenario's own.
    pub host_probes: Option<HostProbes>,
    /// `--fault-controller <path>` (WP-D4-02 task 3): the external lab fault controller a `fault` step runs (an argv,
    /// never a shell string); `None` sends no fault ([`StepResult::NotSent`]).
    pub fault_controller: Option<PathBuf>,
    /// `--dry-run-faults`: every fault step's precheck runs, no action ever does ([`StepResult::DryRun`]).
    pub dry_run_faults: bool,
    /// `--nvstxctl <path>` (WP-D4-02 task 3): the nv-stxctl a `ctl` step runs (an argv, never a shell string); `None`
    /// runs none ([`StepResult::NotSent`]).
    pub nvstxctl: Option<PathBuf>,
    /// `--nvstxctl-arg <arg>`, repeatable: nv-stxctl's target and session arguments (`--profile <name>`, or an S3
    /// command's `--endpoint`, `--sni`, `--ca`, `--credentials`), passed to every `ctl` step after its words and never
    /// recorded.
    pub nvstxctl_args: Vec<String>,
    /// `--ca` (S2.19 slice 15 (iii)): the CA file a `ctl` S3 step with `actor` hands nv-stxctl as `--ca`; `None` runs
    /// no such step ([`StepResult::NotSent`]).
    pub ca_file: Option<PathBuf>,
}

/// The future a [`HostProbes`] call returns: the probe records of one pass.
pub type ProbeFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Vec<ProbeRecord>> + Send>>;

/// The standard health probes of a run (WP-D3-01 task 5; `crate::probes::host_probes` builds it from a probes
/// config: thermal guard, clock offset and the rest the config names). Each call is one pass. Its records join
/// `health_pre` (before any step) and `health_post` (after the cleanup), so any that is not healthy makes the run
/// NoData whatever the steps did (SEAM-01 §3.20, INV-WS-24).
#[derive(Clone)]
pub struct HostProbes(pub Arc<dyn Fn() -> ProbeFuture + Send + Sync>);

impl std::fmt::Debug for HostProbes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostProbes")
    }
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
    /// A `mgmt` request could not be built (a placeholder with no value, no bound management endpoint): nothing was
    /// sent, a harness failure.
    NotSent,
    /// A `fault` step's precheck observed another state than `positive_precheck.state`: nothing was fired, a harness
    /// failure.
    PrecheckFailed,
    /// The lab fault controller failed (not started, timed out, a non-zero exit, no recognised state, or a postcheck
    /// not showing the action's state): a harness failure.
    ControllerFailed,
    /// A `mgmt` step answered as expected, but its `precondition` did not hold (a value that is not the required one,
    /// or an absent pointer): the bed is not set up for the rest of the scenario, a harness failure that stops the run.
    PreconditionFailed,
    /// A dry run's `fault` step: prechecked, never fired. It does not stop the run, and the run is never `Pass`.
    DryRun,
    /// A `ctl` step's nv-stxctl could not be judged (not started, a usage exit, killed at the step timeout, or ended
    /// by a signal): a harness failure.
    CtlFailed,
    /// A fault step's `inflight` request ended (an answer, a broken exchange) or stalled before `fire_after_bytes` of
    /// its body crossed the wire: the fault was not fired, a harness failure.
    InflightEnded,
    /// Not run: a probe or an earlier step stopped the run.
    NotRun,
}

/// A deny cell's grade: the deny refused by its guard with its paired allow passed in the same run.
pub const CELL_PASS: &str = "pass";
/// A deny cell's grade: the forbidden request was not refused as expected while its paired allow passed (the deny's
/// own product verdict).
pub const CELL_FAIL: &str = "fail";
/// A deny cell's grade: no verdict, because its paired allow did not pass (failed, not reached or not run) or the
/// deny itself did not reach a verdict; never a pass and never a deny failure.
pub const CELL_NO_DATA: &str = "no-data";
/// A deny cell's grade: the deny a `[[not_available]]` entry names showed its expected refusal with its paired allow
/// passed. It shows only that the case cannot be asked yet, never isolation: it is not a [`CELL_PASS`] and
/// [`CellCounts`] counts it apart.
pub const CELL_NOT_AVAILABLE: &str = "not-available";

/// One deny cell in `steps.json.raw` `cells` (S5.11): the negative step, its paired allow and the pair's grade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PairCell {
    pub deny: String,
    pub allow: String,
    /// [`CELL_PASS`], [`CELL_NOT_AVAILABLE`], [`CELL_FAIL`] or [`CELL_NO_DATA`].
    pub cell: &'static str,
    /// Why a cell is not `pass`: the allow's or the deny's result, or the `[[not_available]]` case.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// A run's deny cells by grade (S5.11), `steps.json.raw` `cell_counts` and the scenario's summary line: only `pass`
/// is isolation shown; `not_available` cells are never counted with it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CellCounts {
    pub pass: usize,
    pub not_available: usize,
    pub fail: usize,
    pub no_data: usize,
}

impl CellCounts {
    pub fn of(cells: &[PairCell]) -> Self {
        let mut n = Self::default();
        for c in cells {
            match c.cell {
                CELL_PASS => n.pass += 1,
                CELL_NOT_AVAILABLE => n.not_available += 1,
                CELL_FAIL => n.fail += 1,
                _ => n.no_data += 1,
            }
        }
        n
    }
}

impl std::fmt::Display for CellCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cells: pass {}, not-available {}, fail {}, no-data {}",
            self.pass, self.not_available, self.fail, self.no_data
        )
    }
}

/// The deny cells of a run (S5.11): each negative step graded with the step its `paired_positive` names. `pass` only
/// when both are as expected and no `[[not_available]]` entry names the deny (then `not-available`); `fail` when the
/// allow passed and the deny's answer was a product verdict against it (a mismatch: accepted, or refused at another
/// status); `no-data` otherwise.
pub fn pair_cells(sc: &Scenario, steps: &[StepReport]) -> Vec<PairCell> {
    sc.steps
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let neg = s.negative.as_ref()?;
            let deny = steps.get(i)?;
            let allow = sc
                .steps
                .iter()
                .position(|p| p.id.as_deref() == Some(neg.paired_positive.as_str()))
                .and_then(|j| steps.get(j));
            let deny_id = s.assertion_id(i + 1);
            let not_available = sc
                .not_available
                .iter()
                .find(|na| s.id.as_deref() == Some(na.deny.as_str()));
            let (cell, why) = match allow.map(|a| a.result) {
                Some(StepResult::AsExpected) => match (deny.result, not_available) {
                    (StepResult::AsExpected, Some(na)) => (
                        CELL_NOT_AVAILABLE,
                        Some(format!(
                            "not_available case {}: the expected refusal shown, no isolation verdict",
                            na.case
                        )),
                    ),
                    (StepResult::AsExpected, None) => (CELL_PASS, None),
                    (StepResult::Mismatch, _) => (CELL_FAIL, None),
                    (r, _) => (CELL_NO_DATA, Some(format!("the deny ended {r:?}"))),
                },
                Some(r) => (
                    CELL_NO_DATA,
                    Some(format!(
                        "its allow {} ended {r:?}: the deny proves nothing without it",
                        neg.paired_positive
                    )),
                ),
                None => (
                    CELL_NO_DATA,
                    Some(format!("its allow {} is no step", neg.paired_positive)),
                ),
            };
            Some(PairCell {
                deny: deny_id,
                allow: neg.paired_positive.clone(),
                cell,
                why,
            })
        })
        .collect()
}

/// One step's line in `steps.json.raw`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepReport {
    /// 1-based.
    pub step: usize,
    pub op: &'static str,
    /// The S3 key; for `mgmt`, the path as written, its placeholders unfilled.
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
    /// A `mgmt` step's method.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<&'static str>,
    /// A `mgmt` answer's problem `code` (non-2xx only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_code: Option<String>,
    /// A `mgmt` answer's problem `field_errors[].pointer`s (non-2xx only).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub observed_pointers: Vec<String>,
    /// The placeholder names a `mgmt` or `lock` step's `save` set (never their values).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub saved: Vec<String>,
    /// A `lock` step's operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock: Option<&'static str>,
    /// A `put` step's `meta` key names, sent as `x-amz-meta-<key>` (never their values).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub meta: Vec<String>,
    /// The step's `unsigned_headers`: header names sent outside `SignedHeaders` (never their values).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unsigned_headers: Vec<String>,
    /// `expect.retry_after`, and whether the answer carried `Retry-After` (S3 steps that got an answer).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_retry_after: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_retry_after: Option<bool>,
    /// A `fault` step's record (its precheck, action, postcheck, `dry_run` and `fired`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault: Option<FaultReport>,
    /// A `ctl` step's record (its words, argument counts, exits and times; never an argument value).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ctl: Option<CtlReport>,
    /// A fault step's `inflight` request (S5.10): what it sent or read, and how it ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inflight: Option<InflightReport>,
}

/// A fault step's `inflight` line in `steps.json.raw` (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InflightReport {
    pub op: &'static str,
    pub key: String,
    /// The body's size: a `put`'s `size`, a `get`'s earlier put's.
    pub size: u64,
    pub fire_after_bytes: u64,
    /// The body bytes sent (`put`) or read (`get`) when the request paused and the fault step began; `None` when it
    /// never got there.
    pub bytes_at_fire: Option<u64>,
    /// The request was started (a dry run starts none).
    pub started: bool,
    pub observed_status: Option<u16>,
    pub observed_body_bytes: Option<u64>,
    /// `as-expected`: it did not succeed (its assertion passes); `mismatch`: it succeeded across the fault (fails);
    /// anything else: not judged, no assertion. A `mgmt` step's put (CP-001 P2): `as-expected` when it completed (2xx)
    /// and reads back byte-exact, or was refused (no 2xx) and reads back absent; `mismatch` otherwise.
    pub result: StepResult,
    pub detail: Option<String>,
    /// A `mgmt` step's put only (CP-001 P2): the status of the read-back `GET` that judged it (200 or 404).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readback_status: Option<u16>,
    /// A held put only (the XO's item 4 (ii)): the hold's event (its position) and the wait, or why it was not seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held: Option<String>,
    /// A held put only: the body bytes on the wire when it was released.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_at_release: Option<u64>,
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
    /// S5.11: the deny cells, as `steps.json.raw` `cells` (empty without a negative step).
    pub cells: Vec<PairCell>,
}

impl RunOutput {
    /// The keys a cleanup `DELETE` did not remove: left behind on the endpoint.
    pub fn left_behind(&self) -> impl Iterator<Item = &CleanupReport> {
        self.cleanup.iter().filter(|c| !c.deleted)
    }

    /// The 1-based step that decided a non-`Pass` outcome, if a step did: the first one that stopped the run, else
    /// the first dry-run fault step (a dry run is never `Pass`).
    pub fn deciding_step(&self) -> Option<&StepReport> {
        stopping_step(&self.steps)
            .or_else(|| self.steps.iter().find(|s| s.result == StepResult::DryRun))
    }
}

/// The first step that stopped the run: not as expected, not a dry-run fault and not left unrun.
fn stopping_step(steps: &[StepReport]) -> Option<&StepReport> {
    steps.iter().find(|s| {
        !matches!(
            s.result,
            StepResult::AsExpected | StepResult::DryRun | StepResult::NotRun
        )
    })
}

impl RunOutput {
    /// The fault steps' records, in step order.
    pub fn faults(&self) -> impl Iterator<Item = &FaultReport> {
        self.steps.iter().filter_map(|s| s.fault.as_ref())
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

/// [`Probe::MgmtEndpointReachable`]: a TCP connect and a TLS handshake that verifies the management endpoint (the
/// [`HttpsClient`]'s own connect, under the run's `--ca`), within the timeout. Nothing is sent: no token, no request.
pub struct MgmtEndpointReachable<'a> {
    pub client: &'a HttpsClient,
    pub timeout: Duration,
}

impl HealthProbe for MgmtEndpointReachable<'_> {
    fn name(&self) -> &'static str {
        "mgmt-endpoint-reachable"
    }

    #[allow(clippy::manual_async_fn)] // the trait's signature is `impl Future + Send`
    fn probe(&self) -> impl std::future::Future<Output = ProbeResult> + Send {
        async move {
            match tokio::time::timeout(self.timeout, self.client.connect()).await {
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

/// Refuses, before anything is sent, a run whose `[health]` lists a probe with no endpoint bound for it:
/// `s3-endpoint-reachable` without the S3 binding (`s3_bound`), or `mgmt-endpoint-reachable` without a management
/// binding (`--mgmt` or `--mgmt-actor`).
pub fn check_probes(sc: &Scenario, s3_bound: bool, mgmt: &[MgmtBinding]) -> Result<(), String> {
    for p in &sc.health.probes {
        match p {
            Probe::S3EndpointReachable if !s3_bound => {
                return Err("[health] lists s3-endpoint-reachable but no S3 endpoint is bound \
                     (--endpoint or --actor); a scenario with no S3 step probes mgmt-endpoint-reachable"
                    .to_owned());
            }
            Probe::MgmtEndpointReachable if mgmt.is_empty() => {
                return Err(
                    "[health] lists mgmt-endpoint-reachable but no management endpoint is \
                     bound (--mgmt or --mgmt-actor)"
                        .to_owned(),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

/// Runs every probe: `s3-endpoint-reachable` against each endpoint in `eps` ((actor name, endpoint), the name `None`
/// for the implicit actor), then `mgmt-endpoint-reachable` against each binding in `mgmt`. An actor's probe is
/// recorded as `<probe>:<actor>`. A listed probe with nothing bound for it ([`check_probes`] refuses that up front) is
/// recorded `Unreachable`, never skipped.
async fn probes(
    sc: &Scenario,
    eps: &[(Option<&str>, &Endpoint)],
    mgmt: &[MgmtBinding],
    timeout: Duration,
) -> Vec<ProbeRecord> {
    let named = |base: &str, actor: Option<&str>| match actor {
        None => base.to_owned(),
        Some(a) => format!("{base}:{a}"),
    };
    let unbound = |name: &str, what: &str| ProbeRecord {
        name: name.to_owned(),
        result: ProbeResult::Unreachable {
            transport: format!("no {what} endpoint is bound"),
        },
    };
    let lists = |p: Probe| sc.health.probes.contains(&p);
    let mut out = Vec::new();
    if lists(Probe::S3EndpointReachable) && eps.is_empty() {
        out.push(unbound("s3-endpoint-reachable", "S3"));
    }
    for (actor, ep) in eps {
        for p in &sc.health.probes {
            if *p != Probe::S3EndpointReachable {
                continue;
            }
            let probe = S3EndpointReachable {
                endpoint: ep,
                timeout,
            };
            out.push(ProbeRecord {
                name: named(probe.name(), *actor),
                result: probe.probe().await,
            });
        }
    }
    if lists(Probe::MgmtEndpointReachable) {
        if mgmt.is_empty() {
            out.push(unbound("mgmt-endpoint-reachable", "management"));
        }
        for m in mgmt {
            let probe = MgmtEndpointReachable {
                client: &m.client,
                timeout,
            };
            out.push(ProbeRecord {
                name: named(probe.name(), m.actor.as_deref()),
                result: probe.probe().await,
            });
        }
    }
    out
}

/// One request's head before signing.
#[derive(Clone, Copy)]
struct HeadSpec<'a> {
    method: &'a str,
    /// The object key; `None` addresses the bucket.
    key: Option<&'a str>,
    query: &'a str,
    /// The `Content-Length`, when the request has one.
    len: Option<u64>,
    /// More headers (the `x-nv-stx-lock-*` and `x-amz-meta-*` ones), each signed like the rest.
    extra: &'a [(String, String)],
    /// `x-nv-stx-*` headers sent but left out of `SignedHeaders` (a step's `unsigned_headers`); any other name is
    /// refused before signing.
    unsigned: &'a [(String, String)],
}

/// The signed request head: the request line and its headers (`UNSIGNED-PAYLOAD`, every header signed but the
/// `unsigned` `x-nv-stx-*` ones).
fn request_head(
    ep: &Endpoint,
    spec: &HeadSpec<'_>,
) -> Result<(String, Vec<(String, String)>), String> {
    // x-amz-date is the S3 client's own wall clock by definition (SigV4): the server judges the skew, this test
    // client decides nothing with it (as `s3load::driver` reasons)
    #[allow(clippy::disallowed_methods)]
    let date = amz_date(SystemTime::now());
    signed_head(ep, spec, &date)
}

/// [`request_head`] at the SigV4 date `date` (`YYYYMMDDTHHMMSSZ`).
fn signed_head(
    ep: &Endpoint,
    spec: &HeadSpec<'_>,
    date: &str,
) -> Result<(String, Vec<(String, String)>), String> {
    let HeadSpec {
        method,
        key,
        query,
        len,
        extra,
        unsigned,
    } = *spec;
    // the format allows only x-nv-stx-* names in `unsigned_headers` (`unsigned_errors`); checked again here, so no
    // signing input (host, x-amz-*, authorization) can ever be sent unsigned
    if let Some((name, _)) = unsigned
        .iter()
        .find(|(n, _)| !n.to_ascii_lowercase().starts_with(UNSIGNED_PREFIX))
    {
        return Err(format!(
            "unsigned header `{name}` is not an {UNSIGNED_PREFIX}* header: refused, nothing was sent"
        ));
    }
    let path = match key {
        Some(k) => format!("/{}/{k}", ep.bucket),
        None => format!("/{}", ep.bucket),
    };
    let mut headers = vec![("host".to_owned(), ep.host.clone())];
    if let Some(n) = len {
        headers.push(("content-length".into(), n.to_string()));
    }
    // SEAM-07 INV-S3-25: every x-nv-stx-* header in `extra` is signed (and so is every x-amz-meta-*); `sign` signs
    // every header it is given, and the `unsigned` ones are never given to it
    headers.extend(extra.iter().cloned());
    let p = SigningParams {
        region: &ep.region,
        service: "s3",
        amz_date: date,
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
    // SEAM-07 INV-S3-25: the refusal tests' headers, sent with their values but absent from SignedHeaders
    headers.extend(unsigned.iter().cloned());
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
    /// A non-2xx answer's error document `<Message>` (S5.11 `expect.message`).
    message: Option<String>,
    /// The body's first [`ERROR_BODY_KEPT`] bytes (a `<WriterLockResult>`, an error document).
    head: Vec<u8>,
    /// The answer carries a `Retry-After` header.
    retry_after: bool,
    /// The answer's `ETag` header (an UploadPart's, which an `mpu-part` step may save).
    etag: Option<String>,
}

/// Why a step got no answer.
enum Fault {
    NotReached(String),
    Broken(String),
}

/// What one S3 step asks.
#[derive(Clone, Copy)]
struct Ask<'a> {
    op: Op,
    key: &'a str,
    /// A `put`'s size.
    size: Option<u64>,
    /// The body length a `same-as-put` GET expects.
    want_len: Option<u64>,
    /// A `lock` step's operation.
    lock: Option<LockAction>,
    /// The filled `x-nv-stx-lock-*` and `x-amz-meta-*` headers to sign ([`step_headers`], [`split_unsigned`]).
    headers: &'a [(String, String)],
    /// The filled `x-nv-stx-*` headers to send unsigned ([`split_unsigned`]).
    unsigned: &'a [(String, String)],
    /// An `mpu-*` step's filled values ([`mpu_fill`]).
    mpu: &'a MpuFilled,
}

/// One step's exchange on a fresh connection. `body` is the PUT body's (seed, [`object_index_for`]).
async fn exchange(
    ep: &Endpoint,
    body: (u64, u64),
    ask: Ask<'_>,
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
    tokio::time::timeout(timeout, talk(&mut c, ep, body, ask))
        .await
        .map_err(|_| Fault::Broken(format!("no complete answer within {timeout:?}")))?
        .map_err(Fault::Broken)
}

async fn talk(
    c: &mut Conn,
    ep: &Endpoint,
    (seed, i): (u64, u64),
    ask: Ask<'_>,
) -> Result<Answer, String> {
    let Ask {
        op,
        key,
        size,
        want_len,
        lock,
        headers: extra,
        unsigned,
        mpu,
    } = ask;
    let e = |x: std::io::Error| x.to_string();
    let upload = || {
        mpu.upload_id
            .as_deref()
            .map(encode_path)
            .ok_or_else(|| format!("an {} step names no upload_id", op.as_str()))
    };
    let (method, obj, query) = match op {
        Op::Put => ("PUT", Some(key), String::new()),
        Op::Get => ("GET", Some(key), String::new()),
        Op::Head => ("HEAD", Some(key), String::new()),
        Op::Delete => ("DELETE", Some(key), String::new()),
        // a key is unreserved characters and `/` (`valid_key`); `/` is encoded in a query value (SigV4)
        Op::List => {
            let mut q = format!("list-type=2&prefix={}", key.replace('/', "%2F"));
            if let Some(k) = mpu.max_keys {
                q.push_str(&format!("&max-keys={k}"));
            }
            // SEAM-07 INV-S3-13: the token is opaque bytes to the client too, sent as it was received
            if let Some(t) = &mpu.token {
                q.push_str(&format!("&continuation-token={}", encode_path(t)));
            }
            ("GET", None, q)
        }
        Op::Limits => ("PUT", None, "x-nv-stx-limits".to_owned()),
        Op::Lock => match lock {
            Some(l) => ("POST", Some(key), l.query().to_owned()),
            None => return Err("a lock step names no `lock`".to_owned()),
        },
        Op::MpuCreate => ("POST", Some(key), "uploads".to_owned()),
        Op::MpuPart => match mpu.part_number {
            Some(n) => (
                "PUT",
                Some(key),
                format!("partNumber={n}&uploadId={}", upload()?),
            ),
            None => return Err("an mpu-part step names no part_number".to_owned()),
        },
        Op::MpuComplete => ("POST", Some(key), format!("uploadId={}", upload()?)),
        Op::MpuAbort => ("DELETE", Some(key), format!("uploadId={}", upload()?)),
        // `run_bound` sends a mgmt step through `mgmt_step`, a fault through `fault::fault_step`, a ctl step through
        // `ctl::ctl_step` and sleeps a wait, never here
        Op::Mgmt | Op::Wait | Op::Fault | Op::Ctl => {
            return Err(format!("a {} step is not an S3 request", op.as_str()));
        }
    };
    let body_len = match op {
        Op::Put | Op::MpuPart => size,
        // a lock operation and a CreateMultipartUpload have no body (CP-021 accepts none or a zero length)
        Op::Lock | Op::MpuCreate => Some(0),
        Op::MpuComplete => Some(mpu.complete_body.len() as u64),
        Op::Limits => Some(mpu.limits_body.len() as u64),
        _ => None,
    };
    // S5.11 `host_of`: the request is signed for, and names, another endpoint's Host on this endpoint's TLS session
    // (the SNI was fixed by `connect`); a modified signed host, SEAM-07 INV-S3-04
    let renamed;
    let ep = match &mpu.host {
        Some(h) => {
            renamed = Endpoint {
                host: h.clone(),
                ..ep.clone()
            };
            &renamed
        }
        None => ep,
    };
    let (first, headers) = if mpu.presigned {
        presigned_head(ep, method, obj)?
    } else {
        request_head(
            ep,
            &HeadSpec {
                method,
                key: obj,
                query: &query,
                len: body_len,
                extra,
                unsigned,
            },
        )?
    };
    http1::write_head(c, &first, &headers).await.map_err(e)?;
    if op == Op::MpuComplete {
        c.write_all(&mpu.complete_body).await.map_err(e)?;
    } else if op == Op::Limits {
        c.write_all(&mpu.limits_body).await.map_err(e)?;
    } else if let Some(n) = body_len {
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
    let message = if (200..300).contains(&r.status) {
        None
    } else {
        xml_element(&String::from_utf8_lossy(&kept), "Message")
    };
    Ok(Answer {
        status: r.status,
        body_bytes,
        body_sha256,
        not_implemented,
        code,
        message,
        head: kept,
        retry_after: http1::header(&r.headers, "retry-after").is_some(),
        etag: http1::header(&r.headers, "etag").map(str::to_owned),
    })
}

/// S5.11: a `presigned` step's request head: the request line with the query authentication ([`presign`], expiring
/// after [`PRESIGN_EXPIRES_S`]) and `Host` only; no `Authorization`, no `x-amz-*` header.
fn presigned_head(
    ep: &Endpoint,
    method: &str,
    key: Option<&str>,
) -> Result<(String, Vec<(String, String)>), String> {
    let path = match key {
        Some(k) => format!("/{}/{k}", ep.bucket),
        None => format!("/{}", ep.bucket),
    };
    // the signing date is this test client's own wall clock (as `request_head`); the server judges it
    #[allow(clippy::disallowed_methods)]
    let date = amz_date(SystemTime::now());
    let query = presign(
        method,
        &path,
        &ep.host,
        &ep.region,
        &date,
        PRESIGN_EXPIRES_S,
        &ep.creds,
    )
    .map_err(|e| format!("presign: {e}"))?;
    Ok((
        format!("{method} {path}?{query} HTTP/1.1"),
        vec![("host".to_owned(), ep.host.clone())],
    ))
}

/// Where an in-flight request pauses: at `at` body bytes it reports the count on `reached`, then waits for `resume`.
/// A `trickle` put (a held one, module docs) writes [`TRICKLE_BYTES`] every [`TRICKLE_EVERY`] while it waits, never
/// its last byte; `sent` counts a put's body bytes on the wire.
struct Pace {
    at: u64,
    reached: Option<oneshot::Sender<u64>>,
    resume: Option<oneshot::Receiver<()>>,
    trickle: bool,
    sent: Arc<AtomicU64>,
}

impl Pace {
    /// The request has `done` body bytes behind it and has not paused yet: it pauses now.
    fn at_mark(&self, done: u64) -> bool {
        self.reached.is_some() && done >= self.at
    }

    /// At the mark, reports `done` and waits to be released (once); before or past it, nothing.
    async fn pause(&mut self, done: u64) -> Result<(), String> {
        if !self.at_mark(done) {
            return Ok(());
        }
        if let Some(tx) = self.reached.take() {
            let _ = tx.send(done);
        }
        match self.resume.take() {
            Some(rx) => rx
                .await
                .map_err(|_| "released without its fault".to_owned()),
            None => Ok(()),
        }
    }

    /// The most body bytes that may move before the mark; unbounded once it is passed.
    fn room(&self, done: u64) -> u64 {
        if self.reached.is_some() {
            self.at.saturating_sub(done)
        } else {
            u64::MAX
        }
    }
}

/// How an in-flight request ended.
enum InflightEnd {
    NotReached(String),
    Answered {
        status: u16,
        body_bytes: u64,
        body_sha256: [u8; 32],
    },
    Broken(String),
}

/// A fault step's in-flight request on its own task and connection (module docs): `put` sends `size` seeded bytes
/// (seed, index), `get` reads; either pauses at `pace`.
#[allow(clippy::too_many_arguments)]
async fn inflight_request(
    ep: Endpoint,
    (seed, i): (u64, u64),
    op: InflightOp,
    key: String,
    size: u64,
    mut pace: Pace,
    timeout: Duration,
) -> InflightEnd {
    let mut c = match tokio::time::timeout(timeout, connect(&ep)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return InflightEnd::NotReached(e),
        Err(_) => {
            return InflightEnd::NotReached(format!("no TLS session within {timeout:?}"));
        }
    };
    match inflight_talk(&mut c, &ep, (seed, i), op, &key, size, &mut pace).await {
        Ok(end) => end,
        Err(d) => InflightEnd::Broken(d),
    }
}

async fn inflight_talk(
    c: &mut Conn,
    ep: &Endpoint,
    (seed, i): (u64, u64),
    op: InflightOp,
    key: &str,
    size: u64,
    pace: &mut Pace,
) -> Result<InflightEnd, String> {
    let e = |x: std::io::Error| x.to_string();
    let (method, len) = match op {
        InflightOp::Put => ("PUT", Some(size)),
        InflightOp::Get => ("GET", None),
    };
    let (first, headers) = request_head(
        ep,
        &HeadSpec {
            method,
            key: Some(key),
            query: "",
            len,
            extra: &[],
            unsigned: &[],
        },
    )?;
    http1::write_head(c, &first, &headers).await.map_err(e)?;
    if op == InflightOp::Put {
        let mut buf = vec![0u8; BLOCK.min(usize::try_from(size).unwrap_or(BLOCK))];
        let mut off = 0u64;
        while off < size {
            if pace.at_mark(off) {
                // every byte before the mark is on the wire before the fault fires
                c.flush().await.map_err(e)?;
                if pace.trickle {
                    off = trickle(c, (seed, i), size, off, pace).await?;
                } else {
                    pace.pause(off).await?;
                }
            }
            let k = (size - off).min(buf.len() as u64).min(pace.room(off)) as usize;
            gen_data::fill(seed, i, off, &mut buf[..k]);
            c.write_all(&buf[..k]).await.map_err(e)?;
            off += k as u64;
            pace.sent.store(off, Ordering::SeqCst);
        }
    }
    c.flush().await.map_err(e)?;
    let head = http1::read_head(c)
        .await
        .map_err(e)?
        .ok_or("connection closed before an answer")?;
    let r = http1::parse_response(&head).map_err(e)?;
    let no_body = r.status < 200 || r.status == 204 || r.status == 304;
    let fr = http1::framing(&r.headers, no_body).map_err(e)?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let body_bytes = match (op, fr) {
        // a GET body of known length is read paced: it pauses at the mark, unread bytes left with the sender
        (InflightOp::Get, http1::Framing::Length(n)) => {
            let mut got = 0u64;
            while got < n {
                pace.pause(got).await?;
                let buf = c.fill_buf().await.map_err(e)?;
                if buf.is_empty() {
                    return Err(format!("EOF inside the body after {got} of {n} bytes"));
                }
                let k = (buf.len() as u64).min(n - got).min(pace.room(got)) as usize;
                ctx.update(&buf[..k]);
                c.consume(k);
                got += k as u64;
            }
            n
        }
        // anything else is read whole, unpaced: a GET that never reaches the mark is never in flight at the fault
        _ => http1::read_body(c, fr, MAX_OTHER_BODY.max(size), |b| ctx.update(b))
            .await
            .map_err(e)?,
    };
    let mut body_sha256 = [0u8; 32];
    body_sha256.copy_from_slice(ctx.finish().as_ref());
    Ok(InflightEnd::Answered {
        status: r.status,
        body_bytes,
        body_sha256,
    })
}

/// A held put at its mark (module docs, a `mgmt` step's `hold`): reports the mark, then writes [`TRICKLE_BYTES`] of
/// the seeded body every [`TRICKLE_EVERY`], never its last byte, until released. Returns the body bytes now behind it.
///
/// # Errors
/// A write that failed (the service behind the endpoint went away mid-body), or a release with no mgmt step.
async fn trickle(
    c: &mut Conn,
    (seed, i): (u64, u64),
    size: u64,
    mut off: u64,
    pace: &mut Pace,
) -> Result<u64, String> {
    if let Some(tx) = pace.reached.take() {
        let _ = tx.send(off);
    }
    let Some(mut resume) = pace.resume.take() else {
        return Ok(off);
    };
    let mut buf = vec![0u8; TRICKLE_BYTES as usize];
    loop {
        // the release, or a trickle when none came within the interval
        if let Ok(r) = tokio::time::timeout(TRICKLE_EVERY, &mut resume).await {
            r.map_err(|_| "released without its mgmt step".to_owned())?;
            return Ok(off);
        }
        let k = TRICKLE_BYTES.min(size.saturating_sub(off + 1)) as usize;
        if k > 0 {
            gen_data::fill(seed, i, off, &mut buf[..k]);
            c.write_all(&buf[..k])
                .await
                .map_err(|x| format!("while held: {x}"))?;
            c.flush().await.map_err(|x| format!("while held: {x}"))?;
            off += k as u64;
            pace.sent.store(off, Ordering::SeqCst);
        }
    }
}

/// A fault step's `inflight` record before anything ran: its size is the `put`'s, or the earlier put's for a `get`.
fn inflight_report(sc: &Scenario, i: usize, f: &Inflight) -> InflightReport {
    let size = match f.op {
        InflightOp::Put => f.size,
        InflightOp::Get => sc.put_size_before(i, &f.key),
    };
    InflightReport {
        op: f.op.as_str(),
        key: f.key.clone(),
        size: size.unwrap_or_default(),
        fire_after_bytes: f.fire_after_bytes,
        bytes_at_fire: None,
        started: false,
        observed_status: None,
        observed_body_bytes: None,
        result: StepResult::NotRun,
        detail: None,
        readback_status: None,
        held: None,
        bytes_at_release: None,
    }
}

/// A fault step with an `inflight` request (module docs): start the request, wait until `fire_after_bytes` of its body
/// crossed the wire, run the fault step, release the request and judge how it ended. Returns the fault step's result,
/// detail and record, and the in-flight record.
async fn fault_inflight(
    sc: &Scenario,
    i: usize,
    s: &Step,
    f: &Inflight,
    ep: Option<Endpoint>,
    opts: &Options,
    unjudged: bool,
) -> (
    StepResult,
    Option<String>,
    Option<FaultReport>,
    Option<InflightReport>,
) {
    let mut rep = inflight_report(sc, i, f);
    let what = format!("the in-flight {} {}", f.op.as_str(), f.key);
    let Some(ep) = ep else {
        return (
            StepResult::NotSent,
            Some(format!("{what}: no S3 endpoint is bound")),
            None,
            Some(rep),
        );
    };
    let oi = object_index_for(None, &f.key);
    let (reached_tx, reached_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let pace = Pace {
        at: f.fire_after_bytes,
        reached: Some(reached_tx),
        resume: Some(resume_rx),
        trickle: false,
        sent: Arc::new(AtomicU64::new(0)),
    };
    let mut task = tokio::spawn(inflight_request(
        ep,
        (sc.seed, oi),
        f.op,
        f.key.clone(),
        rep.size,
        pace,
        opts.step_timeout,
    ));
    // the mark is a connect and `fire_after_bytes` of body away, each bounded by the step timeout
    let ended_early = match tokio::time::timeout(opts.step_timeout * 2, reached_rx).await {
        Ok(Ok(at)) => {
            rep.bytes_at_fire = Some(at);
            None
        }
        // the request ended before its mark (its sender dropped): its end says how
        Ok(Err(_)) => Some(match (&mut task).await {
            Ok(end) => end,
            Err(j) => InflightEnd::Broken(format!("the in-flight task failed: {j}")),
        }),
        Err(_) => {
            task.abort();
            Some(InflightEnd::Broken(format!(
                "{} body bytes did not cross the wire within {:?}",
                f.fire_after_bytes,
                opts.step_timeout * 2
            )))
        }
    };
    rep.started = !matches!(ended_early, Some(InflightEnd::NotReached(_)));
    if let Some(end) = ended_early {
        let d = record_end(&mut rep, &end);
        rep.detail = Some(format!("never in flight at the fault: {d}"));
        let result = match end {
            InflightEnd::NotReached(_) => StepResult::NotReached,
            _ => StepResult::InflightEnded,
        };
        return (
            result,
            Some(format!(
                "{what} ended before {} body bytes: {d}; no fault fired",
                f.fire_after_bytes
            )),
            None,
            Some(rep),
        );
    }
    let (result, detail, report) = super::fault::fault_step(
        s,
        opts.fault_controller.as_deref(),
        false,
        unjudged,
        opts.step_timeout,
    )
    .await;
    if !report.as_ref().is_some_and(|r| r.fired) {
        // the fault did not happen, so the request shows nothing about it: abandoned (its connection closed), unjudged
        task.abort();
        rep.detail = Some("the fault did not fire: abandoned, not judged".to_owned());
        return (result, detail, report, Some(rep));
    }
    let _ = resume_tx.send(());
    let end = match tokio::time::timeout(opts.step_timeout, &mut task).await {
        Ok(Ok(end)) => end,
        Ok(Err(j)) => InflightEnd::Broken(format!("the in-flight task failed: {j}")),
        Err(_) => {
            task.abort();
            InflightEnd::Broken(format!(
                "no complete answer within {:?} of the release",
                opts.step_timeout
            ))
        }
    };
    let d = record_end(&mut rep, &end);
    // the request must not have succeeded across the fault: no complete 2xx answer, put or get (pilot HIGH-1: a get
    // answered 2xx with the wrong bytes or length is the wrong object CT-TR-12 guards against, never a pass); for a get
    // the record says whether the bytes it got were the object's
    let succeeded = match &end {
        InflightEnd::Answered { status, .. } => (200..300).contains(status),
        _ => false,
    };
    let intact = match (&end, f.op) {
        (
            InflightEnd::Answered {
                body_bytes,
                body_sha256,
                ..
            },
            InflightOp::Get,
        ) if succeeded => {
            Some(*body_bytes == rep.size && *body_sha256 == gen_data::sha256(sc.seed, oi, rep.size))
        }
        _ => None,
    };
    (rep.result, rep.detail) = if succeeded {
        (
            StepResult::Mismatch,
            Some(match intact {
                Some(false) => format!(
                    "succeeded across the fault with the WRONG object (bytes or length): {d}"
                ),
                _ => format!("succeeded across the fault: {d}"),
            }),
        )
    } else {
        (
            StepResult::AsExpected,
            Some(format!("did not succeed: {d}")),
        )
    };
    (result, detail, report, Some(rep))
}

/// A `mgmt` step with an `inflight` put (CP-001 / S4.23 T2 (b) P2; module docs): start the put, wait until
/// `fire_after_bytes` of its body crossed the wire, run the mgmt step (judged as any mgmt step, into `r`), release the
/// put and judge it "completes or is refused": a 2xx answer must read back byte-exact, anything else (a non-2xx, a
/// broken exchange, a timeout) must read back absent (404). The read-back `GET` is retried until it answers 200 or 404
/// (the service behind the endpoint may be restarting), bounded by four step timeouts; none is `NotReached`, never a
/// pass. A mgmt step that did not hold abandons the put unjudged. Returns the in-flight record.
#[allow(clippy::too_many_arguments)]
async fn mgmt_inflight(
    sc: &Scenario,
    i: usize,
    s: &Step,
    f: &Inflight,
    ep: Option<Endpoint>,
    r: &mut StepReport,
    client: Option<&HttpsClient>,
    vars: &mut BTreeMap<String, String>,
    opts: &Options,
    tier_b: bool,
) -> InflightReport {
    let mut rep = inflight_report(sc, i, f);
    let what = format!("the in-flight {} {}", f.op.as_str(), f.key);
    let Some(ep) = ep else {
        r.result = StepResult::NotSent;
        r.detail = Some(format!("{what}: no S3 endpoint is bound"));
        return rep;
    };
    let oi = object_index_for(None, &f.key);
    let (reached_tx, reached_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    let sent = Arc::new(AtomicU64::new(0));
    let pace = Pace {
        at: f.fire_after_bytes,
        reached: Some(reached_tx),
        resume: Some(resume_rx),
        trickle: f.hold.is_some(),
        sent: Arc::clone(&sent),
    };
    let mut task = tokio::spawn(inflight_request(
        ep.clone(),
        (sc.seed, oi),
        f.op,
        f.key.clone(),
        rep.size,
        pace,
        opts.step_timeout,
    ));
    let ended_early = match tokio::time::timeout(opts.step_timeout * 2, reached_rx).await {
        Ok(Ok(at)) => {
            rep.bytes_at_fire = Some(at);
            None
        }
        Ok(Err(_)) => Some(match (&mut task).await {
            Ok(end) => end,
            Err(j) => InflightEnd::Broken(format!("the in-flight task failed: {j}")),
        }),
        Err(_) => {
            task.abort();
            Some(InflightEnd::Broken(format!(
                "{} body bytes did not cross the wire within {:?}",
                f.fire_after_bytes,
                opts.step_timeout * 2
            )))
        }
    };
    rep.started = !matches!(ended_early, Some(InflightEnd::NotReached(_)));
    if let Some(end) = ended_early {
        let d = record_end(&mut rep, &end);
        rep.detail = Some(format!("never in flight at the mgmt step: {d}"));
        r.result = match end {
            InflightEnd::NotReached(_) => StepResult::NotReached,
            _ => StepResult::InflightEnded,
        };
        r.detail = Some(format!(
            "{what} ended before {} body bytes: {d}; the mgmt request was not sent",
            f.fire_after_bytes
        ));
        return rep;
    }
    mgmt_step(s, r, client, vars, opts.step_timeout, tier_b).await;
    if r.result != StepResult::AsExpected {
        task.abort();
        rep.detail = Some("the mgmt step did not hold: abandoned, not judged".to_owned());
        return rep;
    }
    // the XO's item 4 (ii): a held put stays inside its body until the hold's event is in the audit list
    let mut hold_seen = true;
    if let Some(h) = &f.hold {
        let (seen, note) = hold_until(h, client, vars, opts.step_timeout).await;
        hold_seen = seen;
        rep.held = Some(note);
        rep.bytes_at_release = Some(sent.load(Ordering::SeqCst));
    }
    let _ = resume_tx.send(());
    let end = match tokio::time::timeout(opts.step_timeout, &mut task).await {
        Ok(Ok(end)) => end,
        Ok(Err(j)) => InflightEnd::Broken(format!("the in-flight task failed: {j}")),
        Err(_) => {
            task.abort();
            InflightEnd::Broken(format!(
                "no complete answer within {:?} of the release",
                opts.step_timeout
            ))
        }
    };
    let d = record_end(&mut rep, &end);
    let acked = matches!(&end, InflightEnd::Answered { status, .. } if (200..300).contains(status));
    let back = match readback(&ep, (sc.seed, oi), &f.key, rep.size, opts.step_timeout).await {
        Ok(a) => a,
        Err(why) => {
            rep.result = StepResult::NotReached;
            rep.detail = Some(format!("{d}; no definitive read-back: {why}"));
            r.result = StepResult::NotReached;
            r.detail = Some(format!("{what}: no definitive read-back: {why}"));
            return rep;
        }
    };
    rep.readback_status = Some(back.status);
    let exact = back.status == 200
        && back.body_bytes == rep.size
        && back.body_sha256 == gen_data::sha256(sc.seed, oi, rep.size);
    (rep.result, rep.detail) = match (acked, back.status) {
        (true, _) if exact => (
            StepResult::AsExpected,
            Some(format!("completed: {d}; reads back byte-exact")),
        ),
        (true, st) => (
            StepResult::Mismatch,
            Some(format!(
                "acknowledged ({d}) but reads back {st} with {} bytes, not byte-exact",
                back.body_bytes
            )),
        ),
        (false, 404) => (
            StepResult::AsExpected,
            Some(format!("refused: {d}; reads back absent")),
        ),
        // the XO's item 4 (iii): committed, then stopped before the answer reached the client
        (false, 200) if exact => (
            StepResult::AsExpected,
            Some(format!(
                "not acknowledged ({d}) but committed: reads back byte-exact"
            )),
        ),
        (false, 200) => (
            StepResult::Mismatch,
            Some(format!(
                "not acknowledged ({d}) and reads back 200 with {} bytes, not byte-exact: a partial or wrong object",
                back.body_bytes
            )),
        ),
        (false, st) => (
            StepResult::Mismatch,
            Some(format!(
                "not acknowledged ({d}) but reads back {st}: an unacknowledged object is present"
            )),
        ),
    };
    // a hold whose event was never seen proves nothing about the put spanning it: never a pass
    if !hold_seen && rep.result == StepResult::AsExpected {
        rep.result = StepResult::NotReached;
        rep.detail = Some(format!(
            "{}; but the hold's event was not seen, so the put was not shown to span it",
            rep.detail.take().unwrap_or_default()
        ));
        // the run is then not a pass (a harness failure: the bed never showed the event)
        r.result = StepResult::NotReached;
        r.detail = Some(format!(
            "{what}: {}",
            rep.held
                .as_deref()
                .unwrap_or("the hold's event was not seen")
        ));
    }
    rep
}

/// A held put's wait (module docs, a `mgmt` step's `hold`): the node's audit list read a second apart until an event
/// matching `h` is in it, or `h.within_ms` passed. `true` with the event's position and the wait, else `false` and
/// why.
async fn hold_until(
    h: &super::InflightHold,
    client: Option<&HttpsClient>,
    vars: &BTreeMap<String, String>,
    timeout: Duration,
) -> (bool, String) {
    let Some(client) = client else {
        return (
            false,
            "no management endpoint is bound to read the audit list".to_owned(),
        );
    };
    let after = match audit_after(h.after.as_deref(), vars) {
        Ok(a) => a,
        Err(d) => return (false, d),
    };
    let started = tokio::time::Instant::now();
    let within = Duration::from_millis(h.within_ms);
    let mut from = None;
    loop {
        let last = match audit_pages(client, timeout, &mut from).await {
            Ok(items) => {
                if let Some(p) = audit_find(&items, &h.kind, h.result.as_deref(), after) {
                    return (
                        true,
                        format!(
                            "released after {} at position {p}, {} ms after the mgmt answer",
                            h.kind,
                            started.elapsed().as_millis()
                        ),
                    );
                }
                format!("no {} after position {after} yet", h.kind)
            }
            Err(d) => d,
        };
        if started.elapsed() + Duration::from_secs(1) > within {
            return (
                false,
                format!(
                    "released after {} ms without the event: {last}",
                    h.within_ms
                ),
            );
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// A mgmt step's `audit` scan (module docs): the whole list read once; the last position (the mark) and, with a
/// `kind`, the matching event's position in words.
///
/// # Errors
/// `NotReached` when the list cannot be read whole, `NotSent` when `after` cannot be filled, `Mismatch` when no event
/// matches (the words name the kind and the position, never an event's content).
async fn audit_scan(
    scan: &super::AuditScan,
    client: &HttpsClient,
    vars: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<(u64, Option<String>), (StepResult, String)> {
    let after = audit_after(scan.after.as_deref(), vars).map_err(|d| (StepResult::NotSent, d))?;
    let items = audit_pages(client, timeout, &mut None)
        .await
        .map_err(|d| (StepResult::NotReached, d))?;
    let mark = audit_last(&items);
    let Some(kind) = &scan.kind else {
        return Ok((mark, Some(format!("marked position {mark}"))));
    };
    match audit_find(&items, kind, scan.result.as_deref(), after) {
        Some(p) => Ok((
            mark,
            Some(format!("{kind} at position {p} (after {after})")),
        )),
        None => Err((
            StepResult::Mismatch,
            format!(
                "no {kind}{} event after position {after} in the node's {} audit events",
                scan.result
                    .as_deref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default(),
                items.len()
            ),
        )),
    }
}

/// An audit match's `after` filled from `vars` as a position (`0` when absent).
///
/// # Errors
/// A placeholder with no value, or a filled value that is not a decimal position (the field, never the value).
fn audit_after(after: Option<&str>, vars: &BTreeMap<String, String>) -> Result<u64, String> {
    let Some(t) = after else { return Ok(0) };
    let v = fill(t, |n| vars.get(n).cloned()).map_err(|e| format!("after: {e}"))?;
    v.parse()
        .map_err(|_| "after: the filled value is not a decimal position".to_owned())
}

/// Reads the node's audit list ([`AUDIT_PATH`]) from the page `from` names (its start when `None`) to its end,
/// [`AUDIT_PAGE`] events a page, and leaves `from` at the last page read (the next look re-reads it, as it may have
/// grown). Returns every item read.
///
/// # Errors
/// No answer, a status other than 200, a page that is not the list view, or more than [`AUDIT_MAX_PAGES`] pages.
async fn audit_pages(
    client: &HttpsClient,
    timeout: Duration,
    from: &mut Option<String>,
) -> Result<Vec<serde_json::Value>, String> {
    let mut items = Vec::new();
    let mut cursor = from.clone();
    for _ in 0..AUDIT_MAX_PAGES {
        let path = match &cursor {
            None => format!("{AUDIT_PATH}?page_size={AUDIT_PAGE}"),
            Some(c) => format!(
                "{AUDIT_PATH}?page_size={AUDIT_PAGE}&cursor={}",
                encode_path(c)
            ),
        };
        let conn = match tokio::time::timeout(timeout, client.connect()).await {
            Ok(Ok(c)) => c,
            Ok(Err(d)) => return Err(format!("audit list: {d}")),
            Err(_) => return Err(format!("audit list: no TLS session within {timeout:?}")),
        };
        let a =
            match tokio::time::timeout(timeout, client.send(conn, "GET", &path, &[], None)).await {
                Ok(Ok(a)) => a,
                Ok(Err(d)) => return Err(format!("audit list: {d}")),
                Err(_) => return Err(format!("audit list: no answer within {timeout:?}")),
            };
        if a.status != 200 {
            return Err(format!("audit list: a page answered {}", a.status));
        }
        let doc: serde_json::Value = serde_json::from_slice(&a.body)
            .map_err(|_| "audit list: a page is not JSON".to_owned())?;
        let page = doc
            .get("items")
            .and_then(serde_json::Value::as_array)
            .ok_or("audit list: a page has no items array")?;
        items.extend(page.iter().cloned());
        match doc.get("next_cursor").and_then(serde_json::Value::as_str) {
            Some(next) => cursor = Some(next.to_owned()),
            None => {
                *from = cursor;
                return Ok(items);
            }
        }
    }
    Err(format!(
        "audit list: more than {AUDIT_MAX_PAGES} pages of {AUDIT_PAGE} events"
    ))
}

/// The position of the first event in `items` of kind name `kind` (with `outcome.result` == `result` when set) whose
/// position is above `after`.
fn audit_find(
    items: &[serde_json::Value],
    kind: &str,
    result: Option<&str>,
    after: u64,
) -> Option<u64> {
    items.iter().find_map(|it| {
        let p: u64 = it.get("position")?.as_str()?.parse().ok()?;
        let k = it.get("kind")?.as_str()?;
        let r = it
            .pointer("/outcome/result")
            .and_then(serde_json::Value::as_str);
        (p > after && k == kind && result.is_none_or(|w| r == Some(w))).then_some(p)
    })
}

/// The highest position in `items` (`0` when none).
fn audit_last(items: &[serde_json::Value]) -> u64 {
    items
        .iter()
        .filter_map(|it| it.get("position")?.as_str()?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

/// The read-back `GET` of an in-flight put's key (CP-001 P2): retried, a second apart, until it answers 200 or 404,
/// within four step timeouts.
///
/// # Errors
/// No 200 or 404 within the bound (the last status or error, in words).
async fn readback(
    ep: &Endpoint,
    body: (u64, u64),
    key: &str,
    size: u64,
    timeout: Duration,
) -> Result<Answer, String> {
    let deadline = tokio::time::Instant::now() + timeout * 4;
    let no_mpu = MpuFilled::default();
    loop {
        let ask = Ask {
            op: Op::Get,
            key,
            size: None,
            want_len: Some(size),
            lock: None,
            headers: &[],
            unsigned: &[],
            mpu: &no_mpu,
        };
        let last = match exchange(ep, body, ask, timeout).await {
            Ok(a) if a.status == 200 || a.status == 404 => return Ok(a),
            Ok(a) => format!("answered {}", a.status),
            Err(Fault::NotReached(d) | Fault::Broken(d)) => d,
        };
        if tokio::time::Instant::now() + Duration::from_secs(1) > deadline {
            return Err(last);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The cleanup bookkeeping of an in-flight put (module docs, cleanup): a sent put leaves its key as any put does. It
/// runs as the implicit actor, whose binding is the first.
fn track_inflight_put(
    inflight: Option<&InflightReport>,
    live: &mut Vec<(usize, usize, String)>,
    unverified: &mut Vec<(usize, usize, String)>,
) {
    if let Some(f) = inflight.filter(|f| f.started && f.op == InflightOp::Put.as_str()) {
        let here = |(_, v, k): &(usize, usize, String)| *v == 0 && *k == f.key;
        match f.observed_status {
            Some(st) if (200..300).contains(&st) => {
                unverified.retain(|e| !here(e));
                if !live.iter().any(here) {
                    live.push((0, 0, f.key.clone()));
                }
            }
            Some(st) if (400..500).contains(&st) => {}
            _ => {
                if !live.iter().any(here) && !unverified.iter().any(here) {
                    unverified.push((0, 0, f.key.clone()));
                }
            }
        }
    }
}

/// `<id>-inflight` of a step's in-flight request: passes when the request was judged as expected (a fault's: it did not
/// succeed; a mgmt step's put: it completed byte-exact or was refused and is absent), fails on a mismatch; else not
/// judged.
fn inflight_assertion(r: &StepReport, s: &Step) -> Option<AssertionRecord> {
    let passed = match r.inflight.as_ref()?.result {
        StepResult::AsExpected => true,
        StepResult::Mismatch => false,
        _ => return None,
    };
    Some(AssertionRecord {
        id: format!("{}-inflight", s.assertion_id(r.step)),
        polarity: Polarity::Positive,
        pairing: None,
        paired_positive: None,
        expected_guard: None,
        observed_guard: None,
        falsified_by: None,
        passed,
    })
}

/// A step's own assertion record (a fault step's is its in-flight request's), `None` when it was not judged.
fn step_assertion(r: &StepReport, s: &Step) -> Option<AssertionRecord> {
    if s.op == Op::Fault {
        // `<id>-inflight`: passes when the request did not succeed, fails when it did; else not judged
        return inflight_assertion(r, s);
    }
    let passed = match r.result {
        StepResult::AsExpected => true,
        StepResult::Mismatch | StepResult::Broken | StepResult::GuardUnproven => false,
        StepResult::Unsupported
        | StepResult::NotReached
        | StepResult::NotSent
        | StepResult::PrecheckFailed
        | StepResult::PreconditionFailed
        | StepResult::ControllerFailed
        | StepResult::CtlFailed
        | StepResult::InflightEnded
        | StepResult::DryRun
        | StepResult::NotRun => {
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
                NegativePairing::ExpiredOrRevokedVsValid => Pairing::ExpiredOrRevokedVsValid,
            }),
            // the paired step's `id` is its assertion ID (`Step::assertion_id`)
            paired_positive: Some(neg.paired_positive.clone()),
            expected_guard: Some(neg.guard.clone()),
            observed_guard: r.observed_guard.clone(),
            falsified_by: Some(match neg.falsified_by {
                NegativeFalsification::KnownInvalid => Falsification::KnownInvalid,
                NegativeFalsification::DeliberateOmission => Falsification::DeliberateOmission,
            }),
            passed,
        },
    })
}

/// Records how an in-flight request ended into `rep`; returns it in words.
fn record_end(rep: &mut InflightReport, end: &InflightEnd) -> String {
    match end {
        InflightEnd::NotReached(d) => format!("not reached: {d}"),
        InflightEnd::Broken(d) => format!("transport error: {d}"),
        InflightEnd::Answered {
            status, body_bytes, ..
        } => {
            rep.observed_status = Some(*status);
            rep.observed_body_bytes = Some(*body_bytes);
            format!("answered {status} with {body_bytes} body bytes")
        }
    }
}

/// The text of the first `<name>...</name>` element in `xml`, trimmed; `None` when absent or empty.
fn xml_element(xml: &str, name: &str) -> Option<String> {
    let (_, rest) = xml.split_once(&format!("<{name}>"))?;
    let (v, _) = rest.split_once(&format!("</{name}>"))?;
    Some(v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// A lock step's `save`s from its answer's `<WriterLockResult>`: (placeholder, value). The error never holds a value
/// from the answer.
fn lock_saves(s: &Step, body: &[u8]) -> Result<Vec<(String, String)>, String> {
    result_saves(s, "WriterLockResult", body)
}

/// A step's `save`s from the answer's `<root>` element (its opening tag may carry attributes, an `xmlns`): (placeholder,
/// value). The error never holds a value from the answer.
fn result_saves(s: &Step, root: &str, body: &[u8]) -> Result<Vec<(String, String)>, String> {
    let text = String::from_utf8_lossy(body);
    let result = [format!("<{root}>"), format!("<{root} ")]
        .iter()
        .find_map(|open| text.split_once(open.as_str()).map(|(_, r)| r))
        .ok_or_else(|| format!("the answer holds no <{root}>"))?;
    s.save
        .iter()
        .map(|(var, elem)| {
            xml_element(result, elem)
                .map(|v| (var.clone(), v))
                .ok_or_else(|| format!("save {var}: <{root}> has no non-empty <{elem}>"))
        })
        .collect()
}

/// A step's `save`s from its answer: a lock step's from `<WriterLockResult>`, an `mpu-create`'s from
/// `<InitiateMultipartUploadResult>`, an `mpu-part`'s from the `ETag` header (the only thing it saves). The error never
/// holds a value from the answer.
fn answer_saves(s: &Step, a: &Answer) -> Result<Vec<(String, String)>, String> {
    match s.op {
        Op::Lock => lock_saves(s, &a.head),
        Op::MpuCreate => result_saves(s, "InitiateMultipartUploadResult", &a.head),
        // S5.11: a list's NextContinuationToken (it precedes every <Contents>, so it is within the kept bytes)
        Op::List => {
            let saved = result_saves(s, "ListBucketResult", &a.head)?;
            match saved
                .iter()
                .find(|(_, v)| !valid_header_text(v) || v.len() > MAX_TOKEN_TEXT_BYTES)
            {
                Some((var, _)) => Err(format!(
                    "save {var}: the token is not 1-{MAX_TOKEN_TEXT_BYTES} printable ASCII bytes"
                )),
                None => Ok(saved),
            }
        }
        Op::MpuPart | Op::Limits => s
            .save
            .keys()
            .map(|var| match a.etag.as_deref() {
                Some(v) if valid_header_text(v) => Ok((var.clone(), v.to_owned())),
                _ => Err(format!(
                    "save {var}: the answer has no printable ASCII ETag header"
                )),
            })
            .collect(),
        op => Err(format!("a {} step saves nothing", op.as_str())),
    }
}

/// An `mpu-*` step's values, its placeholders filled ([`mpu_fill`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct MpuFilled {
    /// `upload_id`, filled (sent percent-encoded in the query).
    upload_id: Option<String>,
    /// `part_number`.
    part_number: Option<u16>,
    /// An `mpu-complete`'s `<CompleteMultipartUpload>` body; empty for every other step.
    complete_body: Vec<u8>,
    /// S5.11 ([`iso_fill`]): the `Host` sent (and signed) instead of the carrying endpoint's name (`host_of`).
    host: Option<String>,
    /// S5.11: query authentication (`presigned`).
    presigned: bool,
    /// S5.11: a list's `max-keys`.
    max_keys: Option<u32>,
    /// S5.11: a list's `continuation-token`, filled.
    token: Option<String>,
    /// S5.11: a limits step's JSON body, filled.
    limits_body: Vec<u8>,
}

/// `v` with the XML text specials escaped (`&`, `<`, `>`).
fn xml_text(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// An `mpu-*` step's `upload_id` and `parts`, filled from `vars` and checked again (1-[`MAX_MPU_TEXT_BYTES`]
/// printable ASCII bytes), and an `mpu-complete`'s body built from the parts, numbered 1..=n. Any other step gets the
/// empty default. The error names the field and placeholder, never a value.
fn mpu_fill(s: &Step, vars: &BTreeMap<String, String>) -> Result<MpuFilled, String> {
    if !s.op.is_mpu() {
        return Ok(MpuFilled::default());
    }
    let filled = |field: &str, t: &str| {
        let v = fill(t, |n| vars.get(n).cloned()).map_err(|e| format!("{field}: {e}"))?;
        if !valid_header_text(&v) || v.len() > MAX_MPU_TEXT_BYTES {
            return Err(format!(
                "{field}: the filled value is not 1-{MAX_MPU_TEXT_BYTES} printable ASCII bytes"
            ));
        }
        Ok(v)
    };
    let upload_id = s
        .upload_id
        .as_deref()
        .map(|t| filled("upload_id", t))
        .transpose()?;
    let mut complete_body = Vec::new();
    if s.op == Op::MpuComplete {
        let mut doc = String::from(
            "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
        );
        for (k, t) in s.parts.iter().enumerate() {
            let etag = filled(&format!("parts[{k}]"), t)?;
            doc.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                k + 1,
                xml_text(&etag)
            ));
        }
        doc.push_str("</CompleteMultipartUpload>");
        complete_body = doc.into_bytes();
    }
    Ok(MpuFilled {
        upload_id,
        part_number: s.part_number,
        complete_body,
        ..MpuFilled::default()
    })
}

/// The lifetime of a `presigned` step's query authentication (`X-Amz-Expires`).
const PRESIGN_EXPIRES_S: u32 = 300;

/// S5.11: a step's isolation values filled into `f` (module docs of [`super`], "Isolation steps"): `presigned`,
/// `max_keys`, the filled `continuation_token` (checked again: 1-[`MAX_TOKEN_TEXT_BYTES`] printable ASCII), and a
/// limits step's body and `If-Match` (the latter appended to `extra`, so it is signed). `host` names the `host_of`
/// actor's endpoint name. The error names the field and placeholder, never a value.
fn iso_fill(
    s: &Step,
    vars: &BTreeMap<String, String>,
    host: Option<String>,
    f: &mut MpuFilled,
    extra: &mut Headers,
) -> Result<(), String> {
    f.host = host;
    f.presigned = s.presigned;
    f.max_keys = s.max_keys;
    if let Some(t) = &s.continuation_token {
        let v =
            fill(t, |n| vars.get(n).cloned()).map_err(|e| format!("continuation_token: {e}"))?;
        if !valid_header_text(&v) || v.len() > MAX_TOKEN_TEXT_BYTES {
            return Err(format!(
                "continuation_token: the filled value is not 1-{MAX_TOKEN_TEXT_BYTES} printable ASCII bytes"
            ));
        }
        f.token = Some(v);
    }
    if s.op == Op::Limits {
        let m = mgmt_request(s, vars)?;
        f.limits_body = m.body.unwrap_or_default();
        extra.extend(m.headers.into_iter().map(|(k, v)| (k.to_owned(), v)));
    }
    Ok(())
}

/// Request headers: (name, value).
type Headers = Vec<(String, String)>;

/// `headers` ([`step_headers`]) split into (signed, unsigned): a header goes unsigned when the step's
/// `unsigned_headers` names it.
fn split_unsigned(s: &Step, headers: Headers) -> (Headers, Headers) {
    headers
        .into_iter()
        .partition(|(k, _)| !s.unsigned_headers.iter().any(|u| u == k))
}

/// A step's `x-nv-stx-lock-*` headers, their placeholders filled from `vars`. The error names the field and
/// placeholder, never a value.
fn lock_headers(
    s: &Step,
    vars: &BTreeMap<String, String>,
) -> Result<Vec<(&'static str, String)>, String> {
    s.lock_fields()
        .map(|(field, header, t)| {
            let v = fill(t, |n| vars.get(n).cloned()).map_err(|e| format!("{field}: {e}"))?;
            if !valid_header_text(&v) {
                return Err(format!(
                    "{field}: the filled value is not 1 or more printable ASCII"
                ));
            }
            Ok((header, v))
        })
        .collect()
}

/// A put's `x-amz-meta-*` headers, their placeholders filled from `vars`, the filled values checked against the
/// limits again ([`meta_limit_refusal`]). The error names the key and placeholder, never a value.
fn meta_headers(
    s: &Step,
    vars: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, String> {
    let filled = s
        .meta
        .iter()
        .map(|(k, t)| {
            let v = fill(t, |n| vars.get(n).cloned()).map_err(|e| format!("meta.{k}: {e}"))?;
            Ok((k.as_str(), v))
        })
        .collect::<Result<Vec<_>, String>>()?;
    if let Some(why) = meta_limit_refusal(filled.iter().map(|(k, v)| (*k, v.as_str()))) {
        return Err(format!("{why} once filled"));
    }
    Ok(filled
        .into_iter()
        .map(|(k, v)| (meta_header(k), v))
        .collect())
}

/// Every extra header an S3 step sends, each signed: its `x-nv-stx-lock-*` ([`lock_headers`]), then a put's
/// `x-amz-meta-*` ([`meta_headers`]).
fn step_headers(
    s: &Step,
    vars: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, String> {
    let mut h: Vec<(String, String)> = lock_headers(s, vars)?
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    h.extend(meta_headers(s, vars)?);
    Ok(h)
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

/// `expect.retry_after` against the answer: why it does not hold, or `None` (also when the step names none).
fn retry_after_mismatch(want: Option<bool>, a: &Answer) -> Option<String> {
    match want {
        Some(w) if w != a.retry_after => Some(format!(
            "status {} {}: Retry-After {}, expected {}",
            a.status,
            a.code.as_deref().unwrap_or("(no error code)"),
            if a.retry_after { "present" } else { "absent" },
            if w { "present" } else { "absent" }
        )),
        _ => None,
    }
}

/// S5.11 `expect.message` against the answer: why it does not hold, or `None` (also when the step names none). The
/// detail quotes the registered template the step expects, never the answer's text.
fn message_mismatch(want: Option<&str>, a: &Answer) -> Option<String> {
    match want {
        Some(w) if a.message.as_deref() != Some(w) => Some(format!(
            "status {} {}: the <Message> is not the expected registered refusal \"{w}\"",
            a.status,
            a.code.as_deref().unwrap_or("(no error code)")
        )),
        _ => None,
    }
}

/// What a `concurrent` put expects of its requests (S5.11).
struct ConcurrentWant<'a> {
    status: u16,
    guard: &'a str,
    message: Option<&'a str>,
    admitted: u16,
}

/// Judges a `concurrent` put's answers (key, answer), each refusal by [`judge_negative`] and
/// [`message_mismatch`]: (result, detail, observed guard). The 2xx answers are counted over every request first: more
/// than `admitted` is the forbidden request accepted ([`OBSERVED_ACCEPTED`]) whatever the other answers are; then a
/// refusal other than the guard leaves it unproven, an unreached or broken request is the step's own fault, and fewer
/// than `admitted` is a mismatch.
fn judge_concurrent(
    want: &ConcurrentWant<'_>,
    answers: &[(String, Result<Answer, Fault>)],
) -> (StepResult, Option<String>, Option<String>) {
    let n = answers.len();
    let admitted = answers
        .iter()
        .filter(|(_, a)| matches!(a, Ok(a) if (200..300).contains(&a.status)))
        .count();
    if admitted > usize::from(want.admitted) {
        return (
            StepResult::Mismatch,
            Some(format!(
                "{admitted} of {n} admitted, {} expected: a request over the limit was accepted",
                want.admitted
            )),
            Some(OBSERVED_ACCEPTED.to_owned()),
        );
    }
    let mut ok = 0u16;
    let mut observed = None;
    for (key, a) in answers {
        let a = match a {
            Ok(a) => a,
            Err(Fault::NotReached(d)) => {
                return (StepResult::NotReached, Some(format!("{key}: {d}")), None);
            }
            Err(Fault::Broken(d)) => {
                return (StepResult::Broken, Some(format!("{key}: {d}")), None);
            }
        };
        if (200..300).contains(&a.status) {
            ok += 1;
            continue;
        }
        let (result, detail, guard) = judge_negative(want.status, want.guard, a);
        if result != StepResult::AsExpected {
            return (result, detail.map(|d| format!("{key}: {d}")), guard);
        }
        if let Some(m) = message_mismatch(want.message, a) {
            return (
                StepResult::GuardUnproven,
                Some(format!("{key}: {m}")),
                guard,
            );
        }
        observed = guard.or(observed);
    }
    let counts = format!("{ok} of {n} admitted, {} expected", want.admitted);
    match ok.cmp(&want.admitted) {
        std::cmp::Ordering::Equal => (StepResult::AsExpected, None, observed),
        std::cmp::Ordering::Greater => (
            StepResult::Mismatch,
            Some(format!("{counts}: a request over the limit was accepted")),
            Some(OBSERVED_ACCEPTED.to_owned()),
        ),
        std::cmp::Ordering::Less => (
            StepResult::Mismatch,
            Some(format!("{counts}: a permitted request was refused")),
            observed,
        ),
    }
}

/// S5.11: the PUTs of a `concurrent` step, one connection each, started together; (key, answer) in key order. Each
/// object's bytes are `(seed, actor, key)`'s, as a single put's.
async fn concurrent_puts(
    ep: &Endpoint,
    (seed, actor): (u64, Option<&str>),
    keys: &[String],
    size: u64,
    (extra, unsigned): (&Headers, &Headers),
    timeout: Duration,
) -> Vec<(String, Result<Answer, Fault>)> {
    let mut set = tokio::task::JoinSet::new();
    for (k, key) in keys.iter().enumerate() {
        let (ep, key, extra, unsigned) = (ep.clone(), key.clone(), extra.clone(), unsigned.clone());
        let oi = object_index_for(actor, &key);
        set.spawn(async move {
            let mpu = MpuFilled::default();
            let ask = Ask {
                op: Op::Put,
                key: &key,
                size: Some(size),
                want_len: None,
                lock: None,
                headers: &extra,
                unsigned: &unsigned,
                mpu: &mpu,
            };
            (k, exchange(&ep, (seed, oi), ask, timeout).await)
        });
    }
    let mut out: Vec<(String, Result<Answer, Fault>)> = keys
        .iter()
        .map(|k| {
            (
                k.clone(),
                Err(Fault::Broken(
                    "the request's task ended without an answer".to_owned(),
                )),
            )
        })
        .collect();
    while let Some(done) = set.join_next().await {
        if let Ok((k, a)) = done
            && let Some(slot) = out.get_mut(k)
        {
            slot.1 = a;
        }
    }
    out
}

/// `v` percent-encoded outside the URI unreserved characters, for a path segment.
fn encode_path(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A `mgmt` step's request and expected values, its placeholders filled.
struct MgmtRequest {
    path: String,
    headers: Vec<(&'static str, String)>,
    body: Option<Vec<u8>>,
    /// `expect.json`: (pointer, expected value).
    json: Vec<(String, String)>,
}

/// Fills a `mgmt` step's placeholders from `vars`. The error names the field and placeholder, never a value.
fn mgmt_request(s: &Step, vars: &BTreeMap<String, String>) -> Result<MgmtRequest, String> {
    let get = |n: &str| vars.get(n).cloned();
    let path = fill(s.path.as_deref().unwrap_or_default(), |n| {
        vars.get(n).map(|v| encode_path(v))
    })
    .map_err(|e| format!("path: {e}"))?;
    let mut headers = Vec::new();
    for (name, t) in [
        ("Idempotency-Key", &s.idempotency_key),
        ("If-Match", &s.if_match),
    ] {
        if let Some(t) = t {
            let v = fill(t, get).map_err(|e| format!("{name}: {e}"))?;
            if v.is_empty() || !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                return Err(format!("{name}: the filled value is not visible ASCII"));
            }
            headers.push((name, v));
        }
    }
    let body = s
        .body
        .as_ref()
        .map(|b| fill_json(b, &get).and_then(|v| serde_json::to_vec(&v).map_err(|e| e.to_string())))
        .transpose()
        .map_err(|e| format!("body: {e}"))?;
    let json = s
        .expect
        .iter()
        .flat_map(|x| &x.json)
        .map(|(p, t)| {
            fill(t, get)
                .map(|v| (p.clone(), v))
                .map_err(|e| format!("expect.json {p}: {e}"))
        })
        .collect::<Result<_, _>>()?;
    Ok(MgmtRequest {
        path,
        headers,
        body,
        json,
    })
}

/// The scalar at JSON Pointer `p` in `doc` as text: a string as it is, a number or boolean as its JSON text.
fn scalar_at(doc: Option<&serde_json::Value>, p: &str) -> Option<String> {
    match doc?.pointer(p)? {
        serde_json::Value::String(s) => Some(s.clone()),
        v @ (serde_json::Value::Number(_) | serde_json::Value::Bool(_)) => Some(v.to_string()),
        _ => None,
    }
}

/// Judges a positive `mgmt` step's status and problem `code`.
fn judge_mgmt(
    expected_status: u16,
    want_code: Option<&str>,
    status: u16,
    code: Option<&str>,
) -> (StepResult, Option<String>) {
    if status != expected_status {
        if status == 501 {
            return (
                StepResult::Unsupported,
                Some(format!("answered 501, expected {expected_status}")),
            );
        }
        return (
            StepResult::Mismatch,
            Some(format!(
                "status {status} {}, expected {expected_status}",
                code.unwrap_or("(no problem code)")
            )),
        );
    }
    match want_code {
        Some(w) if code != Some(w) => (
            StepResult::Mismatch,
            Some(format!(
                "problem code {}, expected {w}",
                code.unwrap_or("(none)")
            )),
        ),
        _ => (StepResult::AsExpected, None),
    }
}

/// Checks `expect.pointer`, `expect.json` and the `save` pointers against the answer `doc`; returns the saved
/// (name, value) pairs. The error never holds a value from the answer.
fn check_answer(
    s: &Step,
    q: &MgmtRequest,
    doc: Option<&serde_json::Value>,
    pointers: &[String],
) -> Result<Vec<(String, String)>, String> {
    if let Some(p) = s.expect.as_ref().and_then(|x| x.pointer.as_deref())
        && !pointers.iter().any(|o| o == p)
    {
        return Err(format!("no problem field_errors[].pointer is `{p}`"));
    }
    for (p, want) in &q.json {
        match scalar_at(doc, p) {
            None => {
                return Err(format!(
                    "expect.json `{p}` is absent or not a string, number or boolean"
                ));
            }
            Some(v) if v != *want => {
                return Err(format!("expect.json `{p}` is not the expected value"));
            }
            Some(_) => {}
        }
    }
    s.save
        .iter()
        .map(|(var, p)| {
            scalar_at(doc, p).map(|v| (var.clone(), v)).ok_or_else(|| {
                format!("save {var}: `{p}` is absent or not a string, number or boolean")
            })
        })
        .collect()
}

/// Runs one `mgmt` step into `r`; a step judged as expected adds its `save`s to `vars`. Under `tier_b` a filled path
/// tier B refuses is not sent. See the module docs.
async fn mgmt_step(
    s: &Step,
    r: &mut StepReport,
    client: Option<&HttpsClient>,
    vars: &mut BTreeMap<String, String>,
    timeout: Duration,
    tier_b: bool,
) {
    let q = match mgmt_request(s, vars) {
        Ok(q) => q,
        Err(d) => {
            r.result = StepResult::NotSent;
            r.detail = Some(d);
            return;
        }
    };
    if tier_b && let Some(why) = tier_b_path_refusal(&q.path) {
        r.result = StepResult::NotSent;
        r.detail = Some(format!(
            "class tier-b refuses the filled path: {why}; nothing was sent"
        ));
        return;
    }
    let Some(client) = client else {
        r.result = StepResult::NotSent;
        r.detail = Some("no management endpoint is bound for the step's actor".to_owned());
        return;
    };
    let conn = match tokio::time::timeout(timeout, client.connect()).await {
        Ok(Ok(c)) => c,
        Ok(Err(d)) => {
            r.result = StepResult::NotReached;
            r.detail = Some(d);
            return;
        }
        Err(_) => {
            r.result = StepResult::NotReached;
            r.detail = Some(format!("no TLS session within {timeout:?}"));
            return;
        }
    };
    let headers: Vec<(&str, &str)> = q.headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let method = s.method.map_or("GET", |m| m.as_str());
    let sent = client.send(conn, method, &q.path, &headers, q.body.as_deref());
    let a = match tokio::time::timeout(timeout, sent).await {
        Ok(Ok(a)) => a,
        Ok(Err(d)) => {
            r.result = StepResult::Broken;
            r.detail = Some(d);
            return;
        }
        Err(_) => {
            r.result = StepResult::Broken;
            r.detail = Some(format!("no complete answer within {timeout:?}"));
            return;
        }
    };
    let doc: Option<serde_json::Value> = serde_json::from_slice(&a.body).ok();
    // a problem document is a non-2xx answer's; a 2xx resource may have fields of the same names
    let problem = doc.as_ref().filter(|_| !(200..300).contains(&a.status));
    let code = problem
        .and_then(|d| d.get("code"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    r.observed_pointers = problem
        .and_then(|d| d.get("field_errors"))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|f| f.get("pointer").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect();
    r.observed_status = Some(a.status);
    r.observed_body_bytes = Some(a.body.len() as u64);
    r.observed_code = code.clone();
    // S3.11: the refusal that says the fixture is missing ends the run before `expect` is judged
    if let Some(m) = s
        .precondition
        .as_ref()
        .and_then(|p| p.missing.as_ref().map(|m| (p, m)))
        && a.status == m.1.status
        && problem
            .and_then(|d| d.get("detail_code"))
            .and_then(serde_json::Value::as_str)
            == Some(m.1.detail_code.as_str())
    {
        r.result = StepResult::PreconditionFailed;
        r.detail = Some(format!(
            "{}: precondition.missing: the answer is {} {}",
            m.0.reason, m.1.status, m.1.detail_code
        ));
        return;
    }
    let (result, detail) = match &s.negative {
        None => judge_mgmt(
            r.expected_status,
            s.expect.as_ref().and_then(|x| x.code.as_deref()),
            a.status,
            code.as_deref(),
        ),
        Some(neg) => {
            let answer = Answer {
                status: a.status,
                body_bytes: a.body.len() as u64,
                body_sha256: [0; 32],
                not_implemented: false,
                code,
                message: None,
                head: Vec::new(),
                retry_after: false,
                etag: None,
            };
            let (result, detail, observed) = judge_negative(r.expected_status, &neg.guard, &answer);
            r.observed_guard = observed;
            (result, detail)
        }
    };
    if result != StepResult::AsExpected {
        r.result = result;
        r.detail = detail;
        return;
    }
    match check_answer(s, &q, doc.as_ref(), &r.observed_pointers) {
        Ok(mut saved) => {
            // CP-001 P2, the XO's item 4 (i): the audit scan, from the list's start to its end
            if let Some(scan) = &s.audit {
                match audit_scan(scan, client, vars, timeout).await {
                    Ok((mark, found)) => {
                        if let Some(m) = &scan.mark {
                            saved.push((m.clone(), mark.to_string()));
                        }
                        r.detail = found;
                    }
                    Err((result, d)) => {
                        r.result = result;
                        r.detail = Some(d);
                        return;
                    }
                }
            }
            // the step held; its precondition decides whether the bed lets the run go on
            if let Some(d) = precondition_refusal(s, vars, doc.as_ref()) {
                r.result = StepResult::PreconditionFailed;
                r.detail = Some(d);
                return;
            }
            r.result = StepResult::AsExpected;
            r.saved = saved.iter().map(|(n, _)| n.clone()).collect();
            vars.extend(saved);
        }
        Err(d) => {
            r.result = StepResult::Mismatch;
            r.detail = Some(d);
        }
    }
}

/// Why a step's `precondition` does not hold in the answer `doc`, or `None` (none, or it holds). A required value
/// that cannot be filled, a value that is not the required one: `reason`; an absent pointer (or not a string, number
/// or boolean there): `absent`, else `reason`. An absent pointer never holds. The message names the pointer, never a
/// value.
fn precondition_refusal(
    s: &Step,
    vars: &BTreeMap<String, String>,
    doc: Option<&serde_json::Value>,
) -> Option<String> {
    let p = s.precondition.as_ref()?;
    for (ptr, t) in &p.json {
        let want = match fill(t, |n| vars.get(n).cloned()) {
            Ok(w) => w,
            Err(e) => return Some(format!("{}: precondition.json `{ptr}`: {e}", p.reason)),
        };
        match scalar_at(doc, ptr) {
            None => {
                return Some(format!(
                    "{}: precondition `{ptr}` is absent or not a string, number or boolean",
                    p.absent.as_deref().unwrap_or(&p.reason)
                ));
            }
            Some(v) if v != want => {
                return Some(format!(
                    "{}: precondition `{ptr}` is not the required value",
                    p.reason
                ));
            }
            Some(_) => {}
        }
    }
    None
}

/// `YYYY-MM-DDTHH:MM:SSZ` for `t`, from [`amz_date`]'s `YYYYMMDDTHHMMSSZ`.
pub(crate) fn utc(t: SystemTime) -> String {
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
    check_mgmt(sc, opts.mgmt.iter().map(|m| m.actor.as_deref()))?;
    check_probes(sc, true, &opts.mgmt)?;
    let bound: Vec<(Option<&str>, Endpoint)> = actors
        .iter()
        .map(|a| (Some(a.name.as_str()), a.endpoint.clone()))
        .collect();
    Ok(run_bound(sc, &bound, opts).await)
}

/// Runs `sc`, a scenario with no S3 step ([`Scenario::has_s3_step`]), with no S3 binding: its `mgmt`, `ctl`, `fault`
/// and `wait` steps only (WP-D4-02 task 3, a card that serves no S3). Refuses, before anything is sent, a scenario
/// with an S3 step, a `[health]` that lists `s3-endpoint-reachable` or a probe with no endpoint bound
/// ([`check_probes`]), and management bindings [`check_mgmt`] refuses. There is nothing to clean up (no S3 key), and
/// the record's topology names the management endpoint (`mgmt-endpoint`), never an S3 endpoint the run never had.
pub async fn run_mgmt_only(sc: &Scenario, opts: &Options) -> Result<RunOutput, String> {
    if let Some((i, s)) = sc.steps.iter().enumerate().find(|(_, s)| s.op.is_s3()) {
        return Err(format!(
            "step {}: {} is an S3 step: bind the S3 endpoint (--endpoint, --creds, --bucket, or --actor)",
            i + 1,
            s.op.as_str()
        ));
    }
    if let Some((i, _)) = sc
        .steps
        .iter()
        .enumerate()
        .find(|(_, s)| s.inflight.is_some())
    {
        return Err(format!(
            "step {}: its inflight request is S3: bind the S3 endpoint (--endpoint, --creds, --bucket)",
            i + 1
        ));
    }
    check_mgmt(sc, opts.mgmt.iter().map(|m| m.actor.as_deref()))?;
    check_probes(sc, false, &opts.mgmt)?;
    Ok(run_bound(sc, &[], opts).await)
}

/// The run over `bound`: (actor name, endpoint), one `(None, ep)` entry for the implicit actor, none for a scenario
/// with no S3 step run without the S3 binding ([`run_mgmt_only`], which refuses an S3 step first).
async fn run_bound(sc: &Scenario, bound: &[(Option<&str>, Endpoint)], opts: &Options) -> RunOutput {
    // a step's actor's binding; the implicit actor (no name) has the only one
    let idx = |name: Option<&str>| bound.iter().position(|(n, _)| *n == name).unwrap_or(0);
    let name = |i: usize| bound[i].0.map(str::to_owned);
    // a request of actor `a` carried by actor `v`'s endpoint: v's address, name, TLS and bucket, a's credentials
    let endpoint = |a: usize, v: usize| Endpoint {
        creds: bound[a].1.creds.clone(),
        creds_file: bound[a].1.creds_file.clone(),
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
    let mut health_pre = probes(sc, &probed, &opts.mgmt, opts.step_timeout).await;
    // WP-D3-01 task 5: the standard probes join the scenario's own, before any step
    if let Some(h) = &opts.host_probes {
        health_pre.extend((h.0)().await);
    }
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
            key: match s.op {
                Op::Mgmt => s.path.clone(),
                Op::Fault => s.target.clone(),
                // the command's words only: an argument may name an endpoint or a credential source
                Op::Ctl => s
                    .ctl
                    .as_deref()
                    .and_then(super::ctl::command)
                    .map(|(w, _)| w.join(" ")),
                _ => s.key.clone(),
            }
            .unwrap_or_default(),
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
            method: s.method.map(|m| m.as_str()),
            observed_code: None,
            observed_pointers: Vec::new(),
            saved: Vec::new(),
            lock: s.lock.map(LockAction::as_str),
            meta: s.meta.keys().cloned().collect(),
            unsigned_headers: s.unsigned_headers.clone(),
            expected_retry_after: s.expect.as_ref().and_then(|x| x.retry_after),
            observed_retry_after: None,
            fault: None,
            ctl: None,
            inflight: None,
        })
        .collect();
    let tier_b = sc.class == Some(Class::TierB);
    // a dry run's fault targets whose state an unfired fault was meant to change: (controller, target)
    let mut unfired: std::collections::BTreeSet<(&'static str, String)> =
        std::collections::BTreeSet::new();
    // the placeholder values: `--var`, then each `save`
    let mut vars = opts.vars.clone();
    // (actor, endpoint actor, key) a 2xx `put` created and no 2xx `delete` through the same endpoint has removed, in
    // first-`put` order: cleanup deletes these
    let mut live: Vec<(usize, usize, String)> = Vec::new();
    // what a sent `put` with an ambiguous outcome may have created: recorded as left, unverified, never deleted
    let mut unverified: Vec<(usize, usize, String)> = Vec::new();
    if pre_ok {
        for (i, s) in sc.steps.iter().enumerate() {
            if s.op == Op::Mgmt {
                let client = opts
                    .mgmt
                    .iter()
                    .find(|m| m.actor.as_deref() == s.actor.as_deref())
                    .map(|m| &*m.client);
                let r = &mut steps[i];
                match &s.inflight {
                    // CP-001 P2: a mgmt step's in-flight put; a dry run never starts it
                    Some(f) if !opts.dry_run_faults => {
                        let ep = bound.first().map(|(_, ep)| ep.clone());
                        let inflight =
                            mgmt_inflight(sc, i, s, f, ep, r, client, &mut vars, opts, tier_b)
                                .await;
                        track_inflight_put(Some(&inflight), &mut live, &mut unverified);
                        r.inflight = Some(inflight);
                    }
                    f => {
                        mgmt_step(s, r, client, &mut vars, opts.step_timeout, tier_b).await;
                        r.inflight = f.as_ref().map(|f| InflightReport {
                            detail: Some(
                                "dry run (--dry-run-faults): the in-flight request was not started"
                                    .to_owned(),
                            ),
                            ..inflight_report(sc, i, f)
                        });
                    }
                }
                if r.result != StepResult::AsExpected {
                    break;
                }
                continue;
            }
            if s.op == Op::Fault {
                let key = (
                    s.controller.map_or("", |c| c.as_str()),
                    s.target.clone().unwrap_or_default(),
                );
                let unjudged = opts.dry_run_faults && unfired.contains(&key);
                let (result, detail, report, inflight) = match &s.inflight {
                    // a dry run never starts the in-flight request: nothing would be paused for a fault that never fires
                    Some(f) if !opts.dry_run_faults => {
                        let ep = bound.first().map(|(_, ep)| ep.clone());
                        fault_inflight(sc, i, s, f, ep, opts, unjudged).await
                    }
                    f => {
                        let (result, detail, report) = super::fault::fault_step(
                            s,
                            opts.fault_controller.as_deref(),
                            opts.dry_run_faults,
                            unjudged,
                            opts.step_timeout,
                        )
                        .await;
                        let inflight = f.as_ref().map(|f| InflightReport {
                            detail: Some(
                                "dry run (--dry-run-faults): the in-flight request was not started"
                                    .to_owned(),
                            ),
                            ..inflight_report(sc, i, f)
                        });
                        (result, detail, report, inflight)
                    }
                };
                // a sent in-flight put leaves its key as any put does (cleanup, module docs); it runs as the
                // implicit actor, whose binding is the first
                track_inflight_put(inflight.as_ref(), &mut live, &mut unverified);
                let r = &mut steps[i];
                (r.result, r.detail, r.fault, r.inflight) = (result, detail, report, inflight);
                match result {
                    StepResult::DryRun => {
                        unfired.insert(key);
                    }
                    StepResult::AsExpected => {}
                    _ => break,
                }
                continue;
            }
            if s.op == Op::Ctl {
                // S2.19 slice 15 (iii): an S3 command's actor binds its connection (via's endpoint, actor's creds)
                let conn = match s.actor.as_deref() {
                    None => Ok(Vec::new()),
                    Some(a) if bound.is_empty() => Err(format!(
                        "actor `{a}` has no S3 binding (--actor) to hand nv-stxctl: nothing was run"
                    )),
                    Some(a) => {
                        let ep = endpoint(idx(Some(a)), idx(s.endpoint_actor()));
                        match (&ep.creds_file, &opts.ca_file) {
                            (Some(creds), Some(ca)) => Ok(super::ctl::connection(
                                &ep.addr.to_string(),
                                &ep.host,
                                ca,
                                creds,
                            )),
                            _ => Err(format!(
                                "actor `{a}` has no credentials file or the run no --ca file to hand nv-stxctl: \
                                 nothing was run"
                            )),
                        }
                    }
                };
                let o = match conn {
                    Ok(conn) => {
                        super::ctl::ctl_step(
                            s,
                            opts.nvstxctl.as_deref(),
                            &opts.nvstxctl_args,
                            &conn,
                            &vars,
                            opts.step_timeout,
                        )
                        .await
                    }
                    Err(why) => super::ctl::CtlOutcome {
                        result: StepResult::NotSent,
                        detail: Some(why),
                        report: None,
                        observed_guard: None,
                        saves: Vec::new(),
                    },
                };
                let r = &mut steps[i];
                (r.result, r.detail, r.ctl, r.observed_guard) =
                    (o.result, o.detail, o.report, o.observed_guard);
                for (name, v) in o.saves {
                    r.saved.push(name.clone());
                    vars.insert(name, v);
                }
                if r.result != StepResult::AsExpected {
                    break;
                }
                continue;
            }
            if s.op == Op::Wait {
                // the pause itself: nothing is sent, nothing asserted
                tokio::time::sleep(Duration::from_millis(s.ms.unwrap_or_default())).await;
                steps[i].result = StepResult::AsExpected;
                continue;
            }
            // S5.11 `host_of`: the named actor's endpoint name, sent as Host on this step's own TLS session
            let host_of = s
                .host_of
                .as_deref()
                .map(|h| bound[idx(Some(h))].1.host.clone());
            let (extra, mpu) = match step_headers(s, &vars).and_then(|mut h| {
                let mut m = mpu_fill(s, &vars)?;
                iso_fill(s, &vars, host_of, &mut m, &mut h)?;
                Ok((h, m))
            }) {
                Ok(h) => h,
                Err(d) => {
                    steps[i].result = StepResult::NotSent;
                    steps[i].detail = Some(d);
                    break;
                }
            };
            let (extra, unsigned) = split_unsigned(s, extra);
            let key = s.key.as_deref().unwrap_or_default();
            let (ai, vi) = (idx(s.actor.as_deref()), idx(s.endpoint_actor()));
            let ep = endpoint(ai, vi);
            // the body's bytes: a part's are its own (seed, actor, key, part number), never the whole PUT's
            let oi = match (s.op, s.part_number) {
                (Op::MpuPart, Some(p)) => part_index_for(s.actor.as_deref(), key, p),
                _ => object_index_for(s.actor.as_deref(), key),
            };
            let want_body = match s.expected_body() {
                Some(BodyExpect::SameAsPut) => sc
                    .put_size_before(i, key)
                    .map(|n| (n, gen_data::sha256(sc.seed, oi, n))),
                None => None,
            };
            // S5.11: a concurrent put, judged as one negative assertion over all its requests
            if let (Some(c), Some(neg)) = (s.concurrent, &s.negative) {
                let keys: Vec<String> = (1..=c).map(|k| format!("{key}-{k}")).collect();
                let answers = concurrent_puts(
                    &ep,
                    (sc.seed, s.actor.as_deref()),
                    &keys,
                    s.size.unwrap_or_default(),
                    (&extra, &unsigned),
                    opts.step_timeout,
                )
                .await;
                let r = &mut steps[i];
                let want = ConcurrentWant {
                    status: r.expected_status,
                    guard: &neg.guard,
                    message: s.expect.as_ref().and_then(|x| x.message.as_deref()),
                    admitted: s.expect.as_ref().and_then(|x| x.admitted).unwrap_or(0),
                };
                (r.result, r.detail, r.observed_guard) = judge_concurrent(&want, &answers);
                r.observed_status = answers.iter().find_map(|(_, a)| match a {
                    Ok(a) if !(200..300).contains(&a.status) => Some(a.status),
                    _ => None,
                });
                // each admitted object is the run's (cleanup may delete it); an ambiguous one is only recorded
                for (k, a) in answers {
                    match a {
                        Ok(a) if (200..300).contains(&a.status) => live.push((ai, vi, k)),
                        Ok(a) if (400..500).contains(&a.status) => {}
                        Err(Fault::NotReached(_)) => {}
                        _ => unverified.push((ai, vi, k)),
                    }
                }
                if r.result != StepResult::AsExpected {
                    break;
                }
                continue;
            }
            let r = &mut steps[i];
            let ask = Ask {
                op: s.op,
                key,
                size: s.size,
                want_len: want_body.map(|w| w.0),
                lock: s.lock,
                headers: &extra,
                unsigned: &unsigned,
                mpu: &mpu,
            };
            match exchange(&ep, (sc.seed, oi), ask, opts.step_timeout).await {
                Ok(a) => {
                    let (mut result, mut detail) = match &s.negative {
                        None => judge(r.expected_status, want_body, &a),
                        Some(neg) => {
                            let (result, detail, observed) =
                                judge_negative(r.expected_status, &neg.guard, &a);
                            r.observed_guard = observed;
                            (result, detail)
                        }
                    };
                    // `expect.retry_after`, once the status and guard (or body) held
                    if result == StepResult::AsExpected
                        && let Some(d) = retry_after_mismatch(r.expected_retry_after, &a)
                    {
                        result = StepResult::Mismatch;
                        detail = Some(d);
                    }
                    // S5.11 `expect.message`: the exact registered refusal, once the status and guard held
                    if result == StepResult::AsExpected
                        && let Some(d) = message_mismatch(
                            s.expect.as_ref().and_then(|x| x.message.as_deref()),
                            &a,
                        )
                    {
                        result = StepResult::GuardUnproven;
                        detail = Some(d);
                    }
                    // a lock, mpu-create or mpu-part step's saves come from the answer it was judged on (a negative
                    // one saves nothing)
                    if result == StepResult::AsExpected && !s.save.is_empty() {
                        match answer_saves(s, &a) {
                            Ok(saved) => {
                                r.saved = saved.iter().map(|(n, _)| n.clone()).collect();
                                vars.extend(saved);
                            }
                            Err(d) => {
                                result = StepResult::Mismatch;
                                detail = Some(d);
                            }
                        }
                    }
                    r.observed_status = Some(a.status);
                    r.observed_body_bytes = Some(a.body_bytes);
                    r.observed_retry_after = Some(a.retry_after);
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
            let here = |(_, v, k): &(usize, usize, String)| *v == vi && k == key;
            match (s.op, r.observed_status) {
                // a 2xx `put` (or `mpu-complete`) wrote the object: this run owns it, so cleanup may delete it
                (Op::Put | Op::MpuComplete, Some(st)) if (200..300).contains(&st) => {
                    unverified.retain(|e| !here(e));
                    if !live.iter().any(here) {
                        live.push((ai, vi, key.to_owned()));
                    }
                }
                // a definite 4xx wrote nothing: an object already at that key is not this run's (XO-raised HIGH)
                (Op::Put | Op::MpuComplete, Some(st)) if (400..500).contains(&st) => {}
                // sent, with an ambiguous outcome (5xx, another status, a broken exchange or a timeout): the object
                // may or may not exist, and if it does it may not be this run's, so it is recorded, never deleted
                (Op::Put | Op::MpuComplete, _) if r.result != StepResult::NotReached => {
                    if !live.iter().any(here) && !unverified.iter().any(here) {
                        unverified.push((ai, vi, key.to_owned()));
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
    let no_mpu = MpuFilled::default();
    for (ai, vi, key) in live {
        let actor = name(ai);
        let ep = endpoint(ai, vi);
        let ask = Ask {
            op: Op::Delete,
            key: &key,
            size: None,
            want_len: None,
            lock: None,
            headers: &[],
            unsigned: &[],
            mpu: &no_mpu,
        };
        let report = match exchange(&ep, (sc.seed, 0), ask, opts.step_timeout).await {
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
    let mut health_post = probes(sc, &probed, &opts.mgmt, opts.step_timeout).await;
    // WP-D3-01 task 5: and again after the cleanup
    if let Some(h) = &opts.host_probes {
        health_post.extend((h.0)().await);
    }
    #[allow(clippy::disallowed_methods)] // the driver clock of the record
    let ended = SystemTime::now();
    let post_ok = health_post
        .iter()
        .all(|p| matches!(p.result, ProbeResult::Healthy {}));

    let stop = stopping_step(&steps);
    let dry_runs = steps
        .iter()
        .filter(|s| s.result == StepResult::DryRun)
        .count();
    // per SEAM-01 §3.20: an unhealthy probe before or after makes the run NoData, whatever the steps did
    let (outcome, harness_failure) = if !pre_ok || !post_ok {
        (Outcome::NoData, None)
    } else {
        match stop.map(|s| (s.result, s)) {
            // a dry run fired nothing, so it shows nothing about fault behaviour: never a Pass (module docs)
            None if dry_runs > 0 => (
                Outcome::HarnessFailure,
                Some(format!(
                    "dry run (--dry-run-faults): {dry_runs} fault step(s) prechecked and never fired; no fault \
                     happened, so the run is no evidence of fault behaviour"
                )),
            ),
            None => (Outcome::Pass, None),
            Some((StepResult::PrecheckFailed | StepResult::ControllerFailed, s)) => (
                Outcome::HarnessFailure,
                Some(format!(
                    "step {} (fault {}): the lab fault controller: {}",
                    s.step,
                    s.key,
                    s.detail.as_deref().unwrap_or("")
                )),
            ),
            Some((StepResult::CtlFailed, s)) => (
                Outcome::HarnessFailure,
                Some(format!(
                    "step {} (ctl {}): nv-stxctl: {}",
                    s.step,
                    s.key,
                    s.detail.as_deref().unwrap_or("")
                )),
            ),
            Some((StepResult::InflightEnded, s)) => (
                Outcome::HarnessFailure,
                Some(format!(
                    "step {} (fault {}): the in-flight request was never in flight at the fault: {}",
                    s.step,
                    s.key,
                    s.detail.as_deref().unwrap_or("")
                )),
            ),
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
            Some((StepResult::NotSent, s)) => (
                Outcome::HarnessFailure,
                Some(format!(
                    "step {} ({} {}): nothing was sent: {}",
                    s.step,
                    s.op,
                    s.key,
                    s.detail.as_deref().unwrap_or("")
                )),
            ),
            Some((StepResult::PreconditionFailed, s)) => (
                Outcome::HarnessFailure,
                Some(format!(
                    "step {} ({} {}): precondition not met, no later step was run: {}",
                    s.step,
                    s.op,
                    s.key,
                    s.detail.as_deref().unwrap_or("")
                )),
            ),
            Some(_) => (Outcome::ProductFailure, None),
        }
    };
    // an in-flight request that succeeded across its fault is a product failure, which no later harness failure or
    // unsupported step relabels (SEAM-01 INV-WS-26); an unhealthy probe still makes the run NoData
    let inflight_failed = steps.iter().any(|r| {
        r.inflight
            .as_ref()
            .is_some_and(|f| f.result == StepResult::Mismatch)
    });
    let (outcome, harness_failure) = match outcome {
        Outcome::Pass | Outcome::HarnessFailure | Outcome::Unsupported if inflight_failed => {
            (Outcome::ProductFailure, None)
        }
        o => (o, harness_failure),
    };
    // S5.11 (XO condition of row s511b): every deny is graded with its paired allow, the same fixture in the same
    // run. The run already stops at the first step that is not as expected (so a deny is reached only after its
    // allow, an earlier step, passed: `Scenario::errors`), and the testkit refuses a record whose negative passed
    // without its paired positive (SEAM-01 INV-WS-25, nv-stx-testkit evidence.rs `validate`). The cells say it
    // per deny in steps.json.raw; and should a Pass ever hold a cell that is not `pass`, it is no Pass (a harness
    // failure naming the cells), never a deny proven by an absent allow. A `not-available` cell showed its expected
    // refusal with its allow passed: it keeps a Pass, and is counted apart from the passes (`cell_counts`).
    let cells = pair_cells(sc, &steps);
    let unpaired: Vec<&str> = cells
        .iter()
        .filter(|c| c.cell != CELL_PASS && c.cell != CELL_NOT_AVAILABLE)
        .map(|c| c.deny.as_str())
        .collect();
    let (outcome, harness_failure) = match outcome {
        Outcome::Pass if !unpaired.is_empty() => (
            Outcome::HarnessFailure,
            Some(format!(
                "deny cell(s) without a passed paired allow in this run: {}",
                unpaired.join(", ")
            )),
        ),
        o => (o, harness_failure),
    };
    let assertions = steps
        .iter()
        .zip(&sc.steps)
        // a wait is a pause and a fault an action on the lab, neither an assertion; a fault's in-flight request is one
        .filter(|(r, s)| match s.op {
            Op::Wait => false,
            Op::Fault => r.inflight.is_some(),
            _ => true,
        })
        // CP-001 P2: a mgmt step's in-flight put is its own assertion, after the step's
        .flat_map(|(r, s)| {
            let extra = (s.op == Op::Mgmt)
                .then(|| inflight_assertion(r, s))
                .flatten();
            step_assertion(r, s).into_iter().chain(extra)
        })
        .collect();
    let run_id = format!("{}.{}.{}", sc.code, sc.name, amz_date(started));
    // the endpoint by role only: its address or name may be a lab IP, which evidence never carries
    let endpoint_raw = match bound {
        // no S3 binding (`run_mgmt_only`): no S3 endpoint to describe
        [] => serde_json::Value::Null,
        [(None, ep)] => serde_json::json!({ "bucket": ep.bucket, "region": ep.region }),
        _ => serde_json::json!({
            "region": bound.first().map(|(_, ep)| ep.region.as_str()),
            "actors": bound
                .iter()
                .map(|(n, ep)| serde_json::json!({ "name": n, "bucket": ep.bucket }))
                .collect::<Vec<_>>(),
        }),
    };
    let mut raw = serde_json::json!({
        "kind": "nv-stx-scenarios.steps",
        "scenario": { "code": sc.code, "name": sc.name, "seed": sc.seed, "purpose": sc.purpose },
        "endpoint": endpoint_raw,
        "steps": steps,
        "cleanup": cleanup,
    });
    // S5.11, additive: each deny cell with its paired allow (present when the scenario has a negative step)
    if !cells.is_empty() {
        raw["cells"] = serde_json::json!(cells);
        raw["cell_counts"] = serde_json::json!(CellCounts::of(&cells));
    }
    // S5.11, additive: the cases the scenario says it could not ask, with the missing piece and the refusal shown
    if !sc.not_available.is_empty() {
        raw["not_available"] = serde_json::json!(sc.not_available);
    }
    // additive: present for a tier-b scenario only, so every other scenario's raw result is unchanged
    if tier_b {
        raw["class"] = serde_json::json!("tier-b");
        raw["fault_dry_run"] = serde_json::json!(opts.dry_run_faults);
    }
    // SEAM-01 INV-WS-43: the faults the controller verified as fired, and the passing positive assertion before them
    let fired: Vec<&FaultReport> = steps
        .iter()
        .filter_map(|s| s.fault.as_ref())
        .filter(|f| f.fired)
        .collect();
    let fault_injection = fired.first().map(|first| FaultRecord {
        fault: fired
            .iter()
            .map(|f| f.describe())
            .collect::<Vec<_>>()
            .join("; "),
        positive_precheck: first.positive_precheck_step.clone(),
    });
    let mut steps_raw = serde_json::to_vec_pretty(&raw).unwrap_or_default();
    steps_raw.push(b'\n');
    let endpoint_role = if bound.is_empty() {
        "mgmt-endpoint"
    } else {
        "s3-endpoint"
    };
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
        target: opts.target.clone(),
        dev_limitations: opts.dev_limitations.clone(),
        // XO 17 Nov 2026 (#2902 M2, MAJOR): a dry run says so in the record itself, whatever its outcome
        labels: if opts.dry_run_faults {
            vec![FAULT_DRY_RUN_LABEL.to_owned()]
        } else {
            Vec::new()
        },
        // by role only, as the endpoint above; a run with no S3 binding names the management endpoint it did reach,
        // never an S3 endpoint it never had
        topology: vec![NodeRef {
            card: endpoint_role.to_owned(),
            role: endpoint_role.to_owned(),
            fabric: None,
            ..Default::default()
        }],
        health_pre,
        health_post,
        fixtures: vec![FixtureRef {
            id: format!("scenario:{}/{}", sc.code, sc.name),
            seed: Some(sc.seed.to_string()),
        }],
        fault_injection,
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
        cells,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint() -> Endpoint {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        Endpoint {
            addr: "127.0.0.1:9".parse().unwrap(),
            host: "s3.example".to_owned(),
            tls: Arc::new(tls),
            bucket: "bkt".to_owned(),
            region: "us-east-1".to_owned(),
            creds: Credentials::new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
            creds_file: None,
        }
    }

    fn lock_step(toml: &str) -> Step {
        let sc = Scenario::parse(&format!(
            "schema = \"nv-stx.scenario.v1\"\ncode = \"lk\"\nname = \"t\"\nseed = 1\npurpose = \"p\"\n\
             [health]\nprobes = [\"s3-endpoint-reachable\"]\n[[step]]\nop = \"lock\"\nkey = \"k\"\n{toml}"
        ))
        .unwrap();
        sc.steps[0].clone()
    }

    const DATE: &str = "20261117T120000Z";

    fn head(extra: &[(String, String)], query: &str) -> (String, Vec<(String, String)>) {
        signed_head(
            &endpoint(),
            &HeadSpec {
                method: "POST",
                key: Some("k"),
                query,
                len: Some(0),
                extra,
                unsigned: &[],
            },
            DATE,
        )
        .unwrap()
    }

    /// [`signed_head`] of a PUT of `k` with `extra` signed and `unsigned` sent unsigned.
    fn put_head(
        extra: &[(String, String)],
        unsigned: &[(String, String)],
    ) -> Result<(String, Vec<(String, String)>), String> {
        signed_head(
            &endpoint(),
            &HeadSpec {
                method: "PUT",
                key: Some("k"),
                query: "",
                len: Some(1),
                extra,
                unsigned,
            },
            DATE,
        )
    }

    /// The first step of a scenario whose steps are `steps`.
    fn first_step(steps: &str) -> Step {
        let sc = Scenario::parse(&format!(
            "schema = \"nv-stx.scenario.v1\"\ncode = \"lk\"\nname = \"t\"\nseed = 1\npurpose = \"p\"\n\
             [health]\nprobes = [\"s3-endpoint-reachable\"]\n{steps}"
        ))
        .unwrap();
        sc.steps[0].clone()
    }

    fn owned(h: Vec<(&'static str, String)>) -> Vec<(String, String)> {
        h.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
    }

    /// The `SignedHeaders` names of an `Authorization` value.
    fn signed_names(auth: &str) -> Vec<&str> {
        auth.split("SignedHeaders=")
            .nth(1)
            .and_then(|r| r.split(',').next())
            .unwrap()
            .split(';')
            .collect()
    }

    fn put_step(toml: &str) -> Step {
        let sc = Scenario::parse(&format!(
            "schema = \"nv-stx.scenario.v1\"\ncode = \"ext\"\nname = \"t\"\nseed = 1\npurpose = \"p\"\n\
             [health]\nprobes = [\"s3-endpoint-reachable\"]\n[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\n{toml}"
        ))
        .unwrap();
        sc.steps[0].clone()
    }

    /// Each `meta` entry is sent as `x-amz-meta-<key>`, its placeholder filled, in `SignedHeaders`, and its value is
    /// covered by the signature (another value signs differently); a put's lock token and meta go together. PRESERVE:
    /// a put without `meta` sends no `x-amz-meta-*`.
    #[test]
    fn signer_covers_the_meta_headers() {
        let s = put_step(
            "lock_token = \"{tok}\"\nmeta = { dataset-id = \"ds-{n}\", classification = \"internal\" }\n",
        );
        let vars: BTreeMap<String, String> = [("tok", "T0K"), ("n", "7")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let extra = step_headers(&s, &vars).unwrap();
        assert_eq!(
            extra,
            [
                ("x-nv-stx-lock-token".to_owned(), "T0K".to_owned()),
                (
                    "x-amz-meta-classification".to_owned(),
                    "internal".to_owned()
                ),
                ("x-amz-meta-dataset-id".to_owned(), "ds-7".to_owned()),
            ]
        );
        let (_, h) = head(&extra, "");
        for (name, value) in &extra {
            assert!(
                h.iter().any(|(k, v)| k == name && v == value),
                "{name} not sent: {h:?}"
            );
        }
        let auth = authorization(&h).to_owned();
        let signed = signed_names(&auth);
        for name in [
            "x-amz-meta-classification",
            "x-amz-meta-dataset-id",
            "x-nv-stx-lock-token",
            "host",
        ] {
            assert!(
                signed.contains(&name),
                "{name} not in SignedHeaders {signed:?}"
            );
        }
        let mut other = extra.clone();
        other[2].1 = "ds-8".to_owned();
        let (_, other_head) = head(&other, "");
        assert_ne!(auth, authorization(&other_head), "the meta value is signed");
        // PRESERVE: no meta, no x-amz-meta-*
        let plain = step_headers(&put_step(""), &vars).unwrap();
        assert!(plain.is_empty());
        let (_, h) = head(&plain, "");
        assert!(!h.iter().any(|(k, _)| k.starts_with("x-amz-meta-")));
        assert!(!authorization(&h).contains("x-amz-meta-"));
    }

    /// DENY: a meta placeholder with no value, or a filled value over the limits or not printable ASCII, sends
    /// nothing; the message names the key and placeholder, never a value.
    #[test]
    fn meta_headers_check_the_filled_values() {
        let s = put_step("meta = { dataset-id = \"{ds}\" }\n");
        let mut vars = BTreeMap::new();
        assert_eq!(
            step_headers(&s, &vars).unwrap_err(),
            "meta.dataset-id: placeholder `{ds}` has no value"
        );
        for (v, why) in [
            (
                format!("secret{}", "x".repeat(251)),
                "meta.dataset-id is longer than 256 bytes once filled",
            ),
            (
                "secret\nvalue".to_owned(),
                "meta.dataset-id is not 1 or more printable ASCII once filled",
            ),
            (
                String::new(),
                "meta.dataset-id is not 1 or more printable ASCII once filled",
            ),
        ] {
            vars.insert("ds".to_owned(), v);
            let e = step_headers(&s, &vars).unwrap_err();
            assert_eq!(e, why);
            assert!(!e.contains("secret"));
        }
        // the total, once filled: 8 values that are short as written and 256 bytes once filled
        let many: Vec<String> = (0..8).map(|i| format!("k{i} = \"{{ds}}\"")).collect();
        let s = put_step(&format!("meta = {{ {} }}\n", many.join(", ")));
        vars.insert("ds".to_owned(), "v".repeat(256));
        assert_eq!(
            step_headers(&s, &vars).unwrap_err(),
            "meta's keys and values hold 2064 bytes, more than 2048 once filled"
        );
        vars.insert("ds".to_owned(), "ds-7".to_owned());
        assert_eq!(step_headers(&s, &vars).unwrap().len(), 8);
    }

    fn authorization(h: &[(String, String)]) -> &str {
        &h.iter().find(|(k, _)| k == "authorization").unwrap().1
    }

    /// SEAM-07 INV-S3-25: every `x-nv-stx-lock-*` header is sent and is in SigV4's `SignedHeaders`, and its value is
    /// covered by the signature (another token value signs differently). PRESERVE: without lock fields none is sent.
    #[test]
    fn signer_covers_the_lock_headers() {
        let s = lock_step(
            "lock = \"break\"\nlock_token = \"{tok}\"\nexpected_counter = \"{ctr}\"\nreason = \"r {ctr}\"\n",
        );
        let vars: BTreeMap<String, String> = [("tok", "T0K"), ("ctr", "7")]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let extra = owned(lock_headers(&s, &vars).unwrap());
        let (line, h) = head(&extra, s.lock.unwrap().query());
        assert_eq!(line, "POST /bkt/k?x-nv-stx-lock-break HTTP/1.1");
        for (name, value) in [
            ("x-nv-stx-lock-token", "T0K"),
            ("x-nv-stx-lock-expected-counter", "7"),
            ("x-nv-stx-lock-reason", "r 7"),
            ("content-length", "0"),
        ] {
            assert!(
                h.iter().any(|(k, v)| k == name && v == value),
                "{name} not sent as {value}: {h:?}"
            );
        }
        let auth = authorization(&h);
        let signed = auth
            .split("SignedHeaders=")
            .nth(1)
            .and_then(|r| r.split(',').next())
            .unwrap();
        let signed: Vec<&str> = signed.split(';').collect();
        for name in [
            "x-nv-stx-lock-token",
            "x-nv-stx-lock-expected-counter",
            "x-nv-stx-lock-reason",
            "host",
        ] {
            assert!(
                signed.contains(&name),
                "{name} not in SignedHeaders {signed:?}"
            );
        }
        // the value is signed, not just listed
        let other = vec![
            ("x-nv-stx-lock-token".to_owned(), "T0L".to_owned()),
            extra[1].clone(),
            extra[2].clone(),
        ];
        let (_, other_head) = head(&other, s.lock.unwrap().query());
        assert_ne!(auth, authorization(&other_head));
        // PRESERVE: a step without lock fields sends and signs none
        let (_, plain) = head(&[], "x-nv-stx-lock-acquire");
        assert!(!plain.iter().any(|(k, _)| k.starts_with("x-nv-stx-")));
        assert!(!authorization(&plain).contains("x-nv-stx-"));
    }

    /// Placeholders fill from the values given; a missing one or a filled value that is no header text is refused,
    /// naming the field and placeholder, never a value.
    #[test]
    fn lock_headers_fill_placeholders() {
        let s = lock_step("lock = \"heartbeat\"\nlock_token = \"{tok}\"\n");
        let mut vars = BTreeMap::new();
        let e = lock_headers(&s, &vars).unwrap_err();
        assert_eq!(e, "lock_token: placeholder `{tok}` has no value");
        vars.insert("tok".to_owned(), "secret\nvalue".to_owned());
        let e = lock_headers(&s, &vars).unwrap_err();
        assert!(e.starts_with("lock_token:") && !e.contains("secret"), "{e}");
        vars.insert("tok".to_owned(), "abc_-".to_owned());
        assert_eq!(
            lock_headers(&s, &vars).unwrap(),
            [("x-nv-stx-lock-token", "abc_-".to_owned())]
        );
    }

    /// The saves come from the `<WriterLockResult>` CP-021 renders (providers/cp-021-s3/src/adapter.rs, the
    /// `SuccessOutcome::WriterLock` arm); a missing element is refused without echoing the answer.
    #[test]
    fn lock_saves_from_writer_lock_result() {
        let token = "A".repeat(280);
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><WriterLockResult><State>active</State>\
             <FencingCounter>42</FencingCounter><NamespaceEpoch>3</NamespaceEpoch><HeartbeatSeq>0</HeartbeatSeq>\
             <LockToken>{token}</LockToken></WriterLockResult>"
        );
        let s = lock_step(
            "lock = \"acquire\"\nsave = { tok = \"LockToken\", ctr = \"FencingCounter\", st = \"State\" }\n",
        );
        let mut saved = lock_saves(&s, body.as_bytes()).unwrap();
        saved.sort();
        assert_eq!(
            saved,
            [
                ("ctr".to_owned(), "42".to_owned()),
                ("st".to_owned(), "active".to_owned()),
                ("tok".to_owned(), token.clone())
            ]
        );
        // a break's answer has no token
        let released = "<WriterLockResult><State>released</State><FencingCounter>43</FencingCounter>\
                        <NamespaceEpoch>3</NamespaceEpoch><HeartbeatSeq>0</HeartbeatSeq></WriterLockResult>";
        let e = lock_saves(&s, released.as_bytes()).unwrap_err();
        assert_eq!(
            e,
            "save tok: <WriterLockResult> has no non-empty <LockToken>"
        );
        let e = lock_saves(&s, b"<Error><Code>OperationAborted</Code></Error>").unwrap_err();
        assert_eq!(e, "the answer holds no <WriterLockResult>");
    }

    /// The committed writer-lock race scenario parses: one wait longer than the 60 s orphan delay, and five negative
    /// steps, each guarded by the renderer's 409 `OperationAborted`.
    #[test]
    fn the_lk_race_scenario_parses() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("lk/single-member-race/scenario.toml");
        let sc = Scenario::load(&path).unwrap();
        let waits: Vec<_> = sc.steps.iter().filter(|s| s.op == Op::Wait).collect();
        assert_eq!(waits.len(), 1);
        assert!(waits[0].ms.unwrap() > 60_000);
        let negatives: Vec<_> = sc
            .steps
            .iter()
            .filter_map(|s| s.negative.as_ref().map(|n| (s, n)))
            .collect();
        assert_eq!(negatives.len(), 5);
        for (s, n) in negatives {
            assert_eq!(
                (s.expected_status(), n.guard.as_str()),
                (409, "OperationAborted")
            );
        }
    }

    fn answer(status: u16, retry_after: bool) -> Answer {
        Answer {
            status,
            body_bytes: 0,
            body_sha256: [0; 32],
            not_implemented: false,
            code: Some("OperationAborted".to_owned()),
            message: None,
            head: Vec::new(),
            retry_after,
            etag: None,
        }
    }

    /// A concurrent PUT's answer: 200, or a refusal with `code` and the quota's registered message.
    fn race_answer(status: u16, code: &str) -> Result<Answer, Fault> {
        Ok(Answer {
            code: (status >= 300).then(|| code.to_owned()),
            message: (status >= 300)
                .then(|| "The request would exceed a configured quota.".to_owned()),
            ..answer(status, false)
        })
    }

    /// `judge_concurrent` over the two-namespace-quota race (4 PUTs, 1 admitted, 403 QuotaExceeded), mapped through
    /// the run's grading: (step result, outcome, observed guard).
    fn judge_race(answers: Vec<Result<Answer, Fault>>) -> (StepResult, Outcome, Option<String>) {
        let want = ConcurrentWant {
            status: 403,
            guard: "QuotaExceeded",
            message: Some("The request would exceed a configured quota."),
            admitted: 1,
        };
        let answers: Vec<(String, Result<Answer, Fault>)> = answers
            .into_iter()
            .enumerate()
            .map(|(k, a)| (format!("race-{}", k + 1), a))
            .collect();
        let (result, _, guard) = judge_concurrent(&want, &answers);
        // the run's mapping of a negative step's result (run_bound): a Broken guarded step is NoData
        let outcome = match result {
            StepResult::AsExpected => Outcome::Pass,
            StepResult::GuardUnproven | StepResult::Broken => Outcome::NoData,
            StepResult::NotReached => Outcome::HarnessFailure,
            _ => Outcome::ProductFailure,
        };
        (result, outcome, guard)
    }

    /// DENY: 2 of 4 admitted with a 503 SlowDown among the refusals is over-admission (red), never hidden as NoData
    /// by the unexpected refusal, never a Pass.
    #[test]
    fn concurrent_over_admission_is_red_whatever_the_refusals() {
        for order in [[0, 1, 2, 3], [2, 0, 3, 1], [2, 3, 0, 1]] {
            let pool = [
                race_answer(200, ""),
                race_answer(200, ""),
                race_answer(503, "SlowDown"),
                race_answer(403, "QuotaExceeded"),
            ];
            let mut pool: Vec<Option<_>> = pool.into_iter().map(Some).collect();
            let answers = order.iter().map(|&i| pool[i].take().unwrap()).collect();
            let (result, outcome, guard) = judge_race(answers);
            assert_eq!(result, StepResult::Mismatch, "order {order:?}");
            assert_eq!(outcome, Outcome::ProductFailure, "order {order:?}");
            assert_eq!(guard.as_deref(), Some(OBSERVED_ACCEPTED), "order {order:?}");
        }
        // over-admission also outranks a harness error on another request
        let (_, outcome, guard) = judge_race(vec![
            Err(Fault::Broken("reset".to_owned())),
            race_answer(200, ""),
            race_answer(200, ""),
            race_answer(403, "QuotaExceeded"),
        ]);
        assert_eq!(outcome, Outcome::ProductFailure);
        assert_eq!(guard.as_deref(), Some(OBSERVED_ACCEPTED));
    }

    /// ALLOW: the intact race, 1 of 4 admitted and 3 expected QuotaExceeded refusals, passes.
    #[test]
    fn concurrent_exact_admission_passes() {
        let (result, outcome, guard) = judge_race(vec![
            race_answer(403, "QuotaExceeded"),
            race_answer(200, ""),
            race_answer(403, "QuotaExceeded"),
            race_answer(403, "QuotaExceeded"),
        ]);
        assert_eq!(result, StepResult::AsExpected);
        assert_eq!(outcome, Outcome::Pass);
        assert_eq!(guard.as_deref(), Some("QuotaExceeded"));
    }

    /// A harness error on one PUT with 1 admitted proves nothing: NoData, not a Pass and not red; so does an
    /// unexpected refusal with the expected count.
    #[test]
    fn concurrent_harness_error_is_no_data() {
        let (result, outcome, _) = judge_race(vec![
            race_answer(403, "QuotaExceeded"),
            race_answer(200, ""),
            Err(Fault::Broken("connection reset".to_owned())),
            race_answer(403, "QuotaExceeded"),
        ]);
        assert_eq!(result, StepResult::Broken);
        assert_eq!(outcome, Outcome::NoData);
        let (result, outcome, _) = judge_race(vec![
            race_answer(200, ""),
            race_answer(503, "SlowDown"),
            race_answer(403, "QuotaExceeded"),
            race_answer(403, "QuotaExceeded"),
        ]);
        assert_eq!(result, StepResult::GuardUnproven);
        assert_eq!(outcome, Outcome::NoData);
    }

    /// `expect.retry_after`: ALLOW when the header's presence is the expected one or none is expected; DENY when a
    /// lock_conflict-style answer (header present) meets `false`, or a fenced-style one (absent) meets `true`.
    #[test]
    fn retry_after_is_asserted() {
        assert_eq!(retry_after_mismatch(None, &answer(409, true)), None);
        assert_eq!(retry_after_mismatch(None, &answer(409, false)), None);
        assert_eq!(retry_after_mismatch(Some(true), &answer(409, true)), None);
        assert_eq!(retry_after_mismatch(Some(false), &answer(409, false)), None);
        assert_eq!(
            retry_after_mismatch(Some(false), &answer(409, true)).as_deref(),
            Some("status 409 OperationAborted: Retry-After present, expected absent")
        );
        assert_eq!(
            retry_after_mismatch(Some(true), &answer(409, false)).as_deref(),
            Some("status 409 OperationAborted: Retry-After absent, expected present")
        );
    }

    /// The race scenario tells lock_conflict (LK_LOCK_HELD, `Retry-After` always) from fenced (LK_FENCED, never).
    #[test]
    fn the_lk_race_scenario_tells_held_from_fenced() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("lk/single-member-race/scenario.toml");
        let sc = Scenario::load(&path).unwrap();
        let got: Vec<(&str, Option<bool>)> = sc
            .steps
            .iter()
            .filter(|s| s.negative.is_some())
            .map(|s| {
                (
                    s.id.as_deref().unwrap(),
                    s.expect.as_ref().and_then(|x| x.retry_after),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("b-acquire-held", Some(true)),
                ("b-put-no-token", Some(true)),
                ("b-break-fresh", Some(true)),
                ("a-put-stale", Some(false)),
                ("a-heartbeat-stale", Some(false)),
            ]
        );
    }

    /// SEAM-07 INV-S3-25 refusal test: a step's `unsigned_headers` header is sent with its value but is absent from
    /// `SignedHeaders`, and its value is not covered by the signature (another value signs the same), while `host` and
    /// the other headers stay signed. PRESERVE: the same step without `unsigned_headers` signs the token
    /// (`signer_covers_the_lock_headers` for the lock fields).
    #[test]
    fn unsigned_header_is_sent_but_not_signed() {
        let s = put_step(
            "lock_token = \"{tok}\"\nmeta = { m = \"v\" }\nunsigned_headers = [\"x-nv-stx-lock-token\"]\n",
        );
        let vars: BTreeMap<String, String> = [("tok".to_owned(), "T0K".to_owned())].into();
        let (signed, unsigned) = split_unsigned(&s, step_headers(&s, &vars).unwrap());
        assert_eq!(
            unsigned,
            [("x-nv-stx-lock-token".to_owned(), "T0K".to_owned())]
        );
        assert_eq!(signed, [("x-amz-meta-m".to_owned(), "v".to_owned())]);
        let (_, h) = put_head(&signed, &unsigned).unwrap();
        assert!(
            h.iter()
                .any(|(k, v)| k == "x-nv-stx-lock-token" && v == "T0K"),
            "the unsigned header is not sent: {h:?}"
        );
        let auth = authorization(&h).to_owned();
        let names = signed_names(&auth);
        assert!(
            !names.contains(&"x-nv-stx-lock-token"),
            "x-nv-stx-lock-token in SignedHeaders {names:?}"
        );
        for name in [
            "host",
            "content-length",
            "x-amz-content-sha256",
            "x-amz-date",
            "x-amz-meta-m",
        ] {
            assert!(
                names.contains(&name),
                "{name} not in SignedHeaders {names:?}"
            );
        }
        // the value is outside the signature: another token signs the same Authorization
        let other = [("x-nv-stx-lock-token".to_owned(), "T0L".to_owned())];
        let (_, other_head) = put_head(&signed, &other).unwrap();
        assert_eq!(auth, authorization(&other_head));
        // PRESERVE: without unsigned_headers the token is signed
        let s = put_step("lock_token = \"{tok}\"\n");
        let (signed, unsigned) = split_unsigned(&s, step_headers(&s, &vars).unwrap());
        assert!(unsigned.is_empty());
        let (_, h) = put_head(&signed, &unsigned).unwrap();
        assert!(signed_names(authorization(&h)).contains(&"x-nv-stx-lock-token"));
    }

    /// DENY: the signed-head builder refuses, before signing, an unsigned header that is not `x-nv-stx-*` (a signing
    /// input such as `host`, `x-amz-date` or `authorization`), whatever the parser let through; PRESERVE: an
    /// `X-Nv-Stx-*` name in any case is accepted.
    #[test]
    fn signed_head_refuses_unsigned_signing_inputs() {
        for name in [
            "host",
            "x-amz-date",
            "x-amz-content-sha256",
            "authorization",
            "x-amz-meta-m",
        ] {
            let e = put_head(&[], &[(name.to_owned(), "v".to_owned())]).unwrap_err();
            assert!(e.contains("is not an x-nv-stx-* header"), "{name}: {e}");
        }
        assert!(put_head(&[], &[("X-Nv-Stx-Lock-Token".to_owned(), "t".to_owned())]).is_ok());
    }

    /// An mpu-complete's body lists the filled parts as 1..=n with each ETag XML-escaped; the upload ID is filled. DENY:
    /// a placeholder with no value or a filled value that is not header text sends nothing, naming the field and never
    /// a value. Every other step gets the empty default.
    #[test]
    fn mpu_fill_builds_the_complete_body() {
        let s = first_step(
            "[[step]]\nop = \"mpu-complete\"\nkey = \"k\"\nupload_id = \"{up}\"\nparts = [\"{e1}\", \"{e2}\"]\n",
        );
        let mut vars: BTreeMap<String, String> =
            [("up", "up_0123"), ("e1", "\"aa\""), ("e2", "b<&>")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
        let m = mpu_fill(&s, &vars).unwrap();
        assert_eq!(m.upload_id.as_deref(), Some("up_0123"));
        assert_eq!(
            String::from_utf8(m.complete_body).unwrap(),
            "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Part><PartNumber>1</PartNumber><ETag>\"aa\"</ETag></Part>\
             <Part><PartNumber>2</PartNumber><ETag>b&lt;&amp;&gt;</ETag></Part></CompleteMultipartUpload>"
        );
        vars.insert("e2".to_owned(), "secret\nvalue".to_owned());
        let e = mpu_fill(&s, &vars).unwrap_err();
        assert!(e.starts_with("parts[1]:") && !e.contains("secret"), "{e}");
        vars.remove("up");
        assert_eq!(
            mpu_fill(&s, &vars).unwrap_err(),
            "upload_id: placeholder `{up}` has no value"
        );
        assert_eq!(
            mpu_fill(&put_step(""), &vars).unwrap(),
            MpuFilled::default()
        );
    }

    /// An mpu-create saves from the `<InitiateMultipartUploadResult>` CP-021 renders (its root carries an `xmlns`;
    /// providers/cp-021-s3/src/adapter.rs, the `SuccessOutcome::CreateMultipartUpload` arm) and an mpu-part saves the
    /// `ETag` header; a missing element or header is refused without echoing the answer.
    #[test]
    fn mpu_saves_from_the_answer() {
        let create = first_step(
            "[[step]]\nop = \"mpu-create\"\nkey = \"k\"\nsave = { up = \"UploadId\" }\n",
        );
        let mut a = answer(200, false);
        a.head = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult \
                   xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>bkt</Bucket><Key>k</Key>\
                   <UploadId>up_0123</UploadId></InitiateMultipartUploadResult>"
            .to_vec();
        assert_eq!(
            answer_saves(&create, &a).unwrap(),
            [("up".to_owned(), "up_0123".to_owned())]
        );
        a.head = b"<Error><Code>NotImplemented</Code></Error>".to_vec();
        assert_eq!(
            answer_saves(&create, &a).unwrap_err(),
            "the answer holds no <InitiateMultipartUploadResult>"
        );
        let part = first_step(
            "[[step]]\nop = \"mpu-part\"\nkey = \"k\"\nupload_id = \"u\"\npart_number = 1\nsize = 1\n\
             save = { e1 = \"ETag\" }\n",
        );
        let mut a = answer(200, false);
        a.etag = Some("\"d41d8cd9\"".to_owned());
        assert_eq!(
            answer_saves(&part, &a).unwrap(),
            [("e1".to_owned(), "\"d41d8cd9\"".to_owned())]
        );
        a.etag = None;
        assert_eq!(
            answer_saves(&part, &a).unwrap_err(),
            "save e1: the answer has no printable ASCII ETag header"
        );
    }

    /// The multipart steps' request lines (the query each sends, the upload ID percent-encoded) through the signer:
    /// the canonical query SigV4 signs is the one sent.
    #[test]
    fn mpu_queries_are_signed() {
        for (method, query) in [
            ("POST", "uploads"),
            ("PUT", "partNumber=1&uploadId=up_0123"),
            ("POST", "uploadId=up_0123"),
            ("DELETE", "uploadId=up_0123"),
        ] {
            let (line, h) = signed_head(
                &endpoint(),
                &HeadSpec {
                    method,
                    key: Some("k"),
                    query,
                    len: None,
                    extra: &[],
                    unsigned: &[],
                },
                DATE,
            )
            .unwrap();
            assert_eq!(line, format!("{method} /bkt/k?{query} HTTP/1.1"));
            assert!(authorization(&h).contains("SignedHeaders=host;"));
        }
        assert_eq!(encode_path("up_0123"), "up_0123");
        assert_eq!(encode_path("a/b+c"), "a%2Fb%2Bc");
    }

    /// The committed multipart writer-lock scenario: one unsigned-header refusal (400 `InvalidRequest`, its pair the
    /// same heartbeat signed), the fresh-break refusal (`Retry-After`) and the stale owner's CompleteMultipartUpload
    /// refused as fenced (409 `OperationAborted`, no `Retry-After`), after one wait longer than the 60 s orphan delay;
    /// the GET after it expects the bytes of `a`'s whole PUT, not its part's; then the allow half, `b`'s completion
    /// under its own token, and `a`'s stale completion retried and still fenced, paired with it.
    #[test]
    fn the_lk_mpu_scenario_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("lk/single-member-mpu/scenario.toml");
        let sc = Scenario::load(&path).unwrap();
        let waits: Vec<_> = sc.steps.iter().filter(|s| s.op == Op::Wait).collect();
        assert_eq!(waits.len(), 1);
        assert!(waits[0].ms.unwrap() > 60_000);
        // (id, op, status, guard, retry_after, paired positive) of each negative step
        type Negative<'a> = (&'a str, Op, u16, &'a str, Option<bool>, &'a str);
        let got: Vec<Negative<'_>> = sc
            .steps
            .iter()
            .filter_map(|s| {
                let n = s.negative.as_ref()?;
                Some((
                    s.id.as_deref().unwrap(),
                    s.op,
                    s.expected_status(),
                    n.guard.as_str(),
                    s.expect.as_ref().and_then(|x| x.retry_after),
                    n.paired_positive.as_str(),
                ))
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "a-heartbeat-unsigned",
                    Op::Lock,
                    400,
                    "InvalidRequest",
                    Some(false),
                    "a-heartbeat"
                ),
                (
                    "b-break-fresh",
                    Op::Lock,
                    409,
                    "OperationAborted",
                    Some(true),
                    "a-acquire"
                ),
                (
                    "a-mpu-complete-stale",
                    Op::MpuComplete,
                    409,
                    "OperationAborted",
                    Some(false),
                    "a-put"
                ),
                (
                    "a-mpu-complete-stale-again",
                    Op::MpuComplete,
                    409,
                    "OperationAborted",
                    Some(false),
                    "b-mpu-complete"
                ),
            ]
        );
        let unsigned: Vec<_> = sc
            .steps
            .iter()
            .filter(|s| !s.unsigned_headers.is_empty())
            .collect();
        assert_eq!(unsigned.len(), 1);
        assert_eq!(unsigned[0].unsigned_headers, ["x-nv-stx-lock-token"]);
        // the pair differs from the refused step only in SignedHeaders
        let pair = sc
            .steps
            .iter()
            .find(|s| s.id.as_deref() == Some("a-heartbeat"))
            .unwrap();
        assert_eq!(
            (pair.op, pair.lock, &pair.lock_token, &pair.key),
            (
                unsigned[0].op,
                unsigned[0].lock,
                &unsigned[0].lock_token,
                &unsigned[0].key
            )
        );
        // every mpu step carries its own actor's token (a's stale ones, b's current ones); no part's size is the whole
        // PUT's, so a published multipart object never matches the GET's `same-as-put`
        let i = sc
            .steps
            .iter()
            .position(|s| s.id.as_deref() == Some("a-get-after-stale"))
            .unwrap();
        let key = sc.steps[i].key.as_deref().unwrap();
        let put = sc.put_size_before(i, key).unwrap();
        for s in sc
            .steps
            .iter()
            .filter(|s| matches!(s.op, Op::MpuCreate | Op::MpuPart | Op::MpuComplete))
        {
            let token = format!("{{{}_token}}", s.actor.as_deref().unwrap());
            assert_eq!(s.lock_token.as_deref(), Some(token.as_str()), "{:?}", s.id);
            assert_ne!(s.size, Some(put));
        }
        // the allow half: b's completion under its own token is positive and precedes the retried stale one
        let b = sc
            .steps
            .iter()
            .position(|s| s.id.as_deref() == Some("b-mpu-complete"))
            .unwrap();
        assert!(sc.steps[b].negative.is_none());
        assert_eq!(sc.steps[b].actor.as_deref(), Some("b"));
        assert!(b > i, "b completes after the GET of a's bytes");
    }
}
