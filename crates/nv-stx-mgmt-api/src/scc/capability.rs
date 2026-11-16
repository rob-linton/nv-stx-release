//! The node's accelerator capability report over the SCC (S4.13 slice 1, WP-D3-13 task 1; SEAM-17 §3.21.1; the
//! SEAM-17/19 owner's rulings R32 and R32a): `CapabilityQuery` (tag 13), agent → nv-stx-storage, answered by
//! `CapabilityReport` (tag 12), storage → agent.
//!
//! - **Answer.** Storage answers from what it holds: the SEAM-10 §3.12 report CP-015 produced once at provider
//!   activation. A query never re-runs discovery and never touches hardware (R32a rule 1).
//! - **Explicit absent.** An empty `report_json` with `provider_generation` 0 is the one definite "no accelerator
//!   report" answer: no CP-015 in the build, or no discovery source (R32a rule 2). Otherwise `report_json` is
//!   1..=[`MAX_REPORT_JSON_BYTES`] bytes and `provider_generation` is not 0; every other combination is malformed
//!   ([`check_capability_report`]). A role refuses to build a malformed report before it sends one
//!   ([`CapabilityReport::observed`]).
//! - **Unknown is not absent.** A storage role the agent cannot reach, one whose `HelloAck` did not offer
//!   [`CAP_CAPABILITY_REPORT_V1`], no answer, another message, or a malformed answer is an error of
//!   [`query_capability_report`], never an absent report (R32a rule 2, rule 3).
//! - **Report JSON.** [`check_report_json`] is the agent's strict check of the bytes against
//!   `schemas/ffi/capability-report.v1.schema.json`'s top level before anything is shown: a JSON object whose member set
//!   is exactly the schema's `required` list (the schema has `additionalProperties: false`), `schema` the version 1
//!   identifier, `claim_class` `runtime_observed` (SEAM-10 INV-FFI-23) and `node_id` the agent's own node.
//! - **Display only.** The answer is shown by `GET /v1/system/nodes/{node_id}/accelerators`; it never feeds a
//!   decision (R32: display only, never authority).
//! - **Claims** (S4.13 slice 5; SEAM-26 §3.8). An observed answer also lists the devices the role holds open under an
//!   ownership proof for `Use` on their function (owner, registry and record generation, delegation id and version);
//!   an unclaimed device has no entry, and the explicit absent answer has none ([`CapabilityRefusal::ClaimsWithoutReport`]).

use core::fmt;

use nv_stx_config::instance_token::InstanceToken;

use super::{
    CheckedHelloAck, Hello, Role, ScBody, SccRefusal, SccTransport, check_hello_ack, encode_packet,
};

/// The capability a storage role offers in `HelloAck.capabilities` when it answers `CapabilityQuery`.
pub const CAP_CAPABILITY_REPORT_V1: &str = "capability-report.v1";

/// Largest `CapabilityReport.report_json`, in bytes (60 KiB: the report and its envelope fit one 64 KiB SCC packet).
pub const MAX_REPORT_JSON_BYTES: usize = 61_440;

/// The SEAM-10 §3.12 report's schema identifier (`schemas/ffi/capability-report.v1.schema.json`).
pub const REPORT_SCHEMA_V1: &str = "nv-stx.ffi.capability-report/1";

/// The report's `claim_class`: a runtime observation, never device evidence (SEAM-10 INV-FFI-23).
pub const REPORT_CLAIM_CLASS: &str = "runtime_observed";

/// The report's top-level members: exactly `capability-report.v1.schema.json`'s `required` list, which with
/// `additionalProperties: false` is the whole member set.
pub const REPORT_MEMBERS: [&str; 11] = [
    "schema",
    "node_id",
    "boot_id",
    "observed_monotonic_ns",
    "observed_wall_clock_advisory",
    "shim",
    "source",
    "vendor_pins_profile",
    "devices",
    "cuobject_client_limits",
    "claim_class",
];

/// Whether the agent may send `CapabilityQuery` to the role behind `ack`: only the storage role, and only when it
/// offered exactly [`CAP_CAPABILITY_REPORT_V1`] in this session's `HelloAck`. Like [`super::may_relay_kms_admin`] it
/// takes only a [`CheckedHelloAck`].
#[must_use]
pub fn may_query_capability(ack: &CheckedHelloAck) -> bool {
    ack.role == Role::Storage && ack.capability_report_v1
}

/// Agent → nv-stx-storage: ask for the held capability report (`nvstx.mgmt.scc.v1.CapabilityQuery`, empty).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct CapabilityQuery {}

/// nv-stx-storage → agent: the held capability report, or the explicit absent answer
/// (`nvstx.mgmt.scc.v1.CapabilityReport`). `Debug` prints the report's length only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct CapabilityReport {
    /// The SEAM-10 §3.12 report as compact JSON, 1..=[`MAX_REPORT_JSON_BYTES`] bytes; empty only in the explicit absent
    /// answer.
    #[prost(bytes = "vec", tag = "1")]
    pub report_json: Vec<u8>,
    /// The CP-015 activation generation the report belongs to; not 0, except in the explicit absent answer.
    #[prost(uint64, tag = "2")]
    pub provider_generation: u64,
    /// When the role made the report (Unix milliseconds of the role's wall clock): display only.
    #[prost(uint64, tag = "3")]
    pub reported_at_ms: u64,
    /// S4.13 slice 5 (SEAM-26 §3.8): one entry per device the role opened under a delegation of `Use` on its function,
    /// at the time of the answer; a device the role did not claim has none. Never set in the explicit absent answer.
    /// Field 5: field 4 stays reserved for the SEAM-09 transport report.
    #[prost(message, repeated, tag = "5")]
    pub claims: Vec<DeviceClaim>,
}

/// One device the role holds open under an ownership proof (`nvstx.mgmt.scc.v1.DeviceClaim`; S4.13 slice 5).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DeviceClaim {
    /// The device's name in the report (`devices[].name`; a hint, SEAM-26 §3.2).
    #[prost(string, tag = "1")]
    pub device: String,
    /// The function the device sits on, the identity the claim was checked on: `fn/<bdf>` or `sf/<bdf>/<sfnum>`.
    #[prost(string, tag = "2")]
    pub function: String,
    /// The function record's owner ordinal.
    #[prost(uint32, tag = "3")]
    pub owner: u32,
    /// The registry generation of the view the claim was checked under.
    #[prost(uint64, tag = "4")]
    pub registry_generation: u64,
    /// The function record's generation at the check.
    #[prost(uint64, tag = "5")]
    pub generation: u64,
    /// The delegation's id.
    #[prost(uint32, tag = "6")]
    pub delegation_id: u32,
    /// The delegation's version.
    #[prost(uint32, tag = "7")]
    pub delegation_version: u32,
}

/// Most `CapabilityReport.claims`.
pub const MAX_CLAIMS: usize = 64;
/// Longest `DeviceClaim.device`, in bytes.
pub const MAX_DEVICE_NAME_BYTES: usize = 64;

impl fmt::Debug for CapabilityReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityReport")
            .field(
                "report_json",
                &format_args!("<{} bytes>", self.report_json.len()),
            )
            .field("provider_generation", &self.provider_generation)
            .field("reported_at_ms", &self.reported_at_ms)
            .field("claims", &self.claims)
            .finish()
    }
}

impl CapabilityReport {
    /// The explicit absent answer: no CP-015 in this build, or no discovery source.
    #[must_use]
    pub fn absent(reported_at_ms: u64) -> Self {
        Self {
            report_json: Vec::new(),
            provider_generation: 0,
            reported_at_ms,
            claims: Vec::new(),
        }
    }

    /// An observed report, refused at the role before it is sent when it breaks a bound.
    ///
    /// # Errors
    /// [`CapabilityRefusal`]: an empty or oversize `report_json`, or a `provider_generation` of 0.
    pub fn observed(
        report_json: Vec<u8>,
        provider_generation: u64,
        reported_at_ms: u64,
    ) -> Result<Self, CapabilityRefusal> {
        let r = Self {
            report_json,
            provider_generation,
            reported_at_ms,
            claims: Vec::new(),
        };
        match check_capability_report(&r)? {
            CapabilityAnswer::Observed { .. } => Ok(r),
            CapabilityAnswer::Absent { .. } => Err(CapabilityRefusal::ReportWithoutGeneration),
        }
    }
}

/// A checked `CapabilityReport`.
#[derive(Clone, PartialEq, Eq)]
pub enum CapabilityAnswer {
    /// The explicit absent answer.
    Absent {
        /// The role's report time (display only).
        reported_at_ms: u64,
    },
    /// A report within the bounds; its JSON is not yet checked ([`check_report_json`]).
    Observed {
        /// The report's JSON bytes.
        report_json: Vec<u8>,
        /// Its CP-015 activation generation (not 0).
        provider_generation: u64,
        /// The role's report time (display only).
        reported_at_ms: u64,
        /// The devices the role holds open under an ownership proof (S4.13 slice 5), within their bounds; their
        /// devices are not yet matched to the report's (the agent's view does that).
        claims: Vec<DeviceClaim>,
    },
}

impl fmt::Debug for CapabilityAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent { reported_at_ms } => f
                .debug_struct("Absent")
                .field("reported_at_ms", reported_at_ms)
                .finish(),
            Self::Observed {
                report_json,
                provider_generation,
                reported_at_ms,
                claims,
            } => f
                .debug_struct("Observed")
                .field(
                    "report_json",
                    &format_args!("<{} bytes>", report_json.len()),
                )
                .field("provider_generation", provider_generation)
                .field("reported_at_ms", reported_at_ms)
                .field("claims", claims)
                .finish(),
        }
    }
}

/// Why a `CapabilityReport` breaks its bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityRefusal {
    /// `report_json` is longer than [`MAX_REPORT_JSON_BYTES`].
    Oversize {
        /// Its length.
        len: usize,
    },
    /// `report_json` is set but `provider_generation` is 0.
    GenerationZero,
    /// `provider_generation` is set but `report_json` is empty (or, at the role, an observed report without JSON).
    ReportWithoutGeneration,
    /// S4.13 slice 5: the explicit absent answer carries claims (no report, so no device to claim).
    ClaimsWithoutReport,
    /// More than [`MAX_CLAIMS`] claims.
    TooManyClaims,
    /// Claim `index` breaks a field rule ([`check_capability_report`]) or repeats an earlier claim's device.
    ClaimMalformed {
        /// The claim's index.
        index: usize,
    },
}

impl fmt::Display for CapabilityRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize { len } => write!(
                f,
                "CapabilityReport.report_json of {len} bytes exceeds {MAX_REPORT_JSON_BYTES}"
            ),
            Self::GenerationZero => {
                f.write_str("CapabilityReport has a report but provider_generation 0")
            }
            Self::ReportWithoutGeneration => {
                f.write_str("CapabilityReport has a provider_generation but no report")
            }
            Self::ClaimsWithoutReport => {
                f.write_str("CapabilityReport's explicit absent answer carries device claims")
            }
            Self::TooManyClaims => write!(f, "CapabilityReport has more than {MAX_CLAIMS} claims"),
            Self::ClaimMalformed { index } => {
                write!(f, "CapabilityReport claim {index} is malformed")
            }
        }
    }
}

/// Whether one claim keeps its field rules: a device name of 1..=[`MAX_DEVICE_NAME_BYTES`] printable ASCII bytes; a
/// function `fn/...` or `sf/...` of at most [`super::MAX_RESOURCE_BYTES`] printable ASCII bytes; an owner of
/// 1..=[`super::MAX_OWNER`]; generations, delegation id and version not 0.
fn claim_ok(c: &DeviceClaim) -> bool {
    let printable = |s: &str, max: usize| {
        !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
    };
    printable(&c.device, MAX_DEVICE_NAME_BYTES)
        && printable(&c.function, super::MAX_RESOURCE_BYTES)
        && (c.function.starts_with("fn/") || c.function.starts_with("sf/"))
        && (1..=super::MAX_OWNER).contains(&c.owner)
        && c.registry_generation != 0
        && c.generation != 0
        && c.delegation_id != 0
        && c.delegation_version != 0
}

impl std::error::Error for CapabilityRefusal {}

/// The bounds of one `CapabilityReport` (module docs "Explicit absent").
///
/// # Errors
/// [`CapabilityRefusal`].
pub fn check_capability_report(
    r: &CapabilityReport,
) -> Result<CapabilityAnswer, CapabilityRefusal> {
    let len = r.report_json.len();
    if len > MAX_REPORT_JSON_BYTES {
        return Err(CapabilityRefusal::Oversize { len });
    }
    if r.claims.len() > MAX_CLAIMS {
        return Err(CapabilityRefusal::TooManyClaims);
    }
    let mut devices = std::collections::BTreeSet::new();
    for (index, c) in r.claims.iter().enumerate() {
        if !claim_ok(c) || !devices.insert(c.device.as_str()) {
            return Err(CapabilityRefusal::ClaimMalformed { index });
        }
    }
    match (len, r.provider_generation) {
        // S4.13 slice 5: no report means no device, so no claim (never an ownership without its device)
        (0, 0) if !r.claims.is_empty() => Err(CapabilityRefusal::ClaimsWithoutReport),
        (0, 0) => Ok(CapabilityAnswer::Absent {
            reported_at_ms: r.reported_at_ms,
        }),
        (0, _) => Err(CapabilityRefusal::ReportWithoutGeneration),
        (_, 0) => Err(CapabilityRefusal::GenerationZero),
        (_, generation) => Ok(CapabilityAnswer::Observed {
            report_json: r.report_json.clone(),
            provider_generation: generation,
            reported_at_ms: r.reported_at_ms,
            claims: r.claims.clone(),
        }),
    }
}

/// Why [`query_capability_report`] has no answer. Carries no report or token byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// The role's `HelloAck` failed [`check_hello_ack`]; no query was sent.
    Refused(SccRefusal),
    /// The checked role is not a storage role offering [`CAP_CAPABILITY_REPORT_V1`]; no query was sent.
    NotOffered,
    /// The socket failed or timed out, the role closed, or it answered with another message or bytes that do not
    /// decode.
    Unavailable,
    /// The role's `CapabilityReport` breaks its bounds.
    Malformed(CapabilityRefusal),
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "the role's HelloAck was refused: {r}"),
            Self::NotOffered => f.write_str("the role did not offer capability-report.v1"),
            Self::Unavailable => f.write_str("the SCC session failed or got no CapabilityReport"),
            Self::Malformed(r) => write!(f, "the role's CapabilityReport is malformed: {r}"),
        }
    }
}

impl std::error::Error for QueryError {}

/// The agent's query of the held capability report over a fresh SCC session `t`: `Hello`, the role's `HelloAck`
/// checked against `token` (the current launch's) as [`Role::Storage`], [`may_query_capability`], exactly one
/// `CapabilityQuery`, then exactly one `CapabilityReport` within its bounds ([`check_capability_report`]). Anything
/// else (a close, a timeout, an unsolicited or other message) is [`QueryError::Unavailable`].
///
/// # Errors
/// [`QueryError`]; every error before the query send means nothing was asked.
pub fn query_capability_report<T: SccTransport + ?Sized>(
    t: &mut T,
    token: &InstanceToken,
) -> Result<CapabilityAnswer, QueryError> {
    query_capability_report_after_view(t, token, None)
}

/// [`query_capability_report`], with the node's current `OwnershipView` sent first on the same session when `view` is
/// given, passes its bounds and the role offered [`super::CAP_OWNERSHIP_VIEW_V1`] (S4.13 slice 5; SEAM-26 §3.6: the
/// view goes to the role at its session start). A view that cannot be sent is left out; the query runs as without it.
///
/// # Errors
/// [`QueryError`], as [`query_capability_report`].
pub fn query_capability_report_after_view<T: SccTransport + ?Sized>(
    t: &mut T,
    token: &InstanceToken,
    view: Option<&super::OwnershipView>,
) -> Result<CapabilityAnswer, QueryError> {
    let hello =
        encode_packet(ScBody::Hello(Hello::current())).map_err(|_| QueryError::Unavailable)?;
    let query = encode_packet(ScBody::CapabilityQuery(CapabilityQuery {}))
        .map_err(|_| QueryError::Unavailable)?;
    let view = view
        .filter(|v| super::check_ownership_view(v).is_ok())
        .and_then(|v| encode_packet(ScBody::OwnershipView(v.clone())).ok());
    t.send(&hello).map_err(|_| QueryError::Unavailable)?;
    let ack = match next(t)? {
        ScBody::HelloAck(ack) => ack,
        _ => return Err(QueryError::Unavailable),
    };
    let checked = check_hello_ack(token, Role::Storage, &ack).map_err(QueryError::Refused)?;
    // R32a rule 2: only a storage session whose HelloAck offered capability-report.v1 is asked
    if !may_query_capability(&checked) {
        return Err(QueryError::NotOffered);
    }
    if let Some(v) = view.filter(|_| super::may_push_ownership_view(&checked)) {
        t.send(&v).map_err(|_| QueryError::Unavailable)?;
    }
    t.send(&query).map_err(|_| QueryError::Unavailable)?;
    match next(t)? {
        ScBody::CapabilityReport(r) => check_capability_report(&r).map_err(QueryError::Malformed),
        _ => Err(QueryError::Unavailable),
    }
}

fn next<T: SccTransport + ?Sized>(t: &mut T) -> Result<ScBody, QueryError> {
    super::next(t).map_err(|_| QueryError::Unavailable)
}

/// Why [`check_report_json`] refused a report. Carries no report byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportJsonRefusal {
    /// The bytes are not JSON.
    NotJson,
    /// The JSON is not an object.
    NotObject,
    /// The member set is not exactly [`REPORT_MEMBERS`].
    Members,
    /// `schema` is not [`REPORT_SCHEMA_V1`] (another or unknown version).
    Schema,
    /// `claim_class` is not [`REPORT_CLAIM_CLASS`].
    ClaimClass,
    /// `node_id` is not the agent's own node.
    NodeMismatch,
    /// `devices` is not an array of objects.
    Devices,
}

impl fmt::Display for ReportJsonRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotJson => "the capability report is not JSON",
            Self::NotObject => "the capability report is not a JSON object",
            Self::Members => "the capability report's members are not the schema's",
            Self::Schema => "the capability report's schema is not nv-stx.ffi.capability-report/1",
            Self::ClaimClass => "the capability report's claim_class is not runtime_observed",
            Self::NodeMismatch => "the capability report names another node",
            Self::Devices => "the capability report's devices are not an array of objects",
        })
    }
}

impl std::error::Error for ReportJsonRefusal {}

/// The agent's strict check of a capability report's JSON (module docs "Report JSON"): the parsed object, or the
/// first rule broken. `own_node` is the agent's own node ID text.
///
/// # Errors
/// [`ReportJsonRefusal`].
pub fn check_report_json(
    bytes: &[u8],
    own_node: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, ReportJsonRefusal> {
    use serde_json::Value;
    let v: Value = serde_json::from_slice(bytes).map_err(|_| ReportJsonRefusal::NotJson)?;
    let Value::Object(map) = v else {
        return Err(ReportJsonRefusal::NotObject);
    };
    if map.len() != REPORT_MEMBERS.len() || !REPORT_MEMBERS.iter().all(|k| map.contains_key(*k)) {
        return Err(ReportJsonRefusal::Members);
    }
    if map.get("schema").and_then(Value::as_str) != Some(REPORT_SCHEMA_V1) {
        return Err(ReportJsonRefusal::Schema);
    }
    if map.get("claim_class").and_then(Value::as_str) != Some(REPORT_CLAIM_CLASS) {
        return Err(ReportJsonRefusal::ClaimClass);
    }
    if map.get("node_id").and_then(Value::as_str) != Some(own_node) {
        return Err(ReportJsonRefusal::NodeMismatch);
    }
    match map.get("devices") {
        Some(Value::Array(devices)) if devices.iter().all(Value::is_object) => Ok(map),
        _ => Err(ReportJsonRefusal::Devices),
    }
}
