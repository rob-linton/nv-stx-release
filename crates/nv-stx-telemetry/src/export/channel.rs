//! The bodies of CP-006's `nvpv/1` family `nv-stx.telemetry-export.v1` (SEAM-18 owner ruling Q1; S4.22 S2b-2):
//! `schemas/telemetry/telemetry-export.v1.proto`, protobuf (`body_encoding`), written by hand with prost derive as the
//! `audit::proto` and `otlp::proto` messages are.
//!
//! - **`CONFIG_APPLY`** (host → CP-006): [`ExportConfig`], the node's export sinks pinned to the S1 generation. Only
//!   sinks that carry no audit travel in `sinks` ([`SinkSet::export_sinks`]); since S4.22 S4 the sinks of the set's
//!   `AuditSinkGrant`s travel apart, in `audit_sinks`, and nowhere else. The provider re-checks both lists with
//!   [`SinkSet::configure`] ([`decode_config`]), so a sink set reaches an exporter only after `configure` passed on
//!   both sides. Endpoints are class S3 (§3.2): they cross only this channel, to the trusted provider, and no `Debug`
//!   here prints one.
//! - **`REQUEST` `metrics_snapshot`** (method [`METHOD_METRICS_SNAPSHOT`], CP-006 → host): [`SnapshotRequest`], which
//!   also carries the provider's per-sink export status for the generation it applied, so the host's
//!   `GET /v1/system/observability/config` can report it without a second method.
//! - **`RESPONSE`**: [`MetricsSnapshot`], the node's system-scope families ([`encode_snapshot`],
//!   [`decode_snapshot`]). Only system-scope samples of metrics the registry exports at system scope are encoded, and
//!   the decoder rebuilds every family from the registry by name, so an unregistered name, an undeclared label key or
//!   a value of the wrong kind never becomes a [`Family`] (SEAM-18 INV-TEL-09, INV-TEL-47).
//! - **One family, any scope** ([`encode_family`], [`decode_family`]): the same family shape and registry rebuild for
//!   one export scope; S4.22 task 2 slice 1b's SCC namespace-metrics report (`nv_stx_mgmt_api::scc`) carries
//!   namespace families in it.
//!
//! Pure: no I/O and no clock.

use prost::Message;

use super::prometheus::{ExportScope, Family, Number, Sample, Value};
use super::sink::{ConfiguredSink, SinkRefusal, SinkSet, SinkSpec};
use crate::audit::proto::ScopeKind;
use crate::metric::{MetricType, metrics};

/// The family id (ruling Q1).
pub const FAMILY_ID: &str = "nv-stx.telemetry-export.v1";
/// Its major version.
pub const FAMILY_MAJOR: u32 = 1;
/// Host method 1, `metrics_snapshot` (ruling Q1): the node's system-scope series.
pub const METHOD_METRICS_SNAPSHOT: u16 = 1;
/// The most families one snapshot carries.
pub const MAX_FAMILIES: usize = 1024;
/// The most samples one family carries.
pub const MAX_SAMPLES: usize = 4096;

/// One export sink of a `CONFIG_APPLY` body.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct SinkEntry {
    /// The sink's name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Its kind, as the document spells it.
    #[prost(string, tag = "2")]
    pub kind: String,
    /// Its endpoint (class S3).
    #[prost(string, tag = "3")]
    pub endpoint: String,
    /// Its planes, as the document spells them.
    #[prost(string, repeated, tag = "4")]
    pub planes: Vec<String>,
    /// Its `audit_ack`.
    #[prost(string, tag = "5")]
    pub audit_ack: String,
}

/// The `CONFIG_APPLY` body: the export sinks of one generation (the generation travels in the frame).
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct ExportConfig {
    /// The sinks that carry no audit, in document order.
    #[prost(message, repeated, tag = "1")]
    pub sinks: Vec<SinkEntry>,
    /// S4.22 S4: the R2 audit sinks (each passed S2, so each has an `AuditSinkGrant`), in document order.
    #[prost(message, repeated, tag = "2")]
    pub audit_sinks: Vec<SinkEntry>,
}

// SEAM-18 INV-TEL-10: an endpoint URL is class S3 (§3.2); these Debug forms leave it out
impl std::fmt::Debug for SinkEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkEntry")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("planes", &self.planes)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ExportConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportConfig")
            .field("sinks", &self.sinks)
            .field("audit_sinks", &self.audit_sinks)
            .finish()
    }
}

/// One sink's export status, as the provider reports it in a [`SnapshotRequest`].
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SinkStatus {
    /// The sink's name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Batches the collector accepted (a `200` with a profile-v1 body) since the generation was applied.
    #[prost(uint64, tag = "2")]
    pub exported_batches: u64,
    /// The Unix millisecond time of the last accepted batch; 0 when none was accepted.
    #[prost(uint64, tag = "3")]
    pub last_success_unix_ms: u64,
    /// Batches given up on (rejected or refused by the egress grant).
    #[prost(uint64, tag = "4")]
    pub failed_batches: u64,
    /// The sink's delivery state (S4.22 S3): [`STATE_OK`] or [`STATE_BACKING_OFF`]; empty reads as [`STATE_OK`].
    #[prost(string, tag = "5")]
    pub state: String,
    /// The bytes of this sink's batches waiting in the provider's spool.
    #[prost(uint64, tag = "6")]
    pub backlog_bytes: u64,
    /// Metrics-plane batches the spool dropped, oldest first, because it was full (the only plane it holds).
    #[prost(uint64, tag = "7")]
    pub dropped_batches: u64,
    /// While backing off, the Unix millisecond time of the next attempt (the provider's clock; display only); 0 when
    /// not backing off.
    #[prost(uint64, tag = "8")]
    pub next_retry_unix_ms: u64,
    /// Attempts that failed with a retryable outcome (the batch stayed queued).
    #[prost(uint64, tag = "9")]
    pub retried_batches: u64,
    /// Dials made after a failed attempt, while backing off.
    #[prost(uint64, tag = "10")]
    pub reconnects: u64,
}

/// [`SinkStatus::state`]: the last attempt succeeded, or none failed yet.
pub const STATE_OK: &str = "ok";
/// [`SinkStatus::state`]: the last attempt failed retryably; the next is at `next_retry_unix_ms` (SEAM-18 §3.29).
pub const STATE_BACKING_OFF: &str = "backing_off";

/// The `metrics_snapshot` `REQUEST` body.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SnapshotRequest {
    /// The configuration generation the provider applied; 0 when none.
    #[prost(uint64, tag = "1")]
    pub generation: u64,
    /// Its sinks' status, in configuration order.
    #[prost(message, repeated, tag = "2")]
    pub sinks: Vec<SinkStatus>,
}

/// One label of a snapshot sample.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LabelPair {
    /// The key.
    #[prost(string, tag = "1")]
    pub key: String,
    /// The value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// A histogram value: per-bucket counts (not cumulative) and the sum.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HistogramValue {
    /// One count per registered bound, the last for `+Inf`.
    #[prost(uint64, repeated, tag = "1")]
    pub buckets: Vec<u64>,
    /// The sum.
    #[prost(double, tag = "2")]
    pub sum: f64,
}

/// One snapshot sample.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct SampleValue {
    /// Labels, in any order.
    #[prost(message, repeated, tag = "1")]
    pub labels: Vec<LabelPair>,
    /// The value.
    #[prost(oneof = "sample_value::Value", tags = "2, 3, 4, 5, 6, 7")]
    pub value: Option<sample_value::Value>,
}

/// The `oneof` of [`SampleValue`].
pub mod sample_value {
    /// A sample's value.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Value {
        /// A counter, exact.
        #[prost(uint64, tag = "2")]
        CounterU64(u64),
        /// A counter, float.
        #[prost(double, tag = "3")]
        CounterF64(f64),
        /// A gauge, exact.
        #[prost(uint64, tag = "4")]
        GaugeU64(u64),
        /// A gauge, float.
        #[prost(double, tag = "5")]
        GaugeF64(f64),
        /// An `info` metric.
        #[prost(bool, tag = "6")]
        Info(bool),
        /// A histogram.
        #[prost(message, tag = "7")]
        Histogram(super::HistogramValue),
    }
}

/// One family of a snapshot.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct FamilyValue {
    /// The registry name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Its system-scope samples.
    #[prost(message, repeated, tag = "2")]
    pub samples: Vec<SampleValue>,
}

/// The `metrics_snapshot` `RESPONSE` body.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MetricsSnapshot {
    /// A random value drawn once per producer process: when it changes, the producer restarted and every cumulative
    /// series started again, so the exporter re-anchors its producer epoch (profile v1 §4.2).
    #[prost(uint64, tag = "1")]
    pub producer_instance: u64,
    /// `service.name`.
    #[prost(string, tag = "2")]
    pub service_name: String,
    /// `service.instance.id` (caller-supplied text until `ProducerId` 0x00A0 has an issuer, Q4/Q14).
    #[prost(string, tag = "3")]
    pub service_instance_id: String,
    /// The families.
    #[prost(message, repeated, tag = "4")]
    pub families: Vec<FamilyValue>,
}

/// Why a body was not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyError {
    /// The bytes are not the message.
    Malformed,
    /// The sink list failed [`SinkSet::configure`] (never applied).
    Sinks(SinkRefusal),
    /// A sink of the export list carries the audit plane, or a sink of the audit list (S4.22 S4) does not get an
    /// `AuditSinkGrant`.
    AuditSink,
    /// A family name the registry does not have, or does not export at system scope.
    UnknownFamily,
    /// A label key the family's row does not declare.
    UndeclaredLabel,
    /// A value of the wrong kind for the family's type, a missing value, or a histogram whose bucket count is not its
    /// family's registered set's.
    WrongValue,
    /// More than [`MAX_FAMILIES`] families or [`MAX_SAMPLES`] samples in one family.
    TooMany,
}

/// Reads a `metrics_snapshot` `REQUEST` body (the host's side).
///
/// # Errors
/// [`BodyError::Malformed`], or [`BodyError::TooMany`] for more than [`super::sink::MAX_SINKS`] sink statuses (a
/// configuration never has more).
pub fn decode_request(body: &[u8]) -> Result<SnapshotRequest, BodyError> {
    let r = SnapshotRequest::decode(body).map_err(|_| BodyError::Malformed)?;
    if r.sinks.len() > super::sink::MAX_SINKS {
        return Err(BodyError::TooMany);
    }
    Ok(r)
}

/// The `CONFIG_APPLY` body of no sink: what a host sends in place of a generation it cannot carry, so the provider
/// keeps no grant of an earlier one (fail closed).
#[must_use]
pub fn empty_config() -> Vec<u8> {
    ExportConfig {
        sinks: Vec::new(),
        audit_sinks: Vec::new(),
    }
    .encode_to_vec()
}

/// The `CONFIG_APPLY` body of `set`: its sinks that carry no audit in `sinks`, and (S4.22 S4) the sinks of its
/// `AuditSinkGrant`s in `audit_sinks`, each list in document order.
#[must_use]
pub fn encode_config(set: &SinkSet) -> Vec<u8> {
    ExportConfig {
        sinks: set.export_sinks().map(entry).collect(),
        audit_sinks: set
            .audit_grants()
            .map(|g| SinkEntry {
                name: g.name().to_owned(),
                kind: g.kind().as_str().to_owned(),
                endpoint: g.endpoint().to_owned(),
                planes: vec![super::sink::Plane::Audit.as_str().to_owned()],
                audit_ack: super::sink::AuditAck::Durable.as_str().to_owned(),
            })
            .collect(),
    }
    .encode_to_vec()
}

fn entry(s: &ConfiguredSink) -> SinkEntry {
    SinkEntry {
        name: s.name().to_owned(),
        kind: s.kind().as_str().to_owned(),
        endpoint: s.endpoint().to_owned(),
        planes: s.planes().iter().map(|p| p.as_str().to_owned()).collect(),
        audit_ack: s.audit_ack().as_str().to_owned(),
    }
}

/// Reads a `CONFIG_APPLY` body back into a [`SinkSet`] for the system scope, through [`SinkSet::configure`] over both
/// lists (export sinks first, then audit sinks).
///
/// # Errors
/// [`BodyError::Malformed`], [`BodyError::Sinks`] with the refusal, or [`BodyError::AuditSink`] when a sink of the
/// export list carries audit or a sink of the audit list gets no `AuditSinkGrant`.
pub fn decode_config(body: &[u8]) -> Result<SinkSet, BodyError> {
    let c = ExportConfig::decode(body).map_err(|_| BodyError::Malformed)?;
    let all: Vec<&SinkEntry> = c.sinks.iter().chain(&c.audit_sinks).collect();
    let planes: Vec<Vec<&str>> = all
        .iter()
        .map(|s| s.planes.iter().map(String::as_str).collect())
        .collect();
    let specs: Vec<SinkSpec<'_>> = all
        .iter()
        .zip(&planes)
        .map(|(s, p)| SinkSpec {
            name: &s.name,
            kind: &s.kind,
            endpoint: &s.endpoint,
            planes: p,
            audit_ack: &s.audit_ack,
        })
        .collect();
    // SEAM-18 INV-TEL-06: the provider re-runs the configuration-time gate; a set that fails it is never applied
    let set = SinkSet::configure(ScopeKind::System, &specs).map_err(BodyError::Sinks)?;
    // SEAM-18 INV-TEL-06: audit travels only in the audit list, and every sink there holds an AuditSinkGrant
    if c.sinks.iter().any(|s| {
        s.planes
            .iter()
            .any(|p| p == super::sink::Plane::Audit.as_str())
    }) {
        return Err(BodyError::AuditSink);
    }
    let granted: Vec<&str> = set.audit_grants().map(|g| g.name()).collect();
    if granted.len() != c.audit_sinks.len()
        || c.audit_sinks
            .iter()
            .any(|s| !granted.contains(&s.name.as_str()))
    {
        return Err(BodyError::AuditSink);
    }
    Ok(set)
}

/// `family`'s samples in `scope` as a [`FamilyValue`] (S4.22 task 2 slice 1b: the SCC namespace-metrics report reuses
/// this shape). Samples of another scope are left out, uncapped; `None` when the registry does not export the metric in
/// `scope`'s class or no sample is left.
#[must_use]
pub fn encode_family(scope: &ExportScope, family: &Family) -> Option<FamilyValue> {
    // SEAM-18 INV-TEL-09: only this scope's series of a metric exported in its class
    if !family.desc.allows(scope.class()) {
        return None;
    }
    let samples: Vec<SampleValue> = family
        .samples
        .iter()
        .filter(|s| s.scope == *scope)
        .map(sample_value)
        .collect();
    (!samples.is_empty()).then(|| FamilyValue {
        name: family.desc.name.to_owned(),
        samples,
    })
}

/// Reads one [`FamilyValue`] back for `scope`: the name is looked up in the registry (and must be exported in `scope`'s
/// class), every label key in its row (the row's static key is kept), and every value checked against its type; every
/// sample gets `scope`.
///
/// # Errors
/// [`BodyError::UnknownFamily`], [`BodyError::UndeclaredLabel`], [`BodyError::WrongValue`] (also a histogram whose
/// bucket count is not its registered set's), or [`BodyError::TooMany`] for more than [`MAX_SAMPLES`] samples.
pub fn decode_family(scope: &ExportScope, value: FamilyValue) -> Result<Family, BodyError> {
    // SEAM-18 INV-TEL-47: only a registered name becomes a family, and only one exported in this scope's class
    let desc = metrics::ALL
        .iter()
        .copied()
        .find(|d| d.name == value.name)
        .filter(|d| d.allows(scope.class()))
        .ok_or(BodyError::UnknownFamily)?;
    if value.samples.len() > MAX_SAMPLES {
        return Err(BodyError::TooMany);
    }
    let mut samples = Vec::with_capacity(value.samples.len());
    for s in value.samples {
        let mut labels = Vec::with_capacity(s.labels.len());
        for l in s.labels {
            let key = desc.label(&l.key).ok_or(BodyError::UndeclaredLabel)?.key;
            labels.push((key, l.value));
        }
        samples.push(Sample {
            scope: scope.clone(),
            labels,
            value: value_of(desc.ty, desc.buckets.len(), s.value)?,
        });
    }
    Ok(Family { desc, samples })
}

/// The `RESPONSE` body of `families`: only the samples in [`ExportScope::System`] of families the registry exports at
/// system scope; a family left with no sample is omitted.
#[must_use]
pub fn encode_snapshot(
    producer_instance: u64,
    service_name: &str,
    service_instance_id: &str,
    families: &[Family],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(families.len().min(MAX_FAMILIES));
    // SEAM-18 INV-TEL-09: only system-scope series of system-exported metrics cross to the exporter
    for f in families {
        if let Some(mut v) = encode_family(&ExportScope::System, f)
            && out.len() < MAX_FAMILIES
        {
            v.samples.truncate(MAX_SAMPLES);
            out.push(v);
        }
    }
    MetricsSnapshot {
        producer_instance,
        service_name: service_name.to_owned(),
        service_instance_id: service_instance_id.to_owned(),
        families: out,
    }
    .encode_to_vec()
}

fn sample_value(s: &Sample) -> SampleValue {
    use sample_value::Value as V;
    let value = match &s.value {
        Value::Counter(Number::U64(n)) => V::CounterU64(*n),
        Value::Counter(Number::F64(x)) => V::CounterF64(*x),
        Value::Gauge(Number::U64(n)) => V::GaugeU64(*n),
        Value::Gauge(Number::F64(x)) => V::GaugeF64(*x),
        Value::Info => V::Info(true),
        Value::Histogram { buckets, sum } => V::Histogram(HistogramValue {
            buckets: buckets.clone(),
            sum: *sum,
        }),
    };
    SampleValue {
        labels: s
            .labels
            .iter()
            .map(|(k, v)| LabelPair {
                key: (*k).to_owned(),
                value: v.clone(),
            })
            .collect(),
        value: Some(value),
    }
}

/// A decoded `RESPONSE` body.
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedSnapshot {
    /// [`MetricsSnapshot::producer_instance`].
    pub producer_instance: u64,
    /// `service.name`.
    pub service_name: String,
    /// `service.instance.id`.
    pub service_instance_id: String,
    /// The families, each rebuilt from the registry; every sample in [`ExportScope::System`].
    pub families: Vec<Family>,
}

/// Reads a `RESPONSE` body: every family is looked up in the registry by name, every label key in its row, and every
/// value checked against its type.
///
/// # Errors
/// [`BodyError`]; nothing of the body is returned then.
pub fn decode_snapshot(body: &[u8]) -> Result<DecodedSnapshot, BodyError> {
    let m = MetricsSnapshot::decode(body).map_err(|_| BodyError::Malformed)?;
    if m.families.len() > MAX_FAMILIES {
        return Err(BodyError::TooMany);
    }
    let mut families = Vec::with_capacity(m.families.len());
    for f in m.families {
        families.push(decode_family(&ExportScope::System, f)?);
    }
    Ok(DecodedSnapshot {
        producer_instance: m.producer_instance,
        service_name: m.service_name,
        service_instance_id: m.service_instance_id,
        families,
    })
}

/// `v` checked against `ty`; a histogram's bucket count must be `bucket_count`, its family's registered set (the last
/// `+Inf`), so a peer cannot make the reader hold buckets past the registry's bound.
fn value_of(
    ty: MetricType,
    bucket_count: usize,
    v: Option<sample_value::Value>,
) -> Result<Value, BodyError> {
    use sample_value::Value as V;
    match (ty, v) {
        (MetricType::Counter, Some(V::CounterU64(n))) => Ok(Value::Counter(Number::U64(n))),
        (MetricType::Counter, Some(V::CounterF64(x))) => Ok(Value::Counter(Number::F64(x))),
        (MetricType::Gauge, Some(V::GaugeU64(n))) => Ok(Value::Gauge(Number::U64(n))),
        (MetricType::Gauge, Some(V::GaugeF64(x))) => Ok(Value::Gauge(Number::F64(x))),
        (MetricType::Info, Some(V::Info(true))) => Ok(Value::Info),
        // SEAM-18 INV-TEL-47: the registered bucket set at decode, before any sample is kept (review M2)
        (MetricType::Histogram, Some(V::Histogram(h))) if h.buckets.len() == bucket_count => {
            Ok(Value::Histogram {
                buckets: h.buckets,
                sum: h.sum,
            })
        }
        _ => Err(BodyError::WrongValue),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn gauge(scope: ExportScope, kind: &str, v: u64) -> Sample {
        Sample {
            scope,
            labels: vec![("service", "agent".to_owned()), ("kind", kind.to_owned())],
            value: Value::Gauge(Number::U64(v)),
        }
    }

    /// The snapshot crosses whole for system-scope samples, and a namespace sample never crosses (INV-TEL-09).
    #[test]
    fn a_snapshot_round_trips_its_system_samples_only() {
        let fam = Family {
            desc: &metrics::CORE_MEMORY_BYTES,
            samples: vec![
                gauge(ExportScope::System, "rss", 10),
                gauge(ExportScope::Namespace("ns_x".to_owned()), "pss", 11),
                gauge(ExportScope::System, "pss", 12),
            ],
        };
        let b = encode_snapshot(9, "nv-stx-agent", "node-a", &[fam]);
        let d = decode_snapshot(&b).unwrap();
        assert_eq!(
            (
                d.producer_instance,
                d.service_name.as_str(),
                d.service_instance_id.as_str()
            ),
            (9, "nv-stx-agent", "node-a")
        );
        assert_eq!(d.families.len(), 1);
        assert_eq!(
            d.families[0].samples,
            vec![
                gauge(ExportScope::System, "rss", 10),
                gauge(ExportScope::System, "pss", 12)
            ]
        );
    }

    /// One namespace family round trips in its scope only; a metric not exported at namespace scope is refused there
    /// (DENY), and so is it at encode time.
    #[test]
    fn a_namespace_family_round_trips_in_its_scope_only() {
        let a = ExportScope::Namespace("ns_a".to_owned());
        let b = ExportScope::Namespace("ns_b".to_owned());
        let n = metrics::S3_REQUEST_DURATION_SECONDS.buckets.len();
        let s = |scope: &ExportScope| Sample {
            scope: scope.clone(),
            labels: vec![("op", "GetObject".to_owned()), ("outcome", "ok".to_owned())],
            value: Value::Histogram {
                buckets: vec![1; n],
                sum: 0.5,
            },
        };
        let fam = Family {
            desc: &metrics::S3_REQUEST_DURATION_SECONDS,
            samples: vec![s(&a), s(&b)],
        };
        let v = encode_family(&a, &fam).unwrap();
        assert_eq!(v.samples.len(), 1, "B's sample never crosses under A");
        assert_eq!(
            decode_family(&a, v).unwrap(),
            Family {
                desc: &metrics::S3_REQUEST_DURATION_SECONDS,
                samples: vec![s(&a)],
            }
        );
        let sys = Family {
            desc: &metrics::CORE_MEMORY_BYTES,
            samples: vec![gauge(a.clone(), "rss", 1)],
        };
        assert_eq!(encode_family(&a, &sys), None);
        let smuggled = FamilyValue {
            name: metrics::CORE_MEMORY_BYTES.name.to_owned(),
            samples: Vec::new(),
        };
        assert_eq!(decode_family(&a, smuggled), Err(BodyError::UnknownFamily));
    }

    /// DENY: an unregistered name, an undeclared key and a wrong value kind never become a family.
    #[test]
    fn an_unregistered_name_key_or_value_kind_is_refused() {
        let body = |name: &str, key: &str, v: sample_value::Value| {
            MetricsSnapshot {
                producer_instance: 1,
                service_name: "s".into(),
                service_instance_id: "i".into(),
                families: vec![FamilyValue {
                    name: name.into(),
                    samples: vec![SampleValue {
                        labels: vec![LabelPair {
                            key: key.into(),
                            value: "agent".into(),
                        }],
                        value: Some(v),
                    }],
                }],
            }
            .encode_to_vec()
        };
        let ok = metrics::CORE_MEMORY_BYTES.name;
        assert!(decode_snapshot(&body(ok, "service", sample_value::Value::GaugeU64(1))).is_ok());
        assert_eq!(
            decode_snapshot(&body(
                "nvstx_not_registered",
                "service",
                sample_value::Value::GaugeU64(1)
            )),
            Err(BodyError::UnknownFamily)
        );
        assert_eq!(
            decode_snapshot(&body(ok, "bucket", sample_value::Value::GaugeU64(1))),
            Err(BodyError::UndeclaredLabel)
        );
        assert_eq!(
            decode_snapshot(&body(ok, "service", sample_value::Value::CounterU64(1))),
            Err(BodyError::WrongValue)
        );
        assert_eq!(decode_snapshot(&[0xff, 0xff]), Err(BodyError::Malformed));
    }

    /// DENY (review M2): a histogram whose bucket count is not its family's registered set's is refused at decode, one
    /// over and far over, in namespace scope and in the system snapshot; ALLOW: the registered count still decodes.
    #[test]
    fn a_histogram_off_its_registered_bucket_count_is_refused_at_decode() {
        let reg = metrics::S3_REQUEST_DURATION_SECONDS.buckets.len();
        let sys_reg = metrics::MD_LIST_PAGE_SECONDS.buckets.len();
        assert!(
            reg > 0 && sys_reg > 0,
            "oracle: both are registered histograms"
        );
        let fam = |name: &str, labels: &[(&str, &str)], n: usize| FamilyValue {
            name: name.into(),
            samples: vec![SampleValue {
                labels: labels
                    .iter()
                    .map(|(k, v)| LabelPair {
                        key: (*k).into(),
                        value: (*v).into(),
                    })
                    .collect(),
                value: Some(sample_value::Value::Histogram(HistogramValue {
                    buckets: vec![1; n],
                    sum: 0.5,
                })),
            }],
        };
        let ns = ExportScope::Namespace("ns_a".to_owned());
        let s3 = |n| {
            fam(
                metrics::S3_REQUEST_DURATION_SECONDS.name,
                &[("op", "GetObject"), ("outcome", "ok")],
                n,
            )
        };
        assert!(decode_family(&ns, s3(reg)).is_ok());
        for n in [reg + 1, reg - 1, 0, 1 << 20] {
            assert_eq!(decode_family(&ns, s3(n)), Err(BodyError::WrongValue), "{n}");
        }
        let snapshot = |n| {
            MetricsSnapshot {
                producer_instance: 1,
                service_name: "s".into(),
                service_instance_id: "i".into(),
                families: vec![fam(
                    metrics::MD_LIST_PAGE_SECONDS.name,
                    &[("acl", "open"), ("cache", "warm")],
                    n,
                )],
            }
            .encode_to_vec()
        };
        assert!(decode_snapshot(&snapshot(sys_reg)).is_ok());
        for n in [sys_reg + 1, 1 << 20] {
            assert_eq!(
                decode_snapshot(&snapshot(n)),
                Err(BodyError::WrongValue),
                "{n}"
            );
        }
    }

    /// The configuration crosses as the export sinks of the set and is re-checked by `configure`; an audit sink or an
    /// ill-formed endpoint in a body is refused (DENY).
    #[test]
    fn the_config_body_carries_export_sinks_and_is_rechecked() {
        let specs = [
            SinkSpec {
                name: "worm",
                kind: "worm_s3",
                endpoint: "https://worm.example:8443/a",
                planes: &["audit"],
                audit_ack: "durable",
            },
            SinkSpec {
                name: "otel",
                kind: "otlp",
                endpoint: "https://10.0.0.5:4318",
                planes: &["metrics"],
                audit_ack: "none",
            },
        ];
        let set = SinkSet::configure(ScopeKind::System, &specs).unwrap();
        let back = decode_config(&encode_config(&set)).unwrap();
        let names: Vec<&str> = back.export_sinks().map(ConfiguredSink::name).collect();
        assert_eq!(names, ["otel"]);
        assert_eq!(
            back.export_sinks().next().unwrap().endpoint(),
            "https://10.0.0.5:4318"
        );
        // S4.22 S4: the audit sink travels in the audit list and comes back as an AuditSinkGrant
        let grants: Vec<&str> = back.audit_grants().map(|g| g.name()).collect();
        assert_eq!(grants, ["worm"]);
        let worm = || SinkEntry {
            name: "worm".into(),
            kind: "worm_s3".into(),
            endpoint: "https://worm.example:8443/a".into(),
            planes: vec!["audit".into()],
            audit_ack: "durable".into(),
        };
        // DENY: an audit sink in the export list
        let audit = ExportConfig {
            sinks: vec![worm()],
            audit_sinks: Vec::new(),
        }
        .encode_to_vec();
        assert!(matches!(decode_config(&audit), Err(BodyError::AuditSink)));
        // DENY: a sink in the audit list that gets no grant (an OTLP metrics sink)
        let otel = SinkEntry {
            name: "otel".into(),
            kind: "otlp".into(),
            endpoint: "https://10.0.0.5:4318".into(),
            planes: vec!["metrics".into()],
            audit_ack: "none".into(),
        };
        let smuggled = ExportConfig {
            sinks: Vec::new(),
            audit_sinks: vec![otel.clone()],
        }
        .encode_to_vec();
        assert!(matches!(
            decode_config(&smuggled),
            Err(BodyError::AuditSink)
        ));
        // DENY: an unqualified audit sink in the audit list is refused by configure itself
        let mut unqualified = worm();
        unqualified.kind = "otlp".into();
        unqualified.audit_ack = "none".into();
        let unq = ExportConfig {
            sinks: Vec::new(),
            audit_sinks: vec![unqualified],
        }
        .encode_to_vec();
        assert!(matches!(decode_config(&unq), Err(BodyError::Sinks(_))));
        // ALLOW: the audit list alone
        let ok = ExportConfig {
            sinks: vec![otel],
            audit_sinks: vec![worm()],
        }
        .encode_to_vec();
        assert_eq!(decode_config(&ok).unwrap().audit_grants().count(), 1);
        let bad = ExportConfig {
            sinks: vec![SinkEntry {
                name: "otel".into(),
                kind: "otlp".into(),
                endpoint: "http://plain.example".into(),
                planes: vec!["metrics".into()],
                audit_ack: "none".into(),
            }],
            audit_sinks: Vec::new(),
        }
        .encode_to_vec();
        assert!(matches!(decode_config(&bad), Err(BodyError::Sinks(_))));
        // no Debug form prints an endpoint (class S3)
        let dbg = format!(
            "{:?}",
            ExportConfig::decode(encode_config(&set).as_slice()).unwrap()
        );
        assert!(!dbg.contains("10.0.0.5"), "{dbg}");
        // the empty body a host sends in place of a generation it cannot carry configures no sink
        assert!(empty_config().is_empty());
        assert_eq!(
            decode_config(&empty_config())
                .unwrap()
                .export_sinks()
                .count(),
            0
        );
    }

    /// The status request's wire bytes, assembled by hand from the field numbers in
    /// `schemas/telemetry/telemetry-export.v1.proto` (never captured from prost).
    #[test]
    fn the_status_request_matches_hand_assembled_bytes() {
        let r = SnapshotRequest {
            generation: 3,
            sinks: vec![SinkStatus {
                name: "otel".into(),
                exported_batches: 2,
                last_success_unix_ms: 5,
                failed_batches: 1,
                ..SinkStatus::default()
            }],
        };
        // 08 03 | 12 0c { 0a 04 "otel" | 10 02 | 18 05 | 20 01 }
        let want = [
            0x08, 0x03, 0x12, 0x0c, 0x0a, 0x04, b'o', b't', b'e', b'l', 0x10, 0x02, 0x18, 0x05,
            0x20, 0x01,
        ];
        assert_eq!(r.encode_to_vec(), want);
    }
}
