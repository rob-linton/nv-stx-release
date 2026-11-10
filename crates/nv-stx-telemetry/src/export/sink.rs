//! Export sink configuration (SEAM-18 §3.29 "Sink configuration", §3.32; WP-D3-22 task 3; CT-TEL-11 unit half):
//! the one configuration-time gate that refuses an OTLP metrics sink, a vendor export or any other unqualified sink
//! configured for audit (`TEL_AUDIT_SINK_UNQUALIFIED`), and refuses an ill-formed sink document (`MGT_FIELD_INVALID`).
//!
//! - **The document** `nv-stx.telemetry-sinks.v1` (owner ruling S4): `{schema, sinks: [{name, kind, endpoint, planes[],
//!   audit_ack}]}`. A caller decodes it and hands [`SinkSet::configure`] the scope its route fixed (S6) and one
//!   [`SinkSpec`] per sink, in document order; [`check_schema`] checks the `schema` member.
//! - **Order** (S3): the whole document is checked for well-formedness first (S3-S7, the first ill-formed field in
//!   document order wins), then the audit rule S2 (the first unqualified sink wins). One refusal refuses the whole
//!   document and nothing is built.
//! - **Construction is gated by the types.** [`SinkSet`], [`ConfiguredSink`] and [`AuditSinkGrant`] have private
//!   fields and no `Default`, `From` or `Deserialize`; only `configure` makes them. A [`SinkFactory`] builds an exporter
//!   only from a [`ConfiguredSink`] without the audit plane ([`SinkSet::export_sinks`]) or from an [`AuditSinkGrant`],
//!   which exists only for a sink that passed S2 ([`SinkSet::audit_grants`]).
//! - **Acceptance is not qualification** (S8): a valid document never moves `independent_copy` off `unavailable`
//!   (SEAM-18 §3.7) and never advances the R2 cursor (§3.8); qualification evidence is M2.
//! - **Endpoints are class S3** (§3.2): no `Debug` or `Display` here prints one, and a refusal names the field's path,
//!   never its value.
//!
//! The constructors are shown working, and the forbidden forms refused at compile time:
//!
//! ```
//! use nv_stx_telemetry::audit::proto::ScopeKind;
//! use nv_stx_telemetry::export::sink::{AuditSinkGrant, ConfiguredSink, SinkFactory, SinkSet, SinkSpec};
//! struct Count;
//! impl SinkFactory for Count {
//!     type Sink = ();
//!     type Error = ();
//!     fn build(&self, _: &ConfiguredSink) -> Result<(), ()> { Ok(()) }
//!     fn build_audit(&self, _: AuditSinkGrant<'_>) -> Result<(), ()> { Ok(()) }
//! }
//! let specs = [
//!     SinkSpec { name: "worm", kind: "worm_s3", endpoint: "https://worm.example:8443/a", planes: &["audit"], audit_ack: "durable" },
//!     SinkSpec { name: "otel", kind: "otlp", endpoint: "https://otel.example/v1", planes: &["metrics"], audit_ack: "none" },
//! ];
//! let Ok(set) = SinkSet::configure(ScopeKind::System, &specs) else { panic!("valid") };
//! for g in set.audit_grants() { assert!(Count.build_audit(g).is_ok()); }
//! for s in set.export_sinks() { assert!(Count.build(s).is_ok()); }
//! ```
//!
//! A sink set is never written as a literal:
//!
//! ```compile_fail,E0451
//! use nv_stx_telemetry::audit::proto::ScopeKind;
//! use nv_stx_telemetry::export::sink::SinkSet;
//! let _ = SinkSet { scope: ScopeKind::System, sinks: Vec::new() };
//! ```
//!
//! nor defaulted:
//!
//! ```compile_fail,E0599
//! use nv_stx_telemetry::export::sink::SinkSet;
//! let _ = SinkSet::default();
//! ```
//!
//! A configured sink is never written as a literal:
//!
//! ```compile_fail,E0451
//! use nv_stx_telemetry::export::sink::{AuditAck, ConfiguredSink, Planes, SinkKind};
//! let _ = ConfiguredSink {
//!     name: String::new(),
//!     kind: SinkKind::Otlp,
//!     endpoint: String::new(),
//!     planes: Planes::default(),
//!     audit_ack: AuditAck::Durable,
//! };
//! ```
//!
//! An audit grant is never forged from a sink that did not pass S2:
//!
//! ```compile_fail,E0451
//! use nv_stx_telemetry::audit::proto::ScopeKind;
//! use nv_stx_telemetry::export::sink::{AuditSinkGrant, SinkSet, SinkSpec};
//! let specs = [SinkSpec { name: "otel", kind: "otlp", endpoint: "https://otel.example/v1", planes: &["metrics"], audit_ack: "none" }];
//! let Ok(set) = SinkSet::configure(ScopeKind::System, &specs) else { panic!("valid") };
//! for s in set.export_sinks() {
//!     let _ = AuditSinkGrant { sink: s };
//! }
//! ```
//!
//! An OTLP sink is never handed to the audit constructor:
//!
//! ```compile_fail,E0308
//! use nv_stx_telemetry::audit::proto::ScopeKind;
//! use nv_stx_telemetry::export::sink::{AuditSinkGrant, ConfiguredSink, SinkFactory, SinkSet, SinkSpec};
//! struct Count;
//! impl SinkFactory for Count {
//!     type Sink = ();
//!     type Error = ();
//!     fn build(&self, _: &ConfiguredSink) -> Result<(), ()> { Ok(()) }
//!     fn build_audit(&self, _: AuditSinkGrant<'_>) -> Result<(), ()> { Ok(()) }
//! }
//! let specs = [SinkSpec { name: "otel", kind: "otlp", endpoint: "https://otel.example/v1", planes: &["metrics"], audit_ack: "none" }];
//! let Ok(set) = SinkSet::configure(ScopeKind::System, &specs) else { panic!("valid") };
//! for otlp_sink in set.export_sinks() {
//!     let _ = Count.build_audit(otlp_sink);
//! }
//! ```

use std::fmt;

use crate::audit::proto::ScopeKind;

/// The document's `schema` value (owner ruling S4).
pub const SCHEMA: &str = "nv-stx.telemetry-sinks.v1";
/// The most sinks one document may hold (S7, [PROPOSED]).
pub const MAX_SINKS: usize = 16;
/// The longest endpoint, in bytes (S5, [PROPOSED]).
pub const MAX_ENDPOINT_BYTES: usize = 2048;
/// The longest sink name, in bytes (S7: `[a-z][a-z0-9-]{0,62}`).
pub const MAX_NAME_BYTES: usize = 63;

/// The `MGT_FIELD_INVALID` path of the `schema` member.
pub const PATH_SCHEMA: &str = "schema";
/// The `MGT_FIELD_INVALID` path of the `sinks` member (not an array, or more than [`MAX_SINKS`] entries).
pub const PATH_SINKS: &str = "sinks";
/// The `MGT_FIELD_INVALID` path of a scope the route may not configure sinks for (S6).
pub const PATH_SCOPE: &str = "scope";

/// The registered name of the S2 refusal (SEAM-18 §6; owner ruling S1).
pub const CODE_UNQUALIFIED: &str = "TEL_AUDIT_SINK_UNQUALIFIED";
/// The registered name of the S3 refusal (SEAM-17 §3.8).
pub const CODE_FIELD_INVALID: &str = "MGT_FIELD_INVALID";

/// A sink kind (S4; closed in v1, append-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SinkKind {
    /// OTLP, profile v1 (HTTPS protobuf, TLS 1.3; SEAM-18 §3.29). Never acknowledges audit.
    Otlp,
    /// A vendor export. Never acknowledges audit.
    VendorExport,
    /// Another nv-stx cluster (R2, SEAM-18 §3.7).
    NvstxCluster,
    /// A WORM S3 target (R2).
    WormS3,
    /// A SIEM with durable acknowledgment (R2).
    Siem,
}

impl SinkKind {
    /// Every kind, in the document's spelling order.
    pub const ALL: [SinkKind; 5] = [
        SinkKind::Otlp,
        SinkKind::VendorExport,
        SinkKind::NvstxCluster,
        SinkKind::WormS3,
        SinkKind::Siem,
    ];

    /// The kind spelled `s`, if v1 has it.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// The document spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            SinkKind::Otlp => "otlp",
            SinkKind::VendorExport => "vendor_export",
            SinkKind::NvstxCluster => "nvstx_cluster",
            SinkKind::WormS3 => "worm_s3",
            SinkKind::Siem => "siem",
        }
    }

    /// Whether the kind is an R2 independent-copy target (SEAM-18 §3.7): only these may acknowledge audit durably.
    #[must_use]
    pub const fn is_r2(self) -> bool {
        matches!(
            self,
            SinkKind::NvstxCluster | SinkKind::WormS3 | SinkKind::Siem
        )
    }
}

/// A telemetry plane a sink carries (SEAM-18 §3.1: P1 logs, P3 metrics, P4 traces, P2 audit).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Plane {
    /// P1.
    Logs,
    /// P3.
    Metrics,
    /// P4.
    Traces,
    /// P2.
    Audit,
}

impl Plane {
    /// Every plane, in canonical order.
    pub const ALL: [Plane; 4] = [Plane::Logs, Plane::Metrics, Plane::Traces, Plane::Audit];

    /// The plane spelled `s`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// The document spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Plane::Logs => "logs",
            Plane::Metrics => "metrics",
            Plane::Traces => "traces",
            Plane::Audit => "audit",
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Plane::Logs => 1,
            Plane::Metrics => 2,
            Plane::Traces => 4,
            Plane::Audit => 8,
        }
    }
}

/// A sink's set of planes.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Planes(u8);

impl Planes {
    /// Whether `p` is in the set.
    #[must_use]
    pub const fn contains(self, p: Plane) -> bool {
        self.0 & p.bit() != 0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The planes, in canonical order.
    pub fn iter(self) -> impl Iterator<Item = Plane> {
        Plane::ALL.into_iter().filter(move |p| self.contains(*p))
    }

    /// Whether the set holds exactly the audit plane.
    #[must_use]
    pub const fn is_audit_only(self) -> bool {
        self.0 == Plane::Audit.bit()
    }

    /// Adds `p`; `false` when it was already there.
    fn insert(&mut self, p: Plane) -> bool {
        let had = self.contains(p);
        self.0 |= p.bit();
        !had
    }
}

impl fmt::Debug for Planes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.iter().map(Plane::as_str))
            .finish()
    }
}

/// `audit_ack` (S4): `durable` only on an R2 kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditAck {
    /// The sink acknowledges each audit batch durably.
    Durable,
    /// No audit acknowledgment.
    None,
}

impl AuditAck {
    /// The value spelled `s`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "durable" => Some(AuditAck::Durable),
            "none" => Some(AuditAck::None),
            _ => None,
        }
    }

    /// The document spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            AuditAck::Durable => "durable",
            AuditAck::None => "none",
        }
    }
}

/// One sink as the document spells it, before any check: the caller's decoded strings, in document order.
#[derive(Clone, Copy)]
pub struct SinkSpec<'a> {
    /// `name`.
    pub name: &'a str,
    /// `kind`.
    pub kind: &'a str,
    /// `endpoint` (class S3: never printed).
    pub endpoint: &'a str,
    /// `planes`, in document order.
    pub planes: &'a [&'a str],
    /// `audit_ack`.
    pub audit_ack: &'a str,
}

// SEAM-18 INV-TEL-10: an endpoint URL is class S3 (§3.2), so Debug leaves it out
impl fmt::Debug for SinkSpec<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SinkSpec")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("planes", &self.planes)
            .field("audit_ack", &self.audit_ack)
            .finish_non_exhaustive()
    }
}

/// One sink of a configured [`SinkSet`]: well formed (S3-S7) and, if it carries audit, qualified (S2).
pub struct ConfiguredSink {
    name: String,
    kind: SinkKind,
    endpoint: String,
    planes: Planes,
    audit_ack: AuditAck,
}

impl ConfiguredSink {
    /// The sink's name, unique in its set.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The kind.
    #[must_use]
    pub const fn kind(&self) -> SinkKind {
        self.kind
    }

    /// The endpoint, for the exporter's connection only: class S3, never logged, rendered or echoed.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// The planes.
    #[must_use]
    pub const fn planes(&self) -> Planes {
        self.planes
    }

    /// The audit acknowledgment.
    #[must_use]
    pub const fn audit_ack(&self) -> AuditAck {
        self.audit_ack
    }

    /// S2: a sink that carries no audit always qualifies; one that carries audit qualifies only as an R2 kind with
    /// durable acknowledgment and no other plane.
    const fn qualifies(&self) -> bool {
        // SEAM-18 INV-TEL-06: only a qualified R2 sink with durable acknowledgment, carrying audit alone, gets audit
        !self.planes.contains(Plane::Audit)
            || (self.kind.is_r2()
                && matches!(self.audit_ack, AuditAck::Durable)
                && self.planes.is_audit_only())
    }
}

// SEAM-18 INV-TEL-10: an endpoint URL is class S3 (§3.2), so Debug leaves it out
impl fmt::Debug for ConfiguredSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfiguredSink")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("planes", &self.planes)
            .field("audit_ack", &self.audit_ack)
            .finish_non_exhaustive()
    }
}

/// The right to build one audit exporter: it exists only for a sink of a [`SinkSet`] that passed S2.
pub struct AuditSinkGrant<'a> {
    sink: &'a ConfiguredSink,
}

impl<'a> AuditSinkGrant<'a> {
    /// The sink's name.
    #[must_use]
    pub fn name(&self) -> &'a str {
        self.sink.name()
    }

    /// The kind: always an R2 kind.
    #[must_use]
    pub const fn kind(&self) -> SinkKind {
        self.sink.kind()
    }

    /// The endpoint, for the exporter's connection only (class S3).
    #[must_use]
    pub fn endpoint(&self) -> &'a str {
        self.sink.endpoint()
    }
}

// SEAM-18 INV-TEL-10: an endpoint URL is class S3 (§3.2), so Debug leaves it out
impl fmt::Debug for AuditSinkGrant<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditSinkGrant")
            .field("name", &self.sink.name)
            .field("kind", &self.sink.kind)
            .finish_non_exhaustive()
    }
}

/// A read-only view of one configured sink, for rendering: no endpoint, and no factory takes it.
#[derive(Clone, Copy)]
pub struct SinkView<'a> {
    sink: &'a ConfiguredSink,
}

impl<'a> SinkView<'a> {
    /// The sink's name.
    #[must_use]
    pub fn name(&self) -> &'a str {
        self.sink.name()
    }

    /// The kind.
    #[must_use]
    pub const fn kind(&self) -> SinkKind {
        self.sink.kind()
    }

    /// The planes.
    #[must_use]
    pub const fn planes(&self) -> Planes {
        self.sink.planes()
    }

    /// The audit acknowledgment.
    #[must_use]
    pub const fn audit_ack(&self) -> AuditAck {
        self.sink.audit_ack()
    }
}

impl fmt::Debug for SinkView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.sink, f)
    }
}

/// A configured set of export sinks for one scope (S6): every sink well formed, every audit sink qualified.
#[derive(Debug)]
pub struct SinkSet {
    scope: ScopeKind,
    sinks: Vec<ConfiguredSink>,
}

impl SinkSet {
    /// Checks `specs` for `scope` and configures them, all or nothing: the whole document's well-formedness first
    /// (S3-S7, the first ill-formed field in document order), then S2 (the first unqualified sink). An empty list is
    /// valid (S8).
    ///
    /// # Errors
    /// [`SinkRefusal::FieldInvalid`] naming the path of the first ill-formed field (`MGT_FIELD_INVALID`), else
    /// [`SinkRefusal::Unqualified`] naming the first sink that carries audit without qualifying
    /// (`TEL_AUDIT_SINK_UNQUALIFIED`). Nothing is configured on either.
    pub fn configure(scope: ScopeKind, specs: &[SinkSpec<'_>]) -> Result<SinkSet, SinkRefusal> {
        // SEAM-18 INV-TEL-09: one sink, one scope; only a System or a Namespace route configures sinks (S6)
        if !matches!(scope, ScopeKind::System | ScopeKind::Namespace) {
            return Err(SinkRefusal::field(PATH_SCOPE));
        }
        if specs.len() > MAX_SINKS {
            return Err(SinkRefusal::field(PATH_SINKS));
        }
        let mut sinks: Vec<ConfiguredSink> = Vec::with_capacity(specs.len());
        for (i, s) in specs.iter().enumerate() {
            let at = |f: SinkField| SinkRefusal::field(sink_path(i, f));
            if !name_ok(s.name) || sinks.iter().any(|c| c.name == s.name) {
                return Err(at(SinkField::Name));
            }
            let kind = SinkKind::parse(s.kind).ok_or_else(|| at(SinkField::Kind))?;
            if !endpoint_ok(s.endpoint) {
                return Err(at(SinkField::Endpoint));
            }
            let mut planes = Planes::default();
            for p in s.planes {
                let plane = Plane::parse(p).ok_or_else(|| at(SinkField::Planes))?;
                if !planes.insert(plane) {
                    return Err(at(SinkField::Planes));
                }
            }
            if planes.is_empty() {
                return Err(at(SinkField::Planes));
            }
            let audit_ack = AuditAck::parse(s.audit_ack).ok_or_else(|| at(SinkField::AuditAck))?;
            // S4: only an R2 kind can acknowledge audit durably; a durable claim by any other kind is ill-formed
            if matches!(audit_ack, AuditAck::Durable) && !kind.is_r2() {
                return Err(at(SinkField::AuditAck));
            }
            sinks.push(ConfiguredSink {
                name: s.name.to_owned(),
                kind,
                endpoint: s.endpoint.to_owned(),
                planes,
                audit_ack,
            });
        }
        // SEAM-18 INV-TEL-06: S2 runs on the whole well-formed document before anything is configured
        if let Some(index) = sinks.iter().position(|c| !c.qualifies()) {
            return Err(SinkRefusal::Unqualified { index });
        }
        Ok(SinkSet { scope, sinks })
    }

    /// The scope the set was configured for.
    #[must_use]
    pub const fn scope(&self) -> ScopeKind {
        self.scope
    }

    /// How many sinks the set holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sinks.len()
    }

    /// Whether the set holds no sink.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    /// Every sink, in document order, as a view with no endpoint.
    pub fn views(&self) -> impl Iterator<Item = SinkView<'_>> {
        self.sinks.iter().map(|sink| SinkView { sink })
    }

    /// The sinks that carry no audit, in document order: what [`SinkFactory::build`] takes.
    pub fn export_sinks(&self) -> impl Iterator<Item = &ConfiguredSink> {
        self.sinks
            .iter()
            .filter(|c| !c.planes.contains(Plane::Audit))
    }

    /// One grant per audit sink, in document order: what [`SinkFactory::build_audit`] takes.
    pub fn audit_grants(&self) -> impl Iterator<Item = AuditSinkGrant<'_>> {
        // SEAM-18 INV-TEL-06: a grant exists only for a sink of this set, and configure refused every set holding an
        // audit sink that failed S2
        self.sinks
            .iter()
            .filter(|c| c.planes.contains(Plane::Audit) && c.qualifies())
            .map(|sink| AuditSinkGrant { sink })
    }
}

/// Builds exporters for a configured set (CP-006, WP-D3-22 tasks 1 and 4); this crate defines the signatures only.
pub trait SinkFactory {
    /// The exporter built.
    type Sink;
    /// Why a build failed.
    type Error;

    /// Builds the exporter of a sink that carries no audit ([`SinkSet::export_sinks`]).
    ///
    /// # Errors
    /// The factory's own.
    fn build(&self, sink: &ConfiguredSink) -> Result<Self::Sink, Self::Error>;

    /// Builds the audit exporter one grant allows ([`SinkSet::audit_grants`]).
    ///
    /// # Errors
    /// The factory's own.
    fn build_audit(&self, grant: AuditSinkGrant<'_>) -> Result<Self::Sink, Self::Error>;
}

/// Why [`SinkSet::configure`] or [`check_schema`] refused a document. Neither form carries a field's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkRefusal {
    /// S2: sink `index` carries audit but is not a qualified R2 sink with durable acknowledgment and no other plane
    /// (`TEL_AUDIT_SINK_UNQUALIFIED`, 422).
    Unqualified {
        /// The sink's position in the document.
        index: usize,
    },
    /// S3: the field at `path` is ill-formed (`MGT_FIELD_INVALID`, 422, `field_errors[]`).
    FieldInvalid {
        /// The field's path: [`PATH_SCHEMA`], [`PATH_SCOPE`], [`PATH_SINKS`] or a [`sink_path`].
        path: &'static str,
    },
}

impl SinkRefusal {
    const fn field(path: &'static str) -> Self {
        SinkRefusal::FieldInvalid { path }
    }

    /// The registered code name: [`CODE_UNQUALIFIED`] or [`CODE_FIELD_INVALID`].
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            SinkRefusal::Unqualified { .. } => CODE_UNQUALIFIED,
            SinkRefusal::FieldInvalid { .. } => CODE_FIELD_INVALID,
        }
    }

    /// The path the refusal names: the ill-formed field, or the unqualified sink (`sinks[<index>]`).
    #[must_use]
    pub fn path(&self) -> &'static str {
        match *self {
            SinkRefusal::Unqualified { index } => sink_path(index, SinkField::Sink),
            SinkRefusal::FieldInvalid { path } => path,
        }
    }
}

// SEAM-18 INV-TEL-10: a refusal names a path and a rule, never the value it refused (§3.33)
impl fmt::Display for SinkRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SinkRefusal::Unqualified { .. } => write!(
                f,
                "{}: an audit sink must be nvstx_cluster, worm_s3 or siem with audit_ack durable and no other plane",
                self.path()
            ),
            SinkRefusal::FieldInvalid { path } => write!(f, "{path} is ill-formed"),
        }
    }
}

impl std::error::Error for SinkRefusal {}

/// Checks the document's `schema` member (S4).
///
/// # Errors
/// [`SinkRefusal::FieldInvalid`] at [`PATH_SCHEMA`] for any value but [`SCHEMA`].
pub fn check_schema(schema: &str) -> Result<(), SinkRefusal> {
    if schema == SCHEMA {
        Ok(())
    } else {
        Err(SinkRefusal::field(PATH_SCHEMA))
    }
}

/// A member of one sink, for its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkField {
    /// The sink as a whole (`sinks[<i>]`): not an object, or a member missing or unknown.
    Sink,
    /// `name`.
    Name,
    /// `kind`.
    Kind,
    /// `endpoint`.
    Endpoint,
    /// `planes`.
    Planes,
    /// `audit_ack`.
    AuditAck,
}

impl SinkField {
    /// Every member, in path-table order.
    pub const ALL: [SinkField; 6] = [
        SinkField::Sink,
        SinkField::Name,
        SinkField::Kind,
        SinkField::Endpoint,
        SinkField::Planes,
        SinkField::AuditAck,
    ];

    const fn slot(self) -> usize {
        match self {
            SinkField::Sink => 0,
            SinkField::Name => 1,
            SinkField::Kind => 2,
            SinkField::Endpoint => 3,
            SinkField::Planes => 4,
            SinkField::AuditAck => 5,
        }
    }
}

macro_rules! sink_paths {
    ($($i:literal)*) => {
        [$([
            concat!("sinks[", $i, "]"),
            concat!("sinks[", $i, "].name"),
            concat!("sinks[", $i, "].kind"),
            concat!("sinks[", $i, "].endpoint"),
            concat!("sinks[", $i, "].planes"),
            concat!("sinks[", $i, "].audit_ack"),
        ],)*]
    };
}

/// Every per-sink path, so a refusal's path is a `&'static str` and never built from input.
const SINK_PATHS: [[&str; 6]; MAX_SINKS] = sink_paths!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);

/// The path of `field` of sink `index` (`sinks[<index>].<member>`); [`PATH_SINKS`] for an index past [`MAX_SINKS`],
/// which no well-formed document has.
#[must_use]
pub fn sink_path(index: usize, field: SinkField) -> &'static str {
    SINK_PATHS
        .get(index)
        .and_then(|row| row.get(field.slot()))
        .copied()
        .unwrap_or(PATH_SINKS)
}

/// The rule a refused path must meet, for a problem's `field_errors[].constraint`; `None` for a path this module
/// never names.
#[must_use]
pub fn field_constraint(path: &str) -> Option<&'static str> {
    if path == PATH_SCHEMA {
        return Some("\"nv-stx.telemetry-sinks.v1\"");
    }
    if path == PATH_SCOPE {
        return Some("a system or namespace route");
    }
    if path == PATH_SINKS {
        return Some("an array of at most 16 sinks");
    }
    let field = SINK_PATHS.iter().find_map(|row| {
        row.iter()
            .position(|p| *p == path)
            .and_then(|slot| SinkField::ALL.get(slot).copied())
    })?;
    Some(match field {
        SinkField::Sink => {
            "an object with exactly name, kind, endpoint, planes and audit_ack; an audit sink is nvstx_cluster, \
             worm_s3 or siem with audit_ack durable and the audit plane only"
        }
        SinkField::Name => "[a-z][a-z0-9-]{0,62}, unique in the document",
        SinkField::Kind => "otlp, vendor_export, nvstx_cluster, worm_s3 or siem",
        SinkField::Endpoint => {
            "https://<host>[:<port>][/<path>], printable ASCII, at most 2048 bytes, no userinfo, query or fragment"
        }
        SinkField::Planes => "1 to 4 distinct of logs, metrics, traces and audit",
        SinkField::AuditAck => "durable (nvstx_cluster, worm_s3 or siem only) or none",
    })
}

/// S7: `[a-z][a-z0-9-]{0,62}`.
fn name_ok(n: &str) -> bool {
    let mut b = n.bytes();
    n.len() <= MAX_NAME_BYTES
        && b.next().is_some_and(|c| c.is_ascii_lowercase())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// S5: exactly lowercase `https://`, a non-empty host (a DNS name or a bracketed IPv6 literal), an optional port
/// 1..=65535 and an optional path; printable ASCII, at most [`MAX_ENDPOINT_BYTES`]; no userinfo (no credentials in
/// URLs, MVP §16 L1157), no query and no fragment.
fn endpoint_ok(e: &str) -> bool {
    if e.len() > MAX_ENDPOINT_BYTES || !e.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    let Some(rest) = e.strip_prefix("https://") else {
        return false;
    };
    if rest.contains(['?', '#']) {
        return false;
    }
    let authority = rest.split_once('/').map_or(rest, |(a, _)| a);
    if authority.contains('@') {
        return false;
    }
    let port = if let Some(after) = authority.strip_prefix('[') {
        let Some((host, tail)) = after.split_once(']') else {
            return false;
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        match tail {
            "" => None,
            t => match t.strip_prefix(':') {
                Some(p) => Some(p),
                None => return false,
            },
        }
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
        port
    };
    port.is_none_or(|p| {
        !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n != 0)
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn spec<'a>(
        name: &'a str,
        kind: &'a str,
        endpoint: &'a str,
        planes: &'a [&'a str],
        ack: &'a str,
    ) -> SinkSpec<'a> {
        SinkSpec {
            name,
            kind,
            endpoint,
            planes,
            audit_ack: ack,
        }
    }

    const SECRET_URL: &str = "https://secret-host.example:8443/tenant-path";

    #[test]
    fn the_endpoint_never_reaches_debug_or_display() {
        let s = spec("worm", "worm_s3", SECRET_URL, &["audit"], "durable");
        assert!(!format!("{s:?}").contains("secret-host"), "{s:?}");
        let set = SinkSet::configure(ScopeKind::System, &[s]).unwrap();
        let text = format!("{set:?}");
        assert!(
            !text.contains("secret-host") && text.contains("worm"),
            "{text}"
        );
        for g in set.audit_grants() {
            assert!(!format!("{g:?}").contains("secret-host"));
            assert_eq!(g.endpoint(), SECRET_URL, "the exporter still gets it");
        }
        for v in set.views() {
            assert!(!format!("{v:?}").contains("secret-host"));
        }
        // a refusal for the endpoint names its path only
        let bad = "http://secret-host.example/x";
        let r = SinkSet::configure(
            ScopeKind::System,
            &[spec("otel", "otlp", bad, &["metrics"], "none")],
        )
        .unwrap_err();
        assert_eq!(r.path(), "sinks[0].endpoint");
        for t in [format!("{r}"), format!("{r:?}")] {
            assert!(!t.contains("secret-host"), "{t}");
        }
    }

    #[test]
    fn every_sink_path_is_static_and_matches_its_index() {
        for i in 0..MAX_SINKS {
            assert_eq!(sink_path(i, SinkField::Sink), format!("sinks[{i}]"));
            assert_eq!(
                sink_path(i, SinkField::AuditAck),
                format!("sinks[{i}].audit_ack")
            );
            for f in SinkField::ALL {
                assert!(field_constraint(sink_path(i, f)).is_some(), "{i} {f:?}");
            }
        }
        assert_eq!(sink_path(MAX_SINKS, SinkField::Name), PATH_SINKS);
        assert!(field_constraint("sinks[16].name").is_none());
        assert!(field_constraint("password").is_none());
        for p in [PATH_SCHEMA, PATH_SCOPE, PATH_SINKS] {
            assert!(field_constraint(p).is_some(), "{p}");
        }
    }

    #[test]
    fn the_endpoint_rule_both_halves() {
        for ok in [
            "https://a",
            "https://worm.example:8443/a",
            "https://otel.example/v1/metrics",
            "https://[2001:db8::1]:4318/v1",
            "https://10.0.0.1:443",
            "https://h:65535",
        ] {
            assert!(endpoint_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "https://",
            "http://h",
            "grpc://h",
            "HTTPS://h",
            "https://user:pw@h/x",
            "https://user@h",
            "https://h/x?q=1",
            "https://h/x#f",
            "https://h:0",
            "https://h:65536",
            "https://h:",
            "https://h:443x",
            "https://h h",
            "https://h_x",
            "https://[::1",
            "https://[]:1",
            "https://[::1]x",
            "https://h/\u{e9}",
        ] {
            assert!(!endpoint_ok(bad), "{bad}");
        }
        let max = format!(
            "https://h/{}",
            "a".repeat(MAX_ENDPOINT_BYTES - "https://h/".len())
        );
        assert_eq!(max.len(), MAX_ENDPOINT_BYTES);
        assert!(endpoint_ok(&max));
        assert!(!endpoint_ok(&format!("{max}a")));
    }

    #[test]
    fn the_name_rule_both_halves() {
        let max = format!("a{}", "b".repeat(MAX_NAME_BYTES - 1));
        for ok in ["a", "otel-1", max.as_str()] {
            assert!(name_ok(ok), "{ok}");
        }
        let long = format!("{max}c");
        for bad in ["", "1a", "-a", "Otel", "ot_el", "ot.el", long.as_str()] {
            assert!(!name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn the_refusal_codes_are_the_registered_names() {
        let tel = include_str!("../../../../schemas/errors/tel.v1.toml");
        let mgt = include_str!("../../../../schemas/errors/mgt.v1.toml");
        assert!(tel.contains(&format!("name           = \"{CODE_UNQUALIFIED}\"")));
        assert!(mgt.contains(&format!("name           = \"{CODE_FIELD_INVALID}\"")));
        assert_eq!(
            SinkRefusal::Unqualified { index: 0 }.code(),
            CODE_UNQUALIFIED
        );
        assert_eq!(
            SinkRefusal::FieldInvalid { path: PATH_SINKS }.code(),
            CODE_FIELD_INVALID
        );
    }
}
