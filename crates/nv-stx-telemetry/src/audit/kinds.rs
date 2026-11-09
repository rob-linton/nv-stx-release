//! The audit event-kind registry (SEAM-18 §3.6, 0.10): generated from `schemas/telemetry/audit-kinds.v1.toml` by
//! `cargo xtask codegen` (generator `audit-kinds`) into `crate::generated::audit_kinds`, re-exported here.
//!
//! A kind is rendered by looking its code up here: an envelope carries no kind name, and a code this build does not
//! know renders `unknown(<code>)` and is kept (§3.5, §5).

use core::fmt;

pub use crate::generated::audit_kinds::*;

/// §3.6/§3.7 stream class of a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Namespace streams (T1, S1 forwarded into T1).
    Namespace,
    /// Infrastructure (T2).
    Infrastructure,
    /// Administrative domain (T2).
    Administrative,
    /// The node's host journal (J1).
    Node,
    /// The KMS store (K1).
    Kms,
    /// The verifier store (V1).
    Verifier,
    /// The console store (C1).
    Console,
    /// The stream of the scope the event concerns.
    PerScope,
}

impl Stream {
    /// Whether an event of this class may be admitted on the §3.7 path `kind`: namespace T1 or S1 (forwarded into T1),
    /// infrastructure T2 or S1 (the node spool), administrative T2, node J1, kms K1, verifier V1, console C1, and a
    /// per-scope kind on any.
    #[must_use]
    pub fn admits(self, kind: crate::audit::proto::StreamKind) -> bool {
        use crate::audit::proto::StreamKind as K;
        match self {
            Self::Namespace => matches!(kind, K::T1 | K::S1),
            Self::Infrastructure => matches!(kind, K::T2 | K::S1),
            Self::Administrative => kind == K::T2,
            Self::Node => kind == K::J1,
            Self::Kms => kind == K::K1,
            Self::Verifier => kind == K::V1,
            Self::Console => kind == K::C1,
            Self::PerScope => kind != K::Unspecified,
        }
    }
}

/// §3.7 requirement class of a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requirement {
    /// Pre-acknowledgment.
    A1,
    /// Begin-durable.
    A2,
    /// Per the namespace audit policy.
    Policy,
}

/// One registry row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindRow {
    /// `0xDDDDNNNN`; also the field number of the kind's `details` member.
    pub code: u32,
    /// `<domain>.<entity>.<action>`.
    pub name: &'static str,
    /// The stream classes the kind may be admitted on (one, or a set: SEAM-18 §3.6, owner ruling of 8 November 2026).
    pub streams: &'static [Stream],
    /// Requirement class.
    pub requirement: Requirement,
    /// `none`, or `<file>#<Message>`, with ` (owed)` when the owner has not published it.
    pub details_schema: &'static str,
    /// Owning seam (`SEAM-NN`).
    pub owner_seam: &'static str,
    /// Field 10 `action` may be 0 for this kind, on a `denied` outcome only: a denial before the operation could be
    /// classified (a request-head parse or endpoint-resolution refusal, or a head naming no operation the producer
    /// can classify; a SigV4 or credential denial carries its operation code, SEAM-18 §3.5). Every other kind
    /// refuses action 0.
    pub action_zero_pre_parse_denial: bool,
}

impl KindRow {
    /// Whether an event of this kind may be admitted on the §3.7 path `kind` (one of its classes admits it).
    #[must_use]
    pub fn admits(&self, kind: crate::audit::proto::StreamKind) -> bool {
        self.streams.iter().any(|s| s.admits(kind))
    }

    /// Whether this kind's `details` member is defined in `audit-event.v1.proto` (so this crate decodes it and an
    /// event of the kind must carry it).
    #[must_use]
    pub fn details_in_envelope(&self) -> bool {
        self.details_schema.starts_with("audit-event.v1.proto#")
            && !self.details_schema.ends_with(" (owed)")
    }
}

/// The registry row of `code`, if this build knows it.
#[must_use]
pub fn lookup(code: u32) -> Option<&'static KindRow> {
    KINDS.iter().find(|k| k.code == code)
}

/// A kind code as rendered: its registry name, or `unknown(0xDDDDNNNN)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindName(pub u32);

impl fmt::Display for KindName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match lookup(self.0) {
            Some(k) => f.write_str(k.name),
            None => write!(f, "unknown({:#010x})", self.0),
        }
    }
}
