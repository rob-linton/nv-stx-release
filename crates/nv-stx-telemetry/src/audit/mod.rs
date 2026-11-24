//! Audit (SEAM-18 §3.5-§3.6, 0.10): the `nvstx.audit.v1` envelope and the event-kind registry.
//!
//! - [`proto`]: the protobuf mirror of `schemas/telemetry/audit-event.v1.proto`.
//! - [`kinds`]: the registry generated from `schemas/telemetry/audit-kinds.v1.toml`; [`kinds::KindName`] renders a
//!   code as its name or `unknown(<code>)`.
//! - [`encode`] and [`decode`]: the codec. A decoded event keeps its exact bytes ([`DecodedAuditEvent::bytes`]),
//!   which are what is stored, sealed and exported; a decoded event is never re-encoded.
//!
//! - [`reserve`]: the §3.9 reserve-tier classifier [`reserve::tier_of`], the one definition of the thresholds.
//!
//! - [`batch`]: the §3.8 `AuditBatch` v1 codec, the unsigned [`batch::seal`] and the reader rule
//!   [`batch::verify_chain`] (WP-D0-11 (e) slice 2b; crypto-free: the caller passes SHA-256 and checks signatures).
//!
//! The sealer itself and admission (`AuditAdmission`) are later slices (§3.7-§3.8).

pub mod batch;
pub mod kinds;
pub mod proto;
pub mod reserve;
pub mod s1;

mod envelope;
pub use envelope::{
    AuditCodecError, DecodedAuditEvent, MAX_AUDIT_REF_BYTES, MAX_CONFIGURED_PATH_BYTES,
    MAX_CONFIGURED_PATHS, MAX_DETAILS_BYTES, MAX_DIFF_BYTES, MAX_EVENT_BYTES, MAX_EVIDENCE_BYTES,
    MAX_EVIDENCE_COMMAND_BYTES, MAX_PERMISSIONS_BYTES, MAX_REASON_BYTES, SCHEMA_VERSION, decode,
    decode_audit_ref, encode, encode_audit_ref,
};
