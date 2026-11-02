//! `RpcStatus`, the coarse per-response status of `nvrpc/1` (SEAM-08 §6.1).
//!
//! The numbering is the §6.1 table, append-only. Every non-`OK` response also carries a SEAM-20 `ErrorStatus`, which
//! is authoritative for code, kind, retry and effect; the mapping to the registered `RPC_*` codes arrives with
//! `schemas/errors/rpc.v1.toml` (not yet registered).

/// SEAM-08 §6.1 status codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u32)]
pub enum RpcStatus {
    /// 0
    Ok = 0,
    /// 1: no credits.
    DeclinedOverload = 1,
    /// 2: capability, runtime or key not available here.
    DeclinedIneligible = 2,
    /// 3: instance, execution, topology, policy, config or epoch stale.
    StaleGeneration = 3,
    /// 4: capability check failed (§3.8 checks 2-5).
    CapabilityInvalid = 4,
    /// 5: scope not authorized for peer or capability.
    NamespaceMismatch = 5,
    /// 6: no common protocol major.
    VersionUnsupported = 6,
    /// 7: unknown required feature bit.
    RequiredFeatureUnknown = 7,
    /// 8: unknown method.
    MethodUnsupported = 8,
    /// 9: budget spent.
    DeadlineExceeded = 9,
    /// 10
    Cancelled = 10,
    /// 11: a mutation may or may not have committed.
    OutcomeUnknown = 11,
    /// 12: metadata quorum, namespace authority or key lease unavailable.
    AuthorityUnavailable = 12,
    /// 13: authoritative absence (never from a hint).
    NotFound = 13,
    /// 14: stale location for the pinned version.
    SourceMoved = 14,
    /// 15: permit does not match the received stream.
    PermitMismatch = 15,
    /// 16: signature, trailer, checksum or length invalid.
    PayloadInvalid = 16,
    /// 17: path not reachable or not qualified.
    TransportUnavailable = 17,
    /// 18: peer draining.
    Draining = 18,
    /// 19: lock, fence, conditional or retention guard.
    Conflict = 19,
    /// 20: windows, buffers or queues full.
    ResourceExhausted = 20,
    /// 21: malformed frame.
    ProtocolViolation = 21,
    /// 22: never reported as success.
    Internal = 22,
    /// 23: failed for a reason carried only in `ErrorStatus`; never mapped to `INTERNAL`.
    Failed = 23,
}

impl RpcStatus {
    /// Every status, in wire order.
    pub const ALL: [RpcStatus; 24] = [
        RpcStatus::Ok,
        RpcStatus::DeclinedOverload,
        RpcStatus::DeclinedIneligible,
        RpcStatus::StaleGeneration,
        RpcStatus::CapabilityInvalid,
        RpcStatus::NamespaceMismatch,
        RpcStatus::VersionUnsupported,
        RpcStatus::RequiredFeatureUnknown,
        RpcStatus::MethodUnsupported,
        RpcStatus::DeadlineExceeded,
        RpcStatus::Cancelled,
        RpcStatus::OutcomeUnknown,
        RpcStatus::AuthorityUnavailable,
        RpcStatus::NotFound,
        RpcStatus::SourceMoved,
        RpcStatus::PermitMismatch,
        RpcStatus::PayloadInvalid,
        RpcStatus::TransportUnavailable,
        RpcStatus::Draining,
        RpcStatus::Conflict,
        RpcStatus::ResourceExhausted,
        RpcStatus::ProtocolViolation,
        RpcStatus::Internal,
        RpcStatus::Failed,
    ];

    /// Decodes a wire value; an unregistered value is `None`, never `Ok`.
    pub fn from_wire(v: u32) -> Option<RpcStatus> {
        RpcStatus::ALL.iter().copied().find(|s| s.to_wire() == v)
    }

    /// The wire value.
    pub fn to_wire(self) -> u32 {
        self as u32
    }

    /// Whether this is `OK`. Only `OK` is success (SEAM-20 INV-ERR-01).
    pub fn is_ok(self) -> bool {
        self == RpcStatus::Ok
    }

    /// The §6.1 name.
    pub fn name(self) -> &'static str {
        match self {
            RpcStatus::Ok => "OK",
            RpcStatus::DeclinedOverload => "DECLINED_OVERLOAD",
            RpcStatus::DeclinedIneligible => "DECLINED_INELIGIBLE",
            RpcStatus::StaleGeneration => "STALE_GENERATION",
            RpcStatus::CapabilityInvalid => "CAPABILITY_INVALID",
            RpcStatus::NamespaceMismatch => "NAMESPACE_MISMATCH",
            RpcStatus::VersionUnsupported => "VERSION_UNSUPPORTED",
            RpcStatus::RequiredFeatureUnknown => "REQUIRED_FEATURE_UNKNOWN",
            RpcStatus::MethodUnsupported => "METHOD_UNSUPPORTED",
            RpcStatus::DeadlineExceeded => "DEADLINE_EXCEEDED",
            RpcStatus::Cancelled => "CANCELLED",
            RpcStatus::OutcomeUnknown => "OUTCOME_UNKNOWN",
            RpcStatus::AuthorityUnavailable => "AUTHORITY_UNAVAILABLE",
            RpcStatus::NotFound => "NOT_FOUND",
            RpcStatus::SourceMoved => "SOURCE_MOVED",
            RpcStatus::PermitMismatch => "PERMIT_MISMATCH",
            RpcStatus::PayloadInvalid => "PAYLOAD_INVALID",
            RpcStatus::TransportUnavailable => "TRANSPORT_UNAVAILABLE",
            RpcStatus::Draining => "DRAINING",
            RpcStatus::Conflict => "CONFLICT",
            RpcStatus::ResourceExhausted => "RESOURCE_EXHAUSTED",
            RpcStatus::ProtocolViolation => "PROTOCOL_VIOLATION",
            RpcStatus::Internal => "INTERNAL",
            RpcStatus::Failed => "FAILED",
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SEAM08: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md");

    /// The §6.1 table parsed from the seam document (the oracle): number → name.
    fn doc_table() -> Vec<(u32, String)> {
        let section = SEAM08
            .split("\n### 6.1 Status codes")
            .nth(1)
            .and_then(|s| s.split("\n### 6.2").next())
            .expect("§6.1 present");
        let mut rows = Vec::new();
        for line in section.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let (Some(num), Some(name)) = (cells.get(1), cells.get(2)) else {
                continue;
            };
            let Ok(num) = num.parse::<u32>() else {
                continue; // header and separator rows
            };
            let name = name.trim_matches('`').to_owned();
            rows.push((num, name));
        }
        rows
    }

    #[test]
    fn rpc_status_numbering_matches_seam_table() {
        let table = doc_table();
        assert_eq!(
            table.len(),
            RpcStatus::ALL.len(),
            "the table covers every status"
        );
        for (num, name) in &table {
            let s = RpcStatus::from_wire(*num).unwrap_or_else(|| panic!("{num} {name} unknown"));
            assert_eq!(s.name(), name, "{num}");
            assert_eq!(s.to_wire(), *num);
        }
        for (i, s) in RpcStatus::ALL.iter().enumerate() {
            assert_eq!(s.to_wire() as usize, i, "ALL is in wire order");
        }
        for v in 24..=1024 {
            assert_eq!(RpcStatus::from_wire(v), None, "{v}");
        }
        assert_eq!(RpcStatus::from_wire(u32::MAX), None);
        assert!(RpcStatus::Ok.is_ok());
        assert!(RpcStatus::ALL.iter().filter(|s| s.is_ok()).count() == 1);
        assert_ne!(RpcStatus::Failed, RpcStatus::Internal);
    }
}
