//! `nvrpc/1` protobuf bodies (`schemas/rpc/v1/envelope.proto`, SEAM-08 0.2 §3.6).
//!
//! [DESIGN] interim: written by hand from the `.proto` file until an `xtask codegen` generator is registered (SEAM-01
//! §3.17; SEAM-08 §3.2 names `src/generated/`). The golden fixtures in `schemas/rpc/v1/fixtures/hello.v1/`, written by
//! an independent encoder, hold this file to the schema field by field. A decoded message is never re-encoded and
//! forwarded (§5: prost drops unknown fields).

use crate::features;

/// `FeatureSet`: bit n of `lo` is feature n, bit n of `hi` is feature 64 + n.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct FeatureSet {
    /// Bits 0-63.
    #[prost(fixed64, tag = "1")]
    pub lo: u64,
    /// Bits 64-127.
    #[prost(fixed64, tag = "2")]
    pub hi: u64,
}

impl From<features::FeatureSet> for FeatureSet {
    fn from(s: features::FeatureSet) -> FeatureSet {
        let b = s.to_bits();
        FeatureSet {
            lo: u64::try_from(b & u128::from(u64::MAX)).unwrap_or(u64::MAX),
            hi: u64::try_from(b.checked_shr(64).unwrap_or(0)).unwrap_or(u64::MAX),
        }
    }
}

impl From<FeatureSet> for features::FeatureSet {
    fn from(s: FeatureSet) -> features::FeatureSet {
        features::FeatureSet::from_bits(
            u128::from(s.hi).checked_shl(64).unwrap_or(0) | u128::from(s.lo),
        )
    }
}

/// SEAM-11 instance reference.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct InstanceRef {
    /// 16-byte SEAM-02 `InstanceId`.
    #[prost(bytes = "vec", tag = "1")]
    pub instance_id: Vec<u8>,
    /// `InstanceGeneration`, never 0.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
}

/// SEAM-02 `ServiceInstanceRef`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServiceInstanceRef {
    /// 16-byte `NodeId`.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// SEAM-02 `ServiceRole` code.
    #[prost(uint32, tag = "2")]
    pub role: u32,
}

/// SEAM-02 §3.13 `AdmissionRef`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AdmissionRef {
    /// 16-byte `AdmissionId`.
    #[prost(bytes = "vec", tag = "1")]
    pub admission_id: Vec<u8>,
    /// `AdmissionGeneration`, never 0.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    /// The admitted service instance.
    #[prost(message, optional, tag = "3")]
    pub service: Option<ServiceInstanceRef>,
}

/// SEAM-11 topology (informational).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Topology {
    /// SEAM-02 `SiteName`.
    #[prost(string, tag = "1")]
    pub site: String,
    /// SEAM-02 `RackName`.
    #[prost(string, tag = "2")]
    pub rack: String,
    /// SEAM-02 `ServerName`.
    #[prost(string, tag = "3")]
    pub server: String,
    /// `TopologyGeneration`, never 0.
    #[prost(uint64, tag = "4")]
    pub topology_generation: u64,
}

/// `HELLO` (0x01).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Hello {
    /// u16 range.
    #[prost(uint32, tag = "1")]
    pub protocol_major_min: u32,
    /// u16 range.
    #[prost(uint32, tag = "2")]
    pub protocol_major_max: u32,
    /// u16 range.
    #[prost(uint32, tag = "3")]
    pub protocol_minor: u32,
    /// 32-byte SHA-256.
    #[prost(bytes = "vec", tag = "4")]
    pub schema_bundle_digest: Vec<u8>,
    /// Supported features.
    #[prost(message, optional, tag = "5")]
    pub features_supported: Option<FeatureSet>,
    /// Required features.
    #[prost(message, optional, tag = "6")]
    pub features_required: Option<FeatureSet>,
    /// SEAM-02 `ServiceRole` code, 2 or 3.
    #[prost(uint32, tag = "7")]
    pub role: u32,
    /// The sender's instance.
    #[prost(message, optional, tag = "8")]
    pub instance: Option<InstanceRef>,
    /// The sender's topology.
    #[prost(message, optional, tag = "9")]
    pub topology: Option<Topology>,
    /// SEAM-13 COSE_Sign1 admission decision, 1-4096 bytes.
    #[prost(bytes = "vec", tag = "10")]
    pub admission_result: Vec<u8>,
    /// Names the decision in `admission_result`.
    #[prost(message, optional, tag = "11")]
    pub admission_ref: Option<AdmissionRef>,
    /// u64 snapshot counter, never 0.
    #[prost(uint64, tag = "12")]
    pub authorized_namespaces_generation: u64,
    /// Never 0.
    #[prost(uint32, tag = "13")]
    pub max_frame_body: u32,
    /// Never 0.
    #[prost(uint32, tag = "14")]
    pub max_streams: u32,
    /// Never 0.
    #[prost(uint32, tag = "15")]
    pub initial_event_credits: u32,
    /// SEAM-09 `TransportKind` codes.
    #[prost(uint32, repeated, tag = "16")]
    pub payload_transports: Vec<u32>,
    /// 32 bytes.
    #[prost(bytes = "vec", tag = "17")]
    pub nonce: Vec<u8>,
    /// SEAM-13 §3.14 proof of possession.
    #[prost(bytes = "vec", tag = "18")]
    pub channel_binding_proof: Vec<u8>,
    /// SEAM-02 `TrustBundleGeneration`, never 0.
    #[prost(uint64, tag = "19")]
    pub trust_bundle_generation: u64,
    /// DER certificates, Unix-domain sessions only.
    #[prost(bytes = "vec", repeated, tag = "20")]
    pub service_cert_chain: Vec<Vec<u8>>,
    /// Ephemeral public key, Unix-domain sessions only.
    #[prost(bytes = "vec", tag = "21")]
    pub cap_key_share: Vec<u8>,
}

/// `HELLO_ACK` (0x02).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct HelloAck {
    /// The acceptor's own HELLO fields.
    #[prost(message, optional, tag = "1")]
    pub hello: Option<Hello>,
    /// Never 0.
    #[prost(uint32, tag = "2")]
    pub cap_key_id: u32,
}

/// `GOAWAY` (0x40).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct GoAway {
    /// Highest receiver-opened stream the sender accepted; 0 = none.
    #[prost(uint64, tag = "1")]
    pub last_accepted_stream: u64,
    /// `GoAwayReason` code; 0 invalid.
    #[prost(uint32, tag = "2")]
    pub reason: u32,
    /// The sender's drain budget.
    #[prost(uint32, tag = "3")]
    pub drain_budget_ms: u32,
}

/// `PING` (0x30) and `PONG` (0x31).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Ping {
    /// Echoed by the PONG.
    #[prost(fixed64, tag = "1")]
    pub nonce: u64,
}

/// `STREAM_CREDIT` (0x21).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Credit {
    /// Control-event credits returned, at least 1.
    #[prost(uint32, tag = "1")]
    pub events: u32,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn feature_set_round_trips_through_the_wire_form() {
        for bits in [
            0u128,
            1,
            1 << 16,
            1 << 63,
            1 << 64,
            1 << 127,
            u128::MAX,
            0x1_0000_0000_0000_0001_FFFF,
        ] {
            let w = FeatureSet::from(features::FeatureSet::from_bits(bits));
            assert_eq!(features::FeatureSet::from(w).to_bits(), bits, "{bits:#x}");
        }
        let w = FeatureSet::from(features::FeatureSet::from_bits(1 | 1 << 64));
        assert_eq!((w.lo, w.hi), (1, 1), "bit 0 in lo, bit 64 in hi");
    }
}
