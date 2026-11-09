//! HELLO / HELLO_ACK: structural validation and negotiation (SEAM-08 0.2 §3.6).
//!
//! [`validate_hello`] checks every §3.6 field of a received body, in field order, and builds the SEAM-02 domain types
//! through their own constructors (nothing of SEAM-02's rules is re-implemented here). Its result, [`ValidHello`], is
//! **structurally valid and unauthenticated**: `admission_result`, the `admission_ref` lineage, the
//! `channel_binding_proof` and the `cap_key_share` are verified by SEAM-13 and SEAM-14 before a session reaches
//! `Ready`. [`negotiate_hello`] then applies the P3b-0 decisions: highest common major, features under the §5 staged
//! rollout, and the minimum of each limit. Each side calls it on the other's body, so whichever side finds a required
//! feature the other lacks sends status 7 (§3.6, §6.1).

use core::num::{NonZeroU32, NonZeroU64};

use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::{
    AdmissionGeneration, InstanceGeneration, TopologyGeneration, TrustBundleGeneration,
};
use nv_stx_types::id::{AdmissionId, InstanceId, NodeId};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};
use zeroize::Zeroize;

use crate::features::FeatureSet;
use crate::permit::{PERMIT_KEY_REF_LEN, PermitKey};
use crate::proto;
use crate::session::{
    Limits, NegotiationError, Offer, Side, Versions, agree_limits, negotiate_features,
    negotiate_major,
};
use crate::status::RpcStatus;

/// `admission_result` bound (§3.6; the same field and bound as the SEAM-15 KMS HELLO).
pub const MAX_ADMISSION_RESULT: usize = 4096;
/// `channel_binding_proof` bound: a DER ECDSA-P256-SHA256 signature (SEAM-13 §3.14; 0.9).
pub const MAX_CHANNEL_BINDING_PROOF: usize = 72;
/// `service_cert_chain` bound, all certificates together (§3.6).
pub const MAX_CERT_CHAIN: usize = 8 * 1024;
/// `cap_key_share` bound (§3.6).
pub const MAX_CAP_KEY_SHARE: usize = 256;
/// `max_early_windows` bound (D36 (c), feature bit 20): a storage worker holds at most this many windows of one PUT
/// before `Accepted`.
pub const MAX_EARLY_WINDOWS: u32 = 16;
/// `nonce` length.
pub const NONCE_LEN: usize = 32;
/// `schema_bundle_digest` length (SHA-256).
pub const DIGEST_LEN: usize = 32;
/// SEAM-02 §3.3 label length bound (`SiteName`, `RackName`, `ServerName`). The character rule is SEAM-02's.
pub const MAX_LABEL: usize = 63;
/// The SEAM-09 `TransportKind` codes this release knows (0x01-0x09). Others are ignored (§5 staged rollout).
pub const KNOWN_TRANSPORT_KINDS: core::ops::RangeInclusive<u32> = 1..=9;

/// The session transport, which decides whether HELLO carries a certificate chain and a key share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// A Unix-domain session: the chain and the key share are required.
    Uds,
    /// A mutual-TLS session: TLS supplies the chain and the exporter the key; both fields are absent.
    Mtls,
}

/// Why a HELLO or HELLO_ACK was refused. Every refusal ends the session ([`HelloError::status`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloError {
    /// A protocol version field is above `u16`.
    VersionOutOfRange,
    /// `schema_bundle_digest` is not 32 bytes.
    DigestLength,
    /// `role` (or the admitted service's role) is not `Lb` or `Storage`.
    BadRole {
        /// The code received.
        code: u32,
    },
    /// The admitted service's role differs from the HELLO `role`.
    AdmissionRoleMismatch,
    /// The two roles cannot form a session (`Lb` with `Lb`; §3.6 rule 6, 0.3).
    RolePairing,
    /// A required message field is absent.
    Missing {
        /// The field.
        field: &'static str,
    },
    /// A SEAM-02 identifier is not 16 bytes or is all-zero.
    BadId {
        /// The field.
        field: &'static str,
    },
    /// A generation is 0.
    ZeroGeneration {
        /// The field.
        field: &'static str,
    },
    /// A topology label is empty or longer than 63 bytes.
    LabelLength {
        /// The field.
        field: &'static str,
    },
    /// `admission_result` is empty or above 4 096 bytes.
    AdmissionResultLength,
    /// A limit is 0.
    ZeroLimit {
        /// The field.
        field: &'static str,
    },
    /// `payload_transports` holds code 0.
    ZeroTransportKind,
    /// `nonce` is not 32 bytes.
    NonceLength,
    /// `channel_binding_proof` is empty in a `HelloAck`'s `hello` or in a `HelloFinish`.
    MissingProof,
    /// `channel_binding_proof` is longer than [`MAX_CHANNEL_BINDING_PROOF`] (0.9).
    ProofLength,
    /// An initiator's `Hello` carries a `channel_binding_proof`; it belongs in `HelloFinish` (0.9, §3.6 rule 15).
    UnexpectedProof,
    /// On a Unix-domain session the chain is absent, holds an empty certificate or exceeds 8 KiB.
    CertChain,
    /// On a mutual-TLS session a chain is present.
    UnexpectedCertChain,
    /// On a Unix-domain session the key share is absent or above 256 bytes.
    KeyShareLength,
    /// On a mutual-TLS session a key share is present.
    UnexpectedKeyShare,
    /// `HELLO_ACK.cap_key_id` is 0.
    ZeroCapKeyId,
    /// On a `Storage` acceptor's ack to an `Lb` initiator, a permit-key field is missing, of the wrong length, or the
    /// generation is 0 (0.6, §3.6 rule 14).
    PermitKey,
    /// A permit-key field is present on any other pairing (0.6, §3.6 rule 14).
    UnexpectedPermitKey,
    /// A HELLO_ACK permit-key field (3, 4 or 5) appears more than once ([`decode_hello_ack`]).
    DuplicateField,
    /// The HELLO_ACK body is not a well-formed protobuf message.
    Undecodable,
    /// `max_early_windows` is above [`MAX_EARLY_WINDOWS`], or nonzero in a HELLO whose role is not `Storage` (D36 (c)).
    EarlyWindows,
    /// Version or feature negotiation failed.
    Negotiation(NegotiationError),
}

impl HelloError {
    /// The §6.1 status of the `SESSION_ERROR`.
    pub fn status(self) -> RpcStatus {
        match self {
            HelloError::Negotiation(e) => e.status(),
            _ => RpcStatus::ProtocolViolation,
        }
    }

    /// A stable short name (used by the golden fixtures).
    pub fn name(self) -> &'static str {
        match self {
            HelloError::VersionOutOfRange => "VersionOutOfRange",
            HelloError::DigestLength => "DigestLength",
            HelloError::BadRole { .. } => "BadRole",
            HelloError::AdmissionRoleMismatch => "AdmissionRoleMismatch",
            HelloError::RolePairing => "RolePairing",
            HelloError::Missing { .. } => "Missing",
            HelloError::BadId { .. } => "BadId",
            HelloError::ZeroGeneration { .. } => "ZeroGeneration",
            HelloError::LabelLength { .. } => "LabelLength",
            HelloError::AdmissionResultLength => "AdmissionResultLength",
            HelloError::ZeroLimit { .. } => "ZeroLimit",
            HelloError::ZeroTransportKind => "ZeroTransportKind",
            HelloError::NonceLength => "NonceLength",
            HelloError::MissingProof => "MissingProof",
            HelloError::ProofLength => "ProofLength",
            HelloError::UnexpectedProof => "UnexpectedProof",
            HelloError::CertChain => "CertChain",
            HelloError::UnexpectedCertChain => "UnexpectedCertChain",
            HelloError::KeyShareLength => "KeyShareLength",
            HelloError::UnexpectedKeyShare => "UnexpectedKeyShare",
            HelloError::ZeroCapKeyId => "ZeroCapKeyId",
            HelloError::PermitKey => "PermitKey",
            HelloError::UnexpectedPermitKey => "UnexpectedPermitKey",
            HelloError::DuplicateField => "DuplicateField",
            HelloError::Undecodable => "Undecodable",
            HelloError::EarlyWindows => "EarlyWindows",
            HelloError::Negotiation(_) => "Negotiation",
        }
    }
}

/// SEAM-11 topology, informational.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidTopology {
    /// SEAM-02 `SiteName` (length-checked; syntax applied where it is interpreted).
    pub site: String,
    /// SEAM-02 `RackName`.
    pub rack: String,
    /// SEAM-02 `ServerName`.
    pub server: String,
    /// The generation.
    pub generation: TopologyGeneration,
}

/// A structurally valid, **unauthenticated** HELLO body (see the module doc). Its `Debug` prints the lengths of
/// `admission_result`, `channel_binding_proof`, `service_cert_chain` and `cap_key_share`, never their bytes
/// (nv-stx7's #432 advisory (b)).
#[derive(Clone, PartialEq, Eq)]
pub struct ValidHello {
    /// Protocol majors and minor.
    pub versions: Versions,
    /// SHA-256 of the sender's schema bundle (logged; a mismatch at an equal minor is a build alarm, not a refusal).
    pub schema_bundle_digest: [u8; DIGEST_LEN],
    /// Supported features, as sent; read through [`Offer::from_peer`] by [`negotiate_hello`].
    pub features_supported: FeatureSet,
    /// Required features, as sent.
    pub features_required: FeatureSet,
    /// `Lb` or `Storage`.
    pub role: ServiceRole,
    /// The sender's instance.
    pub instance: InstanceRef,
    /// The sender's topology.
    pub topology: ValidTopology,
    /// SEAM-13 COSE_Sign1 admission decision (unverified here).
    pub admission_result: Vec<u8>,
    /// Names the decision in `admission_result` (lineage unverified here).
    pub admission_ref: AdmissionRef,
    /// The authorized-namespaces snapshot counter.
    pub authorized_namespaces_generation: NonZeroU64,
    /// The sender's limits.
    pub limits: Limits,
    /// The `TransportKind` codes this release knows, in the order sent; unknown codes are dropped.
    pub payload_transports: Vec<u32>,
    /// The sender's nonce.
    pub nonce: [u8; NONCE_LEN],
    /// SEAM-13 §3.14 proof (unverified here).
    pub channel_binding_proof: Vec<u8>,
    /// The trust bundle generation the sender verifies peers against.
    pub trust_bundle_generation: TrustBundleGeneration,
    /// DER certificates (Unix-domain sessions; empty on mTLS).
    pub service_cert_chain: Vec<Vec<u8>>,
    /// Ephemeral public key (Unix-domain sessions; empty on mTLS). Never logged.
    pub cap_key_share: Vec<u8>,
    /// (D36 (c), feature bit 20) The most windows a single-shot PutObject may post before `Accepted`: 0 unless the
    /// sender is a `Storage` worker, at most [`MAX_EARLY_WINDOWS`].
    pub max_early_windows: u32,
}

impl core::fmt::Debug for ValidHello {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ValidHello")
            .field("versions", &self.versions)
            .field("features_supported", &self.features_supported)
            .field("features_required", &self.features_required)
            .field("role", &self.role)
            .field("instance", &self.instance)
            .field("topology", &self.topology)
            .field("admission_result_len", &self.admission_result.len())
            .field("admission_ref", &self.admission_ref)
            .field(
                "authorized_namespaces_generation",
                &self.authorized_namespaces_generation,
            )
            .field("limits", &self.limits)
            .field("payload_transports", &self.payload_transports)
            .field(
                "channel_binding_proof_len",
                &self.channel_binding_proof.len(),
            )
            .field("trust_bundle_generation", &self.trust_bundle_generation)
            .field("service_cert_chain_len", &self.service_cert_chain.len())
            .field("cap_key_share_len", &self.cap_key_share.len())
            .field("max_early_windows", &self.max_early_windows)
            .finish_non_exhaustive()
    }
}

/// A structurally valid, unauthenticated HELLO_ACK body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidHelloAck {
    /// The acceptor's HELLO fields.
    pub hello: ValidHello,
    /// This session's capability MAC key ID.
    pub cap_key_id: NonZeroU32,
    /// This session's permit key: present exactly on a `Storage` acceptor's ack to an `Lb` initiator (0.6, §3.6
    /// rule 14). Its `Debug` redacts the key bytes.
    pub permit_key: Option<PermitKey>,
}

fn u16_field(v: u32) -> Result<u16, HelloError> {
    u16::try_from(v).map_err(|_| HelloError::VersionOutOfRange)
}

fn id16(b: &[u8], field: &'static str) -> Result<[u8; 16], HelloError> {
    <[u8; 16]>::try_from(b).map_err(|_| HelloError::BadId { field })
}

fn role(code: u32) -> Result<ServiceRole, HelloError> {
    match u16::try_from(code).ok().map(ServiceRole::from_code) {
        Some(Ok(r @ (ServiceRole::Lb | ServiceRole::Storage))) => Ok(r),
        _ => Err(HelloError::BadRole { code }),
    }
}

fn label(s: String, field: &'static str) -> Result<String, HelloError> {
    if s.is_empty() || s.len() > MAX_LABEL {
        return Err(HelloError::LabelLength { field });
    }
    Ok(s)
}

/// A `channel_binding_proof` is 1..=[`MAX_CHANNEL_BINDING_PROOF`] bytes; its signature is SEAM-13's to verify.
fn check_proof(p: &[u8]) -> Result<(), HelloError> {
    if p.is_empty() {
        return Err(HelloError::MissingProof);
    }
    if p.len() > MAX_CHANNEL_BINDING_PROOF {
        return Err(HelloError::ProofLength);
    }
    Ok(())
}

/// A structurally valid, unverified HELLO_FINISH: the initiator's proof (0.9, §3.6 rule 15). The caller verifies it
/// with SEAM-13 (`transcript_v1`, `signer_side` 1) and only then calls `machine::Session::finish_verified`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidHelloFinish {
    /// The proof, 1..=[`MAX_CHANNEL_BINDING_PROOF`] bytes.
    pub channel_binding_proof: Vec<u8>,
}

/// Decodes and checks a HELLO_FINISH body (0.9, §3.6 rule 15): a well-formed `HelloFinish` whose proof is
/// 1..=[`MAX_CHANNEL_BINDING_PROOF`] bytes. A field this release does not know is skipped, as protobuf decoding does.
pub fn validate_hello_finish(body: &[u8]) -> Result<ValidHelloFinish, HelloError> {
    let f = <proto::HelloFinish as prost::Message>::decode(body)
        .map_err(|_| HelloError::Undecodable)?;
    check_proof(&f.channel_binding_proof)?;
    Ok(ValidHelloFinish {
        channel_binding_proof: f.channel_binding_proof,
    })
}

fn nonzero_limit(v: u32, field: &'static str) -> Result<u32, HelloError> {
    if v == 0 {
        return Err(HelloError::ZeroLimit { field });
    }
    Ok(v)
}

/// Validates a received HELLO body (or the HELLO fields of a HELLO_ACK), in §3.6 field order. `sender` is the side that
/// sent these fields: an `Initiator`'s HELLO carries no `channel_binding_proof` (it travels in HELLO_FINISH), and an
/// `Acceptor`'s (inside HELLO_ACK) carries one of 1..=[`MAX_CHANNEL_BINDING_PROOF`] bytes (0.9, §3.6 rules 6 and 15).
pub fn validate_hello(
    h: proto::Hello,
    transport: Transport,
    sender: Side,
) -> Result<ValidHello, HelloError> {
    let versions = Versions {
        major_min: u16_field(h.protocol_major_min)?,
        major_max: u16_field(h.protocol_major_max)?,
        minor: u16_field(h.protocol_minor)?,
    };
    let schema_bundle_digest = <[u8; DIGEST_LEN]>::try_from(h.schema_bundle_digest.as_slice())
        .map_err(|_| HelloError::DigestLength)?;
    let features_supported = h
        .features_supported
        .map(FeatureSet::from)
        .unwrap_or_default();
    let features_required = h
        .features_required
        .map(FeatureSet::from)
        .unwrap_or_default();
    let role = role(h.role)?;

    let inst = h
        .instance
        .ok_or(HelloError::Missing { field: "instance" })?;
    let instance = InstanceRef {
        id: InstanceId::from_bytes(id16(&inst.instance_id, "instance.instance_id")?).map_err(
            |_| HelloError::BadId {
                field: "instance.instance_id",
            },
        )?,
        generation: InstanceGeneration::new(inst.generation).ok_or(HelloError::ZeroGeneration {
            field: "instance.generation",
        })?,
    };

    let topo = h
        .topology
        .ok_or(HelloError::Missing { field: "topology" })?;
    let topology = ValidTopology {
        site: label(topo.site, "topology.site")?,
        rack: label(topo.rack, "topology.rack")?,
        server: label(topo.server, "topology.server")?,
        generation: TopologyGeneration::new(topo.topology_generation).ok_or(
            HelloError::ZeroGeneration {
                field: "topology.topology_generation",
            },
        )?,
    };

    if h.admission_result.is_empty() || h.admission_result.len() > MAX_ADMISSION_RESULT {
        return Err(HelloError::AdmissionResultLength);
    }

    let adm = h.admission_ref.ok_or(HelloError::Missing {
        field: "admission_ref",
    })?;
    let admission = AdmissionId::from_bytes(id16(&adm.admission_id, "admission_ref.admission_id")?)
        .map_err(|_| HelloError::BadId {
            field: "admission_ref.admission_id",
        })?;
    let generation =
        AdmissionGeneration::new(adm.generation).ok_or(HelloError::ZeroGeneration {
            field: "admission_ref.generation",
        })?;
    let svc = adm.service.ok_or(HelloError::Missing {
        field: "admission_ref.service",
    })?;
    let node =
        NodeId::from_bytes(id16(&svc.node_id, "admission_ref.service.node_id")?).map_err(|_| {
            HelloError::BadId {
                field: "admission_ref.service.node_id",
            }
        })?;
    let admitted_role = self::role(svc.role)?;
    // §3.6 `role`: checked against the peer's admitted role; the admission reference names that role.
    if admitted_role != role {
        return Err(HelloError::AdmissionRoleMismatch);
    }
    let admission_ref = AdmissionRef {
        admission,
        generation,
        service: ServiceInstanceRef {
            node,
            role: admitted_role,
        },
    };

    let authorized_namespaces_generation = NonZeroU64::new(h.authorized_namespaces_generation)
        .ok_or(HelloError::ZeroGeneration {
            field: "authorized_namespaces_generation",
        })?;
    let limits = Limits {
        max_frame_body: nonzero_limit(h.max_frame_body, "max_frame_body")?,
        max_streams: nonzero_limit(h.max_streams, "max_streams")?,
        initial_event_credits: nonzero_limit(h.initial_event_credits, "initial_event_credits")?,
    };
    if h.payload_transports.contains(&0) {
        return Err(HelloError::ZeroTransportKind);
    }
    // §5 staged rollout: a newer peer may name a transport kind this release does not know; it is ignored.
    let payload_transports = h
        .payload_transports
        .into_iter()
        .filter(|c| KNOWN_TRANSPORT_KINDS.contains(c))
        .collect();
    let nonce =
        <[u8; NONCE_LEN]>::try_from(h.nonce.as_slice()).map_err(|_| HelloError::NonceLength)?;
    // SEAM-08 INV-RPC-18: the initiator signs only once it has the acceptor's nonce and share (SEAM-13 §3.14), so its
    // proof is never in HELLO; the acceptor's proof is in its HELLO_ACK (0.9, §3.6 rule 15)
    match sender {
        Side::Initiator if !h.channel_binding_proof.is_empty() => {
            return Err(HelloError::UnexpectedProof);
        }
        Side::Initiator => {}
        Side::Acceptor => check_proof(&h.channel_binding_proof)?,
    }
    let trust_bundle_generation = TrustBundleGeneration::new(h.trust_bundle_generation).ok_or(
        HelloError::ZeroGeneration {
            field: "trust_bundle_generation",
        },
    )?;
    match transport {
        Transport::Uds => {
            let total = h
                .service_cert_chain
                .iter()
                .fold(0usize, |n, c| n.saturating_add(c.len()));
            if h.service_cert_chain.is_empty()
                || h.service_cert_chain.iter().any(Vec::is_empty)
                || total > MAX_CERT_CHAIN
            {
                return Err(HelloError::CertChain);
            }
            if h.cap_key_share.is_empty() || h.cap_key_share.len() > MAX_CAP_KEY_SHARE {
                return Err(HelloError::KeyShareLength);
            }
        }
        Transport::Mtls => {
            if !h.service_cert_chain.is_empty() {
                return Err(HelloError::UnexpectedCertChain);
            }
            if !h.cap_key_share.is_empty() {
                return Err(HelloError::UnexpectedKeyShare);
            }
        }
    }
    // D36 (c): only a storage worker holds early windows, and never more than the bound
    if h.max_early_windows > MAX_EARLY_WINDOWS
        || (h.max_early_windows != 0 && role != ServiceRole::Storage)
    {
        return Err(HelloError::EarlyWindows);
    }
    Ok(ValidHello {
        versions,
        schema_bundle_digest,
        features_supported,
        features_required,
        role,
        instance,
        topology,
        admission_result: h.admission_result,
        admission_ref,
        authorized_namespaces_generation,
        limits,
        payload_transports,
        nonce,
        channel_binding_proof: h.channel_binding_proof,
        trust_bundle_generation,
        service_cert_chain: h.service_cert_chain,
        cap_key_share: h.cap_key_share,
        max_early_windows: h.max_early_windows,
    })
}

/// Validates a received HELLO_ACK body. `initiator` is the receiving side's own role (the ack's receiver initiated
/// the session); it decides whether the permit-key fields must be present (§3.6 rule 14).
pub fn validate_hello_ack(
    mut a: proto::HelloAck,
    transport: Transport,
    initiator: ServiceRole,
) -> Result<ValidHelloAck, HelloError> {
    let result = validate_hello_ack_fields(&mut a, transport, initiator);
    // The wire copy of the key is wiped whatever the outcome; only the validated PermitKey keeps it.
    a.permit_key.zeroize();
    result
}

/// The HELLO_ACK decode entry point (SEAM-08 0.6 §3.6 rule 14). Before the prost decode it scans the body's
/// top-level fields and refuses one in which a permit-key field (3, 4 or 5) appears more than once. prost would
/// merge a repeated `bytes` field into the same `Vec` (clear, then extend), which can reallocate and leave the first
/// copy of the key in freed heap. A malformed field encoding is `Undecodable`.
pub fn decode_hello_ack(body: &[u8]) -> Result<proto::HelloAck, HelloError> {
    let mut seen = [false; 3];
    let mut rest = body;
    while !rest.is_empty() {
        let key = read_varint(&mut rest).ok_or(HelloError::Undecodable)?;
        let field = key.checked_shr(3).unwrap_or(0);
        if (3..=5).contains(&field) {
            let slot = field
                .checked_sub(3)
                .and_then(|s| usize::try_from(s).ok())
                .ok_or(HelloError::Undecodable)?;
            let seen_slot = seen.get_mut(slot).ok_or(HelloError::Undecodable)?;
            if core::mem::replace(seen_slot, true) {
                return Err(HelloError::DuplicateField);
            }
        }
        let skip = match key & 7 {
            0 => {
                read_varint(&mut rest).ok_or(HelloError::Undecodable)?;
                0
            }
            1 => 8,
            2 => usize::try_from(read_varint(&mut rest).ok_or(HelloError::Undecodable)?)
                .map_err(|_| HelloError::Undecodable)?,
            5 => 4,
            _ => return Err(HelloError::Undecodable), // groups (3, 4) and reserved wire types
        };
        rest = rest.get(skip..).ok_or(HelloError::Undecodable)?;
    }
    <proto::HelloAck as prost::Message>::decode(body).map_err(|_| HelloError::Undecodable)
}

// A protobuf base-128 varint, at most 10 bytes; None when truncated or over-long.
fn read_varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10u32 {
        let (&byte, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(byte & 0x7F).checked_shl(i.checked_mul(7)?)?;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn validate_hello_ack_fields(
    a: &mut proto::HelloAck,
    transport: Transport,
    initiator: ServiceRole,
) -> Result<ValidHelloAck, HelloError> {
    let hello = validate_hello(
        a.hello
            .take()
            .ok_or(HelloError::Missing { field: "hello" })?,
        transport,
        Side::Acceptor,
    )?;
    let cap_key_id = NonZeroU32::new(a.cap_key_id).ok_or(HelloError::ZeroCapKeyId)?;
    // SEAM-08 OD-RPC-08: the permit key travels only from a Storage acceptor to an Lb initiator
    let permit_key = if hello.role == ServiceRole::Storage && initiator == ServiceRole::Lb {
        let key_ref = <[u8; PERMIT_KEY_REF_LEN]>::try_from(a.permit_key_ref.as_slice())
            .map_err(|_| HelloError::PermitKey)?;
        let generation = NonZeroU64::new(a.permit_key_generation).ok_or(HelloError::PermitKey)?;
        // The key bytes go straight into the zeroizing PermitKey: no key copy on the stack, and any length but
        // PERMIT_KEY_LEN (32; a 0.6-length 16-byte key included) is refused.
        Some(
            PermitKey::from_slices(&key_ref, generation, &a.permit_key)
                .ok_or(HelloError::PermitKey)?,
        )
    } else if !a.permit_key_ref.is_empty()
        || !a.permit_key.is_empty()
        || a.permit_key_generation != 0
    {
        return Err(HelloError::UnexpectedPermitKey);
    } else {
        None
    };
    Ok(ValidHelloAck {
        hello,
        cap_key_id,
        permit_key,
    })
}

/// What this side offers in its own HELLO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalHello {
    /// Our role, `Lb` or `Storage`.
    pub role: ServiceRole,
    /// Our protocol majors and minor.
    pub versions: Versions,
    /// Our feature offer (strict).
    pub offer: Offer,
    /// Our limits.
    pub limits: Limits,
}

/// The §3.6 rule 6 role pairing (0.3; nv-stx7's #432 advisory (d)): an lb session pairs `Lb` with `Storage` (C1-C3),
/// a C4 peer session pairs `Storage` with `Storage`, and `Lb` with `Lb` is never a session.
pub fn check_role_pairing(ours: ServiceRole, theirs: ServiceRole) -> Result<(), HelloError> {
    match (ours, theirs) {
        (ServiceRole::Lb, ServiceRole::Storage)
        | (ServiceRole::Storage, ServiceRole::Lb)
        | (ServiceRole::Storage, ServiceRole::Storage) => Ok(()),
        _ => Err(HelloError::RolePairing),
    }
}

/// The agreed session parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// The protocol major in use.
    pub major: u16,
    /// The enabled features.
    pub features: FeatureSet,
    /// The agreed limits.
    pub limits: Limits,
}

/// Negotiates the session from our offer and the peer's validated body (§3.6). Called by the acceptor on the HELLO
/// and by the initiator on the HELLO_ACK, so either side refuses a required feature the other lacks with status 7.
pub fn negotiate_hello(ours: &LocalHello, theirs: &ValidHello) -> Result<Negotiated, HelloError> {
    check_role_pairing(ours.role, theirs.role)?;
    let major = negotiate_major(ours.versions, theirs.versions).map_err(HelloError::Negotiation)?;
    let peer = Offer::from_peer(theirs.features_supported, theirs.features_required)
        .map_err(HelloError::Negotiation)?;
    let features = negotiate_features(ours.offer, peer).map_err(HelloError::Negotiation)?;
    Ok(Negotiated {
        major,
        features,
        limits: agree_limits(ours.limits, theirs.limits),
    })
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use crate::features::Feature;

    fn id(b: u8) -> Vec<u8> {
        vec![b; 16]
    }

    /// A valid HELLO from a storage instance over Unix-domain IPC.
    pub(crate) fn sample(transport: Transport) -> proto::Hello {
        let uds = transport == Transport::Uds;
        proto::Hello {
            protocol_major_min: 1,
            protocol_major_max: 1,
            protocol_minor: 0,
            schema_bundle_digest: vec![0xAB; 32],
            features_supported: Some(
                FeatureSet::EMPTY
                    .with(Feature::CORE_V1)
                    .with(Feature::TRANSPORT_LOCAL_OWNED)
                    .with(Feature::PERMIT_SHA256)
                    .into(),
            ),
            features_required: Some(FeatureSet::EMPTY.with(Feature::CORE_V1).into()),
            role: 3,
            instance: Some(proto::InstanceRef {
                instance_id: id(0x11),
                generation: 4,
            }),
            topology: Some(proto::Topology {
                site: "melbourne-dc1".into(),
                rack: "rack-07".into(),
                server: "storage-server-012".into(),
                topology_generation: 9,
            }),
            admission_result: vec![0xD2; 300],
            admission_ref: Some(proto::AdmissionRef {
                admission_id: id(0x22),
                generation: 2,
                service: Some(proto::ServiceInstanceRef {
                    node_id: id(0x33),
                    role: 3,
                }),
            }),
            authorized_namespaces_generation: 5,
            max_frame_body: 65_536,
            max_streams: 256,
            initial_event_credits: 16,
            payload_transports: vec![1, 9],
            nonce: vec![0x5A; 32],
            // the sample is a Storage acceptor's hello (the one a HELLO_ACK carries), so it holds a proof (0.9)
            channel_binding_proof: vec![0x77; MAX_CHANNEL_BINDING_PROOF],
            trust_bundle_generation: 3,
            service_cert_chain: if uds {
                vec![vec![0x30; 700], vec![0x30; 600]]
            } else {
                vec![]
            },
            cap_key_share: if uds { vec![0x04; 65] } else { vec![] },
            max_early_windows: 0,
        }
    }

    type Break = (&'static str, fn(&mut proto::Hello), &'static str);

    /// Each structural rule: the field broken, and the reason expected.
    fn breaks() -> Vec<Break> {
        // A typed array literal: each tuple, and each closure in it, is a coercion site to `Break`.
        let table: [Break; 29] = [
            (
                "major-above-u16",
                |h| h.protocol_major_max = 70_000,
                "VersionOutOfRange",
            ),
            (
                "minor-above-u16",
                |h| h.protocol_minor = 65_536,
                "VersionOutOfRange",
            ),
            (
                "digest-31",
                |h| h.schema_bundle_digest.truncate(31),
                "DigestLength",
            ),
            ("role-agent", |h| h.role = 1, "BadRole"),
            ("role-unknown", |h| h.role = 99, "BadRole"),
            ("no-instance", |h| h.instance = None, "Missing"),
            (
                "instance-id-15",
                |h| h.instance.as_mut().unwrap().instance_id.truncate(15),
                "BadId",
            ),
            (
                "instance-id-zero",
                |h| h.instance.as_mut().unwrap().instance_id = vec![0; 16],
                "BadId",
            ),
            (
                "instance-gen-0",
                |h| h.instance.as_mut().unwrap().generation = 0,
                "ZeroGeneration",
            ),
            ("no-topology", |h| h.topology = None, "Missing"),
            (
                "site-empty",
                |h| h.topology.as_mut().unwrap().site.clear(),
                "LabelLength",
            ),
            (
                "rack-64",
                |h| h.topology.as_mut().unwrap().rack = "r".repeat(64),
                "LabelLength",
            ),
            (
                "topology-gen-0",
                |h| h.topology.as_mut().unwrap().topology_generation = 0,
                "ZeroGeneration",
            ),
            (
                "admission-empty",
                |h| h.admission_result.clear(),
                "AdmissionResultLength",
            ),
            (
                "admission-4097",
                |h| h.admission_result = vec![1; 4097],
                "AdmissionResultLength",
            ),
            ("no-admission-ref", |h| h.admission_ref = None, "Missing"),
            (
                "admission-id-zero",
                |h| h.admission_ref.as_mut().unwrap().admission_id = vec![0; 16],
                "BadId",
            ),
            (
                "admission-gen-0",
                |h| h.admission_ref.as_mut().unwrap().generation = 0,
                "ZeroGeneration",
            ),
            (
                "no-admitted-service",
                |h| h.admission_ref.as_mut().unwrap().service = None,
                "Missing",
            ),
            (
                "node-id-17",
                |h| {
                    h.admission_ref
                        .as_mut()
                        .unwrap()
                        .service
                        .as_mut()
                        .unwrap()
                        .node_id = vec![1; 17]
                },
                "BadId",
            ),
            (
                "admitted-role-lb",
                |h| {
                    h.admission_ref
                        .as_mut()
                        .unwrap()
                        .service
                        .as_mut()
                        .unwrap()
                        .role = 2
                },
                "AdmissionRoleMismatch",
            ),
            (
                "namespaces-gen-0",
                |h| h.authorized_namespaces_generation = 0,
                "ZeroGeneration",
            ),
            ("max-frame-body-0", |h| h.max_frame_body = 0, "ZeroLimit"),
            ("max-streams-0", |h| h.max_streams = 0, "ZeroLimit"),
            (
                "event-credits-0",
                |h| h.initial_event_credits = 0,
                "ZeroLimit",
            ),
            (
                "transport-0",
                |h| h.payload_transports.push(0),
                "ZeroTransportKind",
            ),
            ("nonce-33", |h| h.nonce.push(0), "NonceLength"),
            (
                "no-proof",
                |h| h.channel_binding_proof.clear(),
                "MissingProof",
            ),
            (
                "trust-gen-0",
                |h| h.trust_bundle_generation = 0,
                "ZeroGeneration",
            ),
        ];
        table.to_vec()
    }

    #[test]
    fn every_hello_rule_has_both_halves() {
        for t in [Transport::Uds, Transport::Mtls] {
            // The permitted half.
            let v = validate_hello(sample(t), t, Side::Acceptor).expect("the sample is valid");
            assert_eq!(v.role, ServiceRole::Storage);
            assert_eq!(v.instance.generation.get(), 4);
            assert_eq!(v.payload_transports, vec![1, 9]);
            // The refused half, one field at a time.
            for (name, f, want) in breaks() {
                let mut h = sample(t);
                f(&mut h);
                let e = validate_hello(h, t, Side::Acceptor).expect_err(name);
                assert_eq!(e.name(), want, "{name} over {t:?}");
                assert_eq!(e.status(), RpcStatus::ProtocolViolation, "{name}");
            }
        }
        // Transport-specific fields.
        let uds = |f: fn(&mut proto::Hello)| {
            let mut h = sample(Transport::Uds);
            f(&mut h);
            validate_hello(h, Transport::Uds, Side::Acceptor)
                .map(|_| ())
                .map_err(HelloError::name)
        };
        assert_eq!(uds(|h| h.service_cert_chain.clear()), Err("CertChain"));
        assert_eq!(uds(|h| h.service_cert_chain.push(vec![])), Err("CertChain"));
        assert_eq!(uds(|h| h.service_cert_chain = vec![vec![1; 8192]]), Ok(()));
        assert_eq!(
            uds(|h| h.service_cert_chain = vec![vec![1; 8192], vec![1]]),
            Err("CertChain")
        );
        assert_eq!(uds(|h| h.cap_key_share.clear()), Err("KeyShareLength"));
        assert_eq!(uds(|h| h.cap_key_share = vec![4; 256]), Ok(()));
        assert_eq!(
            uds(|h| h.cap_key_share = vec![4; 257]),
            Err("KeyShareLength")
        );
        assert_eq!(uds(|h| h.admission_result = vec![1; 4096]), Ok(()));
        assert_eq!(
            uds(|h| h.topology.as_mut().unwrap().rack = "r".repeat(63)),
            Ok(())
        );
        let mtls = |f: fn(&mut proto::Hello)| {
            let mut h = sample(Transport::Mtls);
            f(&mut h);
            validate_hello(h, Transport::Mtls, Side::Acceptor)
                .map(|_| ())
                .map_err(HelloError::name)
        };
        assert_eq!(
            mtls(|h| h.service_cert_chain = vec![vec![0x30; 10]]),
            Err("UnexpectedCertChain")
        );
        assert_eq!(
            mtls(|h| h.cap_key_share = vec![4; 65]),
            Err("UnexpectedKeyShare")
        );
        // §5 staged rollout: an unknown transport kind is dropped, never refused.
        let mut h = sample(Transport::Uds);
        h.payload_transports = vec![9, 0x42, 1];
        assert_eq!(
            validate_hello(h, Transport::Uds, Side::Acceptor)
                .unwrap()
                .payload_transports,
            vec![9, 1]
        );
        // Absent feature sets are empty sets, not a refusal.
        let mut h = sample(Transport::Uds);
        h.features_supported = None;
        h.features_required = None;
        let v = validate_hello(h, Transport::Uds, Side::Acceptor).unwrap();
        assert!(v.features_supported.is_empty() && v.features_required.is_empty());
    }

    // SEAM-08 INV-RPC-18: the proof is placed by sender (0.9, §3.6 rule 15); both halves for each side and the bound
    #[test]
    fn the_proof_is_placed_by_sender() {
        for t in [Transport::Uds, Transport::Mtls] {
            let mut initiator = sample(t);
            initiator.channel_binding_proof.clear();
            // PRESERVE: an initiator's HELLO without a proof, an acceptor's with 1 and with 72 bytes.
            assert!(validate_hello(initiator.clone(), t, Side::Initiator).is_ok());
            let mut one = sample(t);
            one.channel_binding_proof = vec![0x30];
            assert!(validate_hello(one, t, Side::Acceptor).is_ok());
            assert!(validate_hello(sample(t), t, Side::Acceptor).is_ok());
            // DENY: an initiator's HELLO with a proof; an acceptor's without one or with 73 bytes.
            assert_eq!(
                validate_hello(sample(t), t, Side::Initiator),
                Err(HelloError::UnexpectedProof)
            );
            assert_eq!(
                validate_hello(initiator, t, Side::Acceptor),
                Err(HelloError::MissingProof)
            );
            let mut long = sample(t);
            long.channel_binding_proof = vec![0x30; MAX_CHANNEL_BINDING_PROOF + 1];
            assert_eq!(
                validate_hello(long, t, Side::Acceptor),
                Err(HelloError::ProofLength)
            );
        }
    }

    /// D36 (c), feature bit 20. PRESERVE: a Storage HELLO with `max_early_windows` 0, 4 and [`MAX_EARLY_WINDOWS`].
    /// DENY: one above the bound, and an Lb HELLO naming any.
    #[test]
    fn only_a_storage_hello_names_early_windows_within_the_bound() {
        for t in [Transport::Uds, Transport::Mtls] {
            let with = |k: u32, role: u32| {
                let mut h = sample(t);
                h.max_early_windows = k;
                h.role = role;
                if let Some(svc) = h.admission_ref.as_mut().and_then(|a| a.service.as_mut()) {
                    svc.role = role;
                }
                validate_hello(h, t, Side::Acceptor)
            };
            for k in [0, 4, MAX_EARLY_WINDOWS] {
                assert_eq!(with(k, 3).map(|v| v.max_early_windows), Ok(k));
            }
            assert_eq!(
                with(MAX_EARLY_WINDOWS + 1, 3).map(|_| ()),
                Err(HelloError::EarlyWindows)
            );
            assert!(with(0, 2).is_ok(), "an Lb HELLO without early windows");
            assert_eq!(with(1, 2).map(|_| ()), Err(HelloError::EarlyWindows));
            assert_eq!(
                HelloError::EarlyWindows.status(),
                RpcStatus::ProtocolViolation
            );
        }
    }

    // SEAM-08 INV-RPC-18: the initiator's proof arrives only in a well-formed HELLO_FINISH of 1..=72 bytes (0.9)
    #[test]
    fn hello_finish_bodies() {
        use prost::Message;
        let body = |proof: Vec<u8>| {
            proto::HelloFinish {
                channel_binding_proof: proof,
            }
            .encode_to_vec()
        };
        // PRESERVE: 1 and 72 bytes; an unknown field is skipped.
        assert_eq!(
            validate_hello_finish(&body(vec![0x30; 72])).map(|f| f.channel_binding_proof.len()),
            Ok(72)
        );
        assert!(validate_hello_finish(&body(vec![0x30])).is_ok());
        let unknown = [body(vec![0x30; 8]), vec![0x10, 1]].concat();
        assert!(validate_hello_finish(&unknown).is_ok());
        // DENY: empty, 73 bytes, a truncated body.
        assert_eq!(
            validate_hello_finish(&body(vec![])),
            Err(HelloError::MissingProof)
        );
        assert_eq!(
            validate_hello_finish(&body(vec![0x30; 73])),
            Err(HelloError::ProofLength)
        );
        assert_eq!(
            validate_hello_finish(&[0x0A, 5, 1]),
            Err(HelloError::Undecodable)
        );
        // Debug shows the length only.
        let shown = format!(
            "{:?}",
            proto::HelloFinish {
                channel_binding_proof: vec![0xB9; 9]
            }
        );
        assert!(
            shown.contains("channel_binding_proof_len: 9") && !shown.contains("185"),
            "{shown}"
        );
    }

    #[test]
    fn hello_ack_needs_its_hello_and_a_key_id() {
        // The sample HELLO is a Storage acceptor's; an Lb initiator receives it with the permit key (rule 14).
        let ack = |cap_key_id, hello| proto::HelloAck {
            hello,
            cap_key_id,
            permit_key_ref: vec![0x6B; 16],
            permit_key: vec![0x4B; 32],
            permit_key_generation: 1,
        };
        let lb = ServiceRole::Lb;
        let v =
            validate_hello_ack(ack(7, Some(sample(Transport::Uds))), Transport::Uds, lb).unwrap();
        assert_eq!(v.cap_key_id.get(), 7);
        assert_eq!(
            validate_hello_ack(ack(0, Some(sample(Transport::Uds))), Transport::Uds, lb),
            Err(HelloError::ZeroCapKeyId)
        );
        assert_eq!(
            validate_hello_ack(ack(7, None), Transport::Uds, lb),
            Err(HelloError::Missing { field: "hello" })
        );
        let mut bad = sample(Transport::Uds);
        bad.nonce.clear();
        assert_eq!(
            validate_hello_ack(ack(7, Some(bad)), Transport::Uds, lb),
            Err(HelloError::NonceLength)
        );
    }

    // SEAM-08 OD-RPC-08: both halves of the permit-key pairing rule (Storage -> Lb only)
    #[test]
    fn hello_ack_permit_key_pairing() {
        let ack = |key_ref: Vec<u8>, key: Vec<u8>, generation| proto::HelloAck {
            hello: Some(sample(Transport::Uds)),
            cap_key_id: 7,
            permit_key_ref: key_ref,
            permit_key: key,
            permit_key_generation: generation,
        };
        let (lb, storage) = (ServiceRole::Lb, ServiceRole::Storage);
        // PRESERVE: the Lb initiator gets the key, named by its ref and generation.
        let v =
            validate_hello_ack(ack(vec![0x6B; 16], vec![0x4B; 32], 3), Transport::Uds, lb).unwrap();
        let k = v.permit_key.expect("the Storage -> Lb ack carries the key");
        assert_eq!(k.key_ref(), &[0x6B; 16]);
        assert_eq!(k.generation().get(), 3);
        // PRESERVE: a Storage initiator (peer session) gets no key and needs none.
        let v = validate_hello_ack(ack(vec![], vec![], 0), Transport::Uds, storage).unwrap();
        assert!(v.permit_key.is_none());
        // DENY on the Storage -> Lb pairing: absent, a 0.6-length (16-byte) key, short, long, generation 0.
        for (r, k, g) in [
            (vec![], vec![], 0),
            (vec![0x6B; 16], vec![], 3),
            (vec![], vec![0x4B; 32], 3),
            (vec![0x6B; 15], vec![0x4B; 32], 3),
            (vec![0x6B; 16], vec![0x4B; 16], 3),
            (vec![0x6B; 16], vec![0x4B; 31], 3),
            (vec![0x6B; 16], vec![0x4B; 33], 3),
            (vec![0x6B; 16], vec![0x4B; 32], 0),
        ] {
            assert_eq!(
                validate_hello_ack(ack(r, k, g), Transport::Uds, lb),
                Err(HelloError::PermitKey)
            );
        }
        // DENY on a Storage -> Storage ack: any permit-key field present.
        for (r, k, g) in [
            (vec![0x6B; 16], vec![0x4B; 32], 3),
            (vec![0x6B; 16], vec![], 0),
            (vec![], vec![0x4B; 32], 0),
            (vec![], vec![], 3),
        ] {
            assert_eq!(
                validate_hello_ack(ack(r, k, g), Transport::Uds, storage),
                Err(HelloError::UnexpectedPermitKey)
            );
        }
        // The key never appears in Debug output, of the wire body or of the validated ack.
        let wire = ack(vec![0x6B; 16], vec![0x4B; 32], 3);
        let shown = format!("{wire:?}");
        assert!(
            !shown.contains("75, 75"),
            "wire Debug leaks the key: {shown}"
        );
        let v = validate_hello_ack(wire, Transport::Uds, lb).unwrap();
        let shown = format!("{v:?}");
        assert!(
            !shown.contains("75, 75"),
            "validated Debug leaks the key: {shown}"
        );
        assert!(shown.contains("<redacted>"));
    }

    // SEAM-08 OD-RPC-08: no repeated permit-key field reaches prost's merge (the #507 retroactive gate finding)
    #[test]
    fn decode_hello_ack_refuses_repeated_permit_key_fields() {
        use prost::Message;
        let ack = proto::HelloAck {
            hello: Some(sample(Transport::Uds)),
            cap_key_id: 7,
            permit_key_ref: vec![0x6B; 16],
            permit_key: vec![0x4B; 32],
            permit_key_generation: 3,
        };
        let body = ack.encode_to_vec();
        // PRESERVE: a well-formed ack decodes unchanged.
        assert_eq!(decode_hello_ack(&body), Ok(ack.clone()));
        // DENY: each permit-key field written a second time.
        for (tag, extra) in [
            (3u8, [vec![0x1A, 16], vec![0x6C; 16]].concat()),
            (4, [vec![0x22, 32], vec![0x4C; 32]].concat()),
            (5, vec![0x28, 9]),
        ] {
            let dup = [body.clone(), extra].concat();
            assert_eq!(
                decode_hello_ack(&dup),
                Err(HelloError::DuplicateField),
                "field {tag}"
            );
        }
        // PRESERVE: a repeated field outside the permit-key set (2, cap_key_id) still decodes, last value wins.
        let dup2 = [body.clone(), vec![0x10, 9]].concat();
        assert_eq!(decode_hello_ack(&dup2).map(|a| a.cap_key_id), Ok(9));
        // DENY: a truncated varint, a length past the end, and a group wire type.
        for bad in [vec![0x80], vec![0x22, 20, 1, 2], vec![0x23]] {
            assert_eq!(
                decode_hello_ack(&bad),
                Err(HelloError::Undecodable),
                "{bad:?}"
            );
        }
        // DENY: a well-formed group (start 0x4B, end 0x4C) on an unknown field 9, which a protobuf decoder would skip,
        // is refused by the scan itself: groups do not exist in proto3, so no group can hide a permit-key field.
        let grouped = [body.clone(), vec![0x4B, 0x4C]].concat();
        assert!(
            proto::HelloAck::decode(grouped.as_slice()).is_ok(),
            "prost skips it"
        );
        assert_eq!(decode_hello_ack(&grouped), Err(HelloError::Undecodable));
        assert_eq!(
            HelloError::DuplicateField.status(),
            RpcStatus::ProtocolViolation
        );
    }

    // SEAM-08 OD-RPC-08: both sides of the key length (0.8): the acceptor writes through write_to_ack, the initiator
    // decodes and validates, and the same 32-byte key comes out
    #[test]
    fn write_to_ack_round_trips_through_decode_and_validate() {
        use prost::Message;
        let key = crate::permit::PermitKey::new(
            [0x6B; 16],
            core::num::NonZeroU64::new((1 << 33) + 3).expect("nz"),
            [0x4B; 32],
        );
        // A stale key already in the ack is replaced, not appended to.
        let mut ack = proto::HelloAck {
            hello: Some(sample(Transport::Uds)),
            cap_key_id: 7,
            permit_key_ref: vec![],
            permit_key: vec![0x4C; 16],
            permit_key_generation: 0,
        };
        key.write_to_ack(&mut ack);
        assert_eq!(ack.permit_key.len(), crate::permit::PERMIT_KEY_LEN);
        assert_eq!(ack.permit_key, vec![0x4B; 32]);
        assert_eq!(ack.permit_key_ref, vec![0x6B; 16]);
        assert_eq!(ack.permit_key_generation, (1 << 33) + 3);
        // PRESERVE: the Lb side gets back an equal key.
        let decoded = decode_hello_ack(&ack.encode_to_vec()).expect("decodes");
        let v = validate_hello_ack(decoded, Transport::Uds, ServiceRole::Lb).expect("validates");
        assert_eq!(v.permit_key, Some(key));
    }

    #[test]
    fn hello_ack_wipe_secrets_empties_only_the_key() {
        // Drop calls wipe_secrets; Drop itself is not observable without unsafe code, which this crate forbids.
        let mut a = proto::HelloAck {
            hello: None,
            cap_key_id: 7,
            permit_key_ref: vec![0x6B; 16],
            permit_key: vec![0x4B; 32],
            permit_key_generation: 3,
        };
        let mut copy = a.clone();
        copy.wipe_secrets();
        assert!(copy.permit_key.is_empty());
        a.wipe_secrets();
        assert!(a.permit_key.is_empty());
        assert_eq!(
            (
                a.cap_key_id,
                a.permit_key_ref.len(),
                a.permit_key_generation
            ),
            (7, 16, 3)
        );
    }

    #[test]
    fn hello_negotiation_end_to_end() {
        let ours = LocalHello {
            role: ServiceRole::Lb,
            versions: Versions {
                major_min: 1,
                major_max: 2,
                minor: 3,
            },
            offer: Offer::new(
                FeatureSet::EMPTY
                    .with(Feature::CORE_V1)
                    .with(Feature::PERMIT_SHA256)
                    .with(Feature::RECONCILE_FENCE),
                FeatureSet::EMPTY.with(Feature::CORE_V1),
            )
            .unwrap(),
            limits: Limits {
                max_frame_body: 1 << 20,
                max_streams: 128,
                initial_event_credits: 32,
            },
        };
        let theirs =
            validate_hello(sample(Transport::Uds), Transport::Uds, Side::Acceptor).unwrap();
        let n = negotiate_hello(&ours, &theirs).unwrap();
        assert_eq!(n.major, 1);
        assert_eq!(
            n.features,
            FeatureSet::EMPTY
                .with(Feature::CORE_V1)
                .with(Feature::PERMIT_SHA256)
        );
        assert_eq!(
            n.limits,
            Limits {
                max_frame_body: 65_536,
                max_streams: 128,
                initial_event_credits: 16
            }
        );
        // A newer peer: an unknown supported bit negotiates without it; an unknown required bit is status 7.
        let mut h = sample(Transport::Uds);
        h.features_supported = Some(FeatureSet::from_bits(1 | 1 << 19).into());
        let n = negotiate_hello(
            &ours,
            &validate_hello(h, Transport::Uds, Side::Acceptor).unwrap(),
        )
        .unwrap();
        assert_eq!(n.features, FeatureSet::EMPTY.with(Feature::CORE_V1));
        let mut h = sample(Transport::Uds);
        h.features_supported = Some(FeatureSet::from_bits(1 | 1 << 19).into());
        h.features_required = Some(FeatureSet::from_bits(1 << 19).into());
        let e = negotiate_hello(
            &ours,
            &validate_hello(h, Transport::Uds, Side::Acceptor).unwrap(),
        )
        .unwrap_err();
        assert_eq!(e.status(), RpcStatus::RequiredFeatureUnknown);
        // No common major: status 6.
        let mut h = sample(Transport::Uds);
        h.protocol_major_min = 3;
        h.protocol_major_max = 3;
        let e = negotiate_hello(
            &ours,
            &validate_hello(h, Transport::Uds, Side::Acceptor).unwrap(),
        )
        .unwrap_err();
        assert_eq!(e.status(), RpcStatus::VersionUnsupported);
        // §3.6 rule 6 role pairing (0.3): an lb never pairs with an lb; storage pairs with either.
        let mut h = sample(Transport::Uds);
        h.role = 2;
        h.admission_ref
            .as_mut()
            .unwrap()
            .service
            .as_mut()
            .unwrap()
            .role = 2;
        // an lb is an initiator: its HELLO carries no proof (0.9)
        h.channel_binding_proof.clear();
        let lb_peer = validate_hello(h, Transport::Uds, Side::Initiator).unwrap();
        let e = negotiate_hello(&ours, &lb_peer).unwrap_err();
        assert_eq!(e, HelloError::RolePairing);
        assert_eq!(e.status(), RpcStatus::ProtocolViolation);
        let storage_us = LocalHello {
            role: ServiceRole::Storage,
            ..ours
        };
        assert!(
            negotiate_hello(&storage_us, &lb_peer).is_ok(),
            "lb to storage"
        );
        assert!(
            negotiate_hello(&storage_us, &theirs).is_ok(),
            "C4 storage to storage"
        );
    }

    #[test]
    fn role_pairing_table() {
        use ServiceRole::{Agent, Lb, Storage};
        assert_eq!(check_role_pairing(Lb, Storage), Ok(()));
        assert_eq!(check_role_pairing(Storage, Lb), Ok(()));
        assert_eq!(check_role_pairing(Storage, Storage), Ok(()));
        assert_eq!(check_role_pairing(Lb, Lb), Err(HelloError::RolePairing));
        assert_eq!(
            check_role_pairing(Agent, Storage),
            Err(HelloError::RolePairing)
        );
    }

    /// nv-stx7's #432 advisory (b): the redacted `Debug` shows lengths, never the bytes.
    #[test]
    fn debug_never_prints_secret_class_bytes() {
        let mut h = sample(Transport::Uds);
        h.cap_key_share = vec![0xC7; 40];
        h.channel_binding_proof = vec![0xB9; 20];
        let v = validate_hello(h, Transport::Uds, Side::Acceptor).unwrap();
        let s = format!("{v:?}");
        assert!(s.contains("cap_key_share_len: 40"), "{s}");
        assert!(s.contains("channel_binding_proof_len: 20"), "{s}");
        // A derived Debug would print the byte vectors as `[199, 199, ...` (0xC7), `[185, 185` (0xB9) and `[210, 210`
        // (0xD2, the admission result).
        for leaked in ["199, 199", "185, 185", "210, 210"] {
            assert!(!s.contains(leaked), "{leaked} in {s}");
        }
    }
}
