//! `nvkms/1` protobuf bodies (`schemas/rpc/kms/v1/session.proto` and `lease.proto`, SEAM-15 §3.12.4, §3.13,
//! §3.11.1), with a strict decoder.
//!
//! [DESIGN] interim: written by hand from the `.proto` files until an `xtask codegen` generator is registered, as
//! `nv-stx-identity::verifier_rpc` and `nv-stx-rpc::proto` do. The golden frames in
//! `schemas/rpc/kms/v1/fixtures/nvkm.v1/cases.tsv`, written by the independent encoder
//! `tools/fixture-ref/nvkm_ref.py`, hold this file to the schema field by field.
//!
//! Every body implements [`Body`]: [`Body::encode_body`] checks the fields first, so a sender never emits what a
//! receiver refuses; [`Body::decode_body`] refuses, in this order,
//! 1. a top-level field out of order or repeated when it is singular, before any field is decoded (so a key never
//!    lands in a buffer twice), and the same on the lease-material path of a `Response`;
//! 2. a body that is not a protobuf message of the type;
//! 3. a body that does not re-encode to the same bytes (an unknown field, an explicit default, a non-minimal
//!    encoding);
//! 4. a field out of its bounds or inconsistent with another, checked in field order: a zero ID, an unknown
//!    registry code (purpose, ops bit, mode, role, status, method, profile, version state), a required message
//!    missing, a length outside the field's limit.
//!
//! Values that `nv-stx-kms-proto` already models travel as their canonical bytes and are decoded by their own
//! codecs: `KeyDomain` and `KeySelector` (the §3.3 embedded DM-CBE forms) in `AcquireLease`, `KeyRef v1` in
//! `LeaseGrant.key`, and `KeyTransportReport` (struct `0x1502`) in `HelloAck.transport`.
//!
//! Lease material (`Material.working_key`) is wiped when it is dropped and never printed; every buffer the codec
//! encodes a body into is wiped too. The client moves the key into its locked arena with
//! [`LeaseGrant::take_working_key`].

use core::fmt;

use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, InstanceId, KeyAuthorityId, KeyRequestId, KmsMemberId,
    LeaseId, NamespaceId, NodeId, RecordId, TenantId,
};
use nv_stx_types::profile::{ProfileId, ProfileRef as DmProfileRef};
use nv_stx_types::scope::NamespaceScope as DmNamespaceScope;
use zeroize::Zeroizing;

use crate::envelope::WrappedDek;
use crate::frame::{DEFAULT_MAX_BODY, Flags, FrameError, FrameType, HARD_MAX_BODY};
use crate::keyref::{KeyDomain, KeyRef, KeyVersion};
use crate::lease_types::{
    AuthorityStamp as DmAuthorityStamp, KEY_TRANSPORT_REPORT_SCHEMA_VERSION, KeySelector,
    KeyTransportReport,
};
use crate::registry::{
    KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode, TransportProfile,
};
use crate::wrap_context::{SUITE_INVALID, SUITE_NONE, WrapAlg};

/// `HELLO.version.major` (SEAM-15 §5).
pub const PROTOCOL_MAJOR: u32 = 1;
/// The protocol minor this codec speaks; a higher minor carries fields this codec would refuse as unknown.
pub const PROTOCOL_MINOR: u32 = 0;
/// The `schemas/rpc/kms/features.toml` bits this codec knows: none yet, so every `required_features` bit is
/// unknown (`REQUIRED_FEATURE_UNKNOWN`) and every optional bit is ignored (SEAM-15 §5).
pub const KNOWN_FEATURES: u64 = 0;
/// Largest SEAM-13 admission result in `HELLO` (SEAM-15 §3.24).
pub const MAX_ADMISSION_RESULT: usize = 4096;
/// `Hello.software_digest`: SHA-256 of the running release.
pub const SOFTWARE_DIGEST_LEN: usize = 32;
/// `Request.trace_context`: the SEAM-18 §3.13 binary `TraceContext` v1 (as `nvrpc/1` carries it).
pub const TRACE_CONTEXT_LEN: usize = 32;
/// `Recipient.client_spki_sha256`.
pub const SPKI_SHA256_LEN: usize = 32;
/// `LeaseGrant.audit_ref`: the opaque ID of the durable KMS audit record.
pub const AUDIT_REF_LEN: usize = 16;
/// Longest `SessionError.detail` (SEAM-15 §3.12.3).
pub const MAX_SESSION_ERROR_DETAIL: usize = 256;
/// Longest `AcquireLease.reason`.
pub const MAX_REASON: usize = 64;
/// Most `HelloAck.catch_up` items; more than this is answered with `resync` instead.
pub const MAX_CATCH_UP: usize = 1024;
/// Most lease IDs in one `RevocationItem` (the `ReleaseLease`/`ConfirmLeases` limit, SEAM-15 §3.24).
pub const MAX_REVOCATION_LEASE_IDS: usize = 1024;
/// Hard limit of `Limits.max_inflight` (SEAM-15 §3.24, in-flight requests per session).
pub const MAX_INFLIGHT_HARD: u32 = 256;
/// Hard limit of `Limits.max_batch` (SEAM-15 §3.24, `IssueDekBatch` count).
pub const MAX_BATCH_HARD: u32 = 256;
/// Hard limit of `Limits.max_unwrap_batch` (SEAM-15 §3.24, `UnwrapDeks`/`RewrapEnvelopes` items).
pub const MAX_UNWRAP_BATCH_HARD: u32 = 64;
/// `Hello.node_mode` production.
pub const NODE_MODE_PRODUCTION: u32 = 1;
/// `Hello.node_mode` development.
pub const NODE_MODE_DEVELOPMENT: u32 = 2;
/// `LeaseGrant.version_state` `Active`.
pub const VERSION_STATE_ACTIVE: u32 = 1;
/// `LeaseGrant.version_state` `DecryptOnly`.
pub const VERSION_STATE_DECRYPT_ONLY: u32 = 2;
/// `Material.material_protection` `CHANNEL_ONLY`: protected by the admitted TLS channel only.
pub const MATERIAL_CHANNEL_ONLY: u32 = 1;
/// `Material.material_protection` `SEALED_TO_RECIPIENT`: reserved for the confidential layer; baseline refuses it.
pub const MATERIAL_SEALED_TO_RECIPIENT: u32 = 2;

/// `Request.body` / `Response.body` field number of a method's body: 16 + the method code (`AcquireLease` 0x0010 is
/// field 32).
pub const BODY_TAG_BASE: u32 = 16;
/// `Response.body` field of `LeaseGrant` (the `AcquireLease` answer).
const LEASE_GRANT_TAG: u32 = 32;
const LEASE_GRANT_MATERIAL_TAG: u32 = 14;
/// `Response.body` field of the `IssueDekBatch` answer (a `LeaseGrant` whose material is a `DekBatch`).
const DEK_BATCH_GRANT_TAG: u32 = 48;
/// `Response.body` field of the `UnwrapDeks` answer.
const UNWRAPPED_DEKS_TAG: u32 = 49;
/// `Material.dek_batch`.
const MATERIAL_DEK_BATCH_TAG: u32 = 2;
/// `DekBatch.items` and `UnwrapDeksResult.items` (repeated).
const ITEMS_TAG: u32 = 1;
/// A DEK is 32 bytes (SEAM-15 §3.8 "DEK size").
pub const DEK_LEN: usize = 32;
/// Longest `wrapped_dek_value` an `UnwrapDeks` item may carry (its fixed prefix, the longest wrap and the sub-TLVs;
/// the KMS decodes it strictly per item).
pub const MAX_WRAPPED_DEK_VALUE: usize = 512;

/// A method code (SEAM-15 §3.13 table).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// 0x0001.
    GetCapabilities = 0x0001,
    /// 0x0010.
    AcquireLease = 0x0010,
    /// 0x0011.
    RenewLease = 0x0011,
    /// 0x0012.
    ReleaseLease = 0x0012,
    /// 0x0013.
    ConfirmLeases = 0x0013,
    /// 0x0020.
    IssueDekBatch = 0x0020,
    /// 0x0021.
    UnwrapDeks = 0x0021,
    /// 0x0022.
    RewrapEnvelopes = 0x0022,
    /// 0x0030.
    GetVerificationKeys = 0x0030,
    /// 0x0031.
    GetKeyPolicy = 0x0031,
}

impl Method {
    /// The wire code.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The method of a wire code, or `None` for an unknown one.
    pub const fn from_code(code: u32) -> Option<Method> {
        match code {
            0x0001 => Some(Method::GetCapabilities),
            0x0010 => Some(Method::AcquireLease),
            0x0011 => Some(Method::RenewLease),
            0x0012 => Some(Method::ReleaseLease),
            0x0013 => Some(Method::ConfirmLeases),
            0x0020 => Some(Method::IssueDekBatch),
            0x0021 => Some(Method::UnwrapDeks),
            0x0022 => Some(Method::RewrapEnvelopes),
            0x0030 => Some(Method::GetVerificationKeys),
            0x0031 => Some(Method::GetKeyPolicy),
            _ => None,
        }
    }

    /// Whether this codec carries the method's request and response bodies (WP-D3-14 slice 1: `AcquireLease`;
    /// WP-M0-20 task 4c slice 2a: `IssueDekBatch` and `UnwrapDeks`; S4.3: `RewrapEnvelopes`).
    pub const fn is_carried(self) -> bool {
        matches!(
            self,
            Method::AcquireLease
                | Method::IssueDekBatch
                | Method::UnwrapDeks
                | Method::RewrapEnvelopes
        )
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Strict decoding

/// One `nvkms/1` body: its field checks and its strict encode and decode.
pub trait Body: prost::Message + Default {
    /// Top-level field numbers that may repeat (non-packed `repeated` fields); every other field appears at most
    /// once, in ascending order.
    const REPEATED: &'static [u32] = &[];

    /// The field rules, in field order.
    ///
    /// # Errors
    /// The first rule broken.
    fn check(&self) -> Result<(), FrameError>;

    /// The order scan of nested messages on a secret-bearing path (a `Response`'s lease material).
    ///
    /// # Errors
    /// [`FrameError::NotCanonical`] or [`FrameError::Undecodable`].
    fn scan_nested(_body: &[u8]) -> Result<(), FrameError> {
        Ok(())
    }

    /// The checked body bytes, in a buffer wiped on drop.
    ///
    /// # Errors
    /// The first field rule broken.
    fn encode_body(&self) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        self.check()?;
        encode_wiped(self)
    }

    /// Decodes `body` strictly (module docs, steps 1-4).
    ///
    /// # Errors
    /// The first refusal.
    fn decode_body(body: &[u8]) -> Result<Self, FrameError> {
        scan(body, Self::REPEATED)?;
        Self::scan_nested(body)?;
        let msg = Self::decode(wiped_source(body)).map_err(|_| FrameError::Undecodable)?;
        // SEAM-15 INV-KEY-25: a body that does not re-encode to the same bytes (an unknown field, a repeated
        // singular field, an explicit default) is refused, never silently normalised.
        if encode_wiped(&msg)?.as_slice() != body {
            return Err(FrameError::NotCanonical);
        }
        msg.check()?;
        Ok(msg)
    }
}

/// The owner of a decode source: wiped when the last `Bytes` view of it is dropped.
struct WipedOwner(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for WipedOwner {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// The decode source for a body. prost decodes a `bytes` field through `Buf::copy_to_bytes`, which for a plain
/// `&[u8]` copies into a temporary buffer that is freed unwiped. On a `Bytes` it is a zero-copy view, so the only
/// copies of a working key are this owner (wiped when the decode's views drop) and the field's own `Vec`, which
/// `material::Kind` wipes on drop.
fn wiped_source(body: &[u8]) -> bytes::Bytes {
    // SEAM-15 INV-KEY-12: no intermediate decode buffer of a secret body is released unwiped (§3.12.3).
    let mut owned = Zeroizing::new(Vec::with_capacity(body.len()));
    owned.extend_from_slice(body);
    bytes::Bytes::from_owner(WipedOwner(owned))
}

/// Encodes into a buffer sized up front (so it never reallocates and leaves no unwiped copy) and wiped on drop.
fn encode_wiped<M: prost::Message>(m: &M) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut out = Zeroizing::new(Vec::with_capacity(m.encoded_len()));
    m.encode(&mut *out).map_err(|_| FrameError::Undecodable)?;
    Ok(out)
}

/// Reads one base-128 varint.
fn varint(buf: &mut &[u8]) -> Option<u64> {
    let mut value: u64 = 0;
    for i in 0u32..10 {
        let (&b, rest) = buf.split_first()?;
        *buf = rest;
        value |= u64::from(b & 0x7F).checked_shl(i.checked_mul(7)?)?;
        if b & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn skip<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = buf.split_at_checked(n)?;
    *buf = rest;
    Some(head)
}

/// Walks one message's top-level fields: each field number above the previous one, or equal to it only for a
/// `repeated` field. Calls `visit` with each length-delimited field's tag and payload.
fn walk<'a>(
    mut buf: &'a [u8],
    repeated: &[u32],
    mut visit: impl FnMut(u32, &'a [u8]),
) -> Result<(), FrameError> {
    let mut last: u32 = 0;
    while !buf.is_empty() {
        let key = varint(&mut buf).ok_or(FrameError::Undecodable)?;
        let tag = key
            .checked_shr(3)
            .and_then(|t| u32::try_from(t).ok())
            .filter(|t| *t != 0)
            .ok_or(FrameError::Undecodable)?;
        if tag < last || (tag == last && !repeated.contains(&tag)) {
            return Err(FrameError::NotCanonical);
        }
        last = tag;
        match key & 7 {
            0 => {
                varint(&mut buf).ok_or(FrameError::Undecodable)?;
            }
            1 => {
                skip(&mut buf, 8).ok_or(FrameError::Undecodable)?;
            }
            2 => {
                let len = varint(&mut buf)
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(FrameError::Undecodable)?;
                let payload = skip(&mut buf, len).ok_or(FrameError::Undecodable)?;
                visit(tag, payload);
            }
            5 => {
                skip(&mut buf, 4).ok_or(FrameError::Undecodable)?;
            }
            _ => return Err(FrameError::Undecodable),
        }
    }
    Ok(())
}

fn scan(buf: &[u8], repeated: &[u32]) -> Result<(), FrameError> {
    walk(buf, repeated, |_, _| {})
}

/// The payload of the length-delimited field `tag`, after an order scan of `buf` with no repeated field.
fn singular_field(buf: &[u8], tag: u32) -> Result<Option<&[u8]>, FrameError> {
    let mut found = None;
    walk(buf, &[], |t, p| {
        if t == tag {
            found = Some(p);
        }
    })?;
    Ok(found)
}

/// The order scan of a message whose only length-delimited field is the repeated message `items` (field 1), and of
/// each item (whose fields are singular).
fn scan_items(buf: &[u8]) -> Result<(), FrameError> {
    let mut items = Vec::new();
    walk(buf, &[ITEMS_TAG], |_, p| items.push(p))?;
    items.into_iter().try_for_each(|item| scan(item, &[]))
}

/// A `bytes` value whose buffer is wiped when its last view is dropped (a DEK on its way into a frame).
pub fn wiped_bytes(secret: &[u8]) -> bytes::Bytes {
    let mut owned = Zeroizing::new(Vec::with_capacity(secret.len()));
    owned.extend_from_slice(secret);
    bytes::Bytes::from_owner(WipedOwner(owned))
}

// ---------------------------------------------------------------------------------------------------------------
// Field helpers

const fn field(name: &'static str) -> FrameError {
    FrameError::Field(name)
}

fn ensure(ok: bool, name: &'static str) -> Result<(), FrameError> {
    if ok { Ok(()) } else { Err(field(name)) }
}

/// A 16-byte, non-zero SEAM-02 ID.
fn id16<T>(
    b: &[u8],
    parse: fn([u8; 16]) -> Result<T, DomainError>,
    name: &'static str,
) -> Result<T, FrameError> {
    let a: [u8; 16] = b.try_into().map_err(|_| field(name))?;
    parse(a).map_err(|_| field(name))
}

fn cbe_bytes<T: Cbe>(v: &T) -> Vec<u8> {
    let mut w = Writer::new();
    v.encode(&mut w);
    w.into_bytes()
}

/// A DM-CBE value occupying exactly `b`.
fn cbe_exact<T: Cbe>(b: &[u8]) -> Result<T, DomainError> {
    let mut r = Reader::new(b);
    let v = T::decode(&mut r)?;
    r.finish()?;
    Ok(v)
}

fn role(code: u32, name: &'static str) -> Result<KmsClientRole, FrameError> {
    u8::try_from(code)
        .ok()
        .and_then(KmsClientRole::from_code)
        .ok_or(field(name))
}

fn release_mode(code: u32, name: &'static str) -> Result<ReleaseMode, FrameError> {
    u8::try_from(code)
        .ok()
        .and_then(ReleaseMode::from_code)
        .ok_or(field(name))
}

/// Non-empty ops, all of them defined bits and all permitted by `purpose`.
fn purpose_ops(bits: u32, purpose: KeyPurpose, name: &'static str) -> Result<KeyOps, FrameError> {
    let ops = u16::try_from(bits)
        .ok()
        .and_then(KeyOps::from_bits)
        .filter(|o| !o.is_empty() && purpose.ops().contains(*o))
        .ok_or(field(name))?;
    Ok(ops)
}

/// `public-only` is the mode of `key-record-verify` and of no other purpose (SEAM-15 §3.4, §3.6).
fn mode_fits(purpose: KeyPurpose, mode: ReleaseMode) -> bool {
    (purpose == KeyPurpose::KeyRecordVerify) == (mode == ReleaseMode::PublicOnly)
}

/// The working-key length a purpose leases (SEAM-15 §3.4 Size column, §3.24), or `None` for public-only. The KMS
/// unwraps a mode-1 working key into a slot of exactly this length, and the client lands it in one.
pub const fn working_key_len(purpose: KeyPurpose) -> Option<usize> {
    match purpose {
        KeyPurpose::ManifestAuth => Some(48),
        KeyPurpose::ObjectRecord
        | KeyPurpose::Fingerprint
        | KeyPurpose::MetadataValue
        | KeyPurpose::AuditSeal
        | KeyPurpose::BackupWrap => Some(32),
        KeyPurpose::KeyRecordVerify => None,
    }
}

fn check_version(v: Option<&ProtocolVersion>) -> Result<(), FrameError> {
    let v = v.ok_or(field("version"))?;
    // SEAM-15 INV-KEY-25: an unknown protocol version is refused, never negotiated down silently.
    if v.major != PROTOCOL_MAJOR || v.minor != PROTOCOL_MINOR {
        return Err(FrameError::VersionUnsupported);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// session.proto

/// `ProtocolVersion`.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct ProtocolVersion {
    /// 1.
    #[prost(uint32, tag = "1")]
    pub major: u32,
    /// [`PROTOCOL_MINOR`].
    #[prost(uint32, tag = "2")]
    pub minor: u32,
}

impl ProtocolVersion {
    /// The version this codec speaks.
    pub const CURRENT: ProtocolVersion = ProtocolVersion {
        major: PROTOCOL_MAJOR,
        minor: PROTOCOL_MINOR,
    };
}

/// `ProfileRef`: a SEAM-02 §3.12 profile identifier and version.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ProfileRef {
    /// `[a-z0-9-]{1,63}`.
    #[prost(string, tag = "1")]
    pub id: String,
    /// 1..=65535.
    #[prost(uint32, tag = "2")]
    pub version: u32,
}

impl ProfileRef {
    /// The wire form of a SEAM-02 `ProfileRef`.
    pub fn from_typed(p: &DmProfileRef) -> ProfileRef {
        ProfileRef {
            id: p.id.as_str().to_owned(),
            version: u32::from(p.version),
        }
    }

    /// The SEAM-02 `ProfileRef`.
    ///
    /// # Errors
    /// `Field(name)` for an invalid identifier or a version of 0 or above 65535.
    pub fn to_typed(&self, name: &'static str) -> Result<DmProfileRef, FrameError> {
        let id = self.id.parse::<ProfileId>().map_err(|_| field(name))?;
        let version = u16::try_from(self.version)
            .ok()
            .filter(|v| *v != 0)
            .ok_or(field(name))?;
        Ok(DmProfileRef { id, version })
    }
}

/// `SessionScope`: `Infrastructure` or one namespace (SEAM-15 §3.12.1, OD-KEY-06 (a)).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SessionScope {
    /// The scope.
    #[prost(oneof = "session_scope::S", tags = "1, 2")]
    pub s: Option<session_scope::S>,
}

/// `SessionScope.s`.
pub mod session_scope {
    /// The scope.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum S {
        /// Capabilities, verification keys, admission-revocation notices.
        #[prost(message, tag = "1")]
        Infrastructure(super::Infrastructure),
        /// One namespace.
        #[prost(message, tag = "2")]
        Ns(super::NamespaceScope),
    }
}

impl SessionScope {
    /// The infrastructure scope.
    pub fn infrastructure() -> SessionScope {
        SessionScope {
            s: Some(session_scope::S::Infrastructure(Infrastructure {})),
        }
    }

    /// One namespace's scope.
    pub fn namespace(ns: &DmNamespaceScope) -> SessionScope {
        SessionScope {
            s: Some(session_scope::S::Ns(NamespaceScope {
                tenant_id: ns.tenant.as_bytes().to_vec(),
                namespace_id: ns.namespace.as_bytes().to_vec(),
            })),
        }
    }

    /// `None` for `Infrastructure`, the namespace otherwise.
    ///
    /// # Errors
    /// `Field("scope")` for an absent scope or a zero or wrong-length ID.
    pub fn namespace_scope(&self) -> Result<Option<DmNamespaceScope>, FrameError> {
        match &self.s {
            None => Err(field("scope")),
            Some(session_scope::S::Infrastructure(_)) => Ok(None),
            Some(session_scope::S::Ns(ns)) => Ok(Some(DmNamespaceScope {
                tenant: id16(&ns.tenant_id, TenantId::from_bytes, "scope")?,
                namespace: id16(&ns.namespace_id, NamespaceId::from_bytes, "scope")?,
            })),
        }
    }
}

/// `Infrastructure` (no fields).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Infrastructure {}

/// `NamespaceScope`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceScope {
    /// 16-byte `TenantId`.
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    /// 16-byte `NamespaceId`.
    #[prost(bytes = "vec", tag = "2")]
    pub namespace_id: Vec<u8>,
}

/// `Hello` (frame type 0x01), the client's session opening (SEAM-15 §3.12.4).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Hello {
    /// Major 1.
    #[prost(message, optional, tag = "1")]
    pub version: Option<ProtocolVersion>,
    /// Bits the peer must know.
    #[prost(fixed64, tag = "2")]
    pub required_features: u64,
    /// Bits the peer may ignore.
    #[prost(fixed64, tag = "3")]
    pub optional_features: u64,
    /// The one scope of this session.
    #[prost(message, optional, tag = "4")]
    pub scope: Option<SessionScope>,
    /// `KmsClientRole` code.
    #[prost(uint32, tag = "5")]
    pub role: u32,
    /// 16-byte `NodeId`.
    #[prost(bytes = "vec", tag = "6")]
    pub node_id: Vec<u8>,
    /// 16-byte `InstanceId`.
    #[prost(bytes = "vec", tag = "7")]
    pub instance_id: Vec<u8>,
    /// `InstanceGeneration`, never 0.
    #[prost(uint64, tag = "8")]
    pub instance_generation: u64,
    /// SEAM-13 signed admission result, 1..=4096 bytes.
    #[prost(bytes = "vec", tag = "9")]
    pub admission_result: Vec<u8>,
    /// The transport profile the client requires for this scope.
    #[prost(message, optional, tag = "10")]
    pub transport_profile: Option<ProfileRef>,
    /// 1 production, 2 development.
    #[prost(uint32, tag = "11")]
    pub node_mode: u32,
    /// 0 in production, non-zero in development.
    #[prost(uint64, tag = "12")]
    pub development_epoch: u64,
    /// The largest body the client accepts.
    #[prost(uint32, tag = "13")]
    pub max_body: u32,
    /// SHA-256 of the running release; audit only.
    #[prost(bytes = "vec", tag = "14")]
    pub software_digest: Vec<u8>,
    /// Purposes this session will use, strictly ascending.
    #[prost(uint32, repeated, packed = "true", tag = "15")]
    pub purposes: Vec<u32>,
    /// For revocation catch-up after a reconnect.
    #[prost(uint64, tag = "16")]
    pub last_revocation_seq: u64,
}

impl Body for Hello {
    fn check(&self) -> Result<(), FrameError> {
        check_version(self.version.as_ref())?;
        // SEAM-15 INV-KEY-25: an unknown required feature bit is refused before any key is issued.
        if self.required_features & !KNOWN_FEATURES != 0 {
            return Err(FrameError::RequiredFeatureUnknown);
        }
        self.scope
            .as_ref()
            .ok_or(field("scope"))?
            .namespace_scope()?;
        role(self.role, "role")?;
        id16(&self.node_id, NodeId::from_bytes, "node_id")?;
        id16(&self.instance_id, InstanceId::from_bytes, "instance_id")?;
        ensure(self.instance_generation != 0, "instance_generation")?;
        ensure(
            (1..=MAX_ADMISSION_RESULT).contains(&self.admission_result.len()),
            "admission_result",
        )?;
        let profile = self
            .transport_profile
            .as_ref()
            .ok_or(field("transport_profile"))?
            .to_typed("transport_profile")?;
        // SEAM-15 INV-KEY-25: an unknown transport profile is refused, never defaulted.
        TransportProfile::parse(&format!("{}@{}", profile.id.as_str(), profile.version))
            .map_err(|_| field("transport_profile"))?;
        match self.node_mode {
            NODE_MODE_PRODUCTION => ensure(self.development_epoch == 0, "development_epoch")?,
            NODE_MODE_DEVELOPMENT => ensure(self.development_epoch != 0, "development_epoch")?,
            _ => return Err(field("node_mode")),
        }
        ensure(
            (DEFAULT_MAX_BODY..=HARD_MAX_BODY).contains(&self.max_body),
            "max_body",
        )?;
        ensure(
            self.software_digest.len() == SOFTWARE_DIGEST_LEN,
            "software_digest",
        )?;
        let mut prev = 0u32;
        for p in &self.purposes {
            // SEAM-15 INV-KEY-25: an unknown or unimplemented purpose is refused; the set is strictly ascending.
            let known = u16::try_from(*p)
                .ok()
                .is_some_and(|c| KeyPurpose::from_code(c).is_ok());
            ensure(known && *p > prev, "purposes")?;
            prev = *p;
        }
        Ok(())
    }
}

/// `TransportReport`: the canonical `KeyTransportReport` bytes (DM-CBE struct `0x1502`) as the server observed the
/// handshake.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TransportReport {
    /// `KeyTransportReport v2` bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub report: Vec<u8>,
}

/// `Limits`: the server's session limits.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct Limits {
    /// In-flight requests per session, 1..=256.
    #[prost(uint32, tag = "1")]
    pub max_inflight: u32,
    /// `IssueDekBatch` count, 1..=256.
    #[prost(uint32, tag = "2")]
    pub max_batch: u32,
    /// `UnwrapDeks`/`RewrapEnvelopes` items, 1..=64.
    #[prost(uint32, tag = "3")]
    pub max_unwrap_batch: u32,
    /// Policy maximum lease TTL in milliseconds, non-zero.
    #[prost(uint32, tag = "4")]
    pub max_ttl_ms: u32,
    /// The largest body the server accepts; the session's `max_body` is the smaller of this and `Hello.max_body`.
    #[prost(uint32, tag = "5")]
    pub max_body: u32,
}

impl Limits {
    fn check(&self) -> Result<(), FrameError> {
        ensure(
            (1..=MAX_INFLIGHT_HARD).contains(&self.max_inflight),
            "limits.max_inflight",
        )?;
        ensure(
            (1..=MAX_BATCH_HARD).contains(&self.max_batch),
            "limits.max_batch",
        )?;
        ensure(
            (1..=MAX_UNWRAP_BATCH_HARD).contains(&self.max_unwrap_batch),
            "limits.max_unwrap_batch",
        )?;
        ensure(self.max_ttl_ms != 0, "limits.max_ttl_ms")?;
        ensure(
            (DEFAULT_MAX_BODY..=HARD_MAX_BODY).contains(&self.max_body),
            "limits.max_body",
        )
    }
}

/// `RevocationItem`: one revoked selection (SEAM-15 §3.14 `RevocationNotice.items`), also sent as `catch_up`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RevocationItem {
    /// The scope it applies to, if narrowed to one.
    #[prost(message, optional, tag = "1")]
    pub scope: Option<SessionScope>,
    /// Revoked leases (16-byte `LeaseId`s).
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub lease_ids: Vec<Vec<u8>>,
    /// Revoked key (16-byte `KeyId`), or empty.
    #[prost(bytes = "vec", tag = "3")]
    pub key_id: Vec<u8>,
    /// Its revoked version; 0 = every version. Needs `key_id`.
    #[prost(uint64, tag = "4")]
    pub key_version: u64,
    /// The purpose it applies to; 0 = every purpose.
    #[prost(uint32, tag = "5")]
    pub purpose: u32,
    /// Revoked admission (16-byte `AdmissionId`), or empty.
    #[prost(bytes = "vec", tag = "6")]
    pub admission_id: Vec<u8>,
    /// Reason code, non-zero (the reason registry arrives with `notice.proto`).
    #[prost(uint32, tag = "7")]
    pub reason: u32,
}

impl RevocationItem {
    fn check(&self) -> Result<(), FrameError> {
        if let Some(s) = &self.scope {
            s.namespace_scope().map_err(|_| field("revocation.scope"))?;
        }
        ensure(
            self.lease_ids.len() <= MAX_REVOCATION_LEASE_IDS,
            "revocation.lease_ids",
        )?;
        for l in &self.lease_ids {
            id16(l, LeaseId::from_bytes, "revocation.lease_ids")?;
        }
        if !self.key_id.is_empty() {
            id16(
                &self.key_id,
                nv_stx_types::id::KeyId::from_bytes,
                "revocation.key_id",
            )?;
        }
        ensure(
            self.key_version == 0 || !self.key_id.is_empty(),
            "revocation.key_version",
        )?;
        if self.purpose != 0 {
            let known = u16::try_from(self.purpose)
                .ok()
                .is_some_and(|c| KeyPurpose::from_code(c).is_ok());
            ensure(known, "revocation.purpose")?;
        }
        if !self.admission_id.is_empty() {
            id16(
                &self.admission_id,
                AdmissionId::from_bytes,
                "revocation.admission_id",
            )?;
        }
        ensure(self.reason != 0, "revocation.reason")?;
        // An item must select something: a scope, leases, a key or an admission.
        ensure(
            self.scope.is_some()
                || !self.lease_ids.is_empty()
                || !self.key_id.is_empty()
                || !self.admission_id.is_empty(),
            "revocation.selector",
        )
    }
}

/// `HelloAck` (frame type 0x02), the server's answer (SEAM-15 §3.12.4).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct HelloAck {
    /// Major 1.
    #[prost(message, optional, tag = "1")]
    pub version: Option<ProtocolVersion>,
    /// Accepted feature bits; only known bits.
    #[prost(fixed64, tag = "2")]
    pub accepted_features: u64,
    /// 16-byte `KeyAuthorityId`.
    #[prost(bytes = "vec", tag = "3")]
    pub authority_id: Vec<u8>,
    /// The quorum decision the session was admitted under.
    #[prost(message, optional, tag = "4")]
    pub stamp: Option<AuthorityStamp>,
    /// As the server observed the handshake.
    #[prost(message, optional, tag = "5")]
    pub transport: Option<TransportReport>,
    /// The custody profile; equal to the report's.
    #[prost(message, optional, tag = "6")]
    pub custody_profile: Option<ProfileRef>,
    /// Session limits.
    #[prost(message, optional, tag = "7")]
    pub limits: Option<Limits>,
    /// Authority-wide revocation sequence now.
    #[prost(uint64, tag = "8")]
    pub revocation_seq: u64,
    /// Items since `Hello.last_revocation_seq`, at most [`MAX_CATCH_UP`].
    #[prost(message, repeated, tag = "9")]
    pub catch_up: Vec<RevocationItem>,
    /// The client must withdraw and re-acquire everything for this scope; `catch_up` is then empty.
    #[prost(bool, tag = "10")]
    pub resync: bool,
    /// Informational; never used to extend a lease (INV-KEY-30).
    #[prost(uint64, tag = "11")]
    pub server_time_unix_ms: u64,
}

impl HelloAck {
    /// The decoded `KeyTransportReport`.
    ///
    /// # Errors
    /// `Field("transport")` when absent or not a valid report.
    pub fn transport_report(&self) -> Result<KeyTransportReport, FrameError> {
        let t = self.transport.as_ref().ok_or(field("transport"))?;
        KeyTransportReport::from_cbe_bytes(&t.report).map_err(|_| field("transport"))
    }
}

impl Body for HelloAck {
    const REPEATED: &'static [u32] = &[9];

    fn check(&self) -> Result<(), FrameError> {
        check_version(self.version.as_ref())?;
        ensure(
            self.accepted_features & !KNOWN_FEATURES == 0,
            "accepted_features",
        )?;
        let authority = id16(
            &self.authority_id,
            KeyAuthorityId::from_bytes,
            "authority_id",
        )?;
        self.stamp.as_ref().ok_or(field("stamp"))?.to_typed()?;
        let report = self.transport_report()?;
        // A new session reports v2 (SEAM-15 0.13); the report names the authority this answer is from.
        ensure(
            report.schema_version() == KEY_TRANSPORT_REPORT_SCHEMA_VERSION
                && report.authority() == authority,
            "transport",
        )?;
        let custody = self
            .custody_profile
            .as_ref()
            .ok_or(field("custody_profile"))?
            .to_typed("custody_profile")?;
        ensure(&custody == report.custody(), "custody_profile")?;
        self.limits.as_ref().ok_or(field("limits"))?.check()?;
        ensure(self.catch_up.len() <= MAX_CATCH_UP, "catch_up")?;
        for item in &self.catch_up {
            item.check()?;
        }
        ensure(!self.resync || self.catch_up.is_empty(), "resync")
    }
}

/// `Request` (frame type 0x10): a unary call (SEAM-15 §3.13).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Request {
    /// [`Method`] code.
    #[prost(uint32, tag = "1")]
    pub method: u32,
    /// 16-byte `KeyRequestId`; a retry repeats it.
    #[prost(bytes = "vec", tag = "2")]
    pub request_id: Vec<u8>,
    /// Relative deadline in milliseconds, non-zero.
    #[prost(uint32, tag = "3")]
    pub deadline_ms: u32,
    /// SEAM-18 binary `TraceContext` v1, 32 bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub trace_context: Vec<u8>,
    /// The session's scope.
    #[prost(message, optional, tag = "5")]
    pub scope: Option<SessionScope>,
    /// The method's body, field 16 + method code.
    #[prost(oneof = "request::Body", tags = "32, 48, 49, 50")]
    pub body: Option<request::Body>,
}

/// `Request.body`.
pub mod request {
    /// A request body.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Body {
        /// `AcquireLease` (0x0010).
        #[prost(message, tag = "32")]
        AcquireLease(super::AcquireLease),
        /// `IssueDekBatch` (0x0020).
        #[prost(message, tag = "48")]
        IssueDekBatch(super::IssueDekBatch),
        /// `UnwrapDeks` (0x0021).
        #[prost(message, tag = "49")]
        UnwrapDeks(super::UnwrapDeks),
        /// `RewrapEnvelopes` (0x0022).
        #[prost(message, tag = "50")]
        RewrapEnvelopes(super::RewrapEnvelopes),
    }
}

impl Body for Request {
    fn check(&self) -> Result<(), FrameError> {
        let method = Method::from_code(self.method)
            .filter(|m| m.is_carried())
            .ok_or(FrameError::Method(self.method))?;
        id16(&self.request_id, KeyRequestId::from_bytes, "request_id")?;
        ensure(self.deadline_ms != 0, "deadline_ms")?;
        ensure(
            self.trace_context.len() == TRACE_CONTEXT_LEN,
            "trace_context",
        )?;
        let scope = self
            .scope
            .as_ref()
            .ok_or(field("scope"))?
            .namespace_scope()?;
        // A request names a key domain of the session's own namespace (SEAM-15 §3.12.1; INV-KEY-10).
        let domain = match (method, &self.body) {
            (Method::AcquireLease, Some(request::Body::AcquireLease(b))) => {
                b.check()?;
                b.domain()?
            }
            (Method::IssueDekBatch, Some(request::Body::IssueDekBatch(b))) => {
                b.check()?;
                b.domain()?
            }
            (Method::UnwrapDeks, Some(request::Body::UnwrapDeks(b))) => {
                b.check()?;
                b.domain()?
            }
            (Method::RewrapEnvelopes, Some(request::Body::RewrapEnvelopes(b))) => {
                b.check()?;
                b.domain()?
            }
            _ => return Err(field("body")),
        };
        ensure(scope.as_ref() == Some(domain.scope()), "scope")
    }
}

/// `Response` (frame type 0x11): `status` (KeyStatus) and, iff it is not OK, the authoritative SEAM-20
/// `ErrorStatus`; the method's body iff it is OK (SEAM-15 §3.13, OD-KEY-20 (a)).
#[derive(::prost::Message)]
pub struct Response {
    /// `KeyStatus` code.
    #[prost(uint32, tag = "1")]
    pub status: u32,
    /// Present iff `status` is not OK.
    #[prost(message, optional, tag = "2")]
    pub error: Option<errors::ErrorStatus>,
    /// The method's answer, field 16 + method code.
    #[prost(oneof = "response::Body", tags = "32, 48, 49, 50")]
    pub body: Option<response::Body>,
}

/// `Response.body`.
pub mod response {
    /// A response body. Not `Clone`: a lease grant may hold key material.
    #[derive(::prost::Oneof)]
    pub enum Body {
        /// `LeaseGrant`, the answer to `AcquireLease` (0x0010).
        #[prost(message, tag = "32")]
        LeaseGrant(super::LeaseGrant),
        /// The answer to `IssueDekBatch` (0x0020): the pool lease, its material the `DekBatch` (SEAM-15 §3.13
        /// `{lease_id, items[{dek, wrapped_dek_value}]}`).
        #[prost(message, tag = "48")]
        DekBatchGrant(super::LeaseGrant),
        /// The answer to `UnwrapDeks` (0x0021): one outcome per item, in request order.
        #[prost(message, tag = "49")]
        UnwrappedDeks(super::UnwrapDeksResult),
        /// The answer to `RewrapEnvelopes` (0x0022): one outcome per item, in request order; never key material.
        #[prost(message, tag = "50")]
        RewrappedEnvelopes(super::RewrapEnvelopesResult),
    }
}

impl Response {
    /// The lease grant, if this is the answer to `AcquireLease`.
    pub fn lease_grant(&self) -> Option<&LeaseGrant> {
        match &self.body {
            Some(response::Body::LeaseGrant(g)) => Some(g),
            _ => None,
        }
    }

    /// The lease grant, mutably (to take its material).
    pub fn lease_grant_mut(&mut self) -> Option<&mut LeaseGrant> {
        match &mut self.body {
            Some(response::Body::LeaseGrant(g)) => Some(g),
            _ => None,
        }
    }

    /// The pool lease of an `IssueDekBatch` answer, mutably (to take its DEKs).
    pub fn dek_batch_grant_mut(&mut self) -> Option<&mut LeaseGrant> {
        match &mut self.body {
            Some(response::Body::DekBatchGrant(g)) => Some(g),
            _ => None,
        }
    }

    /// The outcomes of an `UnwrapDeks` answer, mutably (to take their DEKs).
    pub fn unwrapped_deks_mut(&mut self) -> Option<&mut UnwrapDeksResult> {
        match &mut self.body {
            Some(response::Body::UnwrappedDeks(r)) => Some(r),
            _ => None,
        }
    }

    /// The outcomes of a `RewrapEnvelopes` answer.
    pub fn rewrapped_envelopes(&self) -> Option<&RewrapEnvelopesResult> {
        match &self.body {
            Some(response::Body::RewrappedEnvelopes(r)) => Some(r),
            _ => None,
        }
    }

    /// Whether the body carries key material (and so travels as a `SECRET_BODY` frame): a grant's material, or at
    /// least one unwrapped DEK. A rewrap answer never does: it carries wrapped DEKs only.
    pub fn carries_material(&self) -> bool {
        match &self.body {
            Some(response::Body::LeaseGrant(g) | response::Body::DekBatchGrant(g)) => {
                g.material.is_some()
            }
            Some(response::Body::UnwrappedDeks(r)) => r.items.iter().any(UnwrappedDek::is_dek),
            Some(response::Body::RewrappedEnvelopes(_)) | None => false,
        }
    }
}

impl Body for Response {
    fn check(&self) -> Result<(), FrameError> {
        let status = u8::try_from(self.status)
            .ok()
            .and_then(KeyStatus::from_code)
            .ok_or(field("status"))?;
        let ok = status == KeyStatus::Ok;
        // SEAM-15 OD-KEY-20: a refusal always carries the ErrorStatus the client acts on; a success never does.
        ensure(
            match &self.error {
                None => ok,
                Some(e) => !ok && e.code != 0,
            },
            "error",
        )?;
        match &self.body {
            None => ensure(!ok, "body"),
            Some(response::Body::LeaseGrant(g)) => {
                ensure(ok, "body")?;
                g.check()
            }
            Some(response::Body::DekBatchGrant(g)) => {
                ensure(ok, "body")?;
                g.check_dek_batch()
            }
            Some(response::Body::UnwrappedDeks(r)) => {
                ensure(ok, "body")?;
                r.check()
            }
            Some(response::Body::RewrappedEnvelopes(r)) => {
                ensure(ok, "body")?;
                r.check()
            }
        }
    }

    fn scan_nested(body: &[u8]) -> Result<(), FrameError> {
        // SEAM-15 INV-KEY-12: the order scan reaches the material before any decode, so a repeated grant or key
        // field is refused before a key byte is copied anywhere.
        if let Some(grant) = singular_field(body, LEASE_GRANT_TAG)?
            && let Some(material) = singular_field(grant, LEASE_GRANT_MATERIAL_TAG)?
        {
            scan(material, &[])?;
        }
        // the same for a DEK batch (material → batch → each item) and for each unwrapped DEK
        if let Some(grant) = singular_field(body, DEK_BATCH_GRANT_TAG)?
            && let Some(material) = singular_field(grant, LEASE_GRANT_MATERIAL_TAG)?
            && let Some(batch) = singular_field(material, MATERIAL_DEK_BATCH_TAG)?
        {
            scan_items(batch)?;
        }
        if let Some(result) = singular_field(body, UNWRAPPED_DEKS_TAG)? {
            scan_items(result)?;
        }
        Ok(())
    }
}

/// `SessionError` (frame type 0x41): the sender closes after it.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SessionError {
    /// `KeyStatus` code, not OK.
    #[prost(uint32, tag = "1")]
    pub status: u32,
    /// At most 256 bytes; never secret.
    #[prost(string, tag = "2")]
    pub detail: String,
}

impl SessionError {
    /// The session error for a refused frame, or `None` for a bad magic (closed without reply).
    pub fn for_refusal(e: &FrameError) -> Option<SessionError> {
        e.key_status().map(|s| SessionError {
            status: u32::from(s.code()),
            detail: String::new(),
        })
    }
}

impl Body for SessionError {
    fn check(&self) -> Result<(), FrameError> {
        let status = u8::try_from(self.status)
            .ok()
            .and_then(KeyStatus::from_code)
            .ok_or(field("status"))?;
        ensure(status != KeyStatus::Ok, "status")?;
        ensure(self.detail.len() <= MAX_SESSION_ERROR_DETAIL, "detail")
    }
}

// ---------------------------------------------------------------------------------------------------------------
// lease.proto

/// `AuthorityStamp` (SEAM-15 §3.11.1): term, commit index and the deciding `KmsMemberId`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuthorityStamp {
    /// Consensus term.
    #[prost(uint64, tag = "1")]
    pub term: u64,
    /// Commit index.
    #[prost(uint64, tag = "2")]
    pub commit_index: u64,
    /// 16-byte `KmsMemberId`.
    #[prost(bytes = "vec", tag = "3")]
    pub member_id: Vec<u8>,
}

impl AuthorityStamp {
    /// The wire form of a stamp.
    pub fn from_typed(s: &DmAuthorityStamp) -> AuthorityStamp {
        AuthorityStamp {
            term: s.term(),
            commit_index: s.commit_index(),
            member_id: s.member_id().as_bytes().to_vec(),
        }
    }

    /// The stamp.
    ///
    /// # Errors
    /// `Field("stamp")` for a zero or wrong-length member ID.
    pub fn to_typed(&self) -> Result<DmAuthorityStamp, FrameError> {
        Ok(DmAuthorityStamp::new(
            self.term,
            self.commit_index,
            id16(&self.member_id, KmsMemberId::from_bytes, "stamp")?,
        ))
    }
}

/// `AcquireLease` (method 0x0010, SEAM-15 §3.13).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AcquireLease {
    /// `KeyDomain`, the 50-byte embedded DM-CBE form (SEAM-15 §3.3).
    #[prost(bytes = "vec", tag = "1")]
    pub domain: Vec<u8>,
    /// `KeySelector`, the embedded DM-CBE form (2 or 26 bytes).
    #[prost(bytes = "vec", tag = "2")]
    pub selector: Vec<u8>,
    /// `KeyOps` bits: non-empty, within the purpose's ops.
    #[prost(uint32, tag = "3")]
    pub ops: u32,
    /// `ReleaseMode` code.
    #[prost(uint32, tag = "4")]
    pub mode: u32,
    /// Requested TTL in milliseconds, non-zero; the KMS clamps it (§3.13 row 9).
    #[prost(uint32, tag = "5")]
    pub requested_ttl_ms: u32,
    /// Audit reason, at most 64 bytes of `[a-z0-9._-]`, may be empty.
    #[prost(string, tag = "6")]
    pub reason: String,
}

impl AcquireLease {
    /// A request from the typed values (checked when encoded).
    pub fn new(
        domain: &KeyDomain,
        selector: &KeySelector,
        ops: KeyOps,
        mode: ReleaseMode,
        requested_ttl_ms: u32,
        reason: &str,
    ) -> AcquireLease {
        AcquireLease {
            domain: cbe_bytes(domain),
            selector: cbe_bytes(selector),
            ops: u32::from(ops.bits()),
            mode: u32::from(mode.code()),
            requested_ttl_ms,
            reason: reason.to_owned(),
        }
    }

    /// The key domain.
    ///
    /// # Errors
    /// `Field("domain")`.
    pub fn domain(&self) -> Result<KeyDomain, FrameError> {
        cbe_exact(&self.domain).map_err(|_| field("domain"))
    }

    /// The key selector.
    ///
    /// # Errors
    /// `Field("selector")`.
    pub fn selector(&self) -> Result<KeySelector, FrameError> {
        cbe_exact(&self.selector).map_err(|_| field("selector"))
    }
}

impl Body for AcquireLease {
    fn check(&self) -> Result<(), FrameError> {
        // SEAM-15 INV-KEY-25: an unknown purpose, ops bit, selector variant or mode is refused before any key is
        // issued.
        let purpose = self.domain()?.purpose();
        self.selector()?;
        purpose_ops(self.ops, purpose, "ops")?;
        let mode = release_mode(self.mode, "mode")?;
        ensure(mode_fits(purpose, mode), "mode")?;
        ensure(self.requested_ttl_ms != 0, "requested_ttl_ms")?;
        ensure(
            self.reason.len() <= MAX_REASON
                && self.reason.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                }),
            "reason",
        )
    }
}

/// `IssueDekBatch` (method 0x0020, SEAM-15 §3.13 `{domain, bep, suite, count ≤ 256}`): pool DEKs for one bucket
/// encryption profile. Not idempotent: a retry yields a new batch. The operations are `WRAP` and the mode is
/// `prewrapped-pool` by definition; the KMS picks the current version and clamps the pool lease to its policy.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IssueDekBatch {
    /// `KeyDomain`, the 50-byte embedded DM-CBE form; a purpose bound to a security domain (`object-record`).
    #[prost(bytes = "vec", tag = "1")]
    pub domain: Vec<u8>,
    /// 16-byte `BucketEncryptionProfileId` every wrap context of the batch binds.
    #[prost(bytes = "vec", tag = "2")]
    pub bep: Vec<u8>,
    /// Record encryption suite code (`ReprTag.code`); never 0x0000 or `none` (0x0201).
    #[prost(uint32, tag = "3")]
    pub suite: u32,
    /// DEKs asked for, 1..=256.
    #[prost(uint32, tag = "4")]
    pub count: u32,
}

impl IssueDekBatch {
    /// A request from the typed values (checked when encoded).
    pub fn new(
        domain: &KeyDomain,
        bep: BucketEncryptionProfileId,
        suite: u16,
        count: u16,
    ) -> IssueDekBatch {
        IssueDekBatch {
            domain: cbe_bytes(domain),
            bep: bep.as_bytes().to_vec(),
            suite: u32::from(suite),
            count: u32::from(count),
        }
    }

    /// The key domain.
    ///
    /// # Errors
    /// `Field("domain")`.
    pub fn domain(&self) -> Result<KeyDomain, FrameError> {
        cbe_exact(&self.domain).map_err(|_| field("domain"))
    }

    /// The bucket encryption profile.
    ///
    /// # Errors
    /// `Field("bep")`.
    pub fn bep(&self) -> Result<BucketEncryptionProfileId, FrameError> {
        id16(&self.bep, BucketEncryptionProfileId::from_bytes, "bep")
    }

    /// The suite code.
    ///
    /// # Errors
    /// `Field("suite")`.
    pub fn suite(&self) -> Result<u16, FrameError> {
        u16::try_from(self.suite)
            .ok()
            .filter(|s| !matches!(*s, SUITE_INVALID | SUITE_NONE))
            .ok_or(field("suite"))
    }

    /// The count.
    ///
    /// # Errors
    /// `Field("count")`.
    pub fn count(&self) -> Result<u16, FrameError> {
        u16::try_from(self.count)
            .ok()
            .filter(|c| *c != 0 && u32::from(*c) <= MAX_BATCH_HARD)
            .ok_or(field("count"))
    }
}

/// A purpose whose envelopes bind a BEP and a security domain and that wraps DEKs (SEAM-15 §3.4; `object-record`):
/// the only purposes pool batches and remote unwraps serve (SEAM-22 §3.10).
fn pool_purpose(purpose: KeyPurpose, op: KeyOps) -> bool {
    !purpose.is_namespace_wide() && purpose.ops().contains(op)
}

impl Body for IssueDekBatch {
    fn check(&self) -> Result<(), FrameError> {
        // SEAM-15 INV-KEY-25: an unknown purpose, a `none` suite or a count out of bounds is refused before any key
        // is issued; SEAM-15 INV-KEY-01: a `none` bucket never asks for payload keys.
        ensure(
            pool_purpose(self.domain()?.purpose(), KeyOps::WRAP),
            "domain",
        )?;
        self.bep()?;
        self.suite()?;
        self.count()?;
        Ok(())
    }
}

/// `UnwrapDeks` (method 0x0021, SEAM-15 §3.13 `{domain, items[≤64]{bep, key_context[40], wrapped_dek_value,
/// record_id}}`). Safe to repeat. The KMS checks each item against its own records (SEAM-22 §3.10 "Remote unwrap");
/// this codec checks only the fixed sizes, so an item's malformed envelope is that item's refusal, not the request's.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UnwrapDeks {
    /// `KeyDomain`, the 50-byte embedded DM-CBE form; a purpose bound to a security domain (`object-record`).
    #[prost(bytes = "vec", tag = "1")]
    pub domain: Vec<u8>,
    /// 1..=64 items, in order.
    #[prost(message, repeated, tag = "2")]
    pub items: Vec<UnwrapItem>,
}

/// One `UnwrapDeks` item: the record's envelope as the client read it.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UnwrapItem {
    /// 16-byte `BucketEncryptionProfileId` the client names.
    #[prost(bytes = "vec", tag = "1")]
    pub bep: Vec<u8>,
    /// The record's KEY_CONTEXT value, 40 bytes (SEAM-15 §3.7.1).
    #[prost(bytes = "vec", tag = "2")]
    pub key_context: Vec<u8>,
    /// The record's WRAPPED_DEK value (SEAM-15 §3.7.1, §3.7.4), 1..=512 bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub wrapped_dek_value: Vec<u8>,
    /// 16-byte `RecordId` of the record (carried for the KMS audit record).
    #[prost(bytes = "vec", tag = "4")]
    pub record_id: Vec<u8>,
}

impl UnwrapDeks {
    /// The key domain.
    ///
    /// # Errors
    /// `Field("domain")`.
    pub fn domain(&self) -> Result<KeyDomain, FrameError> {
        cbe_exact(&self.domain).map_err(|_| field("domain"))
    }
}

impl UnwrapItem {
    /// The item's typed values: BEP, KEY_CONTEXT, WRAPPED_DEK value, record ID.
    ///
    /// # Errors
    /// The first field out of bounds.
    #[allow(clippy::type_complexity)]
    pub fn parts(
        &self,
    ) -> Result<(BucketEncryptionProfileId, [u8; 40], &[u8], RecordId), FrameError> {
        let bep = id16(&self.bep, BucketEncryptionProfileId::from_bytes, "item.bep")?;
        let kc = <[u8; 40]>::try_from(self.key_context.as_slice())
            .map_err(|_| field("item.key_context"))?;
        ensure(
            !self.wrapped_dek_value.is_empty()
                && self.wrapped_dek_value.len() <= MAX_WRAPPED_DEK_VALUE,
            "item.wrapped_dek_value",
        )?;
        let record = id16(&self.record_id, RecordId::from_bytes, "item.record_id")?;
        Ok((bep, kc, &self.wrapped_dek_value, record))
    }
}

impl Body for UnwrapDeks {
    const REPEATED: &'static [u32] = &[2];

    fn check(&self) -> Result<(), FrameError> {
        ensure(
            pool_purpose(self.domain()?.purpose(), KeyOps::UNWRAP),
            "domain",
        )?;
        ensure(
            !self.items.is_empty()
                && u32::try_from(self.items.len()).is_ok_and(|n| n <= MAX_UNWRAP_BATCH_HARD),
            "items",
        )?;
        self.items.iter().try_for_each(|i| i.parts().map(|_| ()))
    }
}

/// `RewrapEnvelopes` (method 0x0022, SEAM-15 §3.13 `{domain, to_version, items[≤64]{key_context, wrapped_dek_value}}`;
/// SEAM-22 §3.10 "Same-profile rewrap"). Safe to repeat. As for `UnwrapDeks`, the KMS checks each item against its own
/// records and this codec checks only the fixed sizes, so an item's malformed envelope is that item's refusal.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RewrapEnvelopes {
    /// `KeyDomain`, the 50-byte embedded DM-CBE form; a purpose bound to a security domain (`object-record`).
    #[prost(bytes = "vec", tag = "1")]
    pub domain: Vec<u8>,
    /// The version of each item's key the DEKs move to, non-zero.
    #[prost(uint64, tag = "2")]
    pub to_version: u64,
    /// 1..=64 items, in order.
    #[prost(message, repeated, tag = "3")]
    pub items: Vec<RewrapItem>,
}

/// One `RewrapEnvelopes` item: a record's envelope as the client read it.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RewrapItem {
    /// The record's KEY_CONTEXT value, 40 bytes (SEAM-15 §3.7.1); a rewrap leaves it unchanged.
    #[prost(bytes = "vec", tag = "1")]
    pub key_context: Vec<u8>,
    /// The WRAPPED_DEK value to rewrap (SEAM-15 §3.7.1, §3.7.4), 1..=512 bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub wrapped_dek_value: Vec<u8>,
}

impl RewrapEnvelopes {
    /// The key domain.
    ///
    /// # Errors
    /// `Field("domain")`.
    pub fn domain(&self) -> Result<KeyDomain, FrameError> {
        cbe_exact(&self.domain).map_err(|_| field("domain"))
    }

    /// The target version.
    ///
    /// # Errors
    /// `Field("to_version")` for 0.
    pub fn to_version(&self) -> Result<KeyVersion, FrameError> {
        KeyVersion::new(self.to_version).map_err(|_| field("to_version"))
    }
}

impl RewrapItem {
    /// The item's typed values: KEY_CONTEXT, WRAPPED_DEK value.
    ///
    /// # Errors
    /// The first field out of bounds.
    pub fn parts(&self) -> Result<([u8; 40], &[u8]), FrameError> {
        let kc = <[u8; 40]>::try_from(self.key_context.as_slice())
            .map_err(|_| field("item.key_context"))?;
        ensure(
            !self.wrapped_dek_value.is_empty()
                && self.wrapped_dek_value.len() <= MAX_WRAPPED_DEK_VALUE,
            "item.wrapped_dek_value",
        )?;
        Ok((kc, &self.wrapped_dek_value))
    }
}

impl Body for RewrapEnvelopes {
    const REPEATED: &'static [u32] = &[3];

    fn check(&self) -> Result<(), FrameError> {
        // SEAM-15 INV-KEY-25: a namespace-wide purpose, a zero target version or an item count out of bounds is
        // refused before the KMS reads any record; the KMS unwraps the source and wraps the target (WRAP | UNWRAP)
        ensure(
            pool_purpose(self.domain()?.purpose(), KeyOps::WRAP.union(KeyOps::UNWRAP)),
            "domain",
        )?;
        self.to_version()?;
        ensure(
            !self.items.is_empty()
                && u32::try_from(self.items.len()).is_ok_and(|n| n <= MAX_UNWRAP_BATCH_HARD),
            "items",
        )?;
        self.items.iter().try_for_each(|i| i.parts().map(|_| ()))
    }
}

/// `Recipient`: the recipient evidence a grant is bound to; equal to the session's mTLS identity (SEAM-15 §3.11.1).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Recipient {
    /// 16-byte `NodeId`.
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    /// `KmsClientRole` code.
    #[prost(uint32, tag = "2")]
    pub role: u32,
    /// 16-byte `InstanceId`.
    #[prost(bytes = "vec", tag = "3")]
    pub instance_id: Vec<u8>,
    /// `InstanceGeneration`, never 0.
    #[prost(uint64, tag = "4")]
    pub instance_generation: u64,
    /// 16-byte `AdmissionId`.
    #[prost(bytes = "vec", tag = "5")]
    pub admission_id: Vec<u8>,
    /// SHA-256 of the client certificate's SPKI (INV-KEY-05).
    #[prost(bytes = "vec", tag = "6")]
    pub client_spki_sha256: Vec<u8>,
}

impl Recipient {
    fn check(&self) -> Result<(), FrameError> {
        id16(&self.node_id, NodeId::from_bytes, "recipient.node_id")?;
        role(self.role, "recipient.role")?;
        id16(
            &self.instance_id,
            InstanceId::from_bytes,
            "recipient.instance_id",
        )?;
        ensure(
            self.instance_generation != 0,
            "recipient.instance_generation",
        )?;
        id16(
            &self.admission_id,
            AdmissionId::from_bytes,
            "recipient.admission_id",
        )?;
        ensure(
            self.client_spki_sha256.len() == SPKI_SHA256_LEN,
            "recipient.client_spki_sha256",
        )
    }
}

/// `Material`: the released key (SEAM-15 §3.13). Not `Clone`; the key bytes are wiped on drop and never printed.
#[derive(::prost::Message)]
#[prost(skip_debug)]
pub struct Material {
    /// The material; field 3 (`PublicKeySet`) is reserved for its method.
    #[prost(oneof = "material::Kind", tags = "1, 2")]
    pub kind: Option<material::Kind>,
    /// [`MATERIAL_CHANNEL_ONLY`]; [`MATERIAL_SEALED_TO_RECIPIENT`] is refused by baseline builds.
    #[prost(uint32, tag = "4")]
    pub material_protection: u32,
}

/// `Material.kind`.
pub mod material {
    /// The material. Wiped on drop.
    #[derive(::prost::Oneof)]
    #[prost(skip_debug)]
    pub enum Kind {
        /// A leased working key: 32 bytes, or 48 for `manifest-auth`.
        #[prost(bytes = "vec", tag = "1")]
        WorkingKey(Vec<u8>),
        /// The pool DEKs of an `IssueDekBatch` answer.
        #[prost(message, tag = "2")]
        DekBatch(super::DekBatch),
    }

    impl Drop for Kind {
        fn drop(&mut self) {
            // SEAM-15 INV-KEY-12: every copy of a working key this codec decoded is wiped when it is dropped,
            // including on a refused body and an error path. A batch's DEKs are views of a buffer wiped when the
            // last view drops (`DekItem`).
            match self {
                Kind::WorkingKey(k) => zeroize::Zeroize::zeroize(k),
                Kind::DekBatch(_) => {}
            }
        }
    }

    impl core::fmt::Debug for Kind {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            // SEAM-15 INV-KEY-27: key bytes never reach a log; the length only.
            match self {
                Kind::WorkingKey(k) => write!(f, "WorkingKey({} bytes)", k.len()),
                Kind::DekBatch(b) => write!(f, "DekBatch({} items)", b.items.len()),
            }
        }
    }
}

/// `DekBatch`: the pool DEKs of an `IssueDekBatch` answer, in order (SEAM-15 §3.13).
#[derive(::prost::Message)]
#[prost(skip_debug)]
pub struct DekBatch {
    /// 1..=256 items.
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<DekItem>,
}

/// One pool DEK and its WRAPPED_DEK value. Not `Clone`; `dek` is a view of a buffer that is wiped when its last view
/// is dropped (decoded from the wiped frame source, or built with [`wiped_bytes`]), and `Debug` never prints it.
#[derive(::prost::Message)]
#[prost(skip_debug)]
pub struct DekItem {
    /// The DEK, 32 bytes.
    #[prost(bytes = "bytes", tag = "1")]
    pub dek: bytes::Bytes,
    /// Its WRAPPED_DEK value (SEAM-15 §3.7.1): `aes256-kwp-ctx-v1` under the pool lease's key, `RELEASE_MODE`
    /// `prewrapped-pool`. Not secret.
    #[prost(bytes = "vec", tag = "2")]
    pub wrapped_dek_value: Vec<u8>,
}

impl fmt::Debug for DekBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-15 INV-KEY-27: the count only
        write!(f, "DekBatch({} items)", self.items.len())
    }
}

impl fmt::Debug for DekItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-15 INV-KEY-27: never a DEK byte
        f.debug_struct("DekItem")
            .field("dek", &format_args!("<{} bytes>", self.dek.len()))
            .field("wrapped_dek_value", &self.wrapped_dek_value.len())
            .finish()
    }
}

/// The answer to `UnwrapDeks` (SEAM-15 §3.13 `{items[{dek or status}]}`): one outcome per item, in request order.
#[derive(::prost::Message)]
#[prost(skip_debug)]
pub struct UnwrapDeksResult {
    /// 1..=64 outcomes.
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<UnwrappedDek>,
}

/// One `UnwrapDeks` outcome: the DEK, or the item's refusal status.
#[derive(::prost::Message)]
#[prost(skip_debug)]
pub struct UnwrappedDek {
    /// The outcome.
    #[prost(oneof = "unwrapped_dek::Outcome", tags = "1, 2")]
    pub outcome: Option<unwrapped_dek::Outcome>,
}

/// `UnwrappedDek.outcome`.
pub mod unwrapped_dek {
    /// The DEK (a view of a wiped buffer, as `DekItem.dek`) or the item's `KeyStatus` (never OK).
    #[derive(::prost::Oneof)]
    #[prost(skip_debug)]
    pub enum Outcome {
        /// The DEK, 32 bytes.
        #[prost(bytes = "bytes", tag = "1")]
        Dek(bytes::Bytes),
        /// The item's refusal (`KeyStatus` code, not OK).
        #[prost(uint32, tag = "2")]
        Status(u32),
    }
}

impl UnwrappedDek {
    /// Whether this outcome is a DEK.
    pub fn is_dek(&self) -> bool {
        matches!(self.outcome, Some(unwrapped_dek::Outcome::Dek(_)))
    }
}

impl fmt::Debug for UnwrapDeksResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(&self.items).finish()
    }
}

impl fmt::Debug for UnwrappedDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-15 INV-KEY-27: never a DEK byte
        match &self.outcome {
            Some(unwrapped_dek::Outcome::Dek(d)) => write!(f, "Dek(<{} bytes>)", d.len()),
            Some(unwrapped_dek::Outcome::Status(s)) => write!(f, "Status({s})"),
            None => f.write_str("None"),
        }
    }
}

impl UnwrapDeksResult {
    fn check(&self) -> Result<(), FrameError> {
        ensure(
            !self.items.is_empty()
                && u32::try_from(self.items.len()).is_ok_and(|n| n <= MAX_UNWRAP_BATCH_HARD),
            "items",
        )?;
        for item in &self.items {
            match &item.outcome {
                Some(unwrapped_dek::Outcome::Dek(d)) => ensure(d.len() == DEK_LEN, "item.dek")?,
                Some(unwrapped_dek::Outcome::Status(s)) => ensure(
                    u8::try_from(*s)
                        .ok()
                        .and_then(KeyStatus::from_code)
                        .is_some_and(|st| st != KeyStatus::Ok),
                    "item.status",
                )?,
                None => return Err(field("item.outcome")),
            }
        }
        Ok(())
    }
}

/// The answer to `RewrapEnvelopes` (SEAM-15 §3.13 `{items[{wrapped_dek_value or status}]}`): one outcome per item, in
/// request order. It carries wrapped DEKs only (not secret), so it never travels as a `SECRET_BODY` frame.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RewrapEnvelopesResult {
    /// 1..=64 outcomes.
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<RewrappedEnvelope>,
}

/// One `RewrapEnvelopes` outcome: the new WRAPPED_DEK value, or the item's refusal status.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RewrappedEnvelope {
    /// The outcome.
    #[prost(oneof = "rewrapped_envelope::Outcome", tags = "1, 2")]
    pub outcome: Option<rewrapped_envelope::Outcome>,
}

/// `RewrappedEnvelope.outcome`.
pub mod rewrapped_envelope {
    /// The new WRAPPED_DEK value or the item's `KeyStatus` (never OK).
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Outcome {
        /// The new WRAPPED_DEK value (SEAM-15 §3.7.1, §3.7.4), 1..=512 bytes; the record's KEY_CONTEXT is unchanged.
        #[prost(bytes = "vec", tag = "1")]
        WrappedDekValue(Vec<u8>),
        /// The item's refusal (`KeyStatus` code, not OK).
        #[prost(uint32, tag = "2")]
        Status(u32),
    }
}

impl RewrapEnvelopesResult {
    fn check(&self) -> Result<(), FrameError> {
        ensure(
            !self.items.is_empty()
                && u32::try_from(self.items.len()).is_ok_and(|n| n <= MAX_UNWRAP_BATCH_HARD),
            "items",
        )?;
        for item in &self.items {
            match &item.outcome {
                Some(rewrapped_envelope::Outcome::WrappedDekValue(w)) => ensure(
                    !w.is_empty() && w.len() <= MAX_WRAPPED_DEK_VALUE,
                    "item.wrapped_dek_value",
                )?,
                Some(rewrapped_envelope::Outcome::Status(s)) => ensure(
                    u8::try_from(*s)
                        .ok()
                        .and_then(KeyStatus::from_code)
                        .is_some_and(|st| st != KeyStatus::Ok),
                    "item.status",
                )?,
                None => return Err(field("item.outcome")),
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Material {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Material")
            .field("kind", &self.kind)
            .field("material_protection", &self.material_protection)
            .finish()
    }
}

impl Material {
    /// Channel-protected working-key material.
    pub fn working_key(key: Zeroizing<Vec<u8>>) -> Material {
        let mut key = key;
        Material {
            kind: Some(material::Kind::WorkingKey(core::mem::take(&mut *key))),
            material_protection: MATERIAL_CHANNEL_ONLY,
        }
    }
}

/// `LeaseGrant`, the answer to `AcquireLease` and `RenewLease` (SEAM-15 §3.11.1). Not `Clone`.
#[derive(::prost::Message)]
pub struct LeaseGrant {
    /// 16-byte `LeaseId`, stable across renewals.
    #[prost(bytes = "vec", tag = "1")]
    pub lease_id: Vec<u8>,
    /// `KeyRef v1`, 96 bytes (struct `0x1501`).
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    /// `KeyOps` bits: within the purpose's ops; a `DecryptOnly` version never carries `WRAP`/`SEAL`/`MAC`.
    #[prost(uint32, tag = "3")]
    pub ops: u32,
    /// `ReleaseMode` code.
    #[prost(uint32, tag = "4")]
    pub mode: u32,
    /// Recipient evidence.
    #[prost(message, optional, tag = "5")]
    pub recipient: Option<Recipient>,
    /// Relative TTL in milliseconds, non-zero.
    #[prost(uint32, tag = "6")]
    pub ttl_ms: u32,
    /// Server-jittered renewal point, 1..ttl_ms.
    #[prost(uint32, tag = "7")]
    pub renew_after_ms: u32,
    /// 0 = no confirmation requirement; at most `ttl_ms`.
    #[prost(uint32, tag = "8")]
    pub confirm_within_ms: u32,
    /// 0 = unbounded.
    #[prost(uint32, tag = "9")]
    pub max_wraps: u32,
    /// The quorum decision the grant was issued under.
    #[prost(message, optional, tag = "10")]
    pub stamp: Option<AuthorityStamp>,
    /// SEAM-02 `KeyPolicyGeneration`, never 0.
    #[prost(uint64, tag = "11")]
    pub policy_generation: u64,
    /// Authority-wide revocation sequence at issue.
    #[prost(uint64, tag = "12")]
    pub revocation_seq: u64,
    /// [`VERSION_STATE_ACTIVE`] or [`VERSION_STATE_DECRYPT_ONLY`].
    #[prost(uint32, tag = "13")]
    pub version_state: u32,
    /// Present iff the mode is `leased-working-key`.
    #[prost(message, optional, tag = "14")]
    pub material: Option<Material>,
    /// 16-byte opaque ID of the durable KMS audit record.
    #[prost(bytes = "vec", tag = "15")]
    pub audit_ref: Vec<u8>,
}

impl LeaseGrant {
    /// The lease ID.
    ///
    /// # Errors
    /// `Field("lease_id")`.
    pub fn lease_id(&self) -> Result<LeaseId, FrameError> {
        id16(&self.lease_id, LeaseId::from_bytes, "lease_id")
    }

    /// The key reference.
    ///
    /// # Errors
    /// `Field("key")`.
    pub fn key_ref(&self) -> Result<KeyRef, FrameError> {
        KeyRef::from_bytes(&self.key).map_err(|_| field("key"))
    }

    /// The grant's stamp.
    ///
    /// # Errors
    /// `Field("stamp")`.
    pub fn stamp(&self) -> Result<DmAuthorityStamp, FrameError> {
        self.stamp.as_ref().ok_or(field("stamp"))?.to_typed()
    }

    /// Moves the working key out (into the caller's locked arena), leaving the grant without it. The returned
    /// buffer is wiped on drop.
    pub fn take_working_key(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        match self.material.as_mut()?.kind.as_mut()? {
            material::Kind::WorkingKey(k) => Some(Zeroizing::new(core::mem::take(k))),
            material::Kind::DekBatch(_) => None,
        }
    }

    /// Moves a pool batch's items out (the caller copies each DEK into its locked arena and drops the item, whose
    /// buffer is then wiped), leaving the grant without them.
    pub fn take_dek_batch(&mut self) -> Option<Vec<DekItem>> {
        match self.material.as_mut()?.kind.as_mut()? {
            material::Kind::DekBatch(b) => Some(core::mem::take(&mut b.items)),
            material::Kind::WorkingKey(_) => None,
        }
    }

    /// The rules of an `IssueDekBatch` answer (SEAM-15 §3.13, SEAM-22 §3.10 "Pool batches"): a grant as
    /// [`Body::check`] accepts it, except that it is `prewrapped-pool` with ops `WRAP` on an `Active` version, a
    /// purpose bound to a security domain, and its material is a `DekBatch` of 1..=256 items, each a 32-byte DEK and a
    /// WRAPPED_DEK value that decodes, uses `aes256-kwp-ctx-v1` (the v1 writer's algorithm, SEAM-15 §3.7.3) under the
    /// grant's own key version, and says `prewrapped-pool`.
    fn check_dek_batch(&self) -> Result<(), FrameError> {
        self.check_fields(true)
    }
}

impl Body for LeaseGrant {
    fn check(&self) -> Result<(), FrameError> {
        self.check_fields(false)
    }
}

impl LeaseGrant {
    fn check_fields(&self, dek_batch: bool) -> Result<(), FrameError> {
        self.lease_id()?;
        let purpose = self.key_ref()?.domain().purpose();
        let ops = purpose_ops(self.ops, purpose, "ops")?;
        let mode = release_mode(self.mode, "mode")?;
        ensure(mode_fits(purpose, mode), "mode")?;
        self.recipient.as_ref().ok_or(field("recipient"))?.check()?;
        ensure(self.ttl_ms != 0, "ttl_ms")?;
        ensure(
            self.renew_after_ms != 0 && self.renew_after_ms < self.ttl_ms,
            "renew_after_ms",
        )?;
        ensure(self.confirm_within_ms <= self.ttl_ms, "confirm_within_ms")?;
        self.stamp()?;
        ensure(self.policy_generation != 0, "policy_generation")?;
        match self.version_state {
            VERSION_STATE_ACTIVE => {}
            VERSION_STATE_DECRYPT_ONLY => {
                // §3.11.1, §3.13 row 6: a DecryptOnly version is only unwrapped, opened or verified.
                let writes = KeyOps::WRAP
                    .union(KeyOps::SEAL)
                    .union(KeyOps::MAC)
                    .union(KeyOps::FINGERPRINT);
                ensure(ops.intersection(writes).is_empty(), "version_state")?;
            }
            _ => return Err(field("version_state")),
        }
        if dek_batch {
            let key = self.key_ref()?;
            ensure(
                mode == ReleaseMode::PrewrappedPool
                    && ops == KeyOps::WRAP
                    && self.version_state == VERSION_STATE_ACTIVE
                    && pool_purpose(purpose, KeyOps::WRAP),
                "mode",
            )?;
            let m = self.material.as_ref().ok_or(field("material"))?;
            let Some(material::Kind::DekBatch(batch)) = &m.kind else {
                return Err(field("material"));
            };
            ensure(
                m.material_protection == MATERIAL_CHANNEL_ONLY,
                "material_protection",
            )?;
            ensure(
                !batch.items.is_empty()
                    && u32::try_from(batch.items.len()).is_ok_and(|n| n <= MAX_BATCH_HARD),
                "material.items",
            )?;
            for item in &batch.items {
                ensure(item.dek.len() == DEK_LEN, "material.item.dek")?;
                // SEAM-15 INV-KEY-25: every envelope decodes strictly and names the leased key version (INV-KEY-14)
                let wd = WrappedDek::from_bytes(&item.wrapped_dek_value)
                    .map_err(|_| field("material.item.wrapped_dek_value"))?;
                ensure(
                    wd.wrap_alg == WrapAlg::Aes256KwpCtxV1
                        && wd.key_id == *key.key_id()
                        && wd.key_version == key.version()
                        && wd.release_mode == ReleaseMode::PrewrappedPool,
                    "material.item.wrapped_dek_value",
                )?;
            }
            return self.check_audit_ref();
        }
        match (mode, &self.material) {
            (ReleaseMode::LeasedWorkingKey, Some(m)) => {
                let len = match &m.kind {
                    Some(material::Kind::WorkingKey(k)) => k.len(),
                    Some(material::Kind::DekBatch(_)) | None => return Err(field("material")),
                };
                ensure(working_key_len(purpose) == Some(len), "material")?;
                // SEAM-15 INV-KEY-25: SEALED_TO_RECIPIENT is a confidential-layer reservation; baseline refuses it.
                ensure(
                    m.material_protection == MATERIAL_CHANNEL_ONLY,
                    "material_protection",
                )?;
            }
            (ReleaseMode::LeasedWorkingKey, None) => return Err(field("material")),
            // Pool-mode DEKs come from IssueDekBatch, public keys from GetVerificationKeys: no material here.
            (_, Some(_)) => return Err(field("material")),
            (_, None) => {}
        }
        self.check_audit_ref()
    }

    fn check_audit_ref(&self) -> Result<(), FrameError> {
        id16(
            &self.audit_ref,
            |b| {
                if b == [0u8; AUDIT_REF_LEN] {
                    Err(DomainError::InvalidId)
                } else {
                    Ok(b)
                }
            },
            "audit_ref",
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The five frame bodies

/// One `nvkms/1` message, by frame type.
// A wire value decoded once per frame and consumed at once; boxing the largest variant would only add an allocation
// per frame.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Message {
    /// 0x01.
    Hello(Hello),
    /// 0x02.
    HelloAck(HelloAck),
    /// 0x10.
    Request(Request),
    /// 0x11.
    Response(Response),
    /// 0x41.
    SessionError(SessionError),
}

impl Message {
    /// The frame type that carries this message.
    pub const fn frame_type(&self) -> FrameType {
        match self {
            Message::Hello(_) => FrameType::Hello,
            Message::HelloAck(_) => FrameType::HelloAck,
            Message::Request(_) => FrameType::Request,
            Message::Response(_) => FrameType::Response,
            Message::SessionError(_) => FrameType::SessionError,
        }
    }

    /// Whether the body carries lease material.
    pub fn carries_material(&self) -> bool {
        matches!(self, Message::Response(r) if r.carries_material())
    }

    /// The flags its frame carries: `END_STREAM` on a request or response, plus `SECRET_BODY` with material.
    pub fn flags(&self) -> Flags {
        match self {
            Message::Request(_) => Flags::END_STREAM,
            Message::Response(_) if self.carries_material() => {
                Flags::END_STREAM.union(Flags::SECRET_BODY)
            }
            Message::Response(_) => Flags::END_STREAM,
            _ => Flags::NONE,
        }
    }

    /// The checked body bytes, wiped on drop.
    ///
    /// # Errors
    /// The first field rule broken.
    pub fn encode_body(&self) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        match self {
            Message::Hello(m) => m.encode_body(),
            Message::HelloAck(m) => m.encode_body(),
            Message::Request(m) => m.encode_body(),
            Message::Response(m) => m.encode_body(),
            Message::SessionError(m) => m.encode_body(),
        }
    }

    /// Decodes a body of `frame_type` strictly.
    ///
    /// # Errors
    /// The first refusal.
    pub fn decode_body(frame_type: FrameType, body: &[u8]) -> Result<Message, FrameError> {
        Ok(match frame_type {
            FrameType::Hello => Message::Hello(Hello::decode_body(body)?),
            FrameType::HelloAck => Message::HelloAck(HelloAck::decode_body(body)?),
            FrameType::Request => Message::Request(Request::decode_body(body)?),
            FrameType::Response => Message::Response(Response::decode_body(body)?),
            FrameType::SessionError => Message::SessionError(SessionError::decode_body(body)?),
        })
    }
}

/// The prost mirror of `schemas/errors/error-status.v1.proto` (package `nvstx.errors.v1`, SEAM-20 0.14), with the
/// conversions to and from `nv_stx_errors::map::rpc`, which owns the decoding rules the client acts on.
pub mod errors {
    use nv_stx_errors::map::rpc as model;

    /// `ErrorStatus`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ErrorStatus {
        /// `ErrorCode`; 0 invalid.
        #[prost(fixed32, tag = "1")]
        pub code: u32,
        /// `ErrorKind` wire value.
        #[prost(uint32, tag = "2")]
        pub kind: u32,
        /// `RetryClass` wire value.
        #[prost(uint32, tag = "3")]
        pub retry: u32,
        /// `Effect` wire value.
        #[prost(uint32, tag = "4")]
        pub effect: u32,
        /// `GuardId`.
        #[prost(string, tag = "5")]
        pub guard: String,
        /// Retry-after hint in milliseconds; 0 = none.
        #[prost(uint32, tag = "6")]
        pub retry_after_ms: u32,
        /// The reconcile identity.
        #[prost(message, optional, tag = "7")]
        pub reconcile: Option<ReconcileRef>,
        /// Detail params.
        #[prost(message, repeated, tag = "8")]
        pub params: Vec<DetailParam>,
        /// Partial-outcome summary.
        #[prost(message, optional, tag = "9")]
        pub partial: Option<PartialSummary>,
        /// Origin (operator audience).
        #[prost(string, tag = "10")]
        pub origin: String,
        /// Registry message ID.
        #[prost(string, tag = "11")]
        pub message_id: String,
        /// Vendor detail (operator audience).
        #[prost(bytes = "vec", tag = "12")]
        pub vendor: Vec<u8>,
    }

    /// `DetailParam`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct DetailParam {
        /// Registered detail key.
        #[prost(string, tag = "1")]
        pub key: String,
        /// The value.
        #[prost(oneof = "Value", tags = "2, 3, 4, 5")]
        pub value: Option<Value>,
        /// Owner scope of an `OwnScope` param.
        #[prost(bytes = "vec", tag = "6")]
        pub owner_scope: Vec<u8>,
    }

    /// The `DetailParam.value` oneof.
    #[derive(Clone, PartialEq, ::prost::Oneof)]
    pub enum Value {
        /// `uint64`.
        #[prost(uint64, tag = "2")]
        U(u64),
        /// `sint64`.
        #[prost(sint64, tag = "3")]
        I(i64),
        /// `string`.
        #[prost(string, tag = "4")]
        S(String),
        /// `bytes`.
        #[prost(bytes, tag = "5")]
        Id(Vec<u8>),
    }

    /// `ReconcileRef`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ReconcileRef {
        /// 1 Commit … 9 Checkpoint.
        #[prost(uint32, tag = "1")]
        pub kind: u32,
        /// The ID or fingerprint.
        #[prost(bytes = "vec", tag = "2")]
        pub id: Vec<u8>,
        /// Upload part or VendorTask owner.
        #[prost(uint32, tag = "3")]
        pub part: u32,
        /// ChannelOperation artifact digest.
        #[prost(bytes = "vec", tag = "4")]
        pub digest: Vec<u8>,
        /// Job attempt.
        #[prost(uint32, tag = "5")]
        pub attempt: u32,
    }

    /// `PartialSummary`.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct PartialSummary {
        /// Items in total.
        #[prost(uint64, tag = "1")]
        pub total: u64,
        /// Succeeded.
        #[prost(uint64, tag = "2")]
        pub succeeded: u64,
        /// Failed.
        #[prost(uint64, tag = "3")]
        pub failed: u64,
        /// Indeterminate.
        #[prost(uint64, tag = "4")]
        pub indeterminate: u64,
        /// Skipped.
        #[prost(uint64, tag = "5")]
        pub skipped: u64,
        /// Cancelled.
        #[prost(uint64, tag = "6")]
        pub cancelled: u64,
        /// Cursor over the item results.
        #[prost(bytes = "vec", tag = "7")]
        pub items_cursor: Vec<u8>,
    }

    impl From<ErrorStatus> for model::ErrorStatus {
        fn from(m: ErrorStatus) -> Self {
            model::ErrorStatus {
                code: m.code,
                kind: m.kind,
                retry: m.retry,
                effect: m.effect,
                guard: m.guard,
                retry_after_ms: m.retry_after_ms,
                reconcile: m.reconcile.map(|r| model::WireReconcile {
                    kind: r.kind,
                    id: r.id,
                    part: r.part,
                    digest: r.digest,
                    attempt: r.attempt,
                }),
                params: m
                    .params
                    .into_iter()
                    .map(|p| model::WireParam {
                        key: p.key,
                        value: p.value.map(|v| match v {
                            Value::U(x) => model::WireValue::U(x),
                            Value::I(x) => model::WireValue::I(x),
                            Value::S(x) => model::WireValue::S(x),
                            Value::Id(x) => model::WireValue::Id(x),
                        }),
                        owner_scope: p.owner_scope,
                    })
                    .collect(),
                partial: m.partial.map(|p| model::WirePartial {
                    total: p.total,
                    succeeded: p.succeeded,
                    failed: p.failed,
                    indeterminate: p.indeterminate,
                    skipped: p.skipped,
                    cancelled: p.cancelled,
                    items_cursor: p.items_cursor,
                }),
                origin: m.origin,
                message_id: m.message_id,
                vendor: m.vendor,
            }
        }
    }

    impl From<model::ErrorStatus> for ErrorStatus {
        fn from(m: model::ErrorStatus) -> Self {
            ErrorStatus {
                code: m.code,
                kind: m.kind,
                retry: m.retry,
                effect: m.effect,
                guard: m.guard,
                retry_after_ms: m.retry_after_ms,
                reconcile: m.reconcile.map(|r| ReconcileRef {
                    kind: r.kind,
                    id: r.id,
                    part: r.part,
                    digest: r.digest,
                    attempt: r.attempt,
                }),
                params: m
                    .params
                    .into_iter()
                    .map(|p| DetailParam {
                        key: p.key,
                        value: p.value.map(|v| match v {
                            model::WireValue::U(x) => Value::U(x),
                            model::WireValue::I(x) => Value::I(x),
                            model::WireValue::S(x) => Value::S(x),
                            model::WireValue::Id(x) => Value::Id(x),
                        }),
                        owner_scope: p.owner_scope,
                    })
                    .collect(),
                partial: m.partial.map(|p| PartialSummary {
                    total: p.total,
                    succeeded: p.succeeded,
                    failed: p.failed,
                    indeterminate: p.indeterminate,
                    skipped: p.skipped,
                    cancelled: p.cancelled,
                    items_cursor: p.items_cursor,
                }),
                origin: m.origin,
                message_id: m.message_id,
                vendor: m.vendor,
            }
        }
    }
}
