//! Structural rules of the exec service (C1) messages (SEAM-08 0.5, §3.4-§3.14).
//!
//! Each check refuses a malformed or unbound message before any execution, in the style of
//! [`crate::hello::validate_hello`]. These checks are structural: they never authorize anything. The receiving worker's
//! §3.8 checks (capability, namespace authority, gates) and SEAM-09's permit matcher run after them (INV-RPC-03).
//! Opaque carried values (S3OperationWire, ContextClaim, ScopedCapability, WriterFenceRef, AuditRef, provider window
//! references) are checked only for their carriage bound here; their owners decode them. The one exception is
//! `Dispatch.policy_guards` (0.14, §3.28 "The policy guard set"): a SEAM-02 `PolicyGuardSet`, which
//! [`validate_dispatch`] decodes strictly with the SEAM-02 decoder and refuses outside 1-32 pairs and kinds
//! 0x0001-0x0006.

use nv_stx_types::{Cbe as _, PolicyGuardSet};
use prost::Message as _;

use crate::features::{Feature, FeatureSet};
use crate::frame::{DEFAULT_MAX_FRAME_BODY, FrameType, HARD_MAX_FRAME_BODY};
use crate::proto;
use crate::proto::exec as px;
use crate::status::RpcStatus;

pub mod client;
pub mod server;

/// §3.3 (clarified in place at 1.0, 7 November 2026): the body bound of every frame on a session, whatever
/// `max_frame_body` it agreed, except the one frame below.
pub const FRAME_BODY_MAX: u32 = DEFAULT_MAX_FRAME_BODY;
/// The first exception: a `REQUEST` whose envelope is an EXEC `Dispatch` targeting CompleteMultipartUpload may reach
/// the hard cap, so a 10,000-part list fits. Only a session that agreed `max_frame_body` this large carries one.
pub const COMPLETE_BODY_MAX: u32 = HARD_MAX_FRAME_BODY;
/// The second exception (stage 1 of the lb analysis, XO GO of 7 November 2026): an `EVENT` whose body is exactly one
/// `StreamEvent` member 3, a `WindowPosted`, may reach the hard cap, so a GET window follows the plan's `window_size`
/// instead of fitting 64 KiB. The stream's own check (`validate_event` against that `window_size`) bounds it further.
pub const WINDOW_BODY_MAX: u32 = HARD_MAX_FRAME_BODY;
/// The third exception (S4.7, the folder half of SEAM-03 §3.16 `ReadPolicyState`; XO ruling and the SEAM-03/SEAM-08
/// owners' ruling (B), 13 November 2026): the `RESPONSE` on a stream whose `REQUEST` was META `ReadPolicyState`, the
/// `PolicyStateAnswer`, may reach 128 KiB, so an answer carrying a 61,440-byte descriptor and 128 folder answers beside
/// a 20,480-byte bucket policy fits one frame. The request itself stays within [`FRAME_BODY_MAX`] (it carries the key
/// once and its ancestors' lengths, `crate::meta::MAX_READ_POLICY_STATE`). The allowance is the stream's, chosen from
/// the REQUEST's service and method when the stream opens ([`response_body_max`]), so a receiver checks a RESPONSE's
/// `body_len` from its header alone, before any body byte is read ([`crate::machine::Session::on_frame`]); every other
/// response kind stays at [`FRAME_BODY_MAX`]. Only a session that agreed `max_frame_body` this large carries one (the
/// lb's META offer; `crate::meta::MAX_POLICY_STATE_ANSWER` is the body's carriage bound inside it).
pub const POLICY_STATE_BODY_MAX: u32 = 128 * 1024;
/// The fourth exception (S3.5 slice 3b-i, SEAM-16 INV-EXT-27): the `RESPONSE` on a stream whose `REQUEST` was META
/// `ResolveRead`, the `LbReadPlan`, may reach 128 KiB too, so a derived version's plan carrying its lineage's 64 sources
/// (each a key of up to 1,024 bytes; 103,655 bytes in the worst case, CT-MD-65) fits one frame. The same rules as
/// [`POLICY_STATE_BODY_MAX`]: the stream's allowance from the REQUEST's kind ([`response_body_max`]), checked from the
/// header, only on a session that agreed `max_frame_body` this large (`crate::meta::MAX_LB_READ_PLAN` is the body's
/// carriage bound inside it). An ordinary plan stays well under 64 KiB. The §3.3 row is owed in the daily docs PR.
pub const RESOLVE_READ_BODY_MAX: u32 = 128 * 1024;
/// `StreamEvent.window_posted`'s key: field 3, length-delimited.
const WINDOW_POSTED_KEY: u8 = 3 << 3 | 2;

/// The largest `RESPONSE` body a stream whose `REQUEST` named `service` and `method` may carry: [`POLICY_STATE_BODY_MAX`]
/// for META `ReadPolicyState`, [`RESOLVE_READ_BODY_MAX`] for META `ResolveRead`, [`FRAME_BODY_MAX`] for every other
/// kind. The sender checks its response against it and the receiver checks the response's header against it, per kind.
#[must_use]
pub fn response_body_max(service: u32, method: u32) -> u32 {
    // SEAM-08 INV-RPC-28: (S4.7, S3.5 slice 3b-i) the response exceptions, by request kind, never by body content
    match (service, method) {
        (service::META, crate::meta::method::READ_POLICY_STATE) => POLICY_STATE_BODY_MAX,
        (service::META, crate::meta::method::RESOLVE_READ) => RESOLVE_READ_BODY_MAX,
        _ => FRAME_BODY_MAX,
    }
}

/// The `service` and `method` of an encoded `Envelope` (fields 1 and 2), read from its top-level field keys without
/// decoding or allocating any body: the last occurrence of each wins, as on decode, and a missing one is 0. `None` for
/// bytes that are not a well-formed field sequence.
#[must_use]
pub fn request_kind(envelope: &[u8]) -> Option<(u32, u32)> {
    let (mut service, mut method) = (0_u32, 0_u32);
    let mut rest = envelope;
    while !rest.is_empty() {
        let key = varint(&mut rest)?;
        match key & 7 {
            0 => {
                let v = varint(&mut rest)?;
                // a uint32 field truncates a wider varint on decode, as prost does
                let v = u32::try_from(v & u64::from(u32::MAX)).ok()?;
                match key >> 3 {
                    1 => service = v,
                    2 => method = v,
                    _ => {}
                }
            }
            1 => rest = rest.get(8..)?,
            2 => {
                let n = usize::try_from(varint(&mut rest)?).ok()?;
                rest = rest.get(n..)?;
            }
            5 => rest = rest.get(4..)?,
            _ => return None,
        }
    }
    Some((service, method))
}

/// One protobuf varint from the front of `b`, advancing it.
fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v: u64 = 0;
    for i in 0..10_u32 {
        let (&byte, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(byte & 0x7f).checked_shl(i.saturating_mul(7))?;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Whether a frame of type `t` may carry `body` under §3.3's bound ([`FRAME_BODY_MAX`], [`COMPLETE_BODY_MAX`] for a
/// CompleteMultipartUpload `Dispatch`, or [`WINDOW_BODY_MAX`] for a `WindowPosted` `EVENT`). Only a `REQUEST` body over
/// [`FRAME_BODY_MAX`] is decoded; one that does not decode is out of bound. An `EVENT` over it is read only as far as
/// its first key and length, which must span the whole body. A `RESPONSE` over it is out of bound here: its one
/// exception is its stream's ([`response_body_max`]), which the session machine checks from the header. The session's
/// agreed `max_frame_body` still applies on top.
pub fn body_within_bound(t: FrameType, body: &[u8]) -> bool {
    let Ok(len) = u32::try_from(body.len()) else {
        return false;
    };
    if len <= FRAME_BODY_MAX {
        return true;
    }
    match t {
        FrameType::Request => {
            len <= COMPLETE_BODY_MAX
                && proto::Envelope::decode(body).is_ok_and(|e| is_complete_dispatch(&e))
        }
        FrameType::Event => len <= WINDOW_BODY_MAX && is_one_window_posted(body),
        _ => false,
    }
}

/// Whether `body` is exactly one `StreamEvent.window_posted` member: its key, then a length varint whose value covers
/// every remaining byte (so no later member can replace it on decode).
fn is_one_window_posted(body: &[u8]) -> bool {
    let Some((&WINDOW_POSTED_KEY, rest)) = body.split_first() else {
        return false;
    };
    let mut m: u64 = 0;
    for (i, &b) in rest.iter().take(10).enumerate() {
        let shift = u32::try_from(i.saturating_mul(7)).unwrap_or(u32::MAX);
        m |= u64::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
        if b & 0x80 == 0 {
            let left = rest.len().saturating_sub(i.saturating_add(1));
            return u64::try_from(left).ok() == Some(m);
        }
    }
    false
}

/// Whether `e` is an EXEC `Dispatch` whose target is CompleteMultipartUpload.
pub fn is_complete_dispatch(e: &proto::Envelope) -> bool {
    let Some(proto::envelope::Body::Dispatch(d)) = &e.body else {
        return false;
    };
    e.service == service::EXEC
        && e.method == method::DISPATCH
        && matches!(
            d.target.as_ref().and_then(|t| t.kind.as_ref()),
            Some(px::target_identity::Kind::Complete(_))
        )
}

/// SEAM-02 identifier length.
pub const ID_LEN: usize = 16;
/// `Dispatch.op` (S3OperationWire) carriage bound.
pub const MAX_OP: usize = 16 * 1024;
/// `Dispatch.context` (ContextClaim v1) carriage bound.
pub const MAX_CONTEXT: usize = 8 * 1024;
/// `Dispatch.capability` (ScopedCapability) carriage bound.
pub const MAX_CAPABILITY: usize = 4096;
/// `Dispatch.policy_guards` pair bound (0.14, §3.28): SEAM-03 §3.16 `ReadPolicyState` reads at most 32 guard keys.
pub const MAX_POLICY_GUARD_PAIRS: usize = 32;
/// `Dispatch.policy_guards` byte bound (0.14, §3.28): 4 + 32 × 1,052, the largest pair being a `Folder` with a
/// 1,024-byte prefix.
pub const MAX_POLICY_GUARD_BYTES: usize = 33_668;
/// The highest `PolicyGuardKey` code a data decision binds (0.14, §3.28): `0x0006` `TenantMirror`; the
/// administrative-domain kinds `0x0007`-`0x000A` are refused.
pub const MAX_POLICY_GUARD_KIND: u16 = 0x0006;
/// `ObjectKey` bound (SEAM-02 §3.3).
pub const MAX_KEY: usize = 1024;
/// `OriginalRequestEvidence.method` bound.
pub const MAX_METHOD: usize = 16;
/// `OriginalRequestEvidence.host` bound.
pub const MAX_HOST: usize = 255;
/// `OriginalRequestEvidence.raw_path` bound.
pub const MAX_RAW_PATH: usize = 4096;
/// `OriginalRequestEvidence.raw_query` bound.
pub const MAX_RAW_QUERY: usize = 8192;
/// Signed header count bound.
pub const MAX_SIGNED_HEADERS: usize = 64;
/// Signed header name bound.
pub const MAX_HEADER_NAME: usize = 128;
/// Signed header value bound.
pub const MAX_HEADER_VALUE: usize = 8192;
/// Credential scope bound.
pub const MAX_CREDENTIAL_SCOPE: usize = 128;
/// `PinnedGenerations.writer_fence` (WriterFenceRef DM-CBE) bound.
pub const MAX_WRITER_FENCE: usize = 64;
/// `TransportPlan.release_token` bound.
pub const MAX_RELEASE_TOKEN: usize = 256;
/// Provider window reference bound (`RemoteWindowRef`, `WindowRef`).
pub const MAX_WINDOW_REF: usize = 4096;
/// `ETag` bound.
pub const MAX_ETAG: usize = 64;
/// `PublicVersionId` text bound (SEAM-02: `null` or 27 characters).
pub const MAX_PUBLIC_VERSION_ID: usize = 27;
/// `HeadConfirm.representation` bound.
pub const MAX_SMALL_REF: usize = 64;
/// B3: `HeadConfirm.content_type` bound, equal to `nv_stx_metadata::lb_adapter::CONTENT_TYPE_MAX` (the stored and
/// `LbReadPlan` bound; storage's tests assert the equality, since this crate does not depend on nv-stx-metadata).
pub const MAX_CONTENT_TYPE: usize = 1024;
/// `AuditEvidence.persisted` bound: one SEAM-18 `AuditRef` (`MAX_AUDIT_REF_BYTES`, §3.5).
pub const MAX_AUDIT_REF: usize = 128;
/// `TraceContext` v1 length (SEAM-18 §3.13).
pub const TRACE_LEN: usize = 32;
/// Payload-channel token length.
pub const PAYLOAD_TOKEN_LEN: usize = 32;
/// Payload-channel token lifetime bound (SEAM-09 §3.13).
pub const MAX_PAYLOAD_TOKEN_TTL_MS: u32 = 10_000;
/// SHA-256 digest length.
pub const SHA256_LEN: usize = 32;
/// MD5 length.
pub const MD5_LEN: usize = 16;
/// Checksum entries bound.
pub const MAX_CHECKSUMS: usize = 8;
/// Checksum algorithm name bound.
pub const MAX_CHECKSUM_ALGORITHM: usize = 16;
/// Checksum value bound.
pub const MAX_CHECKSUM_VALUE: usize = 64;
/// Permit `key_ref` bound.
pub const MAX_PERMIT_KEY_REF: usize = 64;
/// Permit `auth.value` bound.
pub const MAX_PERMIT_AUTH: usize = 512;
/// `Cancel.detail` bound.
pub const MAX_CANCEL_DETAIL: usize = 256;
/// §3.11 `MAX_CANDIDATES`.
pub const MAX_CANDIDATES: u32 = 8;
/// SEAM-09 window size bounds (§3.9).
pub const MIN_WINDOW: u32 = 64 * 1024;
/// SEAM-09 maximum window size.
pub const MAX_WINDOW: u32 = 16 * 1024 * 1024;
/// `WindowGrant` entries bound (u16 credits).
pub const MAX_GRANTS: usize = 65_535;

/// `Envelope.service` codes (§3.4).
pub mod service {
    /// C1.
    pub const EXEC: u32 = 1;
    /// C2 (the CP-019 LB adapter, §3.20; bodies since 0.7, [`crate::meta`]).
    pub const META: u32 = 2;
    /// C4, storage to storage (§3.23; S4.32 S2, [`crate::peer`]).
    pub const PEER: u32 = 4;
}

/// EXEC method IDs (§3.9).
pub mod method {
    /// `ReserveCredits`.
    pub const RESERVE_CREDITS: u32 = 1;
    /// `ReleaseCredits`.
    pub const RELEASE_CREDITS: u32 = 2;
    /// `Dispatch`.
    pub const DISPATCH: u32 = 3;
    /// `Reconcile`.
    pub const RECONCILE: u32 = 4;
    /// `BindRelayPool` (operator q44 R-E, feature bit 19): session-level, no scope.
    pub const BIND_RELAY_POOL: u32 = 5;
}

/// The relay pool's slot size (operator q44 R-E): the lb's 256 KiB GET plan window. Mirrors
/// `nv_stx_transport::local_ipc::relay::SLOT_SIZE` (L2, which this L1 crate cannot name).
pub const RELAY_SLOT_SIZE: u32 = 256 * 1024;
/// (operator q44 R-E, the slot-size knob; XO, 8 November 2026) The slot sizes a relay pool may be bound with: the
/// 256 KiB default and 1 MiB. A pool's size is fixed at its bind; a relay GET plan's window and every post on it are one
/// slot of that size at most.
pub const RELAY_SLOT_SIZES: [u32; 2] = [RELAY_SLOT_SIZE, 1024 * 1024];
/// The most slots a relay pool may have. Mirrors `nv_stx_transport::local_ipc::relay::MAX_SLOTS`.
pub const MAX_RELAY_SLOTS: u32 = 1024;
/// A relay window reference's encoded length (`LocalSlotRef`: slot u32, owner_gen u64, little-endian).
pub const RELAY_SLOT_REF_LEN: usize = 12;
/// (operator q44 R-E, the size band; XO ruling (ii), 8 November 2026, bounds pre-ruled from the arm64 run #40) The
/// served lengths, in bytes, a `LocalRelay` GET is relayed for. Outside the band the relay loses to the inline path, so
/// the worker serves inline and says so in `Accepted.served_inline`. #40 (arm64, R-E against main): 1 MiB +8.1 % c32,
/// +1.5 % c1; 8 MiB +6.0 % c32, +1.2 % c1; 256 KiB neutral; 64 KiB and 64 MiB lose. Lengths between the measured sizes
/// stay inline. R-E read-into-slot (XO order, 8 November 2026) widens the top to 64 MiB in the same change, on a
/// no-loss ABAB at 64 MiB and 1 MiB c32 (x86 and arm64, MinIO beside). S6.29 B1 (XO ruling, 12 November 2026) drops
/// the top: a relayed GET streams through the session's slots window by window whatever its length, and the 64 MiB
/// top was only the largest length measured. Inline, a ~146 MB unet3d GET sent 512 KiB windows whose packets needed
/// order-7 kernel allocations and failed with ENOBUFS under page-cache pressure.
pub const RELAY_BAND: core::ops::RangeInclusive<u64> = RELAY_BAND_MIN..=RELAY_BAND_MAX;
/// The band's smallest served length: 1 MiB (#40). Below it the inline path, and a one-window read in place, win.
pub const RELAY_BAND_MIN: u64 = 1024 * 1024;
/// The band's largest served length: none (S6.29 B1; 64 MiB with read-into-slot, 8 MiB before it, #40).
pub const RELAY_BAND_MAX: u64 = u64::MAX;

/// `ReserveCredits.op_class` codes (SEAM-08 0.5).
pub const KNOWN_OP_CLASSES: core::ops::RangeInclusive<u32> = 1..=3;
/// SEAM-09 `TransportKind::LocalIpc`.
pub const TRANSPORT_LOCAL_IPC: u32 = 0x01;
/// SEAM-09 `TransportKind::LocalRelay` (operator q44 R-E): a same-machine GET whose windows are slots of the session's
/// bound relay pool, never inline bytes.
pub const TRANSPORT_LOCAL_RELAY: u32 = 0x0A;
/// SEAM-09 `TransportKind` codes this release knows (0x01-0x0A).
pub const KNOWN_TRANSPORT_KINDS: core::ops::RangeInclusive<u32> = 1..=10;
/// SEAM-09 `FabricProtection::LocalProcess`.
pub const PROTECTION_LOCAL_PROCESS: u32 = 0x01;
/// SEAM-09 `FabricProtection` codes this release knows (0x01-0x05).
pub const KNOWN_PROTECTIONS: core::ops::RangeInclusive<u32> = 1..=5;
/// SEAM-09 `FabricProtection::EncryptedFabric`, the only one with a suite.
pub const PROTECTION_ENCRYPTED_FABRIC: u32 = 0x03;
/// SEAM-02 payload-class codes (family 0x04).
pub const PAYLOAD_CLASSES: core::ops::RangeInclusive<u32> = 0x0401..=0x0404;
/// Permit digest algorithm SHA-256 (OD-RPC-12).
pub const DIGEST_SHA256: u32 = 1;
/// Permit digest algorithm CRC-32C (feature bit 18 `permit.crc32c`; §3.14 rule 14): the CRC-32C (Castagnoli) of the
/// decoded payload in logical order, 4 bytes big-endian, only for a PutObject whose [`crc32c_digest_eligible`]
/// evidence is unsigned with no SHA-256 checksum.
pub const DIGEST_CRC32C: u32 = 2;
/// The CRC-32C digest's length.
pub const CRC32C_LEN: usize = 4;

/// The digest length of a permit digest algorithm this release knows, `None` for any other.
pub fn digest_len(alg: u32) -> Option<usize> {
    match alg {
        DIGEST_SHA256 => Some(SHA256_LEN),
        DIGEST_CRC32C => Some(CRC32C_LEN),
        _ => None,
    }
}

/// Rule (SEAM-08 §3.14 rule 14, bit 18): whether a request's forwarded evidence lets its permit digest be CRC-32C. The
/// signed `x-amz-content-sha256` must be `UNSIGNED-PAYLOAD` with no `x-amz-trailer` signed, or
/// `STREAMING-UNSIGNED-PAYLOAD-TRAILER` with a signed `x-amz-trailer` that names no SHA-256 checksum; and no
/// `x-amz-checksum-sha256` is signed. Anything else (a signed payload or chunk, a mode or trailer that is not signed,
/// so not in the evidence) is not eligible: its digest stays SHA-256, the value a signature binds. The lb decides with
/// it and storage enforces it, over the same evidence.
pub fn crc32c_digest_eligible(ev: &px::OriginalRequestEvidence) -> bool {
    let signed = |name: &[u8]| {
        ev.signed_header_names
            .iter()
            .position(|n| n.eq_ignore_ascii_case(name))
            .and_then(|i| ev.signed_header_values.get(i))
            .map(|v| v.trim_ascii())
    };
    let names_sha256 = |v: &[u8]| {
        v.split(|&c| c == b',').any(|t| {
            t.trim_ascii()
                .eq_ignore_ascii_case(b"x-amz-checksum-sha256")
        })
    };
    if signed(b"x-amz-checksum-sha256").is_some() {
        return false;
    }
    match (signed(b"x-amz-content-sha256"), signed(b"x-amz-trailer")) {
        (Some(b"UNSIGNED-PAYLOAD"), None) => true,
        (Some(b"STREAMING-UNSIGNED-PAYLOAD-TRAILER"), Some(t)) => !t.is_empty() && !names_sha256(t),
        _ => false,
    }
}
/// SEAM-05 `ValidatedChecks` bits 0-4.
pub const VALIDATED_KNOWN: u32 = 0x1F;
/// `CancelReason::CLIENT_ABORT`: client disconnect or abort.
pub const CANCEL_CLIENT_ABORT: u32 = 1;
/// `CancelReason::DEADLINE`: the lb's deadline expired.
pub const CANCEL_DEADLINE: u32 = 2;
/// `CancelReason::PAYLOAD_INVALID`: signature, trailer, checksum or length invalid; the worker abandons.
pub const CANCEL_PAYLOAD_INVALID: u32 = 3;
/// `CancelReason::DRAIN`: worker drain.
pub const CANCEL_DRAIN: u32 = 4;
/// `CancelReason::REVOKED`: capability, admission or session revoked.
pub const CANCEL_REVOKED: u32 = 5;
/// `CancelReason::TRANSPORT`.
pub const CANCEL_TRANSPORT: u32 = 6;

/// Why an exec message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecError {
    /// A required field or message is absent.
    Missing {
        /// The field.
        field: &'static str,
    },
    /// A SEAM-02 identifier is not 16 bytes or is all zeros.
    BadId {
        /// The field.
        field: &'static str,
    },
    /// A SEAM-02 generation, epoch or counter that is never 0 is 0.
    Zero {
        /// The field.
        field: &'static str,
    },
    /// A byte field is empty where it must not be, or above its bound.
    Length {
        /// The field.
        field: &'static str,
    },
    /// A code is 0 or not one this release knows.
    BadCode {
        /// The field.
        field: &'static str,
        /// The code received.
        code: u32,
    },
    /// A `oneof` holds no variant this release knows (INV-RPC-05: refused, never ignored).
    UnknownVariant {
        /// The field.
        field: &'static str,
    },
    /// The service is unknown, reserved (5 `BROKER`, OD-RPC-18) or not served here, or the method is unknown.
    MethodUnsupported {
        /// The service.
        service: u32,
        /// The method.
        method: u32,
    },
    /// The body does not belong to `(service, method)`.
    BodyMismatch,
    /// `required` holds a feature bit this release does not know (INV-RPC-05).
    RequiredFeatureUnknown,
    /// `delegation_depth` is not 1 (INV-RPC-08).
    DelegationDepth,
    /// A field that must be absent is present (for example `ids.commit_id` on a `Dispatch`, OD-RPC-10).
    Unexpected {
        /// The field.
        field: &'static str,
    },
    /// A carried namespace differs from the envelope scope (INV-RPC-01).
    NamespaceMismatch,
    /// Two fields that must be equal differ, or an order rule fails (for example `start > end_exclusive`).
    Inconsistent {
        /// The rule.
        rule: &'static str,
    },
    /// The plan names a known transport this release does not serve on this path (no silent substitute,
    /// INV-RPC-04).
    TransportUnsupported {
        /// The `TransportKind` code.
        kind: u32,
    },
    /// The permit's `auth.alg` is not one this release implements (0.6: only 1, HMAC-SHA256; never an
    /// unauthenticated default).
    PermitAuthUnsupported {
        /// The algorithm code.
        alg: u32,
    },
    /// An `auth` field breaks the rule `alg` 1 fixes (`key_ref` 16 bytes, `key_generation` non-zero, `value` 32
    /// bytes; §3.28).
    PermitAuthMalformed {
        /// The field.
        field: &'static str,
    },
    /// No retained permit key has this (`key_ref`, `key_generation`) (§3.6 rule 14).
    PermitKeyUnknown,
    /// The permit's tag does not verify under its key (§3.28).
    PermitTagInvalid,
    /// The permit is bound to another stream, execution, commit or length.
    PermitBinding {
        /// The binding that failed.
        field: &'static str,
    },
    /// (0.14) A carried SEAM-02 DM-CBE value is not exactly one canonical encoding (for example
    /// `Dispatch.policy_guards`: trailing bytes, unsorted or repeated pairs, a generation 0 or an unknown variant).
    Malformed {
        /// The field.
        field: &'static str,
    },
}

impl ExecError {
    /// The §6.1 status of the refusal.
    pub fn status(self) -> RpcStatus {
        match self {
            ExecError::MethodUnsupported { .. } => RpcStatus::MethodUnsupported,
            ExecError::RequiredFeatureUnknown => RpcStatus::RequiredFeatureUnknown,
            ExecError::NamespaceMismatch => RpcStatus::NamespaceMismatch,
            ExecError::TransportUnsupported { .. } => RpcStatus::TransportUnavailable,
            ExecError::PermitAuthUnsupported { .. }
            | ExecError::PermitAuthMalformed { .. }
            | ExecError::PermitKeyUnknown
            | ExecError::PermitTagInvalid
            | ExecError::PermitBinding { .. } => RpcStatus::PermitMismatch,
            _ => RpcStatus::ProtocolViolation,
        }
    }

    /// A stable short name (used by the golden fixtures).
    pub fn name(self) -> &'static str {
        match self {
            ExecError::Missing { .. } => "Missing",
            ExecError::BadId { .. } => "BadId",
            ExecError::Zero { .. } => "Zero",
            ExecError::Length { .. } => "Length",
            ExecError::BadCode { .. } => "BadCode",
            ExecError::UnknownVariant { .. } => "UnknownVariant",
            ExecError::MethodUnsupported { .. } => "MethodUnsupported",
            ExecError::BodyMismatch => "BodyMismatch",
            ExecError::RequiredFeatureUnknown => "RequiredFeatureUnknown",
            ExecError::DelegationDepth => "DelegationDepth",
            ExecError::Unexpected { .. } => "Unexpected",
            ExecError::NamespaceMismatch => "NamespaceMismatch",
            ExecError::Inconsistent { .. } => "Inconsistent",
            ExecError::TransportUnsupported { .. } => "TransportUnsupported",
            ExecError::PermitAuthUnsupported { .. } => "PermitAuthUnsupported",
            ExecError::PermitAuthMalformed { .. } => "PermitAuthMalformed",
            ExecError::PermitKeyUnknown => "PermitKeyUnknown",
            ExecError::PermitTagInvalid => "PermitTagInvalid",
            ExecError::PermitBinding { .. } => "PermitBinding",
            ExecError::Malformed { .. } => "Malformed",
        }
    }
}

type Result<T> = core::result::Result<T, ExecError>;

// A SEAM-02 TypedId is 16 bytes and never all zeros.
fn id(b: &[u8], field: &'static str) -> Result<[u8; ID_LEN]> {
    <[u8; ID_LEN]>::try_from(b)
        .ok()
        .filter(|v| v.iter().any(|x| *x != 0))
        .ok_or(ExecError::BadId { field })
}

// Every SEAM-02 generation carried in a frame is a NonZeroU64; 0 is malformed (SEAM-08 §3.5).
fn nonzero(v: u64, field: &'static str) -> Result<u64> {
    if v == 0 {
        Err(ExecError::Zero { field })
    } else {
        Ok(v)
    }
}

/// The largest `PutTarget.content_type`: SEAM-03's stored `ObjectVersion.content_type` bound (field 10, 1 KiB).
pub const MAX_PUT_CONTENT_TYPE: usize = 1_024;
/// The largest `PutTarget.user_metadata`, names plus values: SEAM-03's `user_metadata_rule` (2 KiB, SEAM-07
/// INV-S3-36's 2,048 bytes).
pub const MAX_PUT_USER_METADATA: usize = 2_048;

/// A PUT's carried metadata is what storage may store and the read path will accept back: a content type of at most
/// 1 KiB, and names of 1..=2,048 bytes in strictly ascending order (so one encoding, no duplicate) whose names plus
/// values total at most 2,048 bytes. The lb refuses over-bound metadata before any dispatch; this is the structural
/// re-check, so a faulty lb cannot make storage store what a GET would refuse.
fn put_metadata(p: &px::PutTarget) -> Result<()> {
    bounded(
        &p.content_type,
        0,
        MAX_PUT_CONTENT_TYPE,
        "target.content_type",
    )?;
    user_metadata(&p.user_metadata, "target.user_metadata")?;
    tags(&p.tags)
}

/// S4.6: the most tags one version holds (S3's bound).
pub const MAX_TAGS: usize = 10;
/// S4.6: the longest tag key and value, in Unicode characters (S3's bounds).
pub const MAX_TAG_KEY_CHARS: usize = 128;
/// See [`MAX_TAG_KEY_CHARS`].
pub const MAX_TAG_VALUE_CHARS: usize = 256;

/// A PUT's carried tag set is what the ObjectTags `0x15` body will accept: empty, or at most 10 tags whose keys are
/// UTF-8 of 1..=128 characters in strictly ascending byte order (one encoding, no duplicate) and whose values are UTF-8
/// of at most 256 characters. The same rule as SEAM-03's `tag_set_rule`, restated here because nv-stx-rpc (L1) has no
/// nv-stx-metadata edge; the lb refuses a bad `x-amz-tagging` first, and this is the structural re-check.
fn tags(tags: &[px::Tag]) -> Result<()> {
    const FIELD: &str = "target.tags";
    if tags.len() > MAX_TAGS {
        return Err(ExecError::Length { field: FIELD });
    }
    let mut last: Option<&[u8]> = None;
    for t in tags {
        let (Ok(k), Ok(v)) = (core::str::from_utf8(&t.key), core::str::from_utf8(&t.value)) else {
            return Err(ExecError::Malformed { field: FIELD });
        };
        let kc = k.chars().count();
        if kc == 0 || kc > MAX_TAG_KEY_CHARS || v.chars().count() > MAX_TAG_VALUE_CHARS {
            return Err(ExecError::Length { field: FIELD });
        }
        if last.is_some_and(|l| l >= t.key.as_slice()) {
            return Err(ExecError::Malformed { field: FIELD });
        }
        last = Some(&t.key);
    }
    Ok(())
}

/// The one user-metadata rule of both directions (a PUT's `PutTarget.user_metadata`, a GET's
/// `HeadConfirm.user_metadata`): names of 1..=2,048 bytes in strictly ascending order (one encoding, no duplicate) whose
/// names plus values total at most 2,048 bytes, SEAM-03 R3.
fn user_metadata(entries: &[px::UserMetadataEntry], field: &'static str) -> Result<()> {
    let mut total = 0usize;
    let mut last: Option<&[u8]> = None;
    for e in entries {
        bounded(&e.name, 1, MAX_PUT_USER_METADATA, field)?;
        if last.is_some_and(|l| l >= e.name.as_slice()) {
            return Err(ExecError::Malformed { field });
        }
        last = Some(&e.name);
        total = total
            .saturating_add(e.name.len())
            .saturating_add(e.value.len());
    }
    if total > MAX_PUT_USER_METADATA {
        return Err(ExecError::Length { field });
    }
    Ok(())
}

fn bounded(b: &[u8], min: usize, max: usize, field: &'static str) -> Result<()> {
    if b.len() < min || b.len() > max {
        Err(ExecError::Length { field })
    } else {
        Ok(())
    }
}

fn need<'a, T>(v: &'a Option<T>, field: &'static str) -> Result<&'a T> {
    v.as_ref().ok_or(ExecError::Missing { field })
}

/// The kind of a dispatch target, as later messages of the stream must match it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetKind {
    /// `TargetIdentity::Read`.
    Read,
    /// `TargetIdentity::Put`.
    Put,
    /// `TargetIdentity::Delete`: unary, no `Accepted` and no stream events; its `Completed` names no `Accepted`
    /// commit (XO ruling R2).
    Delete,
    /// `TargetIdentity::Part` (pilot multipart): streamed like a PUT; its `Completed` is `PartStaged`.
    Part,
    /// `TargetIdentity::Complete` (pilot multipart): unary; its `Completed` is `Committed` with no `Accepted` commit.
    Complete,
    /// `TargetIdentity::Upload` (pilot multipart Create or Abort): unary; its `Completed` is `Meta`.
    Upload,
    /// `TargetIdentity::Bucket` (bucket ops CreateBucket or DeleteBucket): unary; its `Completed` is `Bucket`.
    Bucket,
    /// `TargetIdentity::Principal` (S1.14 task 3, pilot CreateTenantPrincipal): unary; its `Completed` is `Principal`.
    Principal,
    /// `TargetIdentity::Metadata` (S4.6 tagging slice 2, Put/DeleteObjectTagging): unary; its `Completed` is
    /// `Committed` naming the tagged version, as a DELETE's names the removed one.
    Metadata,
    /// `TargetIdentity::WriterLock` (S4.6 writer locks, pilot): unary; its `Completed` is `WriterLock`.
    WriterLock,
    /// `TargetIdentity::IdentityMapping` (S4.7, pilot Put/Get/Delete/ListIdentityMappings): unary; its `Completed` is
    /// `IdentityMapping`.
    IdentityMapping,
    /// `TargetIdentity::FolderSecurity` (S4.7, WP-D3-07, pilot Put/Get/DeleteFolderSecurity): unary; its `Completed` is
    /// `FolderSecurity`.
    FolderSecurity,
}

/// (S4.7, WP-D3-07, pilot allocation) SEAM-07 §3.9 `S3OperationId` of PutFolderSecurity: a `FolderSecurity`
/// Dispatch's `op` for `PUT` (2 bytes, big-endian).
pub const FOLDER_SECURITY_OPERATION_PUT: u16 = 69;
/// SEAM-07 §3.9 `S3OperationId` of GetFolderSecurity.
pub const FOLDER_SECURITY_OPERATION_GET: u16 = 70;
/// SEAM-07 §3.9 `S3OperationId` of DeleteFolderSecurity.
pub const FOLDER_SECURITY_OPERATION_DELETE: u16 = 71;
/// The shortest and longest S3 bucket names (a `FolderSecurityTarget.bucket`).
const BUCKET_NAME_MIN: usize = 3;
const BUCKET_NAME_MAX: usize = 63;

/// (S4.7, WP-D3-07 task 2, pilot allocation) SEAM-07 §3.9 `S3OperationId` of PutIdentityMapping: an `IdentityMapping`
/// Dispatch's `op` for `PUT` (2 bytes, big-endian).
pub const IDENTITY_MAPPING_OPERATION_PUT: u16 = 65;
/// SEAM-07 §3.9 `S3OperationId` of GetIdentityMapping.
pub const IDENTITY_MAPPING_OPERATION_GET: u16 = 66;
/// SEAM-07 §3.9 `S3OperationId` of DeleteIdentityMapping.
pub const IDENTITY_MAPPING_OPERATION_DELETE: u16 = 67;
/// SEAM-07 §3.9 `S3OperationId` of ListIdentityMappings.
pub const IDENTITY_MAPPING_OPERATION_LIST: u16 = 68;
/// The shortest MS-DTYP binary SID with a sub-authority: 8 + 4 bytes.
pub const MIN_SID: usize = 12;
/// The longest MS-DTYP binary SID: 8 + 4 × 15 bytes.
pub const MAX_SID: usize = 68;

/// (S4.7) Whether `sid` is an MS-DTYP binary SID (revision 1) with 1..=15 sub-authorities and exactly their bytes.
fn binary_sid(sid: &[u8]) -> bool {
    match sid {
        [1, n, ..] if (1..=15).contains(n) => usize::from(*n)
            .checked_mul(4)
            .and_then(|b| b.checked_add(8))
            .is_some_and(|len| sid.len() == len),
        _ => false,
    }
}

/// (S4.6 writer locks, pilot allocation) SEAM-07 §3.9 `S3OperationId` of WriterLockAcquire: a `WriterLock` Dispatch's
/// `op` for `ACQUIRE` (2 bytes, big-endian).
pub const WRITER_LOCK_OPERATION_ACQUIRE: u16 = 58;
/// SEAM-07 §3.9 `S3OperationId` of WriterLockHeartbeat.
pub const WRITER_LOCK_OPERATION_HEARTBEAT: u16 = 59;
/// SEAM-07 §3.9 `S3OperationId` of WriterLockRelease.
pub const WRITER_LOCK_OPERATION_RELEASE: u16 = 60;
/// (S4.6 slice 3, pilot allocation) SEAM-07 §3.9 `S3OperationId` of WriterLockReconcile.
pub const WRITER_LOCK_OPERATION_RECONCILE: u16 = 61;
/// (S4.6 slice 3) SEAM-07 §3.9 `S3OperationId` of WriterLockBreak.
pub const WRITER_LOCK_OPERATION_BREAK: u16 = 62;
/// A break's reason is 1..=1,024 bytes (SEAM-06 §3.11, §3.20).
pub const LOCK_BREAK_REASON_MAX: usize = 1024;
/// A SEAM-06 §3.8 lock token is exactly 210 bytes.
pub const LOCK_TOKEN_LEN: usize = 210;

/// (S4.6 tagging slice 2) SEAM-07 §3.9 `S3OperationId` of PutObjectTagging: a `Metadata` Dispatch's `op` for
/// `PUT_TAGGING` (2 bytes, big-endian).
pub const METADATA_OPERATION_PUT_TAGGING: u16 = 27;
/// SEAM-07 §3.9 `S3OperationId` of DeleteObjectTagging: a `Metadata` Dispatch's `op` for `DELETE_TAGGING`.
pub const METADATA_OPERATION_DELETE_TAGGING: u16 = 28;
/// (S4.6 Object Lock slice 1) `S3OperationId` of PutObjectLegalHold: a `Metadata` Dispatch's `op` for
/// `PUT_LEGAL_HOLD`.
pub const METADATA_OPERATION_PUT_LEGAL_HOLD: u16 = 44;
/// `S3OperationId` of GetObjectLegalHold: a `Metadata` Dispatch's `op` for `GET_LEGAL_HOLD`.
pub const METADATA_OPERATION_GET_LEGAL_HOLD: u16 = 45;
/// (S4.6 Object Lock slice 2) `S3OperationId` of PutObjectRetention: a `Metadata` Dispatch's `op` for
/// `PUT_RETENTION`.
pub const METADATA_OPERATION_PUT_RETENTION: u16 = 42;
/// `S3OperationId` of GetObjectRetention: a `Metadata` Dispatch's `op` for `GET_RETENTION`.
pub const METADATA_OPERATION_GET_RETENTION: u16 = 43;

/// (S1.14 task 3, pilot allocation) SEAM-07 §3.9 `S3OperationId` of CreateTenantPrincipal: a `Principal` Dispatch's
/// `op` (2 bytes, big-endian).
pub const PRINCIPAL_OPERATION_CREATE: u16 = 55;
/// A record access key ID is `NX` and 18 RFC 4648 base32 characters (SEAM-14 §3.8): 20 bytes.
pub const ACCESS_KEY_ID_LEN: usize = 20;
/// An S3 secret is exactly 30 bytes (SEAM-14 §3.8 `SECRET_LEN`).
pub const S3_SECRET_LEN: usize = 30;

/// S3 bucket names are 3-63 bytes (SEAM-02 §3.3); the full character rule is CP-021's and CP-019's.
pub const MAX_BUCKET_NAME: usize = 63;
/// See [`MAX_BUCKET_NAME`].
pub const MIN_BUCKET_NAME: usize = 3;
/// SEAM-07 §3.9 `S3OperationId` of CreateBucket: a `Bucket` Dispatch's `op` (2 bytes, big-endian) for `CREATE`.
pub const BUCKET_OPERATION_CREATE: u16 = 2;
/// SEAM-07 §3.9 `S3OperationId` of DeleteBucket: a `Bucket` Dispatch's `op` for `DELETE`.
pub const BUCKET_OPERATION_DELETE: u16 = 3;
/// SEAM-07 §3.9 `S3OperationId` of PutBucketPolicy: a `Bucket` Dispatch's `op` for `PUT_POLICY`.
pub const BUCKET_OPERATION_PUT_POLICY: u16 = 8;
/// SEAM-07 §3.9 `S3OperationId` of DeleteBucketPolicy: a `Bucket` Dispatch's `op` for `DELETE_POLICY`.
pub const BUCKET_OPERATION_DELETE_POLICY: u16 = 13;
/// SEAM-07 §3.9 `S3OperationId` of PutBucketVersioning: a `Bucket` Dispatch's `op` for `PUT_VERSIONING`.
pub const BUCKET_OPERATION_PUT_VERSIONING: u16 = 7;
/// `PUT_VERSIONING`'s one-byte `document`: Enabled (the `BucketRecord` versioning code).
pub const VERSIONING_ENABLED: u8 = 2;
/// `PUT_VERSIONING`'s one-byte `document`: Suspended.
pub const VERSIONING_SUSPENDED: u8 = 3;
/// (WP-D2-05 task 2 PR-2, pilot allocation) SEAM-07 §3.9 `S3OperationId` of CreateDestinationGrant: a `Bucket`
/// Dispatch's `op` for `CREATE_GRANT`.
pub const BUCKET_OPERATION_CREATE_GRANT: u16 = 56;
/// (WP-D2-05 task 2 PR-2, pilot allocation) SEAM-07 §3.9 `S3OperationId` of RevokeDestinationGrant: a `Bucket`
/// Dispatch's `op` for `REVOKE_GRANT`.
pub const BUCKET_OPERATION_REVOKE_GRANT: u16 = 57;
/// (S4.6 Object Lock slice 2) SEAM-07 §3.9 `S3OperationId` of PutObjectLockConfiguration: a `Bucket` Dispatch's `op`
/// for `PUT_LOCK_CONFIG`.
pub const BUCKET_OPERATION_PUT_LOCK_CONFIG: u16 = 40;
/// SEAM-07 §3.9 `S3OperationId` of GetObjectLockConfiguration: a `Bucket` Dispatch's `op` for `GET_LOCK_CONFIG`.
pub const BUCKET_OPERATION_GET_LOCK_CONFIG: u16 = 41;
/// The length of a bucket Object Lock configuration on the wire (`PUT_LOCK_CONFIG`'s `document`, `GET_LOCK_CONFIG`'s
/// `BucketDone.object_lock`): `mode` u8, `unit` u8, `amount` u32 big-endian. All three 0: no default rule; otherwise
/// `mode` [`LOCK_MODE_GOVERNANCE`] or [`LOCK_MODE_COMPLIANCE`], `unit` [`LOCK_UNIT_DAYS`] or [`LOCK_UNIT_YEARS`] and
/// `amount` at least 1 (the bounds are the provider's to judge).
pub const LOCK_CONFIG_LEN: usize = 6;
/// A configuration's `mode`: `GOVERNANCE`.
pub const LOCK_MODE_GOVERNANCE: u8 = 1;
/// A configuration's `mode`: `COMPLIANCE`.
pub const LOCK_MODE_COMPLIANCE: u8 = 2;
/// A configuration's `unit`: `Days`.
pub const LOCK_UNIT_DAYS: u8 = 1;
/// A configuration's `unit`: `Years`.
pub const LOCK_UNIT_YEARS: u8 = 2;

/// Whether `b` is a well-formed wire configuration ([`LOCK_CONFIG_LEN`]): no rule (all zero), or a known mode and unit
/// with an amount of at least 1. Structural only; nothing else is read from it.
#[must_use]
pub fn lock_config_well_formed(b: &[u8]) -> bool {
    match b {
        [0, 0, 0, 0, 0, 0] => true,
        [mode, unit, amount @ ..] => {
            matches!(*mode, LOCK_MODE_GOVERNANCE | LOCK_MODE_COMPLIANCE)
                && matches!(*unit, LOCK_UNIT_DAYS | LOCK_UNIT_YEARS)
                && amount.len() == 4
                && amount.iter().any(|x| *x != 0)
        }
        _ => false,
    }
}

/// `CREATE_GRANT`'s `release_digest`: an extension release digest is 32 bytes (SEAM-19 `ArtifactDigest`).
pub const RELEASE_DIGEST_LEN: usize = 32;
/// (SEAM-21 slice 1, pilot allocation) SEAM-07 §3.9 `S3OperationId` of GetBucketLimits: a `Bucket` Dispatch's `op`
/// for `GET_LIMITS`.
pub const BUCKET_OPERATION_GET_LIMITS: u16 = 63;
/// (SEAM-21 slice 1, pilot allocation) SEAM-07 §3.9 `S3OperationId` of PutBucketLimits: a `Bucket` Dispatch's `op`
/// for `PUT_LIMITS`.
pub const BUCKET_OPERATION_PUT_LIMITS: u16 = 64;
/// `PUT_LIMITS`'s `document`: the SEAM-21 JSON change, 1..=4,096 bytes (nv-stx-admission `LIMITS_BODY_MAX`).
pub const MAX_LIMITS_CHANGE: usize = 4 * 1024;
/// `GET_LIMITS`'s answered view (`BucketDone.document`): at most 16 KiB (the view of every bucket-scope dimension of
/// the SEAM-21 §3.4 registry is about 3 KiB).
pub const MAX_LIMITS_VIEW: usize = 16 * 1024;
/// The largest bucket policy document (SEAM-14 §3.13 "Limits": 20 KiB).
pub const MAX_POLICY_DOCUMENT: usize = 20 * 1024;

/// The largest part number (SEAM-07 §3.15; MVP §8 L578).
pub const MAX_PART_NUMBER: u32 = 10_000;

fn part_number(n: u32, field: &'static str) -> Result<u32> {
    if (1..=MAX_PART_NUMBER).contains(&n) {
        Ok(n)
    } else {
        Err(ExecError::BadCode { field, code: n })
    }
}

/// A `checksum_alg` code: [`px::CHECKSUM_ALG_NONE`] through [`px::CHECKSUM_ALG_CRC64NVME`].
fn checksum_alg(code: u32, field: &'static str) -> Result<u32> {
    if code <= px::CHECKSUM_ALG_CRC64NVME {
        Ok(code)
    } else {
        Err(ExecError::BadCode { field, code })
    }
}

/// A target's `lock_token` (PutTarget field 8 since S4.6 slice 3; S5.12 step 2b: PartTarget 8, CompleteTarget 10,
/// UploadTarget 7): exactly the SEAM-06 §3.8 [`LOCK_TOKEN_LEN`] bytes, or absent (empty). Every target holds it to the
/// one rule, so a wrong length is the same refusal on each.
fn lock_token(t: &[u8]) -> Result<()> {
    if !t.is_empty() && t.len() != LOCK_TOKEN_LEN {
        return Err(ExecError::Length {
            field: "target.lock_token",
        });
    }
    Ok(())
}

/// The field names a part-list check reports: a Complete target's list or a continuation chunk's (§3.3).
struct PartFields {
    list: &'static str,
    part_number: &'static str,
    ascending: &'static str,
    etag: &'static str,
    checksum_alg: &'static str,
    checksum: &'static str,
    checksum_without_alg: &'static str,
}

const TARGET_PARTS: PartFields = PartFields {
    list: "target.parts",
    part_number: "target.parts.part_number",
    ascending: "target.parts strictly ascending",
    etag: "target.parts.etag",
    checksum_alg: "target.parts.checksum_alg",
    checksum: "target.parts.checksum",
    checksum_without_alg: "target.parts.checksum without checksum_alg",
};

const CHUNK_PARTS: PartFields = PartFields {
    list: "complete_parts.parts",
    part_number: "complete_parts.parts.part_number",
    ascending: "complete_parts.parts strictly ascending",
    etag: "complete_parts.parts.etag",
    checksum_alg: "complete_parts.parts.checksum_alg",
    checksum: "complete_parts.parts.checksum",
    checksum_without_alg: "complete_parts.parts.checksum without checksum_alg",
};

/// Checks a non-empty, strictly ascending run of parts whose numbers all exceed `after`; returns the last number.
/// Ascending numbers within 1..=10,000 bound any list, however chunked, to 10,000 parts.
fn validate_parts(parts: &[px::CompletedPart], after: u32, f: &PartFields) -> Result<u32> {
    if parts.is_empty() {
        return Err(ExecError::Missing { field: f.list });
    }
    let mut last = after;
    for p in parts {
        // the S3 adapter answered a disordered list InvalidPartOrder before dispatch; here it is malformed
        if part_number(p.part_number, f.part_number)? <= last {
            return Err(ExecError::Inconsistent { rule: f.ascending });
        }
        last = p.part_number;
        bounded(&p.etag, 1, MAX_ETAG, f.etag)?;
        // a part checksum names a served algorithm and carries its value; none carries no value
        if checksum_alg(p.checksum_alg, f.checksum_alg)? == px::CHECKSUM_ALG_NONE {
            if !p.checksum.is_empty() {
                return Err(ExecError::Inconsistent {
                    rule: f.checksum_without_alg,
                });
            }
        } else {
            bounded(&p.checksum, 4, 32, f.checksum)?;
        }
    }
    Ok(last)
}

/// The §3.3 continued part list of a Complete, collected on the worker from the target's first chunk and the
/// `CompleteParts` EVENTs that follow it, up to the one marked `last`.
#[derive(Debug)]
pub struct CompletePartList {
    parts: Vec<px::CompletedPart>,
    last_number: u32,
    done: bool,
}

impl CompletePartList {
    /// Starts from a Complete target that passed [`validate_envelope`] (its first chunk is checked there).
    pub fn start(first: &[px::CompletedPart]) -> CompletePartList {
        CompletePartList {
            parts: first.to_vec(),
            last_number: first.last().map_or(0, |p| p.part_number),
            done: false,
        }
    }

    /// The parts collected so far.
    pub fn len(&self) -> usize {
        self.parts.len()
    }

    /// Whether no part was collected (never true after [`CompletePartList::start`] from a valid target).
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// Adds the next chunk and answers whether it was the last.
    ///
    /// # Errors
    /// A chunk after the last, an empty chunk, a part out of order with the parts before it (in this chunk or an
    /// earlier one) or a malformed part.
    pub fn push(&mut self, chunk: &px::CompleteParts) -> Result<bool> {
        if self.done {
            return Err(ExecError::Inconsistent {
                rule: "no CompleteParts after the last",
            });
        }
        self.last_number = validate_parts(&chunk.parts, self.last_number, &CHUNK_PARTS)?;
        self.parts.extend_from_slice(&chunk.parts);
        self.done = chunk.last;
        Ok(self.done)
    }

    /// The whole list, once the last chunk arrived.
    ///
    /// # Errors
    /// [`ExecError::Missing`] before the last chunk.
    pub fn finish(self) -> Result<Vec<px::CompletedPart>> {
        if self.done {
            Ok(self.parts)
        } else {
            Err(ExecError::Missing {
                field: "complete_parts.last",
            })
        }
    }
}

/// A structurally valid request body, borrowed from its envelope.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ExecRequest<'a> {
    /// EXEC 1.
    ReserveCredits(&'a px::ReserveCredits),
    /// EXEC 2.
    ReleaseCredits(&'a px::ReleaseCredits),
    /// EXEC 3, with its target kind.
    Dispatch(&'a px::Dispatch, TargetKind),
    /// EXEC 4.
    Reconcile(&'a px::Reconcile),
    /// EXEC 5 (operator q44 R-E).
    BindRelayPool(&'a px::BindRelayPool),
}

/// Checks a `REQUEST` body for the exec service (§3.4) and its exec body (§3.9-§3.10), on a session whose negotiated
/// feature set is `negotiated`.
///
/// The order is: service and method, `required` features, the envelope fields, then the body. A service other than
/// EXEC, including the reserved 5 `BROKER` (OD-RPC-18), is `METHOD_UNSUPPORTED` here: META bodies are checked by
/// [`crate::meta`], PEER bodies (S4.32 S2) by [`crate::peer`], and LOAD bodies arrive with a later slice.
pub fn validate_envelope(e: &proto::Envelope, negotiated: FeatureSet) -> Result<ExecRequest<'_>> {
    if e.service == service::EXEC && e.method == method::BIND_RELAY_POOL {
        return validate_bind_relay_pool(e, negotiated).map(ExecRequest::BindRelayPool);
    }
    if e.service != service::EXEC
        || !(method::RESERVE_CREDITS..=method::RECONCILE).contains(&e.method)
    {
        return Err(ExecError::MethodUnsupported {
            service: e.service,
            method: e.method,
        });
    }
    let (ids, scope) = validate_header(e, negotiated)?;
    let body = need(&e.body, "body")?;
    use proto::envelope::Body;
    match (e.method, body) {
        (method::RESERVE_CREDITS, Body::ReserveCredits(r)) => {
            no_commit_id(ids)?;
            validate_reserve_credits(r, scope)?;
            Ok(ExecRequest::ReserveCredits(r))
        }
        (method::RELEASE_CREDITS, Body::ReleaseCredits(r)) => {
            no_commit_id(ids)?;
            if r.grant_id == 0 {
                return Err(ExecError::Zero { field: "grant_id" });
            }
            Ok(ExecRequest::ReleaseCredits(r))
        }
        (method::DISPATCH, Body::Dispatch(d)) => {
            // OD-RPC-10: the storage kernel allocates the CommitId at W1; a Dispatch never carries one
            no_commit_id(ids)?;
            let kind = validate_dispatch(d, ids, scope)?;
            // SEAM-08 INV-RPC-05: a continued Complete requires bit 17, so a worker that cannot collect the rest of
            // the list refuses it and never publishes the first chunk alone
            if let Some(px::target_identity::Kind::Complete(c)) =
                d.target.as_ref().and_then(|t| t.kind.as_ref())
                && c.continued
                && !e.required.is_some_and(|r| {
                    FeatureSet::from(r).contains(Feature::EXEC_COMPLETE_CONTINUATION)
                })
            {
                return Err(ExecError::Inconsistent {
                    rule: "a continued Complete requires exec.complete-continuation",
                });
            }
            // SEAM-08 INV-RPC-05: a CRC-32C permit digest requires bit 18, so a worker that cannot match it refuses
            // the dispatch (validate_header held `required` to the negotiated set) and never sees an alg-2 permit
            if d.transport
                .as_ref()
                .is_some_and(|p| p.digest_alg == DIGEST_CRC32C)
                && !e
                    .required
                    .is_some_and(|r| FeatureSet::from(r).contains(Feature::PERMIT_CRC32C))
            {
                return Err(ExecError::Inconsistent {
                    rule: "a CRC-32C permit digest requires permit.crc32c",
                });
            }
            // SEAM-08 INV-RPC-09 OD-RPC-15: an inline reservation requires bit 12 (INV-RPC-05), so a worker that only
            // redeems explicit grants refuses the dispatch and never starts work without a reservation
            if matches!(
                d.credit.as_ref().and_then(|c| c.kind.as_ref()),
                Some(px::credit_ref::Kind::ReserveInline(_))
            ) && !e
                .required
                .is_some_and(|r| FeatureSet::from(r).contains(Feature::EXEC_RESERVE_INLINE))
            {
                return Err(ExecError::Inconsistent {
                    rule: "a ReserveInline credit requires exec.reserve-inline",
                });
            }
            validate_early_windows(e, d, kind)?;
            Ok(ExecRequest::Dispatch(d, kind))
        }
        (method::RECONCILE, Body::Reconcile(r)) => {
            let c = id(&r.commit_id, "commit_id")?;
            if id(&ids.commit_id, "ids.commit_id")? != c {
                return Err(ExecError::Inconsistent {
                    rule: "ids.commit_id == commit_id",
                });
            }
            Ok(ExecRequest::Reconcile(r))
        }
        _ => Err(ExecError::BodyMismatch),
    }
}

/// D36 (c), feature bit 20: `Dispatch.early_windows` k > 0 is a single-shot PutObject on the `local_ipc` plan that
/// relies on bit 20 (INV-RPC-05), with k within the plan's `initial_window_credits` and [`hello::MAX_EARLY_WINDOWS`].
/// The worker also holds k to its own HELLO `max_early_windows`, which this crate does not see.
fn validate_early_windows(e: &proto::Envelope, d: &px::Dispatch, kind: TargetKind) -> Result<()> {
    let k = d.early_windows;
    if k == 0 {
        return Ok(());
    }
    if !e
        .required
        .is_some_and(|r| FeatureSet::from(r).contains(Feature::EXEC_EARLY_WINDOWS))
    {
        return Err(ExecError::Inconsistent {
            rule: "early windows require exec.early-windows",
        });
    }
    let plan = need(&d.transport, "transport")?;
    if kind != TargetKind::Put
        || plan.kind != TRANSPORT_LOCAL_IPC
        || k > plan.initial_window_credits
        || k > crate::hello::MAX_EARLY_WINDOWS
    {
        return Err(ExecError::Inconsistent {
            rule: "early windows: a local_ipc PutObject, k <= initial_window_credits and MAX_EARLY_WINDOWS",
        });
    }
    Ok(())
}

/// EXEC 5 `BindRelayPool` (operator q44 R-E): the session-level bind of the lb's GET relay pool. It requires feature bit
/// 19 (within the negotiated set), carries no scope and no commit ID, and names a pool of 1..=[`MAX_RELAY_SLOTS`] slots
/// of one of [`RELAY_SLOT_SIZES`]; the other §3.4 header fields are checked as on every EXEC envelope.
fn validate_bind_relay_pool(
    e: &proto::Envelope,
    negotiated: FeatureSet,
) -> Result<&px::BindRelayPool> {
    let required = e.required.map(FeatureSet::from).unwrap_or_default();
    // SEAM-08 INV-RPC-05: required features within the negotiated set, and the bind relies on bit 19
    if !required.is_subset_of(negotiated) || !required.contains(Feature::TRANSPORT_LOCAL_RELAY) {
        return Err(ExecError::RequiredFeatureUnknown);
    }
    let ids = need(&e.ids, "ids")?;
    id(&ids.request_id, "ids.request_id")?;
    if ids.route_attempt == 0 {
        return Err(ExecError::Zero {
            field: "ids.route_attempt",
        });
    }
    // SEAM-08 INV-RPC-08: delegation depth is 1
    if ids.delegation_depth != 1 {
        return Err(ExecError::DelegationDepth);
    }
    no_commit_id(ids)?;
    // a session's pool belongs to no namespace: a scope here is a malformed bind
    if e.scope.is_some() {
        return Err(ExecError::Unexpected { field: "scope" });
    }
    if e.budget_ms == 0 {
        return Err(ExecError::Zero { field: "budget_ms" });
    }
    if e.trace.len() != TRACE_LEN {
        return Err(ExecError::Length { field: "trace" });
    }
    nonzero(e.config_generation, "config_generation")?;
    if !e.ext.is_empty() {
        return Err(ExecError::Unexpected { field: "ext" });
    }
    let Some(proto::envelope::Body::BindRelayPool(b)) = &e.body else {
        return Err(ExecError::BodyMismatch);
    };
    if !(1..=MAX_RELAY_SLOTS).contains(&b.slots) {
        return Err(ExecError::BadCode {
            field: "slots",
            code: b.slots,
        });
    }
    if !RELAY_SLOT_SIZES.contains(&b.slot_size) {
        return Err(ExecError::BadCode {
            field: "slot_size",
            code: b.slot_size,
        });
    }
    Ok(b)
}

/// The §3.4 header checks every EXEC and META envelope passes (SEAM-08 0.7 §3.28): required features within the
/// negotiated set, the ids, the scope, the budget, the trace, the configuration generation and an empty `ext`.
pub(crate) fn validate_header(
    e: &proto::Envelope,
    negotiated: FeatureSet,
) -> Result<(&proto::RequestIds, &proto::EnvelopeScope)> {
    match header_checks(e, negotiated, true)? {
        (ids, Some(scope)) => Ok((ids, scope)),
        (_, None) => Err(ExecError::Missing { field: "scope" }),
    }
}

/// [`validate_header`] for an infrastructure META read (S6.23 M5a `ReadClusterMembership`; S4.21 5b-2
/// `OwnMeterProducer`), bound to no namespace: the same checks, and the envelope must carry no scope.
pub(crate) fn validate_header_unscoped(
    e: &proto::Envelope,
    negotiated: FeatureSet,
) -> Result<&proto::RequestIds> {
    Ok(header_checks(e, negotiated, false)?.0)
}

/// The header checks in their order; `scoped`: a scope is required and checked, else one is refused.
fn header_checks(
    e: &proto::Envelope,
    negotiated: FeatureSet,
    scoped: bool,
) -> Result<(&proto::RequestIds, Option<&proto::EnvelopeScope>)> {
    // SEAM-08 INV-RPC-05: a required feature outside the session's negotiated set rejects the message, never stripped
    if let Some(r) = e.required
        && !FeatureSet::from(r).is_subset_of(negotiated)
    {
        return Err(ExecError::RequiredFeatureUnknown);
    }
    let ids = need(&e.ids, "ids")?;
    id(&ids.request_id, "ids.request_id")?;
    if ids.route_attempt == 0 {
        return Err(ExecError::Zero {
            field: "ids.route_attempt",
        });
    }
    // SEAM-08 INV-RPC-08: delegation depth is 1; a worker never re-delegates
    if ids.delegation_depth != 1 {
        return Err(ExecError::DelegationDepth);
    }
    let scope = if scoped {
        let scope = need(&e.scope, "scope")?;
        validate_scope(scope)?;
        Some(scope)
    } else if e.scope.is_some() {
        return Err(ExecError::Unexpected { field: "scope" });
    } else {
        None
    };
    // SEAM-08 INV-RPC-27: deadlines cross the wire only as a relative budget, never 0
    if e.budget_ms == 0 {
        return Err(ExecError::Zero { field: "budget_ms" });
    }
    if e.trace.len() != TRACE_LEN {
        return Err(ExecError::Length { field: "trace" });
    }
    nonzero(e.config_generation, "config_generation")?;
    if !e.ext.is_empty() {
        return Err(ExecError::Unexpected { field: "ext" });
    }
    Ok((ids, scope))
}

pub(crate) fn no_commit_id(ids: &proto::RequestIds) -> Result<()> {
    if ids.commit_id.is_empty() {
        Ok(())
    } else {
        Err(ExecError::Unexpected {
            field: "ids.commit_id",
        })
    }
}

/// Checks an `EnvelopeScope` (§3.4).
pub fn validate_scope(s: &proto::EnvelopeScope) -> Result<()> {
    id(&s.tenant, "scope.tenant")?;
    id(&s.namespace, "scope.namespace")?;
    id(&s.profile_id, "scope.profile_id")?;
    nonzero(s.profile_version, "scope.profile_version")?;
    nonzero(s.policy_generation, "scope.policy_generation")?;
    nonzero(s.namespace_epoch, "scope.namespace_epoch")?;
    if s.storage_format_version == 0 || s.storage_format_version > u32::from(u16::MAX) {
        return Err(ExecError::BadCode {
            field: "scope.storage_format_version",
            code: s.storage_format_version,
        });
    }
    Ok(())
}

fn validate_reserve_credits(r: &px::ReserveCredits, scope: &proto::EnvelopeScope) -> Result<()> {
    if !KNOWN_OP_CLASSES.contains(&r.op_class) {
        return Err(ExecError::BadCode {
            field: "op_class",
            code: r.op_class,
        });
    }
    // SEAM-08 INV-RPC-01: each stream binds exactly one namespace, the envelope's
    if id(&r.namespace, "namespace")? != id(&scope.namespace, "scope.namespace")? {
        return Err(ExecError::NamespaceMismatch);
    }
    Ok(())
}

/// Checks a `CreditGrant` (§3.9).
pub fn validate_credit_grant(g: &px::CreditGrant) -> Result<()> {
    if g.grant_id == 0 {
        return Err(ExecError::Zero { field: "grant_id" });
    }
    if g.credits == 0 {
        return Err(ExecError::Zero { field: "credits" });
    }
    if g.ttl_ms == 0 {
        return Err(ExecError::Zero { field: "ttl_ms" });
    }
    Ok(())
}

/// Checks a `Dispatch` (§3.10) against its envelope's ids and scope, and returns its target kind.
pub fn validate_dispatch(
    d: &px::Dispatch,
    ids: &proto::RequestIds,
    scope: &proto::EnvelopeScope,
) -> Result<TargetKind> {
    bounded(&d.op, 1, MAX_OP, "op")?;
    bounded(&d.context, 1, MAX_CONTEXT, "context")?;
    bounded(&d.capability, 1, MAX_CAPABILITY, "capability")?;
    id(&d.capability_id, "capability_id")?;
    validate_policy_guards(&d.policy_guards)?;
    validate_evidence(need(&d.evidence, "evidence")?)?;
    validate_pins(need(&d.pins, "pins")?, scope)?;
    let kind = validate_target(need(&d.target, "target")?)?;
    // bucket ops: SEAM-07 v1 has no NormalizedOperation form for a key-less operation, so a Bucket Dispatch's `op` is
    // its 2-byte big-endian S3OperationId (CreateBucket 2, DeleteBucket 3), and it must be the target's
    if let Some(px::target_identity::Kind::Bucket(b)) =
        d.target.as_ref().and_then(|t| t.kind.as_ref())
    {
        // validate_target refused every other op above
        let want: u16 = match b.op {
            px::BUCKET_OP_CREATE => BUCKET_OPERATION_CREATE,
            px::BUCKET_OP_PUT_POLICY => BUCKET_OPERATION_PUT_POLICY,
            px::BUCKET_OP_DELETE_POLICY => BUCKET_OPERATION_DELETE_POLICY,
            px::BUCKET_OP_PUT_VERSIONING => BUCKET_OPERATION_PUT_VERSIONING,
            px::BUCKET_OP_CREATE_GRANT => BUCKET_OPERATION_CREATE_GRANT,
            px::BUCKET_OP_REVOKE_GRANT => BUCKET_OPERATION_REVOKE_GRANT,
            px::BUCKET_OP_GET_LIMITS => BUCKET_OPERATION_GET_LIMITS,
            px::BUCKET_OP_PUT_LIMITS => BUCKET_OPERATION_PUT_LIMITS,
            px::BUCKET_OP_PUT_LOCK_CONFIG => BUCKET_OPERATION_PUT_LOCK_CONFIG,
            px::BUCKET_OP_GET_LOCK_CONFIG => BUCKET_OPERATION_GET_LOCK_CONFIG,
            _ => BUCKET_OPERATION_DELETE,
        };
        if d.op.as_slice() != want.to_be_bytes() {
            return Err(ExecError::Inconsistent {
                rule: "a Bucket Dispatch's op is its target's S3OperationId",
            });
        }
    }
    // S1.14 task 3: a Principal Dispatch's op is CreateTenantPrincipal's S3OperationId, as a Bucket Dispatch's is its own
    if matches!(
        d.target.as_ref().and_then(|t| t.kind.as_ref()),
        Some(px::target_identity::Kind::Principal(_))
    ) && d.op.as_slice() != PRINCIPAL_OPERATION_CREATE.to_be_bytes()
    {
        return Err(ExecError::Inconsistent {
            rule: "a Principal Dispatch's op is CreateTenantPrincipal's S3OperationId",
        });
    }
    // S4.6 tagging slice 2: a Metadata Dispatch's op is its target's S3OperationId, as a Bucket Dispatch's is
    if let Some(px::target_identity::Kind::Metadata(m)) =
        d.target.as_ref().and_then(|t| t.kind.as_ref())
    {
        // validate_target refused every other op above
        let want = match m.op {
            px::METADATA_OP_PUT_TAGGING => METADATA_OPERATION_PUT_TAGGING,
            px::METADATA_OP_PUT_LEGAL_HOLD => METADATA_OPERATION_PUT_LEGAL_HOLD,
            px::METADATA_OP_GET_LEGAL_HOLD => METADATA_OPERATION_GET_LEGAL_HOLD,
            px::METADATA_OP_PUT_RETENTION => METADATA_OPERATION_PUT_RETENTION,
            px::METADATA_OP_GET_RETENTION => METADATA_OPERATION_GET_RETENTION,
            _ => METADATA_OPERATION_DELETE_TAGGING,
        };
        if d.op.as_slice() != want.to_be_bytes() {
            return Err(ExecError::Inconsistent {
                rule: "a Metadata Dispatch's op is its target's S3OperationId",
            });
        }
    }
    // S4.7: an IdentityMapping Dispatch's op is its target's S3OperationId
    if let Some(px::target_identity::Kind::IdentityMapping(m)) =
        d.target.as_ref().and_then(|t| t.kind.as_ref())
    {
        // validate_target refused every other op above
        let want = match m.op {
            px::IDENTITY_MAPPING_OP_PUT => IDENTITY_MAPPING_OPERATION_PUT,
            px::IDENTITY_MAPPING_OP_GET => IDENTITY_MAPPING_OPERATION_GET,
            px::IDENTITY_MAPPING_OP_DELETE => IDENTITY_MAPPING_OPERATION_DELETE,
            _ => IDENTITY_MAPPING_OPERATION_LIST,
        };
        if d.op.as_slice() != want.to_be_bytes() {
            return Err(ExecError::Inconsistent {
                rule: "an IdentityMapping Dispatch's op is its target's S3OperationId",
            });
        }
    }
    // S4.7 (WP-D3-07): a FolderSecurity Dispatch's op is its target's S3OperationId
    if let Some(px::target_identity::Kind::FolderSecurity(f)) =
        d.target.as_ref().and_then(|t| t.kind.as_ref())
    {
        // validate_target refused every other op above
        let want = match f.op {
            px::FOLDER_SECURITY_OP_PUT => FOLDER_SECURITY_OPERATION_PUT,
            px::FOLDER_SECURITY_OP_GET => FOLDER_SECURITY_OPERATION_GET,
            _ => FOLDER_SECURITY_OPERATION_DELETE,
        };
        if d.op.as_slice() != want.to_be_bytes() {
            return Err(ExecError::Inconsistent {
                rule: "a FolderSecurity Dispatch's op is its target's S3OperationId",
            });
        }
    }
    // S4.6 writer locks: a WriterLock Dispatch's op is its target's S3OperationId
    if let Some(px::target_identity::Kind::WriterLock(w)) =
        d.target.as_ref().and_then(|t| t.kind.as_ref())
    {
        // validate_target refused every other op above
        let want = match w.op {
            px::WRITER_LOCK_OP_ACQUIRE => WRITER_LOCK_OPERATION_ACQUIRE,
            px::WRITER_LOCK_OP_HEARTBEAT => WRITER_LOCK_OPERATION_HEARTBEAT,
            px::WRITER_LOCK_OP_RECONCILE => WRITER_LOCK_OPERATION_RECONCILE,
            px::WRITER_LOCK_OP_BREAK => WRITER_LOCK_OPERATION_BREAK,
            _ => WRITER_LOCK_OPERATION_RELEASE,
        };
        if d.op.as_slice() != want.to_be_bytes() {
            return Err(ExecError::Inconsistent {
                rule: "a WriterLock Dispatch's op is its target's S3OperationId",
            });
        }
    }
    match need(&d.credit, "credit")?.kind {
        Some(px::credit_ref::Kind::GrantId(g)) => {
            nonzero(g, "credit.grant_id")?;
        }
        // bit 12 is checked in `validate_envelope`, which sees `required`
        Some(px::credit_ref::Kind::ReserveInline(_)) => {}
        None => return Err(ExecError::UnknownVariant { field: "credit" }),
    }
    let plan = need(&d.transport, "transport")?;
    validate_plan(plan, kind)?;
    // Rule (SEAM-08 §3.14 rule 14, bit 18): a signed payload's permit digest is always SHA-256; storage refuses a
    // CRC-32C plan whose evidence is not eligible, whatever the lb decided
    if plan.digest_alg == DIGEST_CRC32C
        && d.evidence
            .as_ref()
            .is_none_or(|ev| !crc32c_digest_eligible(ev))
    {
        return Err(ExecError::Inconsistent {
            rule: "digest_alg CRC-32C needs unsigned evidence with no SHA-256 checksum",
        });
    }
    let route = need(&d.route, "route")?;
    if route.attempt != ids.route_attempt {
        return Err(ExecError::Inconsistent {
            rule: "route.attempt == ids.route_attempt",
        });
    }
    let chosen = need(&route.chosen, "route.chosen")?;
    id(&chosen.instance_id, "route.chosen.instance_id")?;
    nonzero(chosen.generation, "route.chosen.generation")?;
    if route.reason == 0 {
        return Err(ExecError::BadCode {
            field: "route.reason",
            code: 0,
        });
    }
    if route.band_ceiling_us < route.band_floor_us {
        return Err(ExecError::Inconsistent {
            rule: "band_floor_us <= band_ceiling_us",
        });
    }
    if route.candidates_considered == 0 || route.candidates_considered > MAX_CANDIDATES {
        return Err(ExecError::BadCode {
            field: "route.candidates_considered",
            code: route.candidates_considered,
        });
    }
    Ok(kind)
}

/// `Dispatch.policy_guards` (0.14, §3.28 "The policy guard set"): exactly one canonical SEAM-02 `PolicyGuardSet`
/// (the strict decode refuses trailing bytes, unsorted or repeated pairs, one key twice, a generation 0, an unknown
/// variant and a bad folder prefix), 1-32 pairs, data-decision kinds only. Nothing decoded is returned: the worker
/// decodes the carried bytes again for §3.8 check 5, and never derives the set itself.
///
/// (0.14, revision 2) The order is §3.28's, for every count: the byte bound (`Length`); fewer than 4 bytes
/// (`Malformed`); the 4-byte big-endian count, 0 or above 32 (`Length`), before any decode or allocation; the strict
/// decode (`Malformed`); the kinds (`BadCode`).
fn validate_policy_guards(b: &[u8]) -> Result<()> {
    bounded(b, 1, MAX_POLICY_GUARD_BYTES, "policy_guards")?;
    // SEAM-08 INV-RPC-05: a non-canonical or unknown encoding is refused, never read leniently or stripped
    let malformed = ExecError::Malformed {
        field: "policy_guards",
    };
    let count = b.first_chunk::<4>().ok_or(malformed)?;
    // The declared count is bounded before the decoder reads or allocates anything for it (§3.28, revision 2)
    let count = usize::try_from(u32::from_be_bytes(*count)).unwrap_or(usize::MAX);
    if count == 0 || count > MAX_POLICY_GUARD_PAIRS {
        return Err(ExecError::Length {
            field: "policy_guards",
        });
    }
    let set = PolicyGuardSet::from_cbe_slice(b).map_err(|_| malformed)?;
    // The administrative-domain kinds 0x0007-0x000A never belong to a namespace-scoped data decision (§3.28)
    if let Some(code) = set
        .pairs()
        .map(|(k, _)| k.code())
        .find(|c| *c > MAX_POLICY_GUARD_KIND)
    {
        return Err(ExecError::BadCode {
            field: "policy_guards.kind",
            code: u32::from(code),
        });
    }
    Ok(())
}

// SEAM-08 INV-RPC-20: the evidence is byte-exact and bounded; an `Authorization` header is never signed evidence
fn validate_evidence(ev: &px::OriginalRequestEvidence) -> Result<()> {
    bounded(&ev.method, 1, MAX_METHOD, "evidence.method")?;
    bounded(&ev.host, 1, MAX_HOST, "evidence.host")?;
    bounded(&ev.raw_path, 1, MAX_RAW_PATH, "evidence.raw_path")?;
    bounded(&ev.raw_query, 0, MAX_RAW_QUERY, "evidence.raw_query")?;
    bounded(
        &ev.credential_scope,
        1,
        MAX_CREDENTIAL_SCOPE,
        "evidence.credential_scope",
    )?;
    if ev.signed_header_names.len() > MAX_SIGNED_HEADERS {
        return Err(ExecError::Length {
            field: "evidence.signed_header_names",
        });
    }
    if ev.signed_header_values.len() != ev.signed_header_names.len() {
        return Err(ExecError::Inconsistent {
            rule: "one signed header value per name",
        });
    }
    for n in &ev.signed_header_names {
        bounded(n, 1, MAX_HEADER_NAME, "evidence.signed_header_names")?;
        // SEAM-08 INV-RPC-19: the Authorization value is never forwarded (it is not a signed header in SigV4)
        if n.eq_ignore_ascii_case(b"authorization") {
            return Err(ExecError::Unexpected {
                field: "evidence.authorization",
            });
        }
    }
    for v in &ev.signed_header_values {
        bounded(v, 0, MAX_HEADER_VALUE, "evidence.signed_header_values")?;
    }
    Ok(())
}

fn validate_pins(p: &px::PinnedGenerations, scope: &proto::EnvelopeScope) -> Result<()> {
    nonzero(p.bucket_pipeline, "pins.bucket_pipeline")?;
    nonzero(p.provider_profile, "pins.provider_profile")?;
    nonzero(p.policy, "pins.policy")?;
    nonzero(p.binding, "pins.binding")?;
    nonzero(p.placement, "pins.placement")?;
    nonzero(p.topology, "pins.topology")?;
    nonzero(p.configuration, "pins.configuration")?;
    nonzero(p.namespace_epoch, "pins.namespace_epoch")?;
    if let Some(l) = p.lock_policy {
        nonzero(l, "pins.lock_policy")?;
    }
    bounded(&p.writer_fence, 0, MAX_WRITER_FENCE, "pins.writer_fence")?;
    // Both name the SEAM-06 namespace epoch the operation runs under
    if p.namespace_epoch != scope.namespace_epoch {
        return Err(ExecError::Inconsistent {
            rule: "pins.namespace_epoch == scope.namespace_epoch",
        });
    }
    Ok(())
}

fn key(k: &[u8], field: &'static str) -> Result<()> {
    // SEAM-02 INV-DM-05: an ObjectKey is 1..=1024 bytes of valid UTF-8, never normalized
    bounded(k, 1, MAX_KEY, field)?;
    core::str::from_utf8(k)
        .map(|_| ())
        .map_err(|_| ExecError::Length { field })
}

/// B3: a [`px::RangeSpec`] names one S3 range: `first` with an optional inclusive `last >= first`, or `suffix_len >= 1`
/// alone. Anything else is malformed (never `416`, which is only for a range the object cannot satisfy).
pub fn range_spec_well_formed(s: px::RangeSpec) -> bool {
    match (s.first, s.last, s.suffix_len) {
        (Some(first), last, None) => last.is_none_or(|l| l >= first),
        (None, None, Some(n)) => n >= 1,
        _ => false,
    }
}

fn validate_target(t: &px::TargetIdentity) -> Result<TargetKind> {
    match &t.kind {
        Some(px::target_identity::Kind::Read(r)) => {
            id(&r.bucket, "target.bucket")?;
            key(&r.key, "target.key")?;
            // B3: an empty generation is an unresolved read of the current version (the worker resolves it); a
            // present one is exactly 16 non-zero bytes, as before
            let unresolved = r.generation.is_empty();
            if !unresolved {
                id(&r.generation, "target.generation")?;
            }
            if let Some(range) = r.range
                && range.start > range.end_exclusive
            {
                return Err(ExecError::Inconsistent {
                    rule: "range.start <= range.end_exclusive",
                });
            }
            // B3: the proto's `oneof span`; a RangeSpec and an If-Match belong to an unresolved read only
            if r.range.is_some() && r.range_spec.is_some() {
                return Err(ExecError::Inconsistent {
                    rule: "at most one of range and range_spec",
                });
            }
            if !unresolved && (r.range_spec.is_some() || !r.if_match.is_empty()) {
                return Err(ExecError::Inconsistent {
                    rule: "range_spec and if_match only on an unresolved read",
                });
            }
            if let Some(s) = r.range_spec
                && !range_spec_well_formed(s)
            {
                return Err(ExecError::Inconsistent {
                    rule: "range_spec: first with an optional last >= first, or suffix_len >= 1 alone",
                });
            }
            bounded(&r.if_match, 0, MAX_ETAG, "target.if_match")?;
            Ok(TargetKind::Read)
        }
        Some(px::target_identity::Kind::Put(p)) => {
            id(&p.bucket, "target.bucket")?;
            key(&p.key, "target.key")?;
            // SEAM-08 INV-RPC-37: a PUT carries the lb-minted, token-bound generation (16 bytes, not all zeros);
            // absent reads as empty in proto3, so absence is the same refusal and no PUT executes without one
            id(&p.generation, "target.generation")?;
            put_metadata(p)?;
            // S4.6 slice 3: a writer-lock token is exactly the SEAM-06 §3.8 210 bytes, or absent; its fingerprint and
            // contents are storage's to check (before anything opens it)
            lock_token(&p.lock_token)?;
            // S4.7 folder ACL slice B (SEAM-08 PutTarget oneof fields 9/10): a pinned generation is exactly 16 non-zero
            // bytes, refused at decode as field 4 is; "no version" is only `true` (a `false` member names nothing)
            match &p.expected_head {
                Some(px::put_target::ExpectedHead::ExpectedGeneration(g)) => {
                    id(g, "target.expected_generation")?;
                }
                Some(px::put_target::ExpectedHead::ExpectedNone(false)) => {
                    return Err(ExecError::Inconsistent {
                        rule: "target.expected_none is true when present",
                    });
                }
                None | Some(px::put_target::ExpectedHead::ExpectedNone(true)) => {}
            }
            Ok(TargetKind::Put)
        }
        Some(px::target_identity::Kind::Delete(t)) => {
            id(&t.bucket, "target.bucket")?;
            key(&t.key, "target.key")?;
            // the generation the token binds. S6.23 D2-3: empty is the blind DELETE of a key the lb resolved as absent
            // or as a delete marker, which the worker admits only to withdraw the key's given-up records; a present
            // one is exactly 16 non-zero bytes, as before
            if !t.generation.is_empty() {
                id(&t.generation, "target.generation")?;
            }
            Ok(TargetKind::Delete)
        }
        // pilot multipart (the XO's approved plan): every target names the bucket, key and upload the token binds
        Some(px::target_identity::Kind::Part(p)) => {
            id(&p.bucket, "target.bucket")?;
            key(&p.key, "target.key")?;
            id(&p.upload_id, "target.upload_id")?;
            part_number(p.part_number, "target.part_number")?;
            // as a PUT's: the lb-minted, token-bound generation the part's staged records carry
            id(&p.generation, "target.generation")?;
            checksum_alg(p.checksum_alg, "target.checksum_alg")?;
            // S5.12 step 2b: field 8, PutTarget.lock_token's rule
            lock_token(&p.lock_token)?;
            Ok(TargetKind::Part)
        }
        Some(px::target_identity::Kind::Complete(c)) => {
            id(&c.bucket, "target.bucket")?;
            key(&c.key, "target.key")?;
            id(&c.upload_id, "target.upload_id")?;
            id(&c.generation, "target.generation")?;
            validate_parts(&c.parts, 0, &TARGET_PARTS)?;
            // S4.7 folder ACL slice B (SEAM-08 CompleteTarget oneof fields 7/8): PutTarget's rules
            match &c.expected_head {
                Some(px::complete_target::ExpectedHead::ExpectedGeneration(g)) => {
                    id(g, "target.expected_generation")?;
                }
                Some(px::complete_target::ExpectedHead::ExpectedNone(false)) => {
                    return Err(ExecError::Inconsistent {
                        rule: "target.expected_none is true when present",
                    });
                }
                None | Some(px::complete_target::ExpectedHead::ExpectedNone(true)) => {}
            }
            // S5.12 step 2b: field 10, PutTarget.lock_token's rule
            lock_token(&c.lock_token)?;
            Ok(TargetKind::Complete)
        }
        Some(px::target_identity::Kind::Upload(u)) => {
            id(&u.bucket, "target.bucket")?;
            key(&u.key, "target.key")?;
            id(&u.upload_id, "target.upload_id")?;
            if u.op != px::UPLOAD_OP_CREATE && u.op != px::UPLOAD_OP_ABORT {
                return Err(ExecError::BadCode {
                    field: "target.op",
                    code: u.op,
                });
            }
            // the token's binding names a generation (SEAM-02 CapabilityBinding), so check 5 has one to compare
            id(&u.generation, "target.generation")?;
            checksum_alg(u.checksum_alg, "target.checksum_alg")?;
            if u.op == px::UPLOAD_OP_ABORT && u.checksum_alg != px::CHECKSUM_ALG_NONE {
                return Err(ExecError::Inconsistent {
                    rule: "target.checksum_alg only on CREATE",
                });
            }
            // S5.12 step 2b: field 7, PutTarget.lock_token's rule, on a Create only (CP-021 refuses a token on an Abort)
            lock_token(&u.lock_token)?;
            if u.op == px::UPLOAD_OP_ABORT && !u.lock_token.is_empty() {
                return Err(ExecError::Inconsistent {
                    rule: "target.lock_token only on CREATE",
                });
            }
            Ok(TargetKind::Upload)
        }
        // bucket ops: a CREATE names only the name (storage mints the BucketId), a DELETE only the bucket
        Some(px::target_identity::Kind::Bucket(b)) => {
            match b.op {
                px::BUCKET_OP_CREATE => {
                    bounded(&b.name, MIN_BUCKET_NAME, MAX_BUCKET_NAME, "target.name")?;
                    if !b.bucket.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.bucket",
                        });
                    }
                }
                // S4.6 Object Lock slice 2: a configuration write names its bucket and carries the 6-byte
                // configuration; the read names its bucket only (no document: the shared rule below)
                px::BUCKET_OP_PUT_LOCK_CONFIG | px::BUCKET_OP_GET_LOCK_CONFIG => {
                    id(&b.bucket, "target.bucket")?;
                    if !b.name.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.name",
                        });
                    }
                    if b.op == px::BUCKET_OP_PUT_LOCK_CONFIG
                        && !lock_config_well_formed(&b.document)
                    {
                        return Err(ExecError::Inconsistent {
                            rule: "PUT_LOCK_CONFIG's document is one 6-byte configuration",
                        });
                    }
                }
                px::BUCKET_OP_DELETE | px::BUCKET_OP_DELETE_POLICY => {
                    id(&b.bucket, "target.bucket")?;
                    if !b.name.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.name",
                        });
                    }
                }
                // WP-D0-17 PR-2: a policy write names its bucket and carries the document, nothing else
                px::BUCKET_OP_PUT_POLICY => {
                    id(&b.bucket, "target.bucket")?;
                    if !b.name.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.name",
                        });
                    }
                    bounded(&b.document, 1, MAX_POLICY_DOCUMENT, "target.document")?;
                }
                // S4.6 slice 1: a versioning write names its bucket and carries the one-byte requested state
                px::BUCKET_OP_PUT_VERSIONING => {
                    id(&b.bucket, "target.bucket")?;
                    if !b.name.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.name",
                        });
                    }
                    if !matches!(
                        b.document.as_slice(),
                        [VERSIONING_ENABLED | VERSIONING_SUSPENDED]
                    ) {
                        return Err(ExecError::Inconsistent {
                            rule: "PUT_VERSIONING's document is one byte, 2 Enabled or 3 Suspended",
                        });
                    }
                }
                // WP-D2-05 task 2 PR-2: a grant create names its bucket and the release's 32-byte digest (storage
                // mints the grant ID); a revoke names its bucket and the grant, nothing else
                px::BUCKET_OP_CREATE_GRANT | px::BUCKET_OP_REVOKE_GRANT => {
                    id(&b.bucket, "target.bucket")?;
                    if !b.name.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.name",
                        });
                    }
                    if b.op == px::BUCKET_OP_CREATE_GRANT {
                        bounded(
                            &b.release_digest,
                            RELEASE_DIGEST_LEN,
                            RELEASE_DIGEST_LEN,
                            "target.release_digest",
                        )?;
                        // S3.9 1b: the source bucket and the grantee are each empty or a 16-byte non-zero ID
                        if !b.grant_source_bucket.is_empty() {
                            id(&b.grant_source_bucket, "target.grant_source_bucket")?;
                        }
                        if !b.grant_grantee.is_empty() {
                            id(&b.grant_grantee, "target.grant_grantee")?;
                        }
                    } else {
                        id(&b.grant_id, "target.grant_id")?;
                    }
                }
                // Slice 1 of SEAM-21: a limits read names its bucket alone; a limits write its bucket and the JSON change
                // (its expected generation may be 0, the "lim-0" of a bucket with no document)
                px::BUCKET_OP_GET_LIMITS | px::BUCKET_OP_PUT_LIMITS => {
                    id(&b.bucket, "target.bucket")?;
                    if !b.name.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.name",
                        });
                    }
                    if b.op == px::BUCKET_OP_PUT_LIMITS {
                        bounded(&b.document, 1, MAX_LIMITS_CHANGE, "target.document")?;
                    }
                }
                code => {
                    return Err(ExecError::BadCode {
                        field: "target.op",
                        code,
                    });
                }
            }
            if b.op != px::BUCKET_OP_PUT_POLICY
                && b.op != px::BUCKET_OP_PUT_VERSIONING
                && b.op != px::BUCKET_OP_PUT_LIMITS
                && b.op != px::BUCKET_OP_PUT_LOCK_CONFIG
                && !b.document.is_empty()
            {
                return Err(ExecError::Unexpected {
                    field: "target.document",
                });
            }
            // S4.6 Object Lock slice 2 (SEAM-08 co-owner ruling, 10 November 2026): the Object Lock flag only on a
            // CREATE, refused on every other op, so no other request is ever read as a lock-enabled create
            if b.op != px::BUCKET_OP_CREATE && b.object_lock_enabled {
                return Err(ExecError::Unexpected {
                    field: "target.object_lock_enabled",
                });
            }
            // WP-D2-05 task 2 PR-2: each grant field only on its own op, refused on every other
            if b.op != px::BUCKET_OP_CREATE_GRANT && !b.release_digest.is_empty() {
                return Err(ExecError::Unexpected {
                    field: "target.release_digest",
                });
            }
            if b.op != px::BUCKET_OP_REVOKE_GRANT && !b.grant_id.is_empty() {
                return Err(ExecError::Unexpected {
                    field: "target.grant_id",
                });
            }
            // S4.25: the delete action only on a grant create, so no other request is ever read as one
            if b.op != px::BUCKET_OP_CREATE_GRANT && b.grant_delete {
                return Err(ExecError::Unexpected {
                    field: "target.grant_delete",
                });
            }
            // S3.9 1b: the source bucket and grantee only on a grant create, refused on every other op
            if b.op != px::BUCKET_OP_CREATE_GRANT && !b.grant_source_bucket.is_empty() {
                return Err(ExecError::Unexpected {
                    field: "target.grant_source_bucket",
                });
            }
            if b.op != px::BUCKET_OP_CREATE_GRANT && !b.grant_grantee.is_empty() {
                return Err(ExecError::Unexpected {
                    field: "target.grant_grantee",
                });
            }
            // Slice 1 of SEAM-21: the expected generation only on the limits write
            if b.op != px::BUCKET_OP_PUT_LIMITS && b.expected_generation != 0 {
                return Err(ExecError::Unexpected {
                    field: "target.expected_generation",
                });
            }
            Ok(TargetKind::Bucket)
        }
        // S1.14 task 3: a CreateTenantPrincipal names only its operation (storage mints every ID and the secret)
        Some(px::target_identity::Kind::Principal(p)) => {
            if p.op != px::PRINCIPAL_OP_CREATE {
                return Err(ExecError::BadCode {
                    field: "target.op",
                    code: p.op,
                });
            }
            Ok(TargetKind::Principal)
        }
        // S4.6 tagging slice 2: the version the token binds, and for PUT_TAGGING the set the 0x15 body accepts (empty
        // removes it); DELETE_TAGGING carries none
        Some(px::target_identity::Kind::Metadata(m)) => {
            id(&m.bucket, "target.bucket")?;
            key(&m.key, "target.key")?;
            id(&m.generation, "target.generation")?;
            // S4.6 Object Lock slice 1: legal_hold is OFF or ON on PUT_LEGAL_HOLD and absent on every other op
            match (m.op, m.legal_hold) {
                (px::METADATA_OP_PUT_LEGAL_HOLD, px::LEGAL_HOLD_OFF | px::LEGAL_HOLD_ON) => {}
                (px::METADATA_OP_PUT_LEGAL_HOLD, code) => {
                    return Err(ExecError::BadCode {
                        field: "target.legal_hold",
                        code,
                    });
                }
                (_, 0) => {}
                (_, _) => {
                    return Err(ExecError::Unexpected {
                        field: "target.legal_hold",
                    });
                }
            }
            // S4.6 Object Lock slice 2: a mode (0 clears) and a non-zero date exactly with a mode on PUT_RETENTION, and
            // the bypass flag only there; every other op carries none of the three
            if m.op == px::METADATA_OP_PUT_RETENTION {
                match m.retention_mode {
                    px::RETENTION_MODE_NONE if m.retain_until_ms != 0 => {
                        return Err(ExecError::Unexpected {
                            field: "target.retain_until_ms",
                        });
                    }
                    px::RETENTION_MODE_GOVERNANCE | px::RETENTION_MODE_COMPLIANCE
                        if m.retain_until_ms == 0 =>
                    {
                        return Err(ExecError::Missing {
                            field: "target.retain_until_ms",
                        });
                    }
                    px::RETENTION_MODE_NONE
                    | px::RETENTION_MODE_GOVERNANCE
                    | px::RETENTION_MODE_COMPLIANCE => {}
                    code => {
                        return Err(ExecError::BadCode {
                            field: "target.retention_mode",
                            code,
                        });
                    }
                }
            } else if m.retention_mode != 0 || m.retain_until_ms != 0 || m.bypass_governance {
                return Err(ExecError::Unexpected {
                    field: "target.retention",
                });
            }
            match m.op {
                px::METADATA_OP_PUT_TAGGING => tags(&m.tags)?,
                px::METADATA_OP_DELETE_TAGGING
                | px::METADATA_OP_PUT_LEGAL_HOLD
                | px::METADATA_OP_GET_LEGAL_HOLD
                | px::METADATA_OP_PUT_RETENTION
                | px::METADATA_OP_GET_RETENTION
                    if m.tags.is_empty() => {}
                px::METADATA_OP_DELETE_TAGGING
                | px::METADATA_OP_PUT_LEGAL_HOLD
                | px::METADATA_OP_GET_LEGAL_HOLD
                | px::METADATA_OP_PUT_RETENTION
                | px::METADATA_OP_GET_RETENTION => {
                    return Err(ExecError::Unexpected {
                        field: "target.tags",
                    });
                }
                code => {
                    return Err(ExecError::BadCode {
                        field: "target.op",
                        code,
                    });
                }
            }
            Ok(TargetKind::Metadata)
        }
        // S4.6 writer locks: the exact key; a 210-byte lock token exactly for heartbeat, release and reconcile; an
        // expected counter >= 1 and a reason of 1..=1,024 printable ASCII bytes exactly for break (slice 3)
        Some(px::target_identity::Kind::WriterLock(w)) => {
            id(&w.bucket, "target.bucket")?;
            key(&w.key, "target.key")?;
            match w.op {
                px::WRITER_LOCK_OP_ACQUIRE | px::WRITER_LOCK_OP_BREAK => {
                    if !w.lock_token.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.lock_token",
                        });
                    }
                }
                px::WRITER_LOCK_OP_HEARTBEAT
                | px::WRITER_LOCK_OP_RELEASE
                | px::WRITER_LOCK_OP_RECONCILE => {
                    if w.lock_token.len() != LOCK_TOKEN_LEN {
                        return Err(ExecError::Length {
                            field: "target.lock_token",
                        });
                    }
                }
                code => {
                    return Err(ExecError::BadCode {
                        field: "target.op",
                        code,
                    });
                }
            }
            if w.op == px::WRITER_LOCK_OP_BREAK {
                nonzero(w.expected_counter, "target.expected_counter")?;
                if w.reason.is_empty() || w.reason.len() > LOCK_BREAK_REASON_MAX {
                    return Err(ExecError::Length {
                        field: "target.reason",
                    });
                }
                if !w.reason.bytes().all(|c| (0x20..=0x7E).contains(&c)) {
                    return Err(ExecError::Inconsistent {
                        rule: "a break's reason is printable ASCII",
                    });
                }
            } else if w.expected_counter != 0 {
                return Err(ExecError::Unexpected {
                    field: "target.expected_counter",
                });
            } else if !w.reason.is_empty() {
                return Err(ExecError::Unexpected {
                    field: "target.reason",
                });
            }
            Ok(TargetKind::WriterLock)
        }
        // S4.7: a put names a subject and a binary SID; a get or delete a subject only; a list its page size and, when
        // resuming, the cursor's subject (kind and ID together, or neither)
        Some(px::target_identity::Kind::IdentityMapping(m)) => {
            let subject_kind_ok =
                |k: u32| matches!(k, px::SUBJECT_KIND_PRINCIPAL | px::SUBJECT_KIND_GROUP);
            match m.op {
                px::IDENTITY_MAPPING_OP_PUT
                | px::IDENTITY_MAPPING_OP_GET
                | px::IDENTITY_MAPPING_OP_DELETE => {
                    if !subject_kind_ok(m.subject_kind) {
                        return Err(ExecError::BadCode {
                            field: "target.subject_kind",
                            code: m.subject_kind,
                        });
                    }
                    id(&m.subject, "target.subject")?;
                    if m.max_keys != 0 {
                        return Err(ExecError::Unexpected {
                            field: "target.max_keys",
                        });
                    }
                    if m.op == px::IDENTITY_MAPPING_OP_PUT {
                        bounded(&m.sid, MIN_SID, MAX_SID, "target.sid")?;
                        if !binary_sid(&m.sid) {
                            return Err(ExecError::Inconsistent {
                                rule: "a PUT's sid is an MS-DTYP binary SID with 1..=15 sub-authorities",
                            });
                        }
                    } else if !m.sid.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.sid",
                        });
                    }
                }
                px::IDENTITY_MAPPING_OP_LIST => {
                    if m.max_keys == 0 || m.max_keys > px::IDENTITY_MAPPING_LIST_MAX {
                        return Err(ExecError::BadCode {
                            field: "target.max_keys",
                            code: m.max_keys,
                        });
                    }
                    if !m.sid.is_empty() {
                        return Err(ExecError::Unexpected {
                            field: "target.sid",
                        });
                    }
                    match (m.subject_kind, m.subject.is_empty()) {
                        (0, true) => {}
                        (k, false) if subject_kind_ok(k) => {
                            id(&m.subject, "target.subject")?;
                        }
                        _ => {
                            return Err(ExecError::Inconsistent {
                                rule: "a LIST cursor names its subject's kind and ID together",
                            });
                        }
                    }
                }
                code => {
                    return Err(ExecError::BadCode {
                        field: "target.op",
                        code,
                    });
                }
            }
            Ok(TargetKind::IdentityMapping)
        }
        // S4.7 (WP-D3-07): every op names a bucket name and an exact prefix; only a put carries a descriptor
        Some(px::target_identity::Kind::FolderSecurity(f)) => {
            if !matches!(
                f.op,
                px::FOLDER_SECURITY_OP_PUT
                    | px::FOLDER_SECURITY_OP_GET
                    | px::FOLDER_SECURITY_OP_DELETE
            ) {
                return Err(ExecError::BadCode {
                    field: "target.op",
                    code: f.op,
                });
            }
            bounded(&f.bucket, BUCKET_NAME_MIN, BUCKET_NAME_MAX, "target.bucket")?;
            bounded(
                &f.prefix,
                1,
                px::FOLDER_SECURITY_PREFIX_MAX,
                "target.prefix",
            )?;
            if f.op == px::FOLDER_SECURITY_OP_PUT {
                bounded(
                    &f.descriptor,
                    1,
                    px::FOLDER_SECURITY_DESCRIPTOR_MAX,
                    "target.descriptor",
                )?;
            } else if !f.descriptor.is_empty() {
                return Err(ExecError::Unexpected {
                    field: "target.descriptor",
                });
            }
            Ok(TargetKind::FolderSecurity)
        }
        // SEAM-08 INV-RPC-05: an unknown target variant is refused, never ignored
        None => Err(ExecError::UnknownVariant { field: "target" }),
    }
}

/// Checks a `TransportPlan` (SEAM-09 §3.9) for a target of `kind`.
///
/// Only `local_ipc` with `LocalProcess` protection is served in 0.5. A known other kind is
/// `TransportUnsupported` (`TRANSPORT_UNAVAILABLE`), never served over another path (INV-RPC-04).
pub fn validate_plan(p: &px::TransportPlan, kind: TargetKind) -> Result<()> {
    if !KNOWN_TRANSPORT_KINDS.contains(&p.kind) {
        return Err(ExecError::BadCode {
            field: "transport.kind",
            code: p.kind,
        });
    }
    if !KNOWN_PROTECTIONS.contains(&p.protection) {
        return Err(ExecError::BadCode {
            field: "transport.protection",
            code: p.protection,
        });
    }
    if (p.suite != 0) != (p.protection == PROTECTION_ENCRYPTED_FABRIC) {
        return Err(ExecError::Inconsistent {
            rule: "suite present exactly with EncryptedFabric",
        });
    }
    // SEAM-08 INV-RPC-04: no transport is substituted silently; a path this release does not serve is refused
    if p.kind != TRANSPORT_LOCAL_IPC && p.kind != TRANSPORT_LOCAL_RELAY {
        return Err(ExecError::TransportUnsupported { kind: p.kind });
    }
    // operator q44 R-E: relay slots carry GET windows only, each one slot wide (the bound pool's size, which the worker
    // checks against the pool it adopted)
    if p.kind == TRANSPORT_LOCAL_RELAY
        && (kind != TargetKind::Read || !RELAY_SLOT_SIZES.contains(&p.window_size))
    {
        return Err(ExecError::Inconsistent {
            rule: "local_relay is a GET plan of one slot per window",
        });
    }
    if p.protection != PROTECTION_LOCAL_PROCESS {
        return Err(ExecError::Inconsistent {
            rule: "local_ipc carries LocalProcess protection",
        });
    }
    if !p.window_size.is_power_of_two() || !(MIN_WINDOW..=MAX_WINDOW).contains(&p.window_size) {
        return Err(ExecError::BadCode {
            field: "transport.window_size",
            code: p.window_size,
        });
    }
    if p.initial_window_credits == 0 || p.initial_window_credits > u32::from(u16::MAX) {
        return Err(ExecError::BadCode {
            field: "transport.initial_window_credits",
            code: p.initial_window_credits,
        });
    }
    if !PAYLOAD_CLASSES.contains(&p.class) {
        return Err(ExecError::BadCode {
            field: "transport.class",
            code: p.class,
        });
    }
    if digest_len(p.digest_alg).is_none() {
        return Err(ExecError::BadCode {
            field: "transport.digest_alg",
            code: p.digest_alg,
        });
    }
    // Rule (SEAM-08 §3.14 rule 14, bit 18): CRC-32C is a PutObject's only; a part keeps SHA-256
    if p.digest_alg == DIGEST_CRC32C && kind != TargetKind::Put {
        return Err(ExecError::Inconsistent {
            rule: "digest_alg CRC-32C is a Put target's only",
        });
    }
    match kind {
        TargetKind::Read => bounded(
            &p.release_token,
            1,
            MAX_RELEASE_TOKEN,
            "transport.release_token",
        ),
        TargetKind::Put
        | TargetKind::Delete
        | TargetKind::Part
        | TargetKind::Complete
        | TargetKind::Upload
        | TargetKind::Bucket
        | TargetKind::Principal
        | TargetKind::Metadata
        | TargetKind::WriterLock
        | TargetKind::IdentityMapping
        | TargetKind::FolderSecurity
            if p.release_token.is_empty() =>
        {
            Ok(())
        }
        TargetKind::Put
        | TargetKind::Delete
        | TargetKind::Part
        | TargetKind::Complete
        | TargetKind::Upload
        | TargetKind::Bucket
        | TargetKind::Principal
        | TargetKind::Metadata
        | TargetKind::WriterLock
        | TargetKind::IdentityMapping
        | TargetKind::FolderSecurity => Err(ExecError::Unexpected {
            field: "transport.release_token",
        }),
    }
}

fn validate_exec_ref(e: &px::ExecutionRef, field: &'static str) -> Result<()> {
    id(&e.worker, field)?;
    nonzero(e.instance_generation, field)?;
    nonzero(e.execution_generation, field)?;
    Ok(())
}

/// Checks an `Accepted` for a dispatch of `kind` on a `local_ipc` plan, in namespace `scope` (§3.9).
pub fn validate_accepted(
    a: &px::Accepted,
    kind: TargetKind,
    scope: &proto::EnvelopeScope,
) -> Result<()> {
    validate_exec_ref(need(&a.exec, "exec")?, "exec")?;
    match kind {
        // a part streams exactly as a PUT does
        TargetKind::Put | TargetKind::Part => {
            id(&a.commit_id, "commit_id")?;
            if a.head.is_some() {
                return Err(ExecError::Unexpected { field: "head" });
            }
            // the relay band is a GET's (a PUT never has a LocalRelay plan)
            if a.served_inline {
                return Err(ExecError::Unexpected {
                    field: "served_inline",
                });
            }
        }
        TargetKind::Read => {
            if !a.commit_id.is_empty() {
                return Err(ExecError::Unexpected { field: "commit_id" });
            }
            if !a.windows.is_empty() {
                return Err(ExecError::Unexpected { field: "windows" });
            }
            // D36 (c): early windows are a PUT's only
            if a.first_granted_seq != 0 {
                return Err(ExecError::Unexpected {
                    field: "first_granted_seq",
                });
            }
            let h = need(&a.head, "head")?;
            id(&h.internal_generation, "head.internal_generation")?;
            bounded(&h.representation, 0, MAX_SMALL_REF, "head.representation")?;
            // (pilot, goal 1) the worker's GET engine has no ETag of its own yet: an empty one is accepted, and the
            // internal generation and length still pin the version (the lb renders the ETag ResolveRead gave it)
            bounded(&h.etag, 0, MAX_ETAG, "head.etag")?;
            // B3: the head an unresolved read's lb adopts; the content type is bounded as LbReadPlan's (SEAM-03 R3)
            if !h.public_version.is_empty() {
                id(&h.public_version, "head.public_version")?;
            }
            bounded(
                h.content_type.as_bytes(),
                0,
                MAX_CONTENT_TYPE,
                "head.content_type",
            )?;
            // the lb renders these entries as x-amz-meta-*: the stored rule (SEAM-03 R3) holds on the way back too
            user_metadata(&h.user_metadata, "head.user_metadata")?;
            // S4.6: a version holds at most 10 tags
            if usize::try_from(h.tag_count).map_or(true, |n| n > MAX_TAGS) {
                return Err(ExecError::Length {
                    field: "head.tag_count",
                });
            }
            if let Some(s) = h.served
                && (s.start > s.end_exclusive || s.end_exclusive > h.length)
            {
                return Err(ExecError::Inconsistent {
                    rule: "head.served within [0, length]",
                });
            }
        }
        // a DELETE, a Complete and a Create or Abort are unary: their only answer is the terminal response
        TargetKind::Delete
        | TargetKind::Complete
        | TargetKind::Upload
        | TargetKind::Bucket
        | TargetKind::Principal
        | TargetKind::Metadata
        | TargetKind::WriterLock
        | TargetKind::IdentityMapping
        | TargetKind::FolderSecurity => {
            return Err(ExecError::BodyMismatch);
        }
    }
    validate_grants(&a.windows)?;
    // Every Accepted of a local_ipc plan carries the payload-channel token for its namespace (SEAM-09 §3.13)
    let t = need(&a.payload_bind, "payload_bind")?;
    if id(&t.namespace, "payload_bind.namespace")? != id(&scope.namespace, "scope.namespace")? {
        return Err(ExecError::NamespaceMismatch);
    }
    if t.token.len() != PAYLOAD_TOKEN_LEN {
        return Err(ExecError::Length {
            field: "payload_bind.token",
        });
    }
    if t.ttl_ms == 0 || t.ttl_ms > MAX_PAYLOAD_TOKEN_TTL_MS {
        return Err(ExecError::BadCode {
            field: "payload_bind.ttl_ms",
            code: t.ttl_ms,
        });
    }
    Ok(())
}

fn validate_grants(g: &[px::WindowGrantEntry]) -> Result<()> {
    if g.len() > MAX_GRANTS {
        return Err(ExecError::Length { field: "windows" });
    }
    let mut seen = std::collections::BTreeSet::new();
    for w in g {
        // A duplicate window_seq aborts the stream (SEAM-09 §3.9)
        if !seen.insert(w.window_seq) {
            return Err(ExecError::Inconsistent {
                rule: "window_seq unique",
            });
        }
        // On local_ipc, windows are framed on the payload channel, so there is no provider reference (SEAM-09 §3.13)
        if !w.remote_window.is_empty() {
            return Err(ExecError::Unexpected {
                field: "remote_window",
            });
        }
    }
    Ok(())
}

/// Checks a `StreamEvent` on a `local_ipc` stream whose plan has `window_size`. The order rules (an `Accepted`
/// first, a permit only after `StreamEnd`) belong to the stream machines.
pub fn validate_event(e: &px::StreamEvent, window_size: u32) -> Result<()> {
    use px::stream_event::Event;
    match need(&e.event, "event")? {
        Event::Accepted(_) | Event::FinalValidationPermit(_) => Ok(()), // checked with their stream context
        Event::WindowGrant(g) => {
            if g.grants.is_empty() {
                return Err(ExecError::Length { field: "grants" });
            }
            validate_grants(&g.grants)
        }
        Event::WindowPosted(w) => {
            if w.len == 0 || w.len > window_size {
                return Err(ExecError::Length { field: "len" });
            }
            // (pilot, goal 1) the bytes ride inline on the exec stream until the SEAM-09 payload channel is wired: a
            // window is either empty (framed on the payload channel) or exactly its `len` bytes, never anything else
            if !w.window.is_empty() && usize::try_from(w.len).ok() != Some(w.window.len()) {
                return Err(ExecError::Unexpected { field: "window" });
            }
            // Offsets use checked 64-bit arithmetic (SEAM-08 §3.5)
            w.logical_offset
                .checked_add(u64::from(w.len))
                .map(|_| ())
                .ok_or(ExecError::Inconsistent {
                    rule: "logical_offset + len fits u64",
                })
        }
        Event::WindowReleased(_) | Event::StreamEnd(_) => Ok(()),
        // the order across chunks is the worker's CompletePartList
        Event::CompleteParts(c) => validate_parts(&c.parts, 0, &CHUNK_PARTS).map(|_| ()),
    }
}

/// Checks a `StreamEvent` on a `LocalRelay` GET stream (operator q44 R-E): a window names its slot, never carries
/// bytes. A `WindowGrant` (lb to storage) names one 12-byte slot reference per entry; a `WindowPosted` (storage to lb)
/// echoes one and holds 1..=`slot_size` bytes, the bound pool's slot size (one of [`RELAY_SLOT_SIZES`]). Which slot and
/// generation a post may name is the lb's ledger.
pub fn validate_relay_event(e: &px::StreamEvent, slot_size: u32) -> Result<()> {
    use px::stream_event::Event;
    if !RELAY_SLOT_SIZES.contains(&slot_size) {
        return Err(ExecError::Inconsistent {
            rule: "a relay slot size the pool cannot have",
        });
    }
    match need(&e.event, "event")? {
        Event::WindowGrant(g) => {
            if g.grants.is_empty() || g.grants.len() > MAX_GRANTS {
                return Err(ExecError::Length { field: "grants" });
            }
            let mut seen = std::collections::BTreeSet::new();
            for w in &g.grants {
                if !seen.insert(w.window_seq) {
                    return Err(ExecError::Inconsistent {
                        rule: "window_seq unique",
                    });
                }
                if w.remote_window.len() != RELAY_SLOT_REF_LEN {
                    return Err(ExecError::Length {
                        field: "remote_window",
                    });
                }
            }
            Ok(())
        }
        Event::WindowPosted(w) => {
            if w.len == 0 || w.len > slot_size {
                return Err(ExecError::Length { field: "len" });
            }
            if w.window.len() != RELAY_SLOT_REF_LEN {
                return Err(ExecError::Length { field: "window" });
            }
            w.logical_offset
                .checked_add(u64::from(w.len))
                .map(|_| ())
                .ok_or(ExecError::Inconsistent {
                    rule: "logical_offset + len fits u64",
                })
        }
        _ => validate_event(e, slot_size),
    }
}

/// What a permit is checked against: the stream's scope, `Accepted` and `StreamEnd`.
#[derive(Clone, Copy, Debug)]
pub struct PermitContext<'a> {
    /// The stream's envelope scope.
    pub scope: &'a proto::EnvelopeScope,
    /// `Accepted.exec`.
    pub exec: &'a px::ExecutionRef,
    /// `Accepted.commit_id`.
    pub commit_id: &'a [u8],
    /// `StreamEnd.total_len`.
    pub total_len: u64,
    /// The permit's issuer as this side knows it. On the worker it is the session peer's verified HELLO `instance`
    /// (from the authenticated session, never from the frame), and that compare is the binding. The lb's
    /// `Operation` passes back the issuer it wrote into its own permit, so its compare is only a self-check of the
    /// permit it signed, never a check of who signed it.
    pub issuer: &'a proto::InstanceRef,
    /// The dispatch's `TransportPlan.digest_alg`: the permit's digest algorithm must be it (bit 18; §3.14 rule 14).
    pub digest_alg: u32,
}

/// Pilot multipart: the permit names exactly this worker's part (SEAM-08 INV-RPC-06: upload, part and commit). The
/// part worker calls it with its own `PartTarget` after [`validate_permit_binding`] and before part success; a `Put`
/// permit never stands for a part.
///
/// # Errors
/// [`ExecError::PermitBinding`] naming the first field that differs, or the target when the permit is not a part's.
pub fn validate_permit_part(p: &px::FinalValidationPermit, part: &px::PartTarget) -> Result<()> {
    let Some(px::permit_target::Kind::Part(t)) = p.target.as_ref().and_then(|t| t.kind.as_ref())
    else {
        return Err(ExecError::PermitBinding { field: "target" });
    };
    if t.upload_id != part.upload_id {
        return Err(ExecError::PermitBinding { field: "upload_id" });
    }
    if t.part_number != part.part_number {
        return Err(ExecError::PermitBinding {
            field: "part_number",
        });
    }
    if t.generation != part.generation {
        return Err(ExecError::PermitBinding {
            field: "generation",
        });
    }
    Ok(())
}

/// S1.16 (G4 PR-2): a Complete's permit digest, the SHA-256 of no bytes (a Complete carries no body).
pub const COMPLETE_PERMIT_SHA256: [u8; SHA256_LEN] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];
/// S1.16 (G4 PR-2): a Complete's permit `content_md5`, the MD5 of no bytes.
pub const COMPLETE_PERMIT_MD5: [u8; 16] = [
    0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42, 0x7e,
];

/// S1.16 (G4 PR-2): whether `e` is a Complete `Dispatch` gated by a permit: one that requires bit 27
/// `exec.complete-permit`, which the lb sets on every Complete of a session that negotiated it (validate_envelope held
/// `required` to the negotiated set). Storage then answers one `Accepted{exec, commit_id}` and runs W6 only after a
/// [`validate_permit_complete`] permit; without bit 27 the Complete stays unary. Bit 11 `reconcile.fence` never gates
/// a Complete (nv-stx's SEAM-08 ruling of 23 November 2026).
pub fn complete_gated(e: &proto::Envelope) -> bool {
    // SEAM-08 INV-RPC-05: the gate is bit 27's alone, read from the Complete's own `required`
    matches!(&e.body, Some(proto::envelope::Body::Dispatch(d))
        if matches!(d.target.as_ref().and_then(|t| t.kind.as_ref()),
            Some(px::target_identity::Kind::Complete(_))))
        && e.required
            .is_some_and(|r| FeatureSet::from(r).contains(Feature::EXEC_COMPLETE_PERMIT))
}

/// S1.16 (G4 PR-2): the one `Accepted` of a gated Complete: its `ExecutionRef` and storage's CommitId, and nothing of
/// a body (no grants, head, payload token, inline flag or early windows).
///
/// # Errors
/// The first field outside that shape.
pub fn validate_complete_accepted(a: &px::Accepted) -> Result<()> {
    validate_exec_ref(need(&a.exec, "exec")?, "exec")?;
    id(&a.commit_id, "commit_id")?;
    if !a.windows.is_empty() {
        return Err(ExecError::Unexpected { field: "windows" });
    }
    if a.head.is_some() {
        return Err(ExecError::Unexpected { field: "head" });
    }
    if a.payload_bind.is_some() {
        return Err(ExecError::Unexpected {
            field: "payload_bind",
        });
    }
    if a.served_inline {
        return Err(ExecError::Unexpected {
            field: "served_inline",
        });
    }
    if a.first_granted_seq != 0 {
        return Err(ExecError::Unexpected {
            field: "first_granted_seq",
        });
    }
    Ok(())
}

/// S1.16 (G4 PR-2): the permit names exactly this worker's Complete (SEAM-08 INV-RPC-06: upload, generation and
/// commit) and carries the body-less terms ([`COMPLETE_PERMIT_SHA256`], [`COMPLETE_PERMIT_MD5`], `validated` 0, no
/// checksums). The worker calls it after [`validate_permit`] (which bound the commit, exec, `actual_len` 0 and the
/// SHA-256 algorithm) and before W6; a Put or Part permit never stands for a Complete.
///
/// # Errors
/// [`ExecError::PermitBinding`] naming the first field that differs.
pub fn validate_permit_complete(
    p: &px::FinalValidationPermit,
    complete: &px::CompleteTarget,
) -> Result<()> {
    let Some(px::permit_target::Kind::Complete(t)) =
        p.target.as_ref().and_then(|t| t.kind.as_ref())
    else {
        return Err(ExecError::PermitBinding { field: "target" });
    };
    if t.upload_id != complete.upload_id {
        return Err(ExecError::PermitBinding { field: "upload_id" });
    }
    if t.generation != complete.generation {
        return Err(ExecError::PermitBinding {
            field: "generation",
        });
    }
    if p.actual_len != 0 {
        return Err(ExecError::PermitBinding {
            field: "actual_len",
        });
    }
    if p.digest.as_ref().is_none_or(|d| {
        d.alg != DIGEST_SHA256 || d.value.as_slice() != COMPLETE_PERMIT_SHA256.as_slice()
    }) {
        return Err(ExecError::PermitBinding { field: "digest" });
    }
    if p.content_md5.as_slice() != COMPLETE_PERMIT_MD5.as_slice() {
        return Err(ExecError::PermitBinding {
            field: "content_md5",
        });
    }
    if p.validated != 0 || !p.checksums.is_empty() {
        return Err(ExecError::PermitBinding { field: "validated" });
    }
    Ok(())
}

/// Checks a `FinalValidationPermit`'s structure and its binding to the stream (§3.14), everything but `auth`.
///
/// This is not the SEAM-09 §3.10 match: the worker still compares `actual_len` and `digest` with its own stream
/// summary before publication (INV-RPC-06). [`validate_permit`] adds the `auth` check.
pub fn validate_permit_binding(
    p: &px::FinalValidationPermit,
    cx: &PermitContext<'_>,
) -> Result<()> {
    id(&p.permit_id, "permit_id")?;
    // SEAM-08 INV-RPC-06: the permit binds namespace, commit and ExecutionRef
    if id(&p.tenant, "tenant")? != id(&cx.scope.tenant, "scope.tenant")?
        || id(&p.namespace, "namespace")? != id(&cx.scope.namespace, "scope.namespace")?
    {
        return Err(ExecError::NamespaceMismatch);
    }
    match &need(&p.target, "target")?.kind {
        Some(px::permit_target::Kind::Put(t)) => {
            if id(&t.commit_id, "target.commit_id")?.as_slice() != cx.commit_id {
                return Err(ExecError::PermitBinding { field: "commit_id" });
            }
        }
        // pilot multipart: the commit binds here; the part's upload, number and generation bind to the worker's own
        // target in validate_permit_part, which the part worker calls before part success
        Some(px::permit_target::Kind::Part(t)) => {
            if id(&t.commit_id, "target.commit_id")?.as_slice() != cx.commit_id {
                return Err(ExecError::PermitBinding { field: "commit_id" });
            }
            id(&t.upload_id, "target.upload_id")?;
            part_number(t.part_number, "target.part_number")?;
            id(&t.generation, "target.generation")?;
        }
        // S1.16 (G4 PR-2): a bit-27 Complete's commit binds here; its upload and generation bind to the worker's own
        // CompleteTarget in validate_permit_complete, before W6
        Some(px::permit_target::Kind::Complete(t)) => {
            if id(&t.commit_id, "target.commit_id")?.as_slice() != cx.commit_id {
                return Err(ExecError::PermitBinding { field: "commit_id" });
            }
            id(&t.upload_id, "target.upload_id")?;
            id(&t.generation, "target.generation")?;
        }
        None => return Err(ExecError::UnknownVariant { field: "target" }),
    }
    let e = need(&p.exec, "exec")?;
    validate_exec_ref(e, "exec")?;
    if e != cx.exec {
        return Err(ExecError::PermitBinding { field: "exec" });
    }
    if p.actual_len != cx.total_len {
        return Err(ExecError::PermitBinding {
            field: "actual_len",
        });
    }
    let d = need(&p.digest, "digest")?;
    let Some(len) = digest_len(d.alg) else {
        return Err(ExecError::BadCode {
            field: "digest.alg",
            code: d.alg,
        });
    };
    // Rule (SEAM-08 §3.14 rule 14, bit 18): the permit's algorithm is the one the dispatch declared, never the
    // permit's own choice
    if d.alg != cx.digest_alg {
        return Err(ExecError::PermitBinding {
            field: "digest.alg",
        });
    }
    if d.value.len() != len {
        return Err(ExecError::Length {
            field: "digest.value",
        });
    }
    if p.content_md5.len() != MD5_LEN {
        return Err(ExecError::Length {
            field: "content_md5",
        });
    }
    if p.checksums.len() > MAX_CHECKSUMS {
        return Err(ExecError::Length { field: "checksums" });
    }
    for c in &p.checksums {
        bounded(
            &c.algorithm,
            1,
            MAX_CHECKSUM_ALGORITHM,
            "checksums.algorithm",
        )?;
        if !c.algorithm.is_ascii() {
            return Err(ExecError::Length {
                field: "checksums.algorithm",
            });
        }
        bounded(&c.value, 1, MAX_CHECKSUM_VALUE, "checksums.value")?;
    }
    if p.validated & !VALIDATED_KNOWN != 0 {
        return Err(ExecError::BadCode {
            field: "validated",
            code: p.validated,
        });
    }
    let i = need(&p.issuer, "issuer")?;
    id(&i.instance_id, "issuer.instance_id")?;
    nonzero(i.generation, "issuer.generation")?;
    // SEAM-08 INV-RPC-06: the issuer is the session peer (id and generation), so a durable verdict never names an lb
    // instance that did not issue the permit, and a key that outlives its session still binds to its peer
    if i != cx.issuer {
        return Err(ExecError::PermitBinding { field: "issuer" });
    }
    let a = need(&p.auth, "auth")?;
    bounded(&a.key_ref, 1, MAX_PERMIT_KEY_REF, "auth.key_ref")?;
    bounded(&a.value, 1, MAX_PERMIT_AUTH, "auth.value")?;
    Ok(())
}

/// Permit `auth.alg` codes this release implements (0.6, OD-RPC-08 decided): 1, HMAC-SHA256
/// ([`crate::permit::PERMIT_ALG_HMAC_SHA256`]).
pub const PERMIT_AUTH_ALGS: [u32; 1] = [crate::permit::PERMIT_ALG_HMAC_SHA256];

/// Checks a permit completely: [`validate_permit_binding`], then the MAC under the key `keys` names
/// ([`crate::permit::verify_permit`]). There is no unauthenticated default (SEAM-08 OD-RPC-08; INV-RPC-06).
pub fn validate_permit(
    p: &px::FinalValidationPermit,
    cx: &PermitContext<'_>,
    keys: &impl crate::permit::PermitKeys,
) -> Result<()> {
    crate::permit::verify_permit(p, cx, keys)
}

/// Checks a `Completed` for a dispatch of `kind` (§3.9).
pub fn validate_completed(c: &px::Completed, kind: TargetKind, commit_id: &[u8]) -> Result<()> {
    match (&need(&c.outcome, "outcome")?.kind, kind) {
        (Some(px::outcome::Kind::Committed(o)), TargetKind::Put) => {
            validate_committed(o)?;
            if o.commit_id.as_slice() != commit_id {
                return Err(ExecError::Inconsistent {
                    rule: "Completed.commit_id == Accepted.commit_id",
                });
            }
        }
        (Some(px::outcome::Kind::ReadDone(_)), TargetKind::Read) => {}
        // XO ruling R2: the removed generation, the DELETE's own commit, no ETag; storage sends an empty public version
        // (an unversioned bucket's DELETE names none). There is no Accepted to compare the commit with
        // S4.6 tagging slice 2: a Metadata write answers as a DELETE does, naming the version it wrote
        (Some(px::outcome::Kind::Committed(o)), TargetKind::Delete | TargetKind::Metadata) => {
            id(&o.internal_generation, "internal_generation")?;
            id(&o.commit_id, "commit_id")?;
            if !o.etag.is_empty() {
                return Err(ExecError::Unexpected { field: "etag" });
            }
            bounded(
                &o.public_version_id,
                0,
                MAX_PUBLIC_VERSION_ID,
                "public_version_id",
            )?;
        }
        // S4.6 Object Lock slice 1: a GET_LEGAL_HOLD answers the version it read and its hold (the lb takes it only for
        // the GET it dispatched; a write's Committed and this never stand in for each other there)
        (Some(px::outcome::Kind::LegalHold(h)), TargetKind::Metadata) => {
            id(&h.internal_generation, "internal_generation")?;
            if !matches!(h.status, px::LEGAL_HOLD_OFF | px::LEGAL_HOLD_ON) {
                return Err(ExecError::BadCode {
                    field: "legal_hold.status",
                    code: h.status,
                });
            }
        }
        // S4.6 Object Lock slice 2: a GET_RETENTION answers the version it read, a mode and a date exactly with it
        (Some(px::outcome::Kind::Retention(r)), TargetKind::Metadata) => {
            id(&r.internal_generation, "internal_generation")?;
            match (r.mode, r.retain_until_ms) {
                (px::RETENTION_MODE_NONE, 0) => {}
                (px::RETENTION_MODE_GOVERNANCE | px::RETENTION_MODE_COMPLIANCE, d) if d != 0 => {}
                (px::RETENTION_MODE_NONE, _) => {
                    return Err(ExecError::Unexpected {
                        field: "retention.retain_until_ms",
                    });
                }
                (px::RETENTION_MODE_GOVERNANCE | px::RETENTION_MODE_COMPLIANCE, _) => {
                    return Err(ExecError::Missing {
                        field: "retention.retain_until_ms",
                    });
                }
                (code, _) => {
                    return Err(ExecError::BadCode {
                        field: "retention.mode",
                        code,
                    });
                }
            }
        }
        // pilot multipart: the committed part record, under the Accepted's commit
        (Some(px::outcome::Kind::PartStaged(s)), TargetKind::Part) => {
            id(&s.upload_id, "upload_id")?;
            part_number(s.part_number, "part_number")?;
            nonzero(s.part_generation, "part_generation")?;
            bounded(&s.etag, 1, MAX_ETAG, "etag")?;
            id(&s.commit_id, "commit_id")?;
            if s.commit_id.as_slice() != commit_id {
                return Err(ExecError::Inconsistent {
                    rule: "Completed.commit_id == Accepted.commit_id",
                });
            }
        }
        // the assembled object's publication: its generation, storage's own commit (no Accepted), the multipart ETag
        // S1.16 (G4 PR-2): a gated Complete's (`commit_id` from its Accepted, non-empty) names that commit
        (Some(px::outcome::Kind::Committed(o)), TargetKind::Complete) => {
            validate_committed(o)?;
            if !commit_id.is_empty() && o.commit_id.as_slice() != commit_id {
                return Err(ExecError::Inconsistent {
                    rule: "Completed.commit_id == Accepted.commit_id",
                });
            }
        }
        (Some(px::outcome::Kind::Meta(m)), TargetKind::Upload) => {
            id(&m.upload_id, "upload_id")?;
        }
        // bucket ops: the bucket and storage's own commit (unary, no Accepted)
        (Some(px::outcome::Kind::Bucket(b)), TargetKind::Bucket) => {
            id(&b.bucket, "bucket")?;
            if b.document.is_empty() {
                id(&b.commit_id, "commit_id")?;
            } else {
                // Slice 1 of SEAM-21: a GetBucketLimits view; a read commits nothing, so it names no commit and no grant
                bounded(&b.document, 1, MAX_LIMITS_VIEW, "document")?;
                if !b.commit_id.is_empty() {
                    return Err(ExecError::Unexpected { field: "commit_id" });
                }
                if !b.grant_id.is_empty() {
                    return Err(ExecError::Unexpected { field: "grant_id" });
                }
            }
            // WP-D2-05 task 2 PR-2: a CreateDestinationGrant's minted grant, a 16-byte ID when present; the lb, which
            // knows the op it sent, requires it exactly for that op (and, SEAM-21 slice 1, the limits generation for
            // the limits ops)
            if !b.grant_id.is_empty() {
                id(&b.grant_id, "grant_id")?;
            }
            // S4.6 Object Lock slice 2: a GetObjectLockConfiguration's answer, a well-formed configuration when present;
            // the lb requires it exactly for that op, as for the grant
            if !b.object_lock.is_empty() && !lock_config_well_formed(&b.object_lock) {
                return Err(ExecError::Inconsistent {
                    rule: "BucketDone.object_lock is one 6-byte configuration",
                });
            }
        }
        // S1.14 task 3: the new principal, its access key ID and secret, and storage's own commit (unary, no Accepted)
        (Some(px::outcome::Kind::Principal(p)), TargetKind::Principal) => {
            validate_principal_done(p)?;
        }
        // S4.6 writer locks: the record's state and fencing values and storage's own commit (unary, no Accepted); the
        // lb checks the state and that a token is present exactly for its acquire or reconcile (`granted`), since only
        // it knows which operation it sent
        (Some(px::outcome::Kind::WriterLock(w)), TargetKind::WriterLock) => {
            if !matches!(
                w.state,
                px::WRITER_LOCK_STATE_ACTIVE | px::WRITER_LOCK_STATE_RELEASED
            ) {
                return Err(ExecError::BadCode {
                    field: "state",
                    code: w.state,
                });
            }
            nonzero(w.fencing_counter, "fencing_counter")?;
            nonzero(w.namespace_epoch, "namespace_epoch")?;
            if !w.lock_token.is_empty() && w.lock_token.len() != LOCK_TOKEN_LEN {
                return Err(ExecError::Length {
                    field: "lock_token",
                });
            }
            id(&w.commit_id, "commit_id")?;
        }
        // S4.7: at most a full page of well-formed rows and an optional commit; the lb, which knows the op it sent,
        // requires the per-op shape (one row for PUT and GET, none for DELETE, a commit for the writes)
        (Some(px::outcome::Kind::IdentityMapping(m)), TargetKind::IdentityMapping) => {
            validate_identity_mapping_done(m)?;
        }
        // S4.7 (WP-D3-07): a descriptor within the bound, generations both set or both 0, an optional commit; the lb,
        // which knows the op it sent, requires the per-op shape (bytes on a GET, none on a PUT or DELETE)
        (Some(px::outcome::Kind::FolderSecurity(f)), TargetKind::FolderSecurity) => {
            validate_folder_security_done(f)?;
        }
        (Some(_), _) => return Err(ExecError::BodyMismatch),
        (None, _) => return Err(ExecError::UnknownVariant { field: "outcome" }),
    }
    let a = need(&c.audit, "audit")?;
    bounded(&a.persisted, 0, MAX_AUDIT_REF, "audit.persisted")?;
    // MVP §12 L854: success only after the required audit evidence
    if a.required && a.persisted.is_empty() {
        return Err(ExecError::Missing {
            field: "audit.persisted",
        });
    }
    Ok(())
}

/// (S4.7, WP-D3-07) A `FolderSecurityDone`: a descriptor of at most [`px::FOLDER_SECURITY_DESCRIPTOR_MAX`] bytes, the
/// two generations both >= 1 or (a delete) both 0 with no descriptor, a commit that is empty or 16 bytes. The bytes are
/// never named in the error.
fn validate_folder_security_done(f: &px::FolderSecurityDone) -> Result<()> {
    bounded(
        &f.descriptor,
        0,
        px::FOLDER_SECURITY_DESCRIPTOR_MAX,
        "descriptor",
    )?;
    match (f.descriptor_generation, f.guard_generation) {
        (0, 0) if f.descriptor.is_empty() => {}
        (0, _) | (_, 0) => {
            return Err(ExecError::Inconsistent {
                rule: "a folder answer's generations are both set, or both 0 with no descriptor",
            });
        }
        _ => {}
    }
    if !f.commit_id.is_empty() {
        id(&f.commit_id, "commit_id")?;
    }
    Ok(())
}

/// (S4.7) An `IdentityMappingDone`: at most [`px::IDENTITY_MAPPING_LIST_MAX`] entries, each a known subject kind, a
/// 16-byte subject and admin, a binary SID and a generation >= 1; a commit that is empty or 16 bytes. Values are never
/// named in the error.
fn validate_identity_mapping_done(m: &px::IdentityMappingDone) -> Result<()> {
    if u32::try_from(m.mappings.len()).map_or(true, |n| n > px::IDENTITY_MAPPING_LIST_MAX) {
        return Err(ExecError::Length { field: "mappings" });
    }
    for e in &m.mappings {
        if !matches!(
            e.subject_kind,
            px::SUBJECT_KIND_PRINCIPAL | px::SUBJECT_KIND_GROUP
        ) {
            return Err(ExecError::BadCode {
                field: "mappings.subject_kind",
                code: e.subject_kind,
            });
        }
        id(&e.subject, "mappings.subject")?;
        id(&e.admin, "mappings.admin")?;
        bounded(&e.sid, MIN_SID, MAX_SID, "mappings.sid")?;
        if !binary_sid(&e.sid) {
            return Err(ExecError::Inconsistent {
                rule: "a mapping's sid is an MS-DTYP binary SID",
            });
        }
        nonzero(e.generation, "mappings.generation")?;
    }
    if !m.commit_id.is_empty() {
        id(&m.commit_id, "commit_id")?;
    }
    Ok(())
}

/// (S1.14 task 3) A `PrincipalDone`: a 16-byte principal and commit, an access key ID of `NX` and 18 RFC 4648 base32
/// characters, and a secret of exactly 30 bytes. The values are never named in the error.
fn validate_principal_done(p: &px::PrincipalDone) -> Result<()> {
    id(&p.principal_id, "principal_id")?;
    id(&p.commit_id, "commit_id")?;
    if p.access_key_id.len() != ACCESS_KEY_ID_LEN {
        return Err(ExecError::Length {
            field: "access_key_id",
        });
    }
    let record_form = p.access_key_id.starts_with(b"NX")
        && p.access_key_id
            .iter()
            .skip(2)
            .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(c));
    if !record_form {
        return Err(ExecError::Inconsistent {
            rule: "an access key ID is NX and 18 base32 characters",
        });
    }
    if p.secret.len() != S3_SECRET_LEN {
        return Err(ExecError::Length { field: "secret" });
    }
    Ok(())
}

fn validate_committed(o: &px::CommittedOutcome) -> Result<()> {
    id(&o.internal_generation, "internal_generation")?;
    id(&o.commit_id, "commit_id")?;
    bounded(&o.etag, 1, MAX_ETAG, "etag")?;
    bounded(
        &o.public_version_id,
        0,
        MAX_PUBLIC_VERSION_ID,
        "public_version_id",
    )
}

/// Checks a `ReconcileResult` for a `Reconcile` with `fence_if_unpublished` (§3.9).
pub fn validate_reconcile_result(
    r: &px::ReconcileResult,
    fence_if_unpublished: bool,
) -> Result<()> {
    use px::reconcile_result::Outcome;
    match need(&r.outcome, "outcome")? {
        // SEAM-08 INV-RPC-07: (S1.16) a reconciled commit whose version was superseded or deleted before the reconcile
        // carries an empty etag (no commit record holds one); storage never invents one, so 0 bytes is allowed here only
        Outcome::Committed(o) => {
            id(&o.internal_generation, "internal_generation")?;
            id(&o.commit_id, "commit_id")?;
            bounded(&o.etag, 0, MAX_ETAG, "etag")?;
            bounded(
                &o.public_version_id,
                0,
                MAX_PUBLIC_VERSION_ID,
                "public_version_id",
            )
        }
        Outcome::Fenced(_) => Ok(()),
        // §3.9: Pending only when the caller did not ask for a fence
        Outcome::Pending(_) if fence_if_unpublished => Err(ExecError::Inconsistent {
            rule: "no Pending after fence_if_unpublished",
        }),
        Outcome::Pending(_) => Ok(()),
    }
}

/// Checks a `Cancel` (§3.3, §3.17). An unknown nonzero reason is still a cancel (§5 staged rollout).
pub fn validate_cancel(c: &px::Cancel) -> Result<()> {
    if c.reason == 0 {
        return Err(ExecError::BadCode {
            field: "reason",
            code: 0,
        });
    }
    if c.transport_reason.is_some() != (c.reason == CANCEL_TRANSPORT) {
        return Err(ExecError::Inconsistent {
            rule: "transport_reason present exactly with TRANSPORT",
        });
    }
    if c.detail.len() > MAX_CANCEL_DETAIL {
        return Err(ExecError::Length { field: "detail" });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
