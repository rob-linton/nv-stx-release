//! The storage-to-storage peer service C4 (`PEER` = 4, SEAM-08 §3.23; S4.32 slice S2): the structural rules of its
//! bodies (`schemas/rpc/v1/peer.proto`, mirrored in [`crate::proto::peer`]) and of the session that may carry them.
//!
//! - **Who.** PEER bodies are served only on a session whose two verified roles are `Storage` ([`session_allowed`]);
//!   an `Lb` session's PEER request is `METHOD_UNSUPPORTED`, as is a PEER request on a session that did not negotiate
//!   feature bit 6 `peer.protect-v1` (no storage offers it to an lb).
//! - **What.** Methods 1 `StageProtected`, 2 `FetchSource` (S2f), 3 `AbandonStage` and 4 `StageStatus`. Every PEER
//!   envelope passes the §3.4 header checks, names its namespace in `scope` and lists bit 6 in `required`; every one
//!   but `FetchSource` carries the commit in `ids.commit_id`, and a `FetchSource` carries none (a fetch opens no
//!   commit).
//! - **Payload, inline.** The records ride inline in the `StageProtected` frame under the declared TCP compat profile
//!   (XO ruling Q1): at most [`MAX_STAGE_RECORDS`] records of at most [`MAX_STAGED_PAYLOAD`] bytes each, and the whole
//!   body, and the whole `Envelope`, within [`FRAME_BODY_MAX`] (64 KiB). Only a CompleteMultipartUpload `Dispatch` and
//!   a `WindowPosted` EVENT may exceed that bound; any other larger frame ends the session (INV-RPC-28,
//!   `exec::body_within_bound`), so validation refuses an oversized stage before it reaches the wire.
//! - **Payload, windowed (S2b; nv-stx8's grant and M1 ruling, no INV-RPC-28 change).** Above that bound every record of
//!   the stage declares `payload_len` (1 byte to [`MAX_WINDOWED_PAYLOAD`]) and `payload_sha256` only; a stage is wholly
//!   inline or wholly windowed ([`is_windowed`]), so a record is never split across the two forms. The target answers
//!   the non-terminal `StageAccepted` (response member 32) with its first grants, and the bytes then ride C1's own
//!   `StreamEvent` members on the same C4 stream ([`stage_window`]): `WindowPosted` (bytes inline, at most
//!   [`MAX_WINDOW_POST`] so the EVENT fits `WINDOW_BODY_MAX`), `WindowReleased`/`WindowGrant` back, and `StreamEnd`.
//!   The C4 session's credits are [`PEER_WINDOW_CREDITS`] windows of [`PEER_WINDOW`] (SEAM-09 OD-TR-02), apart from
//!   every C1 session's. A window never spans two records.
//! - **Fetch (S2f; the fetch direction of S2b's framing, no INV-RPC-28 change).** A `FetchSource` names 1 to
//!   [`MAX_FETCH_RECORDS`] records by ID, security domain and the holder's own locator, with its purpose
//!   ([`purpose`]), read generation and SEAM-14 `PeerFetch` token ([`validate_fetch_source`]). The holder answers the
//!   non-terminal `FetchAccepted` (response member 33, within the PEER stream's 64 KiB `response_max`), whose record
//!   descriptors the coordinator checks against its request ([`validate_fetch_accepted`]). The stored bytes then ride
//!   C1's `StreamEvent` members on the same C4 stream, the reverse of a windowed stage: the coordinator grants and
//!   releases ([`fetch_window`]), the holder posts `WindowPosted` (bytes inline, at most [`MAX_WINDOW_POST`], never
//!   spanning two records; checked by [`stage_window`]) and ends with `StreamEnd`. The holder returns stored encoded
//!   bytes only, never decoded.
//! - **Receipts.** [`validate_stage_receipt`] is the coordinator's check of a `StageReceipt` (the S4 client): it names
//!   the stage, the target node the coordinator dialled, one receipt per record in order, each naming that node, and
//!   each record's synced digest equal to the digest the coordinator sent.
//!
//! This module checks structure only. The capability (SEAM-14 `ReplicaWrite`), the target's allocation, the placement
//! generation and the write itself are the target service's (`nv-stx-storage` `exec::peer_stage`).

use nv_stx_types::topology::ServiceRole;
use prost::Message;

use crate::exec::{ExecError, FRAME_BODY_MAX, ID_LEN, WINDOW_BODY_MAX, service, validate_header};
use crate::features::{Feature, FeatureSet};
use crate::proto;
use crate::proto::exec as px;
use crate::proto::peer as pp;

/// PEER method IDs (§3.23).
pub mod method {
    /// `StageProtected`.
    pub const STAGE_PROTECTED: u32 = 1;
    /// `FetchSource` (S4.32 S2f).
    pub const FETCH_SOURCE: u32 = 2;
    /// `AbandonStage`.
    pub const ABANDON_STAGE: u32 = 3;
    /// `StageStatus`.
    pub const STAGE_STATUS: u32 = 4;
}

/// `StageProtected.role` codes.
pub mod role {
    /// A whole copy.
    pub const REPLICA: u32 = 1;
    /// An EC fragment.
    pub const FRAGMENT: u32 = 2;
}

/// `StageState.state` codes.
pub mod state {
    /// Opened, not yet durable.
    pub const RESERVED: u32 = 1;
    /// Every record durable and its receipt sent.
    pub const DURABLE: u32 = 2;
    /// Abandoned by its coordinator (or after a failed write); its records are orphans for the reclaimer.
    pub const ABANDONED: u32 = 3;
}

/// `FetchSource.purpose` codes (the SEAM-08 owner nv-stx8's v8 ruling, 21 November 2026; append-only). The SEAM-14
/// `PeerFetch` token binds the same code.
pub mod purpose {
    /// 0: refused.
    pub const UNSPECIFIED: u32 = 0;
    /// 1: not served by this release (`METHOD_UNSUPPORTED`).
    pub const COMPUTE_OFFLOAD: u32 = 1;
    /// 2: rebuild a missing EC member (S6e).
    pub const RECONSTRUCT: u32 = 2;
    /// 3: re-protection input (S6e, S6r).
    pub const REPAIR: u32 = 3;
    /// 4: a client GET's remote member (S4f; design §7 Q14).
    pub const READ: u32 = 4;
    /// The purposes this release serves.
    pub const SERVED: [u32; 3] = [RECONSTRUCT, REPAIR, READ];
}

/// The most records one `FetchSource` names (the SEAM-14 `PeerFetch` token's bound).
pub const MAX_FETCH_RECORDS: usize = 128;

/// The most records one `StageProtected` carries (the SEAM-14 `ReplicaWrite` token's bound).
pub const MAX_STAGE_RECORDS: usize = 128;
/// The most TLVs one staged record carries.
pub const MAX_STAGED_TLVS: usize = 16;
/// The largest TLV value.
pub const MAX_TLV_VALUE: usize = 4096;
/// The SEAM-14 token bound (`MAX_TOKEN_LEN`).
pub const MAX_CAPABILITY: usize = 4096;
/// The frame body bound a `StageProtected` REQUEST must fit (SEAM-08 INV-RPC-28: no exception for PEER).
const FRAME_MAX: usize = FRAME_BODY_MAX as usize;
/// Room left for the `Envelope` around the body: service, method, required/optional features, ids, scope, budget,
/// trace, config generation, ext, and the body's own tag and length.
pub const STAGE_ENVELOPE_RESERVE: usize = 2048;
/// A `StageProtected`'s fields but its records, at their bounds: `stage_id` and `allocation` (16 + tag and length,
/// 18 each), `role` and `index` (u32 varint + tag, 6 each), the two generations (u64 varint + tag, 11 each) and the
/// capability at [`MAX_CAPABILITY`] (+ tag and a 2-byte length).
pub const STAGE_FIXED_MAX: usize = 2 * 18 + 2 * 6 + 2 * 11 + (MAX_CAPABILITY + 3);
/// One staged record's fields but its payload bytes and TLVs: `record_id`, `security_domain` and `staging_lease` (18
/// each), `kind` (6), `logical_length` (11), the representation (eight u32 fields at 6 + tag and length: 50),
/// `payload_sha256` (34), the payload's tag and 3-byte length (4) and the record's own tag and 3-byte length (4).
pub const STAGED_RECORD_FIXED_MAX: usize = 3 * 18 + 6 + 11 + (8 * 6 + 2) + 34 + 4 + 4;
/// The largest inline record payload, derived: what one TLV-free record can carry in [`FRAME_BODY_MAX`] (64 KiB) after
/// the envelope reserve, the stage's fixed fields with a maximal capability and the record's own metadata (65,536 -
/// 2,048 - 4,169 - 163 = 59,156 bytes). The whole body and envelope are checked against [`FRAME_BODY_MAX`] as well
/// (TLVs and further records count there). A larger payload takes S2b's windowed form. An inline record never encodes
/// `payload_len` (0, absent), so the windowed form leaves this derivation unchanged.
pub const MAX_STAGED_PAYLOAD: usize =
    FRAME_MAX - STAGE_ENVELOPE_RESERVE - STAGE_FIXED_MAX - STAGED_RECORD_FIXED_MAX;
/// S2b: the largest windowed record payload, SEAM-04's `MAX_RECORD_PAYLOAD` (16 MiB; the target asserts the two agree).
pub const MAX_WINDOWED_PAYLOAD: u64 = 16 << 20;
/// S2b: a C4 window, SEAM-09 OD-TR-02's interim 1 MiB. One credit is one window: the target's memory charge per
/// outstanding window and its stage reservation's rounding unit.
pub const PEER_WINDOW: u32 = 1 << 20;
/// S2b: the window credits of one C4 session, SEAM-09 OD-TR-02's interim 8, apart from every C1 session's credits.
pub const PEER_WINDOW_CREDITS: u16 = 8;
/// The room a `StreamEvent { WindowPosted }` needs around its bytes: the event's key and 3-byte length, `seq`,
/// `logical_offset`, `len` and `crc32c` at their longest varints with their keys (6 + 11 + 6 + 6), the window's key and
/// 3-byte length (37 bytes), rounded up.
const WINDOW_POST_RESERVE: u32 = 64;
/// S2b: the most bytes one `WindowPosted` carries, so its EVENT body stays within `WINDOW_BODY_MAX` (1 MiB; INV-RPC-28's
/// existing window exception) and within [`PEER_WINDOW`].
pub const MAX_WINDOW_POST: u32 = WINDOW_BODY_MAX - WINDOW_POST_RESERVE;
/// A SHA-256 digest.
pub const SHA256_LEN: usize = 32;
/// The SEAM-04 kind-1 locator encoding's length.
pub const LOCATOR_LEN: usize = 80;
/// SEAM-04 record kinds a peer may stage: DataChunk, ManifestPage, EcFragment.
pub const STAGEABLE_KINDS: [u32; 3] = [1, 2, 3];

type Result<T> = core::result::Result<T, ExecError>;

/// SEAM-08 §3.1 C4: PEER is served only between two storage instances (both roles verified, never a HELLO claim).
#[must_use]
pub fn session_allowed(local: ServiceRole, peer: ServiceRole) -> bool {
    // SEAM-08 INV-RPC-05: an lb (or any non-storage) session never reaches the peer service
    local == ServiceRole::Storage && peer == ServiceRole::Storage
}

/// A structurally valid PEER request, borrowed from its envelope, with its commit.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PeerRequest<'a> {
    /// PEER 1.
    StageProtected {
        /// `ids.commit_id`.
        commit_id: [u8; ID_LEN],
        /// The body.
        body: &'a pp::StageProtected,
    },
    /// PEER 2 (S2f): no commit.
    FetchSource {
        /// The body.
        body: &'a pp::FetchSource,
    },
    /// PEER 3.
    AbandonStage {
        /// `ids.commit_id`.
        commit_id: [u8; ID_LEN],
        /// One stage, or `None` for every stage of the commit.
        stage_id: Option<[u8; ID_LEN]>,
    },
    /// PEER 4.
    StageStatus {
        /// `ids.commit_id`.
        commit_id: [u8; ID_LEN],
    },
}

fn id(b: &[u8], field: &'static str) -> Result<[u8; ID_LEN]> {
    <[u8; ID_LEN]>::try_from(b)
        .ok()
        .filter(|v| v.iter().any(|x| *x != 0))
        .ok_or(ExecError::BadId { field })
}

fn nonzero(v: u64, field: &'static str) -> Result<u64> {
    if v == 0 {
        Err(ExecError::Zero { field })
    } else {
        Ok(v)
    }
}

fn u16_range(v: u32, field: &'static str) -> Result<()> {
    if v > u32::from(u16::MAX) {
        Err(ExecError::BadCode { field, code: v })
    } else {
        Ok(())
    }
}

fn bounded(b: &[u8], min: usize, max: usize, field: &'static str) -> Result<()> {
    if b.len() < min || b.len() > max {
        Err(ExecError::Length { field })
    } else {
        Ok(())
    }
}

fn representation(r: &pp::Representation) -> Result<()> {
    for (v, f) in [
        (r.representation_version, "representation_version"),
        (r.chunking_code, "chunking_code"),
        (r.chunking_version, "chunking_version"),
        (r.checksum_code, "checksum_code"),
        (r.compression_code, "compression_code"),
        (r.compression_version, "compression_version"),
        (r.encryption_code, "encryption_code"),
        (r.encryption_version, "encryption_version"),
    ] {
        u16_range(v, f)?;
    }
    Ok(())
}

/// Checks one staged record, in its stage's form: inline (`payload` 1..=[`MAX_STAGED_PAYLOAD`] bytes, no
/// `payload_len`) or windowed (`payload` empty, `payload_len` 1..=[`MAX_WINDOWED_PAYLOAD`]).
fn staged_record(r: &pp::StagedRecord, windowed: bool) -> Result<[u8; ID_LEN]> {
    let rid = id(&r.record_id, "records.record_id")?;
    if !STAGEABLE_KINDS.contains(&r.kind) {
        return Err(ExecError::BadCode {
            field: "records.kind",
            code: r.kind,
        });
    }
    id(&r.security_domain, "records.security_domain")?;
    representation(r.representation.as_ref().ok_or(ExecError::Missing {
        field: "records.representation",
    })?)?;
    nonzero(r.logical_length, "records.logical_length")?;
    id(&r.staging_lease, "records.staging_lease")?;
    if windowed {
        // SEAM-08 INV-RPC-17: a windowed record carries no payload bytes in its control frame; its bytes ride windows
        if !r.payload.is_empty() {
            return Err(ExecError::Inconsistent {
                rule: "a stage is wholly inline or wholly windowed",
            });
        }
        if r.payload_len == 0 || r.payload_len > MAX_WINDOWED_PAYLOAD {
            return Err(ExecError::Length {
                field: "records.payload_len",
            });
        }
    } else {
        if r.payload_len != 0 {
            return Err(ExecError::Inconsistent {
                rule: "a stage is wholly inline or wholly windowed",
            });
        }
        bounded(&r.payload, 1, MAX_STAGED_PAYLOAD, "records.payload")?;
    }
    bounded(
        &r.payload_sha256,
        SHA256_LEN,
        SHA256_LEN,
        "records.payload_sha256",
    )?;
    if r.tlvs.len() > MAX_STAGED_TLVS {
        return Err(ExecError::Length {
            field: "records.tlvs",
        });
    }
    for t in &r.tlvs {
        u16_range(t.typ, "records.tlvs.typ")?;
        u16_range(t.flags, "records.tlvs.flags")?;
        bounded(&t.value, 0, MAX_TLV_VALUE, "records.tlvs.value")?;
    }
    Ok(rid)
}

/// Checks a `StageProtected` body (PEER 1).
pub fn validate_stage_protected(b: &pp::StageProtected) -> Result<()> {
    id(&b.stage_id, "stage_id")?;
    // SEAM-08 INV-RPC-03: 16 bytes always; all-zero is the target-chosen marker (the target picks its own write
    // allocation and answers it in the receipt locator), never a wildcard, so only the length is checked here
    if <[u8; ID_LEN]>::try_from(b.allocation.as_slice()).is_err() {
        return Err(ExecError::BadId {
            field: "allocation",
        });
    }
    if b.role != role::REPLICA && b.role != role::FRAGMENT {
        return Err(ExecError::BadCode {
            field: "role",
            code: b.role,
        });
    }
    nonzero(b.placement_generation, "placement_generation")?;
    nonzero(b.topology_generation, "topology_generation")?;
    bounded(&b.capability, 1, MAX_CAPABILITY, "capability")?;
    if b.records.is_empty() || b.records.len() > MAX_STAGE_RECORDS {
        return Err(ExecError::Length { field: "records" });
    }
    // the first record names the stage's form; every other record must take it (never a record split across forms)
    let windowed = is_windowed(b);
    let mut seen = Vec::with_capacity(b.records.len());
    for r in &b.records {
        let rid = staged_record(r, windowed)?;
        // one record ID once per stage: a repeated ID would write two records under one identity
        if seen.contains(&rid) {
            return Err(ExecError::Inconsistent {
                rule: "a record ID repeats within one stage",
            });
        }
        seen.push(rid);
    }
    // SEAM-08 INV-RPC-28: the whole inline body fits one frame with the envelope's reserve; a larger REQUEST would end
    // the session at the receiver, so the sender refuses it here
    if b.encoded_len() > FRAME_MAX - STAGE_ENVELOPE_RESERVE {
        return Err(ExecError::Length {
            field: "stage_protected",
        });
    }
    Ok(())
}

/// Whether a `StageProtected` takes the windowed form (S2b): its first record declares `payload_len`.
/// [`validate_stage_protected`] holds every other record to the same form.
#[must_use]
pub fn is_windowed(b: &pp::StageProtected) -> bool {
    b.records.first().is_some_and(|r| r.payload_len != 0)
}

/// One `StreamEvent` a windowed stage's target takes from its coordinator, structurally valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageWindow<'a> {
    /// `WindowPosted`: `bytes` is exactly `len` bytes (1..=[`MAX_WINDOW_POST`]) at `offset` in the stage's payload
    /// (the records' payloads in request order).
    Posted {
        /// `seq`.
        seq: u32,
        /// `logical_offset`.
        offset: u64,
        /// The window's bytes, inline.
        bytes: &'a [u8],
        /// `crc32c` of `bytes`.
        crc32c: u32,
    },
    /// `StreamEnd`: the coordinator posted every byte it will post.
    End {
        /// `total_len`.
        total_len: u64,
    },
}

/// Checks a `StreamEvent` from the coordinator of a windowed stage: a `WindowPosted` carrying its bytes inline (1 to
/// [`MAX_WINDOW_POST`] bytes, `window` exactly `len` long, `logical_offset + len` within u64) or a `StreamEnd`. Every
/// other member (a grant, a release, an `Accepted`, a permit) is the target's own or EXEC's, never the coordinator's.
/// Byte ranges against the declared records, credits and the CRC-32C are the target's (`nv-stx-storage`).
///
/// # Errors
/// `Missing`, `Length`, `Unexpected` or `Inconsistent`.
pub fn stage_window(e: &px::StreamEvent) -> Result<StageWindow<'_>> {
    use px::stream_event::Event;
    match e.event.as_ref() {
        Some(Event::WindowPosted(w)) => {
            if w.len == 0 || w.len > MAX_WINDOW_POST {
                return Err(ExecError::Length { field: "len" });
            }
            // SEAM-09 INV-TR-15: a window holds exactly its `len` bytes, never a reference on C4 (no provider window)
            if usize::try_from(w.len).ok() != Some(w.window.len()) {
                return Err(ExecError::Unexpected { field: "window" });
            }
            w.logical_offset
                .checked_add(u64::from(w.len))
                .ok_or(ExecError::Inconsistent {
                    rule: "logical_offset + len fits u64",
                })?;
            Ok(StageWindow::Posted {
                seq: w.seq,
                offset: w.logical_offset,
                bytes: &w.window,
                crc32c: w.crc32c,
            })
        }
        Some(Event::StreamEnd(s)) => Ok(StageWindow::End {
            total_len: s.total_len,
        }),
        Some(_) => Err(ExecError::Unexpected { field: "event" }),
        None => Err(ExecError::Missing { field: "event" }),
    }
}

/// Checks a `REQUEST` body for the PEER service on a session whose negotiated feature set is `negotiated`. The order:
/// service and method, the session's bit 6, the §3.4 header (required features, ids, scope, budget, trace, config
/// generation, ext), bit 6 in `required`, the commit (none on a `FetchSource`), then the body.
///
/// # Errors
/// `MethodUnsupported` for another service, an unknown method, or a session without bit 6; the header's and body's own
/// refusals otherwise.
pub fn validate_peer_envelope(
    e: &proto::Envelope,
    negotiated: FeatureSet,
) -> Result<PeerRequest<'_>> {
    let served = [
        method::STAGE_PROTECTED,
        method::FETCH_SOURCE,
        method::ABANDON_STAGE,
        method::STAGE_STATUS,
    ];
    // SEAM-08 INV-RPC-05: an unserved method or a session that did not agree C4 is refused
    if e.service != service::PEER
        || !served.contains(&e.method)
        || !negotiated.contains(Feature::PEER_PROTECT_V1)
    {
        return Err(ExecError::MethodUnsupported {
            service: e.service,
            method: e.method,
        });
    }
    let (ids, _scope) = validate_header(e, negotiated)?;
    if !e
        .required
        .is_some_and(|r| FeatureSet::from(r).contains(Feature::PEER_PROTECT_V1))
    {
        return Err(ExecError::Missing {
            field: "required.peer.protect-v1",
        });
    }
    use proto::envelope::Body;
    // S2f: a fetch reads records and opens no commit; a commit named on one is refused, never ignored
    if e.method == method::FETCH_SOURCE {
        if !ids.commit_id.is_empty() {
            return Err(ExecError::Unexpected {
                field: "ids.commit_id",
            });
        }
        return match e.body.as_ref() {
            Some(Body::FetchSource(b)) => {
                validate_fetch_source(b)?;
                // SEAM-08 INV-RPC-28: the whole envelope (the frame body) within FRAME_BODY_MAX
                if e.encoded_len() > FRAME_MAX {
                    return Err(ExecError::Length {
                        field: "frame body",
                    });
                }
                Ok(PeerRequest::FetchSource { body: b })
            }
            None => Err(ExecError::Missing { field: "body" }),
            Some(_) => Err(ExecError::BodyMismatch),
        };
    }
    let commit_id = id(&ids.commit_id, "ids.commit_id")?;
    match (e.method, e.body.as_ref()) {
        (method::STAGE_PROTECTED, Some(Body::StageProtected(b))) => {
            validate_stage_protected(b)?;
            // SEAM-08 INV-RPC-28: and the whole envelope (the frame body) within FRAME_BODY_MAX
            if e.encoded_len() > FRAME_MAX {
                return Err(ExecError::Length {
                    field: "frame body",
                });
            }
            Ok(PeerRequest::StageProtected { commit_id, body: b })
        }
        (method::ABANDON_STAGE, Some(Body::AbandonStage(b))) => {
            let stage_id = if b.stage_id.is_empty() {
                None
            } else {
                Some(id(&b.stage_id, "stage_id")?)
            };
            Ok(PeerRequest::AbandonStage {
                commit_id,
                stage_id,
            })
        }
        (method::STAGE_STATUS, Some(Body::StageStatus(_))) => {
            Ok(PeerRequest::StageStatus { commit_id })
        }
        (_, None) => Err(ExecError::Missing { field: "body" }),
        (_, Some(_)) => Err(ExecError::BodyMismatch),
    }
}

/// Checks a `FetchSource` body (PEER 2, S2f): a served purpose, a non-zero read generation, a 16-byte non-zero object
/// generation, a token of 1 to
/// [`MAX_CAPABILITY`] bytes, and 1 to [`MAX_FETCH_RECORDS`] records, each with a non-zero ID and security domain and an
/// 80-byte locator, no record twice.
///
/// # Errors
/// `MethodUnsupported` for ComputeOffload (a form this release does not serve); `BadCode`, `Zero`, `Length`, `BadId`
/// or `Inconsistent` otherwise.
pub fn validate_fetch_source(b: &pp::FetchSource) -> Result<()> {
    if b.purpose == purpose::COMPUTE_OFFLOAD {
        return Err(ExecError::MethodUnsupported {
            service: service::PEER,
            method: method::FETCH_SOURCE,
        });
    }
    if !purpose::SERVED.contains(&b.purpose) {
        return Err(ExecError::BadCode {
            field: "purpose",
            code: b.purpose,
        });
    }
    nonzero(b.read_generation, "read_generation")?;
    id(&b.generation, "generation")?;
    bounded(&b.capability, 1, MAX_CAPABILITY, "capability")?;
    if b.records.is_empty() || b.records.len() > MAX_FETCH_RECORDS {
        return Err(ExecError::Length { field: "records" });
    }
    let mut seen = Vec::with_capacity(b.records.len());
    for r in &b.records {
        let rid = id(&r.record_id, "records.record_id")?;
        id(&r.security_domain, "records.security_domain")?;
        bounded(&r.locator, LOCATOR_LEN, LOCATOR_LEN, "records.locator")?;
        // one record once per fetch: its bytes would ride the windows twice
        if seen.contains(&rid) {
            return Err(ExecError::Inconsistent {
                rule: "a record ID repeats within one fetch",
            });
        }
        seen.push(rid);
    }
    Ok(())
}

/// Checks a holder's `FetchAccepted` against the records the coordinator asked for (S2f; the S4f client's check): one
/// descriptor per record in request order with the request's ID, a stageable kind, a representation in u16 range, a
/// non-zero logical length, a stored length of 1 to [`MAX_WINDOWED_PAYLOAD`] bytes, a 32-byte digest, at most
/// [`MAX_STAGED_TLVS`] bounded TLVs, and no payload channel (the windows ride inline). Returns the total stored bytes
/// the windows carry.
///
/// # Errors
/// `Inconsistent` for an answer to other records; `BadCode`, `Missing`, `Zero`, `Length` or `Unexpected` for a
/// malformed descriptor.
pub fn validate_fetch_accepted(a: &pp::FetchAccepted, asked: &[[u8; ID_LEN]]) -> Result<u64> {
    if a.payload_bind.is_some() {
        return Err(ExecError::Unexpected {
            field: "payload_bind",
        });
    }
    if a.records.len() != asked.len() {
        return Err(ExecError::Inconsistent {
            rule: "one descriptor per fetched record",
        });
    }
    let mut total = 0u64;
    for (r, want) in a.records.iter().zip(asked) {
        if id(&r.record_id, "records.record_id")? != *want {
            return Err(ExecError::Inconsistent {
                rule: "the descriptors are not in request order",
            });
        }
        if !STAGEABLE_KINDS.contains(&r.kind) {
            return Err(ExecError::BadCode {
                field: "records.kind",
                code: r.kind,
            });
        }
        representation(r.representation.as_ref().ok_or(ExecError::Missing {
            field: "records.representation",
        })?)?;
        nonzero(r.logical_length, "records.logical_length")?;
        if r.stored_length == 0 || r.stored_length > MAX_WINDOWED_PAYLOAD {
            return Err(ExecError::Length {
                field: "records.stored_length",
            });
        }
        bounded(
            &r.payload_sha256,
            SHA256_LEN,
            SHA256_LEN,
            "records.payload_sha256",
        )?;
        if r.tlvs.len() > MAX_STAGED_TLVS {
            return Err(ExecError::Length {
                field: "records.tlvs",
            });
        }
        for t in &r.tlvs {
            u16_range(t.typ, "records.tlvs.typ")?;
            u16_range(t.flags, "records.tlvs.flags")?;
            bounded(&t.value, 0, MAX_TLV_VALUE, "records.tlvs.value")?;
        }
        total = total
            .checked_add(r.stored_length)
            .ok_or(ExecError::Inconsistent {
                rule: "the stored lengths fit u64",
            })?;
    }
    Ok(total)
}

/// One `StreamEvent` a fetch's holder takes from its coordinator (S2f), structurally valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchWindow<'a> {
    /// `WindowGrant`: 1 to [`PEER_WINDOW_CREDITS`] windows, each inline (no `remote_window`).
    Grant(&'a [px::WindowGrantEntry]),
    /// `WindowReleased`: the coordinator read window `seq`.
    Released {
        /// `seq`.
        seq: u32,
    },
}

/// Checks a `StreamEvent` from the coordinator of a fetch: a `WindowGrant` of 1 to [`PEER_WINDOW_CREDITS`] inline
/// windows or a `WindowReleased`. Every other member (a post, an end, an `Accepted`, a permit) is the holder's own or
/// EXEC's, never the coordinator's. Grant order and credits are the holder's (`nv-stx-storage`).
///
/// # Errors
/// `Missing`, `Length` or `Unexpected`.
pub fn fetch_window(e: &px::StreamEvent) -> Result<FetchWindow<'_>> {
    use px::stream_event::Event;
    match e.event.as_ref() {
        Some(Event::WindowGrant(g)) => {
            if g.grants.is_empty() || g.grants.len() > usize::from(PEER_WINDOW_CREDITS) {
                return Err(ExecError::Length { field: "grants" });
            }
            // SEAM-09 INV-TR-15: on C4 a window's bytes ride inline; a remote window is never written by the holder
            if g.grants.iter().any(|w| !w.remote_window.is_empty()) {
                return Err(ExecError::Unexpected {
                    field: "remote_window",
                });
            }
            Ok(FetchWindow::Grant(&g.grants))
        }
        Some(Event::WindowReleased(r)) => Ok(FetchWindow::Released { seq: r.seq }),
        Some(_) => Err(ExecError::Unexpected { field: "event" }),
        None => Err(ExecError::Missing { field: "event" }),
    }
}

/// What the coordinator expects of one `StageReceipt` (the S4 client's check).
#[derive(Clone, Copy, Debug)]
pub struct ReceiptExpect<'a> {
    /// The stage it opened.
    pub stage_id: &'a [u8; ID_LEN],
    /// The node it dialled: the C4 session's verified peer, never a field of the answer.
    pub target_node: &'a [u8; ID_LEN],
    /// The placement generation it sent.
    pub placement_generation: u64,
    /// The topology generation it sent.
    pub topology_generation: u64,
    /// Per record, in request order: its ID and the SHA-256 the coordinator sent.
    pub records: &'a [([u8; ID_LEN], [u8; SHA256_LEN])],
}

/// Checks a `StageReceipt` against what the coordinator sent: the stage, the generations, the target node (and every
/// receipt naming it), one receipt per record in request order, and each record's synced digest equal to the digest
/// sent (SEAM-04 owner's LOW-c: a torn or wrong write is never counted).
///
/// # Errors
/// `BadId`, `Length` or `Missing` for a malformed field; `Inconsistent` for a receipt that does not answer the stage.
pub fn validate_stage_receipt(r: &pp::StageReceipt, x: &ReceiptExpect<'_>) -> Result<()> {
    if id(&r.stage_id, "stage_id")? != *x.stage_id {
        return Err(ExecError::Inconsistent {
            rule: "the receipt answers another stage",
        });
    }
    if r.target.is_none() {
        return Err(ExecError::Missing { field: "target" });
    }
    if nonzero(r.placement_generation, "placement_generation")? != x.placement_generation
        || nonzero(r.topology_generation, "topology_generation")? != x.topology_generation
    {
        return Err(ExecError::Inconsistent {
            rule: "the receipt echoes other generations",
        });
    }
    // a receipt is the dialled node's own: never one naming another node (S4.32 design §4)
    if id(&r.target_node, "target_node")? != *x.target_node {
        return Err(ExecError::Inconsistent {
            rule: "the receipt names another target node",
        });
    }
    if r.receipts.len() != x.records.len() {
        return Err(ExecError::Inconsistent {
            rule: "one receipt per staged record",
        });
    }
    for (d, (rid, sha)) in r.receipts.iter().zip(x.records) {
        if id(&d.record_id, "receipts.record_id")? != *rid {
            return Err(ExecError::Inconsistent {
                rule: "the receipts are not in request order",
            });
        }
        if id(&d.node, "receipts.node")? != *x.target_node {
            return Err(ExecError::Inconsistent {
                rule: "a receipt names another node",
            });
        }
        bounded(&d.locator, LOCATOR_LEN, LOCATOR_LEN, "receipts.locator")?;
        nonzero(d.writer_epoch, "receipts.writer_epoch")?;
        bounded(
            &d.payload_sha256,
            SHA256_LEN,
            SHA256_LEN,
            "receipts.payload_sha256",
        )?;
        if d.payload_sha256.as_slice() != sha.as_slice() {
            return Err(ExecError::Inconsistent {
                rule: "the synced payload digest is not the digest sent",
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
