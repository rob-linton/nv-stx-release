//! `nvkms-peer/1` (SEAM-22 §3.13): the KMS member-to-member frame header codec and the sans-I/O session gate.
//!
//! The header is identical in shape to SEAM-15 §3.12.3 (24 bytes, big-endian) with the magic "NVKP":
//!
//! | Offset | Size | Field | Rule |
//! |---|---|---|---|
//! | 0 | 4 | `magic` | "NVKP"; a mismatch closes without reply |
//! | 4 | 1 | `frame_version` | 1 |
//! | 5 | 1 | `frame_type` | [`PeerFrameType`]; unknown: a violation |
//! | 6 | 2 | `flags` | `SECRET_BODY` (`0x0002`) on `UNSEAL_TRANSFER` and on nothing else; `END_STREAM` and undefined bits: a violation |
//! | 8 | 8 | `stream_id` | 0 (the peer protocol has no request streams) |
//! | 16 | 4 | `body_len` | at most [`PEER_MAX_BODY`], refused before allocation |
//! | 20 | 4 | `reserved` | 0 |
//!
//! [`PeerSession`] applies the §3.13 order on both directions of one session: nothing but `PEER_HELLO`/`PEER_HELLO_ACK`
//! (and `SESSION_ERROR`) before both sides accept; no `CONSENSUS`, snapshot, unseal or membership frame before the
//! peer admission checks pass (INV-KMS-09; the checks themselves are the caller's, [`PeerSession::admit`]); and an
//! `UNSEAL_TRANSFER` only as the answer to an `UNSEAL_REQUEST` the sealed side sent in this session, once
//! (INV-KMS-10). Bodies (`schemas/rpc/kms/v1/peer.proto`) arrive with the slices that first carry them.
//!
//! Engine-harness and loopback runs of this protocol are unit evidence only, never quorum or HA evidence
//! (INV-KMS-25).

use core::fmt;

use nv_stx_kms_proto::frame::Flags;

/// The TLS ALPN protocol ID of the peer protocol (SEAM-22 §3.13).
pub const PEER_ALPN: &[u8] = b"nvkms-peer/1";
/// The frame magic "NVKP" (`4E 56 4B 50`).
pub const PEER_MAGIC: [u8; 4] = *b"NVKP";
/// The only frame version this codec speaks.
pub const PEER_FRAME_VERSION: u8 = 1;
/// The header length in bytes.
pub const PEER_HEADER_LEN: usize = 24;
/// The largest body: a `SNAPSHOT_CHUNK` carries at most 1 MiB of (already SEK-encrypted) snapshot bytes (§3.13), plus
/// 4 KiB for its other fields [PROPOSED].
pub const PEER_MAX_BODY: u32 = 1_048_576 + 4_096;

/// A peer frame type (SEAM-22 §3.13 table).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerFrameType {
    /// 0x01 `PEER_HELLO`.
    PeerHello = 0x01,
    /// 0x02 `PEER_HELLO_ACK`.
    PeerHelloAck = 0x02,
    /// 0x10 `CONSENSUS`: opaque library message bytes, after admission only.
    Consensus = 0x10,
    /// 0x11 `SNAPSHOT_CHUNK`.
    SnapshotChunk = 0x11,
    /// 0x12 `SNAPSHOT_ACK`.
    SnapshotAck = 0x12,
    /// 0x20 `UNSEAL_REQUEST`, sent by a sealed member.
    UnsealRequest = 0x20,
    /// 0x21 `UNSEAL_TRANSFER`: ARR and SEKs, always `SECRET_BODY`.
    UnsealTransfer = 0x21,
    /// 0x30 `MEMBERSHIP_NOTICE`.
    MembershipNotice = 0x30,
    /// 0x40 `GOAWAY`.
    Goaway = 0x40,
    /// 0x41 `SESSION_ERROR`; the sender closes.
    SessionError = 0x41,
    /// 0x50 `PING`.
    Ping = 0x50,
    /// 0x51 `PONG`.
    Pong = 0x51,
}

impl PeerFrameType {
    /// The wire code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The type of a wire code, or `None` for an unknown one.
    pub const fn from_code(code: u8) -> Option<PeerFrameType> {
        Some(match code {
            0x01 => PeerFrameType::PeerHello,
            0x02 => PeerFrameType::PeerHelloAck,
            0x10 => PeerFrameType::Consensus,
            0x11 => PeerFrameType::SnapshotChunk,
            0x12 => PeerFrameType::SnapshotAck,
            0x20 => PeerFrameType::UnsealRequest,
            0x21 => PeerFrameType::UnsealTransfer,
            0x30 => PeerFrameType::MembershipNotice,
            0x40 => PeerFrameType::Goaway,
            0x41 => PeerFrameType::SessionError,
            0x50 => PeerFrameType::Ping,
            0x51 => PeerFrameType::Pong,
            _ => return None,
        })
    }

    /// Whether the body carries key material and so travels as a `SECRET_BODY` frame (SEAM-15 §3.12.3 rules).
    pub const fn carries_secret(self) -> bool {
        matches!(self, PeerFrameType::UnsealTransfer)
    }

    /// Whether the frame needs the peer admission checks to have passed first (INV-KMS-09).
    pub const fn needs_admission(self) -> bool {
        matches!(
            self,
            PeerFrameType::Consensus
                | PeerFrameType::SnapshotChunk
                | PeerFrameType::SnapshotAck
                | PeerFrameType::UnsealRequest
                | PeerFrameType::UnsealTransfer
                | PeerFrameType::MembershipNotice
        )
    }
}

/// Why a peer frame was refused. Every refusal closes the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerFrameError {
    /// The magic is not "NVKP"; the receiver closes without reply.
    BadMagic,
    /// A frame version other than [`PEER_FRAME_VERSION`].
    BadVersion(u8),
    /// A frame type the protocol does not define.
    UnknownType(u8),
    /// A flag bit outside the defined ones.
    UndefinedFlags(u16),
    /// The reserved bytes are not zero.
    ReservedSet,
    /// `body_len` above [`PEER_MAX_BODY`].
    Oversize(u32),
    /// A stream ID other than 0.
    StreamId,
    /// `END_STREAM` set, or `SECRET_BODY` set or missing against the type (only `UNSEAL_TRANSFER` carries it).
    FlagPlacement,
}

impl fmt::Display for PeerFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerFrameError::BadMagic => f.write_str("nvkms-peer/1: bad magic"),
            PeerFrameError::BadVersion(v) => write!(f, "nvkms-peer/1: frame version {v}"),
            PeerFrameError::UnknownType(t) => {
                write!(f, "nvkms-peer/1: unknown frame type {t:#04x}")
            }
            PeerFrameError::UndefinedFlags(b) => {
                write!(f, "nvkms-peer/1: undefined flags {b:#06x}")
            }
            PeerFrameError::ReservedSet => f.write_str("nvkms-peer/1: reserved bytes set"),
            PeerFrameError::Oversize(n) => {
                write!(f, "nvkms-peer/1: body of {n} bytes over the limit")
            }
            PeerFrameError::StreamId => f.write_str("nvkms-peer/1: stream id is not 0"),
            PeerFrameError::FlagPlacement => {
                f.write_str("nvkms-peer/1: flags do not fit the frame type")
            }
        }
    }
}

impl std::error::Error for PeerFrameError {}

/// A decoded, checked peer frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerFrameHeader {
    /// The frame type.
    pub frame_type: PeerFrameType,
    /// The body length.
    pub body_len: u32,
}

impl PeerFrameHeader {
    /// The flags this header's type carries: `SECRET_BODY` exactly on a frame that carries key material.
    pub const fn flags(&self) -> Flags {
        if self.frame_type.carries_secret() {
            Flags::SECRET_BODY
        } else {
            Flags::NONE
        }
    }

    /// The header's 24 bytes (`stream_id` and `reserved` are always 0), or the refusal a receiver would give.
    ///
    /// # Errors
    /// [`PeerFrameError::Oversize`] for a body over [`PEER_MAX_BODY`]: a sender never emits a frame its peer must
    /// refuse.
    pub fn encode(&self) -> Result<[u8; PEER_HEADER_LEN], PeerFrameError> {
        if self.body_len > PEER_MAX_BODY {
            return Err(PeerFrameError::Oversize(self.body_len));
        }
        let [m0, m1, m2, m3] = PEER_MAGIC;
        let [f0, f1] = self.flags().bits().to_be_bytes();
        let [l0, l1, l2, l3] = self.body_len.to_be_bytes();
        Ok([
            m0,
            m1,
            m2,
            m3,
            PEER_FRAME_VERSION,
            self.frame_type.code(),
            f0,
            f1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            l0,
            l1,
            l2,
            l3,
            0,
            0,
            0,
            0,
        ])
    }

    /// Decodes and checks a header before any body byte is read or allocated.
    ///
    /// # Errors
    /// The first rule broken, in header order: magic, version, type, flags, reserved, `body_len`, stream, then the
    /// flag placement for the type.
    pub fn decode(b: &[u8; PEER_HEADER_LEN]) -> Result<PeerFrameHeader, PeerFrameError> {
        let [
            m0,
            m1,
            m2,
            m3,
            version,
            ty,
            f0,
            f1,
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
            l0,
            l1,
            l2,
            l3,
            r0,
            r1,
            r2,
            r3,
        ] = *b;
        if [m0, m1, m2, m3] != PEER_MAGIC {
            return Err(PeerFrameError::BadMagic);
        }
        if version != PEER_FRAME_VERSION {
            return Err(PeerFrameError::BadVersion(version));
        }
        let frame_type = PeerFrameType::from_code(ty).ok_or(PeerFrameError::UnknownType(ty))?;
        let bits = u16::from_be_bytes([f0, f1]);
        // SEAM-22 INV-KMS-34: an undefined flag bit is a violation, never ignored.
        let flags = Flags::from_bits(bits).ok_or(PeerFrameError::UndefinedFlags(bits))?;
        if [r0, r1, r2, r3] != [0; 4] {
            return Err(PeerFrameError::ReservedSet);
        }
        let body_len = u32::from_be_bytes([l0, l1, l2, l3]);
        if body_len > PEER_MAX_BODY {
            return Err(PeerFrameError::Oversize(body_len));
        }
        if [s0, s1, s2, s3, s4, s5, s6, s7] != [0; 8] {
            return Err(PeerFrameError::StreamId);
        }
        let header = PeerFrameHeader {
            frame_type,
            body_len,
        };
        // SEAM-22 INV-KMS-10: SECRET_BODY (SEAM-15 INV-KEY-12 rules) marks exactly the frame that carries ARR/SEK,
        // so the receiver routes it into the locked arena; a secret without the flag, or the flag on anything else,
        // is refused.
        if flags != header.flags() {
            return Err(PeerFrameError::FlagPlacement);
        }
        Ok(header)
    }
}

/// Why the session gate refused a frame in this direction and state. Every refusal closes the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerGateError {
    /// A frame other than the hello exchange (or `SESSION_ERROR`) before both sides accepted the hello.
    BeforeHello(PeerFrameType),
    /// A second `PEER_HELLO` or `PEER_HELLO_ACK`, or one from the wrong side.
    HelloOrder(PeerFrameType),
    /// A consensus, snapshot, unseal or membership frame before the peer admission checks passed (INV-KMS-09).
    NotAdmitted(PeerFrameType),
    /// An `UNSEAL_TRANSFER` that answers no outstanding `UNSEAL_REQUEST` of this session (INV-KMS-10).
    UnsolicitedTransfer,
    /// A second `UNSEAL_REQUEST` while one is outstanding.
    RequestOutstanding,
    /// The session is closed: nothing more is accepted.
    Closed,
}

impl fmt::Display for PeerGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerGateError::BeforeHello(t) => {
                write!(f, "nvkms-peer/1: {t:?} before the hello exchange")
            }
            PeerGateError::HelloOrder(t) => write!(f, "nvkms-peer/1: {t:?} out of hello order"),
            PeerGateError::NotAdmitted(t) => write!(f, "nvkms-peer/1: {t:?} before peer admission"),
            PeerGateError::UnsolicitedTransfer => {
                f.write_str("nvkms-peer/1: UNSEAL_TRANSFER without a request")
            }
            PeerGateError::RequestOutstanding => {
                f.write_str("nvkms-peer/1: an UNSEAL_REQUEST is outstanding")
            }
            PeerGateError::Closed => f.write_str("nvkms-peer/1: the session is closed"),
        }
    }
}

impl std::error::Error for PeerGateError {}

/// Which side opened the TLS connection: the initiator sends `PEER_HELLO`, the responder answers `PEER_HELLO_ACK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRole {
    /// Sends `PEER_HELLO`.
    Initiator,
    /// Answers `PEER_HELLO_ACK`.
    Responder,
}

/// The sans-I/O gate of one `nvkms-peer/1` session: it says which frame may be sent or accepted now. It holds no key
/// material and no body; the caller runs the peer admission checks and the body decoders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSession {
    role: PeerRole,
    hello_sent: bool,
    hello_received: bool,
    admitted: bool,
    /// This side sent an `UNSEAL_REQUEST` that no `UNSEAL_TRANSFER` has answered yet.
    request_sent: bool,
    /// The peer sent an `UNSEAL_REQUEST` that this side has not answered yet.
    request_received: bool,
    closed: bool,
}

impl PeerSession {
    /// A new session for `role`, nothing exchanged.
    pub const fn new(role: PeerRole) -> PeerSession {
        PeerSession {
            role,
            hello_sent: false,
            hello_received: false,
            admitted: false,
            request_sent: false,
            request_received: false,
            closed: false,
        }
    }

    /// Whether both sides have accepted the hello exchange.
    pub const fn hello_done(&self) -> bool {
        self.hello_sent && self.hello_received
    }

    /// Whether the peer admission checks passed for this session.
    pub const fn admitted(&self) -> bool {
        self.admitted
    }

    /// Records that the caller's §3.13 peer admission checks passed for the peer of this session (chain, admission
    /// decision and `AdmissionFloor`, committed membership or approved pending join, not removed, same authority and
    /// epoch, same trust domain, TLS profile, hardening digest). Only after the hello exchange.
    ///
    /// # Errors
    /// [`PeerGateError::BeforeHello`] before the hello exchange is done; [`PeerGateError::Closed`] after a close.
    pub fn admit(&mut self) -> Result<(), PeerGateError> {
        self.open()?;
        if !self.hello_done() {
            return Err(PeerGateError::BeforeHello(PeerFrameType::Consensus));
        }
        self.admitted = true;
        Ok(())
    }

    /// Checks that this side may send a frame of type `t` now, and records it.
    ///
    /// # Errors
    /// The [`PeerGateError`] for the state; the caller sends nothing (and closes the session).
    pub fn send(&mut self, t: PeerFrameType) -> Result<(), PeerGateError> {
        self.step(t, true)
    }

    /// Checks that a received frame of type `t` may be accepted now, and records it.
    ///
    /// # Errors
    /// The [`PeerGateError`] for the state; the caller drops the body unread (and closes the session).
    pub fn receive(&mut self, t: PeerFrameType) -> Result<(), PeerGateError> {
        self.step(t, false)
    }

    fn open(&self) -> Result<(), PeerGateError> {
        if self.closed {
            Err(PeerGateError::Closed)
        } else {
            Ok(())
        }
    }

    fn step(&mut self, t: PeerFrameType, outbound: bool) -> Result<(), PeerGateError> {
        self.open()?;
        let r = self.check(t, outbound);
        if r.is_err() || matches!(t, PeerFrameType::SessionError | PeerFrameType::Goaway) {
            // every refusal closes, and so does an error or a GOAWAY in either direction
            self.closed = true;
        }
        r
    }

    fn check(&mut self, t: PeerFrameType, outbound: bool) -> Result<(), PeerGateError> {
        // the frame the initiator sends first and the one the responder answers with
        let (first, answer) = (PeerFrameType::PeerHello, PeerFrameType::PeerHelloAck);
        match t {
            PeerFrameType::PeerHello | PeerFrameType::PeerHelloAck => {
                let mine = match self.role {
                    PeerRole::Initiator => first,
                    PeerRole::Responder => answer,
                };
                if (t == mine) != outbound {
                    return Err(PeerGateError::HelloOrder(t));
                }
                // the responder answers only after the initiator's hello arrived
                if outbound && self.role == PeerRole::Responder && !self.hello_received {
                    return Err(PeerGateError::HelloOrder(t));
                }
                if !outbound && self.role == PeerRole::Initiator && !self.hello_sent {
                    return Err(PeerGateError::HelloOrder(t));
                }
                let seen = if outbound {
                    &mut self.hello_sent
                } else {
                    &mut self.hello_received
                };
                if *seen {
                    return Err(PeerGateError::HelloOrder(t));
                }
                *seen = true;
                return Ok(());
            }
            PeerFrameType::SessionError | PeerFrameType::Goaway => return Ok(()),
            _ => {}
        }
        // SEAM-22 INV-KMS-09: nothing else flows before both sides accept the hello (§3.13)
        if !self.hello_done() {
            return Err(PeerGateError::BeforeHello(t));
        }
        // SEAM-22 INV-KMS-09: no consensus, snapshot, unseal or membership frame before peer admission
        if t.needs_admission() && !self.admitted {
            return Err(PeerGateError::NotAdmitted(t));
        }
        match (t, outbound) {
            (PeerFrameType::UnsealRequest, true) => {
                if self.request_sent {
                    return Err(PeerGateError::RequestOutstanding);
                }
                self.request_sent = true;
            }
            (PeerFrameType::UnsealRequest, false) => {
                if self.request_received {
                    return Err(PeerGateError::RequestOutstanding);
                }
                self.request_received = true;
            }
            // SEAM-22 INV-KMS-10: ARR and SEKs move only as the answer to this session's own request, once
            (PeerFrameType::UnsealTransfer, true) => {
                if !self.request_received {
                    return Err(PeerGateError::UnsolicitedTransfer);
                }
                self.request_received = false;
            }
            (PeerFrameType::UnsealTransfer, false) => {
                if !self.request_sent {
                    return Err(PeerGateError::UnsolicitedTransfer);
                }
                self.request_sent = false;
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "peer_tests.rs"]
mod tests;
