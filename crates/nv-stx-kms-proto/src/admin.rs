//! `KmsAdmin` types relayed by the agent (SEAM-22 §3.1, OD-KMS-01). Owned by SEAM-22; versioned separately
//! from this crate's SEAM-15 `SEAM_VERSION`.
//!
//! **Code first, SEAM-22/SEAM-17 docs owed.** This module holds the smallest member-local unseal set of the SEAM-22
//! §3.14 officer ceremony (U2), the KMS role's end only: the agent relay, the SEAM-17 §3.21.1 service-control
//! channel (`schemas/rpc/mgmt/v1/service-control.proto`, its `Hello`/`HelloAck` launch proof and its
//! `KmsAdmin`/`KmsAdminResult` envelope) and the `nv-stx-runtime::supervisor` library do not exist yet. Until they
//! do, one [`KmsAdmin`] request and one [`UnsealProgress`] answer each travel as exactly one protobuf message per
//! `SOCK_SEQPACKET` packet of at most [`MAX_PACKET`] bytes, with no frame or header (SEAM-19 §3.7 packetization), on
//! the role's supervisor socket. Neither message is in a `.proto` schema yet, and the `KmsAdminAssertion` the KMS
//! must verify itself (SEAM-22 §3.16, INV-KMS-22) has no field here: the agent's `SO_PEERCRED` uid is the only
//! authentication of this stand-in.
//!
//! | Op | Code | Request | Answer |
//! |---|---|---|---|
//! | `GetMemberStatus` (the progress subset only) | `0x0120` | `KmsAdmin { op }` | [`UnsealProgress`] |
//! | `SubmitUnsealShare` | `0x0121` | `KmsAdmin { op, share }` | [`UnsealProgress`] |
//! | `AbortCeremony` | `0x0122` | `KmsAdmin { op }` | [`UnsealProgress`], `received = 0` |
//!
//! Bodies are checked and decoded as the `nvkms/1` bodies are ([`Body`]: field order, canonical re-encoding, field
//! rules). The share (`x ‖ y`) is wiped when the decoded message drops and never printed; an answer never echoes it.

use core::fmt;

use zeroize::Zeroizing;

use crate::frame::FrameError;
use crate::messages::Body;

/// Version of `PLANS/architecture/seams/SEAM-22-kms-service.md` this module implements (SEAM-22 §5).
pub const ADMIN_SEAM_VERSION: &str = "1.0";

/// `GetMemberStatus` (SEAM-22 §3.16 op table); here it answers the unseal progress only.
pub const OP_GET_MEMBER_STATUS: u16 = 0x0120;
/// `SubmitUnsealShare` (SEAM-22 §3.16 op table).
pub const OP_SUBMIT_UNSEAL_SHARE: u16 = 0x0121;
/// `AbortCeremony` (SEAM-22 §3.16 op table).
pub const OP_ABORT_CEREMONY: u16 = 0x0122;

/// The largest supervisor-channel packet (SEAM-19 §3.7: ≤ 64 KiB).
pub const MAX_PACKET: usize = 64 * 1024;
/// The largest `share` field this codec accepts; the KMS checks the exact share length against its manifest.
pub const MAX_SHARE: usize = 64;
/// The largest Shamir threshold (SEAM-22 §3.14: `k ≤ n ≤ 16`).
pub const MAX_THRESHOLD: u32 = 16;

/// An op this module carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminOp {
    /// `0x0120`.
    GetMemberStatus,
    /// `0x0121`.
    SubmitUnsealShare,
    /// `0x0122`.
    AbortCeremony,
}

impl AdminOp {
    /// The SEAM-22 op code.
    pub const fn code(self) -> u16 {
        match self {
            AdminOp::GetMemberStatus => OP_GET_MEMBER_STATUS,
            AdminOp::SubmitUnsealShare => OP_SUBMIT_UNSEAL_SHARE,
            AdminOp::AbortCeremony => OP_ABORT_CEREMONY,
        }
    }

    /// The op of `code`, or `None` for one this module does not carry.
    pub fn from_code(code: u32) -> Option<AdminOp> {
        match u16::try_from(code).ok()? {
            OP_GET_MEMBER_STATUS => Some(AdminOp::GetMemberStatus),
            OP_SUBMIT_UNSEAL_SHARE => Some(AdminOp::SubmitUnsealShare),
            OP_ABORT_CEREMONY => Some(AdminOp::AbortCeremony),
            _ => None,
        }
    }
}

/// The member's seal state. `Sealed` serves no key operation; a systemd `READY=1` never means `Unsealed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealState {
    /// No key operation is served (code 1).
    Sealed,
    /// The store is unsealed and open (code 2).
    Unsealed,
}

impl SealState {
    /// The wire code.
    pub const fn code(self) -> u32 {
        match self {
            SealState::Sealed => 1,
            SealState::Unsealed => 2,
        }
    }

    /// The state of `code`.
    pub fn from_code(code: u32) -> Option<SealState> {
        match code {
            1 => Some(SealState::Sealed),
            2 => Some(SealState::Unsealed),
            _ => None,
        }
    }
}

/// Why the last request was refused. Carries no share byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsealRefusal {
    /// Not refused (code 0).
    None,
    /// The share is not `x ‖ y` of the manifest's length with `x` in range (code 1); nothing was held.
    MalformedShare,
    /// The share's `x` belongs to no officer of the manifest (code 2); nothing was held.
    NotAnOfficer,
    /// A share with this `x` is already held in this ceremony (code 3); the count did not advance.
    AlreadySubmitted,
    /// The k shares do not reconstruct the committed ARR (code 4): every held share was zeroized.
    CommitmentMismatch,
    /// The member is already unsealed (code 5); the share was not held.
    AlreadyUnsealed,
    /// Unseal failed after a verified reconstruction, or memory could not be locked (code 6): every held share was
    /// zeroized and the member stays sealed.
    UnsealFailed,
}

impl UnsealRefusal {
    /// The wire code.
    pub const fn code(self) -> u32 {
        match self {
            UnsealRefusal::None => 0,
            UnsealRefusal::MalformedShare => 1,
            UnsealRefusal::NotAnOfficer => 2,
            UnsealRefusal::AlreadySubmitted => 3,
            UnsealRefusal::CommitmentMismatch => 4,
            UnsealRefusal::AlreadyUnsealed => 5,
            UnsealRefusal::UnsealFailed => 6,
        }
    }

    /// The refusal of `code`.
    pub fn from_code(code: u32) -> Option<UnsealRefusal> {
        Some(match code {
            0 => UnsealRefusal::None,
            1 => UnsealRefusal::MalformedShare,
            2 => UnsealRefusal::NotAnOfficer,
            3 => UnsealRefusal::AlreadySubmitted,
            4 => UnsealRefusal::CommitmentMismatch,
            5 => UnsealRefusal::AlreadyUnsealed,
            6 => UnsealRefusal::UnsealFailed,
            _ => return None,
        })
    }
}

fn field(name: &'static str) -> FrameError {
    FrameError::Field(name)
}

/// The request packet: one op and, for `SubmitUnsealShare` only, one share. Not `Clone`; `Debug` never shows the
/// share; the share is wiped on drop.
#[derive(::prost::Message)]
#[prost(skip_debug)]
pub struct KmsAdmin {
    /// The SEAM-22 op code ([`AdminOp`]).
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// `SubmitUnsealShare` only: the officer share `x ‖ y`; empty for every other op.
    #[prost(bytes = "vec", tag = "2")]
    pub share: Vec<u8>,
}

impl Drop for KmsAdmin {
    fn drop(&mut self) {
        // SEAM-22 INV-KMS-13: every decoded copy of a share is wiped when it drops, refused bodies included
        zeroize::Zeroize::zeroize(&mut self.share);
    }
}

impl fmt::Debug for KmsAdmin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-13: a share is never printed; its length only
        f.debug_struct("KmsAdmin")
            .field("op", &self.op)
            .field("share_len", &self.share.len())
            .finish()
    }
}

// SEAM-18 INV-TEL-07: carries an officer share (S5); Debug shows the op and the share's length only
impl nv_stx_telemetry::scope::NeverEmit for KmsAdmin {}

impl Body for KmsAdmin {
    fn check(&self) -> Result<(), FrameError> {
        let op = AdminOp::from_code(self.op).ok_or(field("op"))?;
        let ok = match op {
            AdminOp::SubmitUnsealShare => !self.share.is_empty() && self.share.len() <= MAX_SHARE,
            AdminOp::GetMemberStatus | AdminOp::AbortCeremony => self.share.is_empty(),
        };
        if ok { Ok(()) } else { Err(field("share")) }
    }
}

/// `SubmitUnsealShare { share }`. Not `Clone`; `Debug` never shows the share; wiped on drop.
pub struct SubmitUnsealShare {
    /// The officer share `x ‖ y`.
    pub share: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SubmitUnsealShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitUnsealShare")
            .field("share", &"<redacted>")
            .finish()
    }
}

// SEAM-18 INV-TEL-07: holds an officer share (S5); Debug redacts it
impl nv_stx_telemetry::scope::NeverEmit for SubmitUnsealShare {}

/// A decoded request.
#[derive(Debug)]
pub enum AdminRequest {
    /// `GetMemberStatus` (`0x0120`): the unseal progress.
    Status,
    /// `SubmitUnsealShare` (`0x0121`).
    SubmitUnsealShare(SubmitUnsealShare),
    /// `AbortCeremony` (`0x0122`): every held share is zeroized.
    AbortCeremony,
}

// SEAM-18 INV-TEL-07: a `SubmitUnsealShare` request carries an officer share (S5); the derived Debug shows that
// variant's redacted form
impl nv_stx_telemetry::scope::NeverEmit for AdminRequest {}

impl AdminRequest {
    /// The request's op.
    pub fn op(&self) -> AdminOp {
        match self {
            AdminRequest::Status => AdminOp::GetMemberStatus,
            AdminRequest::SubmitUnsealShare(_) => AdminOp::SubmitUnsealShare,
            AdminRequest::AbortCeremony => AdminOp::AbortCeremony,
        }
    }

    /// The packet bytes, in a buffer wiped on drop.
    ///
    /// # Errors
    /// The first field rule broken (an empty or oversized share).
    pub fn encode_packet(&self) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        let mut msg = KmsAdmin {
            op: u32::from(self.op().code()),
            share: Vec::new(),
        };
        if let AdminRequest::SubmitUnsealShare(s) = self {
            msg.share.extend_from_slice(s.share.as_slice());
        }
        msg.encode_body()
    }

    /// Decodes one packet strictly ([`Body::decode_body`]).
    ///
    /// # Errors
    /// [`FrameError::Oversize`] for a packet over [`MAX_PACKET`], else the first decode refusal.
    pub fn decode_packet(packet: &[u8]) -> Result<AdminRequest, FrameError> {
        if packet.len() > MAX_PACKET {
            return Err(FrameError::Oversize(
                u32::try_from(packet.len()).unwrap_or(u32::MAX),
            ));
        }
        let mut msg = KmsAdmin::decode_body(packet)?;
        Ok(match AdminOp::from_code(msg.op).ok_or(field("op"))? {
            AdminOp::GetMemberStatus => AdminRequest::Status,
            AdminOp::AbortCeremony => AdminRequest::AbortCeremony,
            AdminOp::SubmitUnsealShare => AdminRequest::SubmitUnsealShare(SubmitUnsealShare {
                share: Zeroizing::new(core::mem::take(&mut msg.share)),
            }),
        })
    }
}

/// `UnsealProgress`, the answer to every op: never a share byte.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UnsealProgress {
    /// The op answered.
    #[prost(uint32, tag = "1")]
    pub op: u32,
    /// Distinct valid shares held now (0 when none is held, after an abort, an expiry, a refused set or unseal).
    #[prost(uint32, tag = "2")]
    pub received: u32,
    /// The manifest's threshold k.
    #[prost(uint32, tag = "3")]
    pub k: u32,
    /// [`SealState`] code.
    #[prost(uint32, tag = "4")]
    pub state: u32,
    /// [`UnsealRefusal`] code of this request (0: not refused).
    #[prost(uint32, tag = "5")]
    pub refusal: u32,
}

impl UnsealProgress {
    /// The progress of `op`.
    pub fn new(
        op: AdminOp,
        received: u8,
        k: u8,
        state: SealState,
        refusal: UnsealRefusal,
    ) -> UnsealProgress {
        UnsealProgress {
            op: u32::from(op.code()),
            received: u32::from(received),
            k: u32::from(k),
            state: state.code(),
            refusal: refusal.code(),
        }
    }

    /// The seal state (checked by [`Body::check`] on decode).
    pub fn seal_state(&self) -> Option<SealState> {
        SealState::from_code(self.state)
    }

    /// The refusal (checked by [`Body::check`] on decode).
    pub fn unseal_refusal(&self) -> Option<UnsealRefusal> {
        UnsealRefusal::from_code(self.refusal)
    }
}

impl Body for UnsealProgress {
    fn check(&self) -> Result<(), FrameError> {
        AdminOp::from_code(self.op).ok_or(field("op"))?;
        if self.k == 0 || self.k > MAX_THRESHOLD {
            return Err(field("k"));
        }
        if self.received > self.k {
            return Err(field("received"));
        }
        let state = SealState::from_code(self.state).ok_or(field("state"))?;
        if state == SealState::Unsealed && self.received != 0 {
            return Err(field("received"));
        }
        UnsealRefusal::from_code(self.refusal).ok_or(field("refusal"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    /// A share request round-trips, its Debug shows no share byte, and the wrong shapes are refused.
    #[test]
    fn requests_round_trip_and_wrong_shapes_are_refused() {
        let share: Vec<u8> = (1u8..=33).collect();
        let req = AdminRequest::SubmitUnsealShare(SubmitUnsealShare {
            share: Zeroizing::new(share.clone()),
        });
        let p = req.encode_packet().unwrap();
        // tag 1 varint 0x0121, tag 2 length 33, then the share
        assert_eq!(&p[..5], &[0x08, 0xA1, 0x02, 0x12, 33]);
        match AdminRequest::decode_packet(&p).unwrap() {
            AdminRequest::SubmitUnsealShare(s) => assert_eq!(s.share.as_slice(), &share[..]),
            other => panic!("{other:?}"),
        }
        let shown = format!("{:?}", KmsAdmin::decode_body(&p).unwrap());
        assert!(
            !shown.contains("33, 32") && shown.contains("share_len: 33"),
            "{shown}"
        );
        for (r, op) in [
            (AdminRequest::Status, OP_GET_MEMBER_STATUS),
            (AdminRequest::AbortCeremony, OP_ABORT_CEREMONY),
        ] {
            let p = r.encode_packet().unwrap();
            let back = AdminRequest::decode_packet(&p).unwrap();
            assert_eq!(back.op().code(), op);
        }
        // a share on a status request, an empty share, an unknown op, an oversized share, trailing junk
        let bad = |op: u32, share: Vec<u8>| KmsAdmin { op, share }.encode_body();
        assert_eq!(
            bad(u32::from(OP_GET_MEMBER_STATUS), vec![1]).unwrap_err(),
            FrameError::Field("share")
        );
        assert_eq!(
            bad(u32::from(OP_SUBMIT_UNSEAL_SHARE), Vec::new()).unwrap_err(),
            FrameError::Field("share")
        );
        assert_eq!(
            bad(0x0101, Vec::new()).unwrap_err(),
            FrameError::Field("op")
        );
        assert_eq!(
            bad(u32::from(OP_SUBMIT_UNSEAL_SHARE), vec![1; MAX_SHARE + 1]).unwrap_err(),
            FrameError::Field("share")
        );
        let mut junk = p.to_vec();
        junk.extend_from_slice(&[0x18, 0x01]);
        assert!(AdminRequest::decode_packet(&junk).is_err());
        assert!(matches!(
            AdminRequest::decode_packet(&vec![0u8; MAX_PACKET + 1]),
            Err(FrameError::Oversize(_))
        ));
    }

    /// SEAM-18 INV-TEL-07 (XO): the share-carrying types are `NeverEmit` (this fails to compile without each impl),
    /// and the Debug of each, holding a non-trivial share, names none of its bytes.
    #[test]
    fn share_types_are_never_emit_and_debug_names_no_share_byte() {
        use nv_stx_telemetry::scope::{NeverEmit, debug_names_none_of};
        fn never_emit<T: NeverEmit + ?Sized>() {}
        never_emit::<KmsAdmin>();
        never_emit::<SubmitUnsealShare>();
        never_emit::<AdminRequest>();
        let share: Vec<u8> = (0u8..33)
            .map(|i| 0xA5 ^ i.wrapping_mul(37).wrapping_add(11))
            .collect();
        assert!(share.iter().any(|b| *b != share[0]), "a non-trivial share");
        let req = AdminRequest::SubmitUnsealShare(SubmitUnsealShare {
            share: Zeroizing::new(share.clone()),
        });
        let wire = KmsAdmin::decode_body(&req.encode_packet().unwrap()).unwrap();
        assert_eq!(wire.share, share, "the decoded message holds the share");
        assert!(debug_names_none_of(&wire, &share), "{wire:?}");
        assert!(debug_names_none_of(&req, &share), "{req:?}");
        match &req {
            AdminRequest::SubmitUnsealShare(s) => {
                assert!(debug_names_none_of(s, &share), "{s:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// The progress answer round-trips and its rules hold.
    #[test]
    fn progress_round_trips_and_is_checked() {
        let p = UnsealProgress::new(
            AdminOp::SubmitUnsealShare,
            1,
            2,
            SealState::Sealed,
            UnsealRefusal::None,
        );
        let back = UnsealProgress::decode_body(&p.encode_body().unwrap()).unwrap();
        assert_eq!(back, p);
        assert_eq!(back.seal_state(), Some(SealState::Sealed));
        assert_eq!(back.unseal_refusal(), Some(UnsealRefusal::None));
        for bad in [
            UnsealProgress { k: 0, ..p.clone() },
            UnsealProgress {
                received: 3,
                ..p.clone()
            },
            UnsealProgress {
                state: 3,
                ..p.clone()
            },
            UnsealProgress {
                refusal: 7,
                ..p.clone()
            },
            UnsealProgress {
                state: SealState::Unsealed.code(),
                ..p.clone()
            },
        ] {
            assert!(bad.encode_body().is_err(), "{bad:?}");
        }
    }
}
