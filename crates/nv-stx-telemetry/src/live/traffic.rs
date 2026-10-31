//! Traffic accounting vocabulary and the 8-byte `CounterKey` (SEAM-18 §3.16).
//!
//! Codes are wire values and append-only (SEAM-18 §5): a code is never renumbered or reused.

use super::wire::{FrameError, Reader, Writer};

/// Primary traffic class of one transfer leg (MVP §16 L1121, fixed set). Exactly one class per leg; class and
/// purpose rollups are alternative views and never summed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum TrafficClass {
    /// Client upload relayed by nv-stx-lb.
    UploadRelay = 1,
    /// GET result relayed to the client.
    GetResultRelay = 2,
    /// Encoded chunk fetched between storage roles.
    EncodedChunkFetch = 3,
    /// Replica write.
    ReplicaWrite = 4,
    /// EC fragment write or reconstruction.
    EcFragment = 5,
    /// Metadata and control traffic.
    MetadataControl = 6,
    /// External backup export.
    ExternalBackupExport = 7,
    /// Client ingress and egress.
    ClientIngressEgress = 8,
}

impl TryFrom<u8> for TrafficClass {
    type Error = FrameError;
    fn try_from(v: u8) -> Result<Self, FrameError> {
        Ok(match v {
            1 => Self::UploadRelay,
            2 => Self::GetResultRelay,
            3 => Self::EncodedChunkFetch,
            4 => Self::ReplicaWrite,
            5 => Self::EcFragment,
            6 => Self::MetadataControl,
            7 => Self::ExternalBackupExport,
            8 => Self::ClientIngressEgress,
            _ => return Err(unknown("class", v)),
        })
    }
}

/// Transfer purpose: a bounded dimension separate from the class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum TransferPurpose {
    /// Not stated.
    Unspecified = 0,
    /// Foreground client work.
    Foreground = 1,
    /// Repair.
    Repair = 2,
    /// Rebalance.
    Rebalance = 3,
    /// Backup.
    Backup = 4,
    /// Export.
    Export = 5,
}

impl TryFrom<u8> for TransferPurpose {
    type Error = FrameError;
    fn try_from(v: u8) -> Result<Self, FrameError> {
        Ok(match v {
            0 => Self::Unspecified,
            1 => Self::Foreground,
            2 => Self::Repair,
            3 => Self::Rebalance,
            4 => Self::Backup,
            5 => Self::Export,
            _ => return Err(unknown("purpose", v)),
        })
    }
}

/// Byte basis. The three bases are kept separate and never summed (MVP §16 L1131).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum ByteBasis {
    /// Object (logical) bytes.
    Logical = 1,
    /// Encoded or application-transfer bytes.
    Payload = 2,
    /// Hardware link bytes.
    Link = 3,
}

impl TryFrom<u8> for ByteBasis {
    type Error = FrameError;
    fn try_from(v: u8) -> Result<Self, FrameError> {
        Ok(match v {
            1 => Self::Logical,
            2 => Self::Payload,
            3 => Self::Link,
            _ => return Err(unknown("basis", v)),
        })
    }
}

/// Aggregation level carried in the low nibble of `basis_level`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum KeyLevel {
    /// Rack-to-rack edge.
    RackEdge = 0,
    /// Node-to-node edge (drill-down only).
    NodeEdge = 1,
    /// Named measure: `src_ix`/`dst_ix` together hold a `measure_ix` from the schema dictionary.
    NamedMeasure = 2,
}

impl TryFrom<u8> for KeyLevel {
    type Error = FrameError;
    fn try_from(v: u8) -> Result<Self, FrameError> {
        Ok(match v {
            0 => Self::RackEdge,
            1 => Self::NodeEdge,
            2 => Self::NamedMeasure,
            _ => return Err(unknown("level", v)),
        })
    }
}

/// `src_ix`/`dst_ix` value for an endpoint outside the trusted inventory (client, backup destination).
pub const IX_EXTERNAL: u16 = 0xFFFF;
/// `src_ix`/`dst_ix` value for an endpoint not identified by trusted inventory (MVP §16 L1119).
pub const IX_UNKNOWN_TOPOLOGY: u16 = 0xFFFE;
/// `src_ix`/`dst_ix` value for node-local execution (local IPC), never network traffic (MVP §12 L938).
pub const IX_NODE_LOCAL: u16 = 0xFFFD;

/// The 8-byte key shared by NVTB, NVTC and NVTF entries (SEAM-18 §3.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CounterKey {
    /// Source topology dictionary index (or an `IX_*` constant).
    pub src_ix: u16,
    /// Destination topology dictionary index (or an `IX_*` constant).
    pub dst_ix: u16,
    /// Traffic class of the leg.
    pub class: TrafficClass,
    /// Transfer purpose.
    pub purpose: TransferPurpose,
    /// SEAM-09 `TransportKind` code of the transport actually used. Kept opaque here: SEAM-09 owns the table,
    /// and the counter records the actual transport, never the requested one (MVP §2 L74).
    pub transport: u8,
    /// Byte basis.
    pub basis: ByteBasis,
    /// Aggregation level.
    pub level: KeyLevel,
}

impl CounterKey {
    /// Encoded size in bytes.
    pub const LEN: usize = 8;

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, FrameError> {
        let src_ix = r.u16()?;
        let dst_ix = r.u16()?;
        let class = TrafficClass::try_from(r.u8()?)?;
        let purpose = TransferPurpose::try_from(r.u8()?)?;
        let transport = r.u8()?;
        let bl = r.u8()?;
        Ok(Self {
            src_ix,
            dst_ix,
            class,
            purpose,
            transport,
            basis: ByteBasis::try_from(bl >> 4)?,
            level: KeyLevel::try_from(bl & 0x0F)?,
        })
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        w.u16(self.src_ix);
        w.u16(self.dst_ix);
        w.u8(self.class as u8);
        w.u8(self.purpose as u8);
        w.u8(self.transport);
        w.u8(((self.basis as u8) << 4) | (self.level as u8));
    }
}

fn unknown(field: &'static str, v: u8) -> FrameError {
    FrameError::UnknownCode {
        field,
        value: u64::from(v),
    }
}
