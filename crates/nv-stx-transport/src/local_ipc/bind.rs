//! `PayloadChannelBind` v1 (SEAM-09 §3.13 "Binding", §3.15; `schemas/formats/payload-channel-bind.v1.md`): the 64-byte
//! first frame of a local IPC payload channel and of a compatibility-relay connection. Pure: no I/O.
//!
//! The acceptor reads exactly [`BIND_LEN`] bytes, decodes them with [`PayloadChannelBind::decode`] (the structural
//! checks, in the format's order), then hands `token` and `namespace` to its ledger,
//! [`super::channels::ChannelSet::bind`] (single use, TTL, namespace, peer, channel bound). v1 has no reply: a refused
//! connection is closed before the acceptor writes a byte to it.

use nv_stx_types::id::NamespaceId;

use super::channels::BindToken;

/// `NVCB`.
pub const BIND_MAGIC: [u8; 4] = *b"NVCB";
/// The only bind version this build speaks.
pub const BIND_VERSION: u16 = 1;
/// The fixed frame length in v1.
pub const BIND_LEN: usize = 64;
/// `header_versions` bit for window-header version 1, the only version this build speaks.
pub const HEADER_VERSION_1: u32 = 1;

/// A decoded, validated bind frame.
///
/// Its `Debug` never shows the token, a single-use bearer secret (SEAM-18 never-emit).
#[derive(Clone, PartialEq, Eq)]
pub struct PayloadChannelBind {
    /// `PayloadChannelToken.token` from SEAM-08 `Accepted.payload_bind`.
    pub token: BindToken,
    /// The one namespace this channel serves.
    pub namespace: NamespaceId,
    /// Window-header versions the dialler speaks; bit 0 is version 1.
    pub header_versions: u32,
}

impl core::fmt::Debug for PayloadChannelBind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-09 OD-TR-05: the bind token is a single-use bearer secret; it never reaches a log, trace or Debug.
        f.debug_struct("PayloadChannelBind")
            .field("namespace", &self.namespace)
            .field("header_versions", &self.header_versions)
            .field("token", &"<redacted>")
            .finish()
    }
}

// SEAM-18 INV-TEL-07: the single-use bind token has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for PayloadChannelBind {}

/// Why a bind frame was refused, in the order [`PayloadChannelBind::decode`] checks. The connection is then closed
/// before any window is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindError {
    /// Fewer than [`BIND_LEN`] bytes.
    Short,
    /// More than [`BIND_LEN`] bytes: the decoder is given exactly the frame.
    Trailing,
    BadMagic,
    UnknownVersion(u16),
    BadFrameLen(u16),
    ReservedNonZero,
    /// Window-header version 1 is not in `header_versions`.
    NoCommonHeaderVersion(u32),
    ZeroNamespace,
    ZeroToken,
}

impl PayloadChannelBind {
    /// The 64 frame bytes. `header_versions` is written as given; a dialler sets [`HEADER_VERSION_1`].
    pub fn encode(&self) -> [u8; BIND_LEN] {
        let mut b = [0u8; BIND_LEN];
        b[0..4].copy_from_slice(&BIND_MAGIC);
        b[4..6].copy_from_slice(&BIND_VERSION.to_le_bytes());
        b[6..8].copy_from_slice(&(BIND_LEN as u16).to_le_bytes());
        b[8..12].copy_from_slice(&self.header_versions.to_le_bytes());
        // b[12..16]: reserved, zero.
        b[16..32].copy_from_slice(self.namespace.as_bytes());
        b[32..64].copy_from_slice(&self.token);
        b
    }

    /// Decodes and validates one frame of exactly [`BIND_LEN`] bytes.
    ///
    /// # Errors
    /// [`BindError`] for the first failing check, in the order of `schemas/formats/payload-channel-bind.v1.md`.
    pub fn decode(b: &[u8]) -> Result<Self, BindError> {
        // The frame is exactly BIND_LEN bytes: nothing after it is read as part of it, and nothing is padded.
        if b.len() > BIND_LEN {
            return Err(BindError::Trailing);
        }
        let Some(b) = b.first_chunk::<BIND_LEN>() else {
            return Err(BindError::Short);
        };
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        if b[0..4] != BIND_MAGIC {
            return Err(BindError::BadMagic);
        }
        // SEAM-09 INV-TR-29: an unknown version, length or reserved field is refused, never stripped or defaulted.
        let version = u16_at(4);
        if version != BIND_VERSION {
            return Err(BindError::UnknownVersion(version));
        }
        let frame_len = u16_at(6);
        if usize::from(frame_len) != BIND_LEN {
            return Err(BindError::BadFrameLen(frame_len));
        }
        if u32_at(12) != 0 {
            return Err(BindError::ReservedNonZero);
        }
        let header_versions = u32_at(8);
        if header_versions & HEADER_VERSION_1 == 0 {
            return Err(BindError::NoCommonHeaderVersion(header_versions));
        }
        let mut ns = [0u8; 16];
        ns.copy_from_slice(&b[16..32]);
        // SEAM-09 INV-TR-28: the channel's one namespace comes from the bind and is never the all-zero ID.
        let namespace = NamespaceId::from_bytes(ns).map_err(|_| BindError::ZeroNamespace)?;
        let mut token = [0u8; 32];
        token.copy_from_slice(&b[32..64]);
        // SEAM-09 OD-TR-05: the token is checked exactly by the ledger; the all-zero value is never issued.
        if token == [0u8; 32] {
            return Err(BindError::ZeroToken);
        }
        Ok(Self {
            token,
            namespace,
            header_versions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid() -> PayloadChannelBind {
        PayloadChannelBind {
            token: [0x5A; 32],
            namespace: NamespaceId::from_bytes([7; 16]).expect("non-zero"),
            header_versions: HEADER_VERSION_1,
        }
    }

    fn refused(mutate: impl FnOnce(&mut [u8; BIND_LEN])) -> BindError {
        let mut b = valid().encode();
        mutate(&mut b);
        PayloadChannelBind::decode(&b).expect_err("must be refused")
    }

    // PRESERVE: the frame each DENY below starts from decodes to the same fields.
    #[test]
    fn a_valid_frame_round_trips() {
        let f = valid();
        let b = f.encode();
        assert_eq!(b.len(), BIND_LEN);
        assert_eq!(&b[0..4], b"NVCB");
        assert_eq!(PayloadChannelBind::decode(&b), Ok(f));
    }

    #[test]
    fn deny_each_refusal_alone() {
        let b = valid().encode();
        assert_eq!(PayloadChannelBind::decode(&b[..63]), Err(BindError::Short));
        let mut long = b.to_vec();
        long.push(0);
        assert_eq!(PayloadChannelBind::decode(&long), Err(BindError::Trailing));
        assert_eq!(refused(|b| b[3] = b'X'), BindError::BadMagic);
        assert_eq!(refused(|b| b[4] = 2), BindError::UnknownVersion(2));
        assert_eq!(refused(|b| b[6] = 65), BindError::BadFrameLen(65));
        assert_eq!(refused(|b| b[15] = 1), BindError::ReservedNonZero);
        assert_eq!(refused(|b| b[8] = 2), BindError::NoCommonHeaderVersion(2));
        assert_eq!(refused(|b| b[16..32].fill(0)), BindError::ZeroNamespace);
        assert_eq!(refused(|b| b[32..64].fill(0)), BindError::ZeroToken);
    }

    #[test]
    fn unknown_header_versions_are_ignored_when_v1_is_offered() {
        let mut b = valid().encode();
        b[8..12].copy_from_slice(&0x8000_0003u32.to_le_bytes());
        let f = PayloadChannelBind::decode(&b).expect("v1 offered");
        assert_eq!(f.header_versions, 0x8000_0003);
    }

    #[test]
    fn debug_never_shows_the_token() {
        let s = format!("{:?}", valid());
        assert!(s.contains("<redacted>"), "{s}");
        assert!(!s.contains("90, 90"), "{s}"); // 0x5A as a decimal byte list
        assert!(!s.to_ascii_lowercase().contains("5a5a"), "{s}");
    }
}
