//! `ErrorCode` (SEAM-20 §3.4): a registered `u32` with layout domain (bits 31-24), reserved (23-16, zero in v1)
//! and ordinal (15-0, never zero).

use core::fmt;
use core::num::NonZeroU32;

/// A registered error code. Raise sites use the generated constants (`err::ERR_INTERNAL`, ...); a code is built
/// from a number only when decoding a wire value ([`ErrorCode::from_wire`]) (SEAM-20 §3.4, INV-ERR-02).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ErrorCode(NonZeroU32);

impl ErrorCode {
    /// Domain byte of plugin-declared codes (package-local ordinals, not in the global registry; §3.24).
    pub const PLUGIN_DOMAIN: u8 = 0x7F;

    /// Builds a registered constant. Only generated code calls this; the generator guarantees a domain in
    /// `0x01..=0x7E` and a non-zero ordinal (CT-ERR-01), so the fallback arm is unreachable for its inputs.
    pub(crate) const fn registered(domain: u8, ordinal: u16) -> Self {
        let v = ((domain as u32) << 24) | ordinal as u32;
        match NonZeroU32::new(v) {
            Some(n) => Self(n),
            None => Self(NonZeroU32::MIN),
        }
    }

    /// Decodes a wire value. `None` for `0`, a domain of `0x00` or `0x80..=0xFF`, non-zero reserved bits or a
    /// zero ordinal. A valid layout does not mean the code is registered: see [`crate::registry::lookup`].
    pub const fn from_wire(v: u32) -> Option<Self> {
        let domain = (v >> 24) as u8;
        let reserved = (v >> 16) & 0xFF;
        let ordinal = v & 0xFFFF;
        if domain == 0 || domain >= 0x80 || reserved != 0 || ordinal == 0 {
            return None;
        }
        match NonZeroU32::new(v) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// Wire value.
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// Domain byte (the owning seam's number, `0x7F` for plugin codes).
    pub const fn domain(self) -> u8 {
        (self.0.get() >> 24) as u8
    }

    /// Per-domain ordinal (never 0).
    pub const fn ordinal(self) -> u16 {
        (self.0.get() & 0xFFFF) as u16
    }

    /// Registered name (`ERR_INTERNAL`), or `None` for a code this build does not know.
    pub fn name(self) -> Option<&'static str> {
        crate::registry::lookup(self).map(|e| e.name())
    }
}

/// `{:x}` prints eight hex digits, `{:#x}` adds `0x` (`0x03000003`, §3.4).
impl fmt::LowerHex for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            f.write_str("0x")?;
        }
        write!(f, "{:08x}", self.get())
    }
}

/// The registered name (`MD_QUORUM_UNAVAILABLE`), or `0x........` for an unknown code.
impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "{self:#x}"),
        }
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ErrorCode({self} {self:#x})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::err;

    #[test]
    fn layout_fields() {
        let c = ErrorCode::from_wire(0x0300_0003).expect("valid layout");
        assert_eq!(c.domain(), 0x03);
        assert_eq!(c.ordinal(), 3);
        assert_eq!(c.get(), 0x0300_0003);
        assert_eq!(format!("{c:#x}"), "0x03000003");
        assert_eq!(format!("{c:x}"), "03000003");
        assert_eq!(err::ERR_INTERNAL.domain(), 0x14);
        assert_eq!(err::ERR_INTERNAL.ordinal(), 1);
    }

    #[test]
    fn invalid_layouts_rejected() {
        for v in [
            0u32,        // zero
            0x0000_0001, // domain 0x00
            0x8000_0001, // domain 0x80
            0xFF00_0001, // domain 0xFF
            0x1401_0001, // reserved bits set
            0x1400_0000, // ordinal 0
        ] {
            assert_eq!(ErrorCode::from_wire(v), None, "{v:#x}");
        }
        // Paired positives: the edges of the valid range decode.
        for v in [0x0100_0001u32, 0x7F00_FFFF, 0x1400_0001] {
            assert!(ErrorCode::from_wire(v).is_some(), "{v:#x}");
        }
    }

    #[test]
    fn display_name_or_hex() {
        assert_eq!(err::ERR_INTERNAL.to_string(), "ERR_INTERNAL");
        assert_eq!(format!("{:#x}", err::ERR_INTERNAL), "0x14000001");
        // Valid layout, unregistered code: hex.
        let unknown = ErrorCode::from_wire(0x1400_FFFF).expect("valid layout");
        assert_eq!(unknown.to_string(), "0x1400ffff");
        assert_eq!(unknown.name(), None);
        assert_eq!(
            format!("{:?}", err::ERR_INTERNAL),
            "ErrorCode(ERR_INTERNAL 0x14000001)"
        );
    }
}
