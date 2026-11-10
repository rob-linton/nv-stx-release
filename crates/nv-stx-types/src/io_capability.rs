//! `IoCapabilityFields` (SEAM-05 §3.15 `CapBody.io`; DM-CBE struct code `0x0501`, SEAM-02 §3.16a): the SEAM-05
//! operation fields a scoped capability carries in its `io` slot (S4.6 slice 3; nv-stx's SEAM-05 + SEAM-02 ruling and
//! nv-stx7's SEAM-14 ruling, 9 November 2026).
//!
//! Version 1 has one field, `lock_token_fp`: the SEAM-06 §3.8 `lock_token_fp` (SHA-256 over the 210 sealed token
//! bytes) of the writer-lock token a PutObject presents, `None` when it presents none. The nv-stx-lb kernel's issuer
//! takes the encoded bytes and never reads them; nv-stx-storage decodes them strictly after `verify` and compares the
//! fingerprint with the token the `PutTarget` carries, in constant time, before anything opens the token.
//!
//! It lives here, not in `nv-stx-object-io`, because nv-stx-lb encodes it and has no edge to that crate (the
//! ruling's "nv-stx-types if both need it"). The decoder fails closed: an unknown struct code or version, a presence
//! byte other than 0 or 1, a short input or a trailing byte is refused (the caller answers `AUZ_CAPABILITY_INVALID`).

use crate::canon::{Cbe, Reader, StructCode, Writer};
use crate::error::DomainError;

/// DM-CBE struct code of `IoCapabilityFields v1` (SEAM-02 §3.16a, the SEAM-05 block).
pub const IO_CAPABILITY_FIELDS_CODE: u16 = 0x0501;
/// The only schema version in the struct header.
pub const IO_CAPABILITY_FIELDS_VERSION: u16 = 1;
/// The largest DM-CBE form: struct header 4, presence byte 1, fingerprint 32.
pub const IO_CAPABILITY_FIELDS_CBE_MAX: usize = 4 + 1 + 32;

/// The validated struct code, checked at compile time: an invalid code would fail the build, never a request.
#[allow(
    clippy::panic,
    reason = "const evaluation: a panic here is a compile error, unreachable at run time"
)]
const FIELDS_CODE: StructCode = match StructCode::new(IO_CAPABILITY_FIELDS_CODE) {
    Ok(code) => code,
    Err(_) => panic!("IO_CAPABILITY_FIELDS_CODE is not a valid struct code"),
};

/// The SEAM-05 operation fields of a capability's `io` slot, version 1.
///
/// ```
/// use nv_stx_types::io_capability::IoCapabilityFields;
/// use nv_stx_types::Cbe;
/// let f = IoCapabilityFields { lock_token_fp: Some([7; 32]) };
/// let bytes = f.to_cbe_vec();
/// assert_eq!(bytes.len(), 37);
/// assert_eq!(IoCapabilityFields::from_cbe_slice(&bytes).unwrap(), f);
/// assert!(IoCapabilityFields::from_cbe_slice(&bytes[..36]).is_err()); // short
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IoCapabilityFields {
    /// SEAM-06 §3.8 `lock_token_fp` of the writer-lock token the operation presents; `None`: it presents none.
    pub lock_token_fp: Option<[u8; 32]>,
}

impl core::fmt::Debug for IoCapabilityFields {
    /// Whether a fingerprint is present, never its bytes (SEAM-06 INV-LK-40: no token, fingerprint or hash in a log).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IoCapabilityFields")
            .field("lock_token_fp", &self.lock_token_fp.is_some())
            .finish()
    }
}

impl Cbe for IoCapabilityFields {
    /// Struct code `0x0501`, version 1, then `lock_token_fp` as a presence byte (0 or 1) and, when 1, the 32 raw
    /// bytes. Decode exactly one with [`Cbe::from_cbe_slice`], which refuses a trailing byte.
    fn encode(&self, w: &mut Writer) {
        w.struct_header(FIELDS_CODE, IO_CAPABILITY_FIELDS_VERSION);
        match &self.lock_token_fp {
            None => w.u8(0),
            Some(fp) => {
                w.u8(1);
                w.raw(fp);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-05 INV-IO-30: the §3.15 io fields; an unknown code or version is refused, never read as version 1
        if r.struct_header(FIELDS_CODE)? != IO_CAPABILITY_FIELDS_VERSION {
            return Err(DomainError::UnsupportedSchema);
        }
        let lock_token_fp = match r.u8()? {
            0 => None,
            1 => Some(r.array::<32>()?),
            _ => return Err(DomainError::MalformedEncoding),
        };
        Ok(Self { lock_token_fp })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The struct code is the SEAM-05 block's first, and the bound holds.
    #[test]
    fn the_code_is_seam_05s_and_the_form_is_bounded() {
        assert_eq!(FIELDS_CODE.seam(), 5);
        let some = IoCapabilityFields {
            lock_token_fp: Some([0xA5; 32]),
        };
        assert_eq!(some.to_cbe_vec().len(), IO_CAPABILITY_FIELDS_CBE_MAX);
        assert_eq!(
            IoCapabilityFields {
                lock_token_fp: None
            }
            .to_cbe_vec(),
            vec![0x05, 0x01, 0x00, 0x01, 0x00]
        );
        // the Debug form shows presence only
        assert!(!format!("{some:?}").contains("a5"));
    }
}
