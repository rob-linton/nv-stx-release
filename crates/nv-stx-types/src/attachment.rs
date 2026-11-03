//! `ProviderAttachment` (SEAM-02 §3.13d, 0.26; D37 step 2a): a provider's opaque bytes attached to a core record.
//!
//! The operator's directives of 3 November 2026 make S3-visible versioning, lifecycle and Object Lock a provider's
//! concern. Core keeps at most one opaque, provider-owned field per record, and this is its shape. Core carries,
//! stores, compares and copies the bytes, and routes them by `provider` alone; it never interprets them (INV-DM-46).
//! "No provider" is the absence of an attachment (`Option::None`), never empty or filler bytes.

use core::num::NonZeroU16;

use crate::canon::{Cbe, Reader, StructCode, Writer};
use crate::error::DomainError;
use crate::profile::ProviderRef;

/// DM-CBE struct code of `ProviderAttachment v1` (SEAM-02 §3.16a).
pub const PROVIDER_ATTACHMENT_CODE: u16 = 0x0203;
/// The only schema version in the struct header.
pub const PROVIDER_ATTACHMENT_VERSION: u16 = 1;
/// Largest provider payload (`bytes`), in bytes.
pub const PROVIDER_ATTACHMENT_BYTES_MAX: usize = 1024;
/// Largest DM-CBE form: struct header 4, `ProviderRef` 64, `schema` 2, length 2, then the payload.
pub const PROVIDER_ATTACHMENT_CBE_MAX: usize = 4 + 64 + 2 + 2 + PROVIDER_ATTACHMENT_BYTES_MAX;

/// The validated struct code, checked at compile time: an invalid code would fail the build, never a request.
#[allow(
    clippy::panic,
    reason = "const evaluation: a panic here is a compile error, unreachable at run time"
)]
const ATTACHMENT_CODE: StructCode = match StructCode::new(PROVIDER_ATTACHMENT_CODE) {
    Ok(code) => code,
    Err(_) => panic!("PROVIDER_ATTACHMENT_CODE is not a valid struct code"),
};

fn attachment_code() -> StructCode {
    ATTACHMENT_CODE
}

/// A provider's opaque bytes attached to a core record (SEAM-02 §3.13d).
///
/// ```
/// use nv_stx_types::attachment::ProviderAttachment;
/// use nv_stx_types::Cbe;
/// # use nv_stx_types::{ArtifactDigest, ProviderRef};
/// # use nv_stx_types::id::{PackageId, ReleaseId};
/// # let provider = ProviderRef {
/// #     package: PackageId::from_bytes([1; 16]).unwrap(),
/// #     release: ReleaseId::from_bytes([2; 16]).unwrap(),
/// #     release_digest: ArtifactDigest::from_cbe([0x5A; 32]),
/// # };
/// let a = ProviderAttachment::new(provider, 7, vec![0xA5; 16]).unwrap();
/// let bytes = a.to_cbe_vec();
/// assert_eq!(ProviderAttachment::from_cbe_slice(&bytes).unwrap(), a);
/// assert!(ProviderAttachment::new(provider, 0, vec![1]).is_err()); // schema 0
/// assert!(ProviderAttachment::new(provider, 1, Vec::new()).is_err()); // "no provider" is absence, not empty bytes
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ProviderAttachment {
    provider: ProviderRef,
    schema: NonZeroU16,
    bytes: Vec<u8>,
}

impl ProviderAttachment {
    /// Builds an attachment. No mint gate: core grants an attachment no authority.
    ///
    /// # Errors
    /// `MalformedEncoding` for `schema` 0 or `bytes` outside 1..=1,024 bytes.
    // SEAM-02 INV-DM-46: an attachment always has a non-zero schema and 1..=1,024 bytes; absence is `None`.
    pub fn new(provider: ProviderRef, schema: u16, bytes: Vec<u8>) -> Result<Self, DomainError> {
        let schema = NonZeroU16::new(schema).ok_or(DomainError::MalformedEncoding)?;
        if bytes.is_empty() || bytes.len() > PROVIDER_ATTACHMENT_BYTES_MAX {
            return Err(DomainError::MalformedEncoding);
        }
        Ok(Self {
            provider,
            schema,
            bytes,
        })
    }

    /// The provider release that owns the bytes; core routes on this alone.
    pub fn provider(&self) -> &ProviderRef {
        &self.provider
    }

    /// The provider's own schema number for the bytes.
    pub fn schema(&self) -> NonZeroU16 {
        self.schema
    }

    /// The provider's bytes. Core passes them to the provider and never interprets them (INV-DM-46).
    pub fn provider_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Debug for ProviderAttachment {
    /// The provider, the schema and the length only; the bytes are the provider's and may be sensitive.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProviderAttachment")
            .field("provider", &self.provider)
            .field("schema", &self.schema)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl Cbe for ProviderAttachment {
    /// Struct code `0x0203`, version 1, then `provider` (64), `schema` u16 and `bytes` as a long byte string
    /// (§3.16, 0.26). At most [`PROVIDER_ATTACHMENT_CBE_MAX`] bytes. Decode exactly one with
    /// [`Cbe::from_cbe_slice`], which refuses a trailing byte.
    fn encode(&self, w: &mut Writer) {
        w.struct_header(attachment_code(), PROVIDER_ATTACHMENT_VERSION);
        self.provider.encode(w);
        w.u16(self.schema.get());
        // the constructor bounds `bytes` to 1..=1,024, so the 2-byte length cannot overflow
        let len = u16::try_from(self.bytes.len()).unwrap_or(u16::MAX);
        w.u16(len);
        w.raw(&self.bytes);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        if r.struct_header(attachment_code())? != PROVIDER_ATTACHMENT_VERSION {
            return Err(DomainError::UnsupportedSchema);
        }
        let provider = ProviderRef::decode(r)?;
        let schema = r.u16()?;
        let bytes = r.bytes16()?;
        Self::new(provider, schema, bytes.to_vec())
    }
}
