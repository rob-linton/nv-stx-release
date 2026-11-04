//! Entity identifiers (SEAM-02 §3.2): 16 random bytes from the issuing authority, typed by kind.
//!
//! Text form `<prefix>_<26 lowercase Crockford base32>` of the 130-bit big-endian value whose top 2 bits are zero,
//! so the first digit is `0`-`7`; only that spelling is accepted. All-zero is invalid. A random ID is never proof
//! of ownership or authorization (MVP §6 L413). Kind codes and prefixes are append-only; each kind's meaning is
//! the seam named in the §3.2 "Semantics" column.

use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::str::FromStr;

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;

/// Lowercase Crockford base32 (no `i`, `l`, `o`, `u`).
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// Base32 digits of the 130-bit value.
const DIGITS: usize = 26;
/// Draws `generate` makes before giving up on an all-zero source.
#[cfg(any(feature = "mint-ids", test))]
const MAX_DRAWS: usize = 4;

/// The 16 raw bytes of an identifier; never all-zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id128([u8; 16]);

impl fmt::Debug for Id128 {
    /// Lowercase hex of the 16 bytes (an ID is not secret; its kind is unknown here, so no prefix).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id128({:032x})", u128::from_be_bytes(self.0))
    }
}

impl Id128 {
    /// Accepts any non-zero value.
    ///
    /// # Errors
    /// `InvalidId` for all-zero (SEAM-02 §3.2 reserved value).
    pub const fn from_bytes(b: [u8; 16]) -> Result<Self, DomainError> {
        if u128::from_be_bytes(b) == 0 {
            return Err(DomainError::InvalidId);
        }
        Ok(Self(b))
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// One row of the §3.2 ID-kind registry.
pub trait IdKind: Copy + 'static {
    /// Text prefix, unique in the registry.
    const PREFIX: &'static str;
    /// Stable kind code used in scoped tokens and fixtures.
    const KIND_CODE: u16;
    /// Rust type name, unique in the registry.
    const NAME: &'static str;
}

/// Entropy for [`TypedId::generate`], implemented by the caller over the OS CSPRNG (getrandom or aws-lc-rs).
/// A crate trait rather than `rand_core`: `rand_core` 0.6 contains `unsafe` and is not `[pure]` (SEAM-02 §3.2).
pub trait IdEntropy {
    /// Fills `out` with fresh random bytes.
    ///
    /// # Errors
    /// Whatever the source reports; `generate` passes it through.
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError>;
}

/// An identifier of kind `K`; kinds never convert into each other.
pub struct TypedId<K: IdKind>(Id128, PhantomData<fn() -> K>);

impl<K: IdKind> TypedId<K> {
    /// An identifier from raw bytes (for decoding); all-zero is rejected.
    ///
    /// # Errors
    /// `InvalidId` for all-zero.
    pub const fn from_bytes(b: [u8; 16]) -> Result<Self, DomainError> {
        match Id128::from_bytes(b) {
            Ok(id) => Ok(Self(id, PhantomData)),
            Err(e) => Err(e),
        }
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// A fresh identifier from the caller's CSPRNG. The caller must hold the mint seal: `_seal` is a
    /// [`MintToken`](crate::MintToken), which only `nv-stx-types` and the kernel can construct
    /// (`nv_stx_mint_seal::token()`, SEAM-01 `[first-party] confined`). Only the kernel enables `mint-ids`
    /// (SEAM-01 `[mint]`, 0.66); every other crate gets kernel-issued IDs from `nv-stx-kernel::ids::mint` (OD-DM-17).
    /// The seal covers this function only: fresh `NodeId` and `InstanceId` draws that still go through
    /// `TypedId::from_bytes` are owed to SEAM-01 0.67, the kernel funnel (SEAM-02 §3.13).
    ///
    /// # Errors
    /// The entropy source's error, or `InvalidId` if it returned only zeros [`MAX_DRAWS`] times.
    ///
    /// # The seal (SEAM-01 0.66, SEAM-02 0.32; CT-WS-65 R1-R7)
    ///
    /// Each shape below is a pair: the DENY (`compile_fail`) mints a `CommitId` outside the kernel with no token, and
    /// its PRESERVE twin is the same text with `&nv_stx_mint_seal::token()` (which only `nv-stx-types` and the kernel
    /// can name, SEAM-01 `[first-party] confined`). The twin proves the DENY fails for the missing token alone. R1-R6
    /// are the INV-WS-40 text-scan escapes 0.62 records as known limits (MED-A, MED-B, MED-3, MED-4, N2, raw keywords).
    ///
    /// R1 (MED-A, a macro supplies the header `for`):
    /// ```compile_fail
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// trait Mk { fn mk(e: &mut S) -> Self; }
    /// macro_rules! e { ($f:tt) => { impl Mk $f CommitId { fn mk(e: &mut S) -> Self { Self::generate(e).unwrap() } } } }
    /// e!(for);
    /// fn main() { let id = CommitId::mk(&mut S(0)); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    /// ```
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// trait Mk { fn mk(e: &mut S) -> Self; }
    /// macro_rules! e { ($f:tt) => { impl Mk $f CommitId { fn mk(e: &mut S) -> Self { Self::generate(&nv_stx_mint_seal::token(), e).unwrap() } } } }
    /// e!(for);
    /// fn main() { let id = CommitId::mk(&mut S(0)); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    ///
    /// R2 (MED-B, a type macro in type position):
    /// ```compile_fail
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// macro_rules! cid { () => { CommitId } }
    /// fn main() { let id = <cid!()>::generate(&mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    /// ```
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// macro_rules! cid { () => { CommitId } }
    /// fn main() { let id = <cid!()>::generate(&nv_stx_mint_seal::token(), &mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    ///
    /// R3 (MED-3, a projection inside a qualified path):
    /// ```compile_fail
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// struct W; struct Wrap<T>(core::marker::PhantomData<T>);
    /// trait Id { type It; } impl<T> Id for Wrap<T> { type It = T; }
    /// trait Me { type Z; } impl Me for W { type Z = <Wrap<CommitId> as Id>::It; }
    /// fn main() { let id = <<W as Me>::Z>::generate(&mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    /// ```
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// struct W; struct Wrap<T>(core::marker::PhantomData<T>);
    /// trait Id { type It; } impl<T> Id for Wrap<T> { type It = T; }
    /// trait Me { type Z; } impl Me for W { type Z = <Wrap<CommitId> as Id>::It; }
    /// fn main() { let id = <<W as Me>::Z>::generate(&nv_stx_mint_seal::token(), &mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    ///
    /// R4 (MED-4, a registry name through an alias's generic argument):
    /// ```compile_fail
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// type V<T> = T; type Y = V<CommitId>;
    /// fn main() { let id = Y::generate(&mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    /// ```
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// type V<T> = T; type Y = V<CommitId>;
    /// fn main() { let id = Y::generate(&nv_stx_mint_seal::token(), &mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    ///
    /// R5 (N2, a non-ASCII module path):
    /// ```compile_fail
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// mod ä { pub use nv_stx_types::id::CommitId as C; }
    /// fn main() { let id = ä::C::generate(&mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    /// ```
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// mod ä { pub use nv_stx_types::id::CommitId as C; }
    /// fn main() { let id = ä::C::generate(&nv_stx_mint_seal::token(), &mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    ///
    /// R6 (raw keywords: `scan_code` erases `r#`):
    /// ```compile_fail
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// trait Mk { fn mk(e: &mut S) -> Self; }
    /// mod r#for { pub trait Tr {} impl Tr for u8 {} }
    /// impl Mk for CommitId where u8: r#for::Tr { fn mk(e: &mut S) -> Self { Self::generate(e).unwrap() } }
    /// fn main() { let id = CommitId::mk(&mut S(0)); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    /// ```
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// trait Mk { fn mk(e: &mut S) -> Self; }
    /// mod r#for { pub trait Tr {} impl Tr for u8 {} }
    /// impl Mk for CommitId where u8: r#for::Tr { fn mk(e: &mut S) -> Self { Self::generate(&nv_stx_mint_seal::token(), e).unwrap() } }
    /// fn main() { let id = CommitId::mk(&mut S(0)); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    ///
    /// R7 (the control, a plain call):
    /// ```compile_fail
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// fn main() { let id = CommitId::generate(&mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    /// ```
    /// # use nv_stx_types::DomainError; use nv_stx_types::id::{CommitId, IdEntropy};
    /// # struct S(u8); impl IdEntropy for S { fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> { self.0 = self.0.wrapping_add(1).max(1); *out = [self.0; 16]; Ok(()) } }
    /// fn main() { let id = CommitId::generate(&nv_stx_mint_seal::token(), &mut S(0)).unwrap(); assert_ne!(id.as_bytes(), &[0u8; 16]); }
    /// ```
    #[cfg(feature = "mint-ids")]
    // SEAM-02 INV-DM-32: the `&MintToken` parameter seals minting to the holders of the token (types and kernel)
    pub fn generate(
        _seal: &crate::MintToken,
        entropy: &mut impl IdEntropy,
    ) -> Result<Self, DomainError> {
        draw(entropy).map(|id| Self(id, PhantomData))
    }

    /// The canonical text form (same as `Display`).
    pub fn to_text(&self) -> String {
        self.to_string()
    }

    /// Parses the canonical text form only.
    ///
    /// # Errors
    /// `NonCanonicalText` for any other spelling; `InvalidId` for the all-zero value.
    pub fn parse_text(s: &str) -> Result<Self, DomainError> {
        s.parse()
    }
}

/// The draw loop behind `generate`, outside the feature gate so it is tested without enabling `mint-ids`.
// SEAM-02 INV-DM-24: IDs are random and never all-zero; a source that keeps returning zeros is an error, not a loop.
#[cfg(any(feature = "mint-ids", test))]
pub(crate) fn draw(entropy: &mut impl IdEntropy) -> Result<Id128, DomainError> {
    let mut b = [0u8; 16];
    for _ in 0..MAX_DRAWS {
        entropy.fill(&mut b)?;
        if let Ok(id) = Id128::from_bytes(b) {
            return Ok(id);
        }
    }
    Err(DomainError::InvalidId)
}

impl<K: IdKind> Clone for TypedId<K> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<K: IdKind> Copy for TypedId<K> {}
impl<K: IdKind> PartialEq for TypedId<K> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<K: IdKind> Eq for TypedId<K> {}
impl<K: IdKind> PartialOrd for TypedId<K> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<K: IdKind> Ord for TypedId<K> {
    /// Byte-wise order of the 16 bytes (SEAM-02 §3.2 canonical binary form).
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}
impl<K: IdKind> Hash for TypedId<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl<K: IdKind> fmt::Display for TypedId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = u128::from_be_bytes(*self.as_bytes());
        let mut digits = [0u8; DIGITS];
        // 130 bits = 2 zero bits + 128: the first digit holds the top 3 bits, the next 25 five bits each.
        for (i, d) in digits.iter_mut().enumerate() {
            let shift = 125 - 5 * i as u32;
            let mask = if i == 0 { 0x07 } else { 0x1f };
            *d = ALPHABET[((v >> shift) & mask) as usize];
        }
        f.write_str(K::PREFIX)?;
        f.write_str("_")?;
        // Only ALPHABET bytes were written, so this is ASCII.
        f.write_str(core::str::from_utf8(&digits).map_err(|_| fmt::Error)?)
    }
}

impl<K: IdKind> fmt::Debug for TypedId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

const fn digit_value(c: u8) -> Option<u8> {
    let mut i = 0;
    while i < ALPHABET.len() {
        if ALPHABET[i] == c {
            return Some(i as u8);
        }
        i += 1;
    }
    None
}

impl<K: IdKind> FromStr for TypedId<K> {
    type Err = DomainError;

    /// Exactly `<K::PREFIX>_` plus 26 lowercase Crockford digits with a first digit of `0`-`7`. Uppercase, the
    /// letters `i l o u`, another prefix, padding and any other length are `NonCanonicalText`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = s
            .strip_prefix(K::PREFIX)
            .and_then(|r| r.strip_prefix('_'))
            .ok_or(DomainError::NonCanonicalText)?;
        let b = rest.as_bytes();
        if b.len() != DIGITS {
            return Err(DomainError::NonCanonicalText);
        }
        let mut v: u128 = 0;
        for (i, c) in b.iter().enumerate() {
            let d = digit_value(*c).ok_or(DomainError::NonCanonicalText)?;
            if i == 0 {
                // The top 2 of the 130 bits are zero (§3.2), so the first digit is 0-7.
                if d > 7 {
                    return Err(DomainError::NonCanonicalText);
                }
                v = u128::from(d);
            } else {
                v = (v << 5) | u128::from(d);
            }
        }
        Self::from_bytes(v.to_be_bytes())
    }
}

impl<K: IdKind> Cbe for TypedId<K> {
    /// The 16 raw bytes; the kind is implied by position (SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        w.raw(self.as_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::from_bytes(r.array()?).map_err(|_| DomainError::InvalidId)
    }
}

#[cfg(feature = "serde")]
impl<K: IdKind> serde::Serialize for TypedId<K> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[cfg(feature = "serde")]
impl<'de, K: IdKind> serde::Deserialize<'de> for TypedId<K> {
    /// Only the canonical text string; the rejected input is not echoed.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<K>(PhantomData<K>);
        impl<K: IdKind> serde::de::Visitor<'_> for V<K> {
            type Value = TypedId<K>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a canonical {} identifier string", K::NAME)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<TypedId<K>, E> {
                v.parse().map_err(|_| {
                    E::invalid_value(
                        serde::de::Unexpected::Other("a non-canonical identifier"),
                        &self,
                    )
                })
            }
        }
        d.deserialize_str(V(PhantomData))
    }
}

/// Declares a kind marker and `pub type $name = TypedId<$kind>`.
macro_rules! define_id {
    ($(#[$doc:meta])* $name:ident, $kind:ident, $prefix:literal, $code:literal) => {
        #[doc = concat!("Kind marker of [`", stringify!($name), "`].")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $kind {}
        impl IdKind for $kind {
            const PREFIX: &'static str = $prefix;
            const KIND_CODE: u16 = $code;
            const NAME: &'static str = stringify!($name);
        }
        $(#[$doc])*
        pub type $name = TypedId<$kind>;
    };
}

// The §3.2 registry: every active kind, `DECLARED_KINDS` and `ID_REGISTRY` (retired rows included), generated by
// `cargo xtask codegen` (dm-registry) from `schemas/records/dm/id-kinds.v1.json`. The tests below check it against
// §3.2 of SEAM-02 and the owning seams' tables (CT-DM-26).
include!("generated/id_kinds.rs");

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");
    const SEAM15: &str = include_str!("../../../PLANS/architecture/seams/SEAM-15-key-provider.md");
    const SEAM22: &str = include_str!("../../../PLANS/architecture/seams/SEAM-22-kms-service.md");
    const SEAM13: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-13-service-identity.md");
    const SEAM12: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-12-network-topology.md");
    const SEAM14: &str = include_str!("../../../PLANS/architecture/seams/SEAM-14-authn-authz.md");
    const SEAM16: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-16-plugin-extension.md");
    const SEAM18: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-18-telemetry-audit.md");
    const SEAM21: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-21-admission-quotas.md");
    const SEAM23: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-23-console-distribution.md");
    const SEAM24: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-24-backup-recovery.md");
    const SEAM25: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-25-billing-metering.md");

    /// The allocating seam of a code block (SEAM-02 §3.2): `(from, to, owner document, has its own ID table)`.
    fn block_owner(code: u16) -> Option<(u16, u16, &'static str, bool)> {
        [
            (0x0001, 0x003F, SEAM02, true),
            (0x0040, 0x005F, SEAM16, true),
            (0x0060, 0x006F, SEAM15, true),
            (0x0070, 0x007F, SEAM22, true),
            (0x0080, 0x008F, SEAM24, true),
            (0x0090, 0x009F, SEAM25, true),
            (0x00A0, 0x00AF, SEAM18, false),
            (0x00B0, 0x00BF, SEAM21, false),
            (0x00C0, 0x00C0, SEAM02, true),
            (0x00C1, 0x00CF, SEAM23, true),
            (0x00D0, 0x00DF, SEAM14, true),
            (0x00E0, 0x00EF, SEAM13, true),
            (0x00F0, 0x00FF, SEAM12, false),
        ]
        .into_iter()
        .find(|(f, t, _, _)| (*f..=*t).contains(&code))
    }

    /// CT-DM-26 (unit half), both directions, against documents the registry is not generated from: every
    /// generated row (retired included) is a row of SEAM-02 §3.2 and of its allocating seam's own table (for TEL,
    /// ADM and NET, which keep no such table, the owner names the code and the type); and every row of those tables
    /// inside its block, and every `0x.... `Name`` pair of SEAM-02 §3.2's range rows, is in the generated registry.
    #[test]
    fn ct_dm_26_generated_registry_matches_every_seam_document() {
        let reg: Vec<(u16, String, String)> = ID_REGISTRY
            .iter()
            .map(|(c, p, n, _)| (*c, (*p).to_owned(), (*n).to_owned()))
            .collect();
        // SEAM-02 INV-DM-40: every SEAM-02 check reads §3.2 only (0.24, nv-stx7's #510 review F3), so a mention
        // elsewhere (a changelog row, a CT row) can never stand in for the registry row or the range-row pair
        let sec = SEAM02
            .split("\n### 3.2 ")
            .nth(1)
            .and_then(|s| s.split("\n### 3.3 ").next())
            .unwrap_or_default();
        assert!(sec.len() > 1_000, "SEAM-02 §3.2 not found");
        for (code, prefix, name) in &reg {
            let (_, _, owner, has_table) =
                block_owner(*code).unwrap_or_else(|| panic!("{name}: {code:#06x} in no block"));
            let row = |doc: &str| {
                rows(doc)
                    .iter()
                    .any(|(c, p, n)| c == code && p == prefix && n == name)
            };
            let retired_row = sec.contains(&format!("| `{prefix}` | `{name}` (retired"));
            if core::ptr::eq(owner, SEAM02) {
                assert!(row(sec) || retired_row, "{name}: not a SEAM-02 §3.2 row");
            } else {
                // the SEAM-02 range row lists the prefix, and names the code unless it abbreviates the block
                assert!(
                    sec.contains(&format!("`{prefix}`")),
                    "{name}: prefix `{prefix}` missing from SEAM-02 §3.2"
                );
                if !(0x0090..=0x009F).contains(code) {
                    assert!(
                        sec.contains(&format!("0x{code:04X} `{name}`")),
                        "{name}: SEAM-02 §3.2 range row lacks 0x{code:04X} `{name}`"
                    );
                }
                if has_table {
                    assert!(
                        row(owner),
                        "{name} ({code:#06x}, `{prefix}`): not a row of its owning seam's table"
                    );
                } else {
                    assert!(
                        owner.contains(&format!("0x{code:04X}")) && owner.contains(name.as_str()),
                        "{name}: its owning seam does not name 0x{code:04X} and the type"
                    );
                }
            }
        }
        // reverse: every owning-table row inside its block is registered
        for doc in [
            SEAM02, SEAM13, SEAM14, SEAM15, SEAM16, SEAM22, SEAM23, SEAM24, SEAM25,
        ] {
            for (code, prefix, name) in rows(doc) {
                if block_owner(code).is_some_and(|(_, _, o, _)| core::ptr::eq(o, doc)) {
                    assert!(
                        reg.contains(&(code, prefix.clone(), name.clone())),
                        "{name} ({code:#06x}, `{prefix}`) is a seam-document row missing from id-kinds.v1.json"
                    );
                }
            }
        }
        // reverse: every `0x.... `Name`` pair in SEAM-02 §3.2 is registered
        for w in sec.split("0x00").skip(1) {
            let (hexs, rest) = w.split_at(w.len().min(2));
            let Some(n) = rest.strip_prefix(" `").and_then(|r| r.split('`').next()) else {
                continue;
            };
            if let (Ok(c), true) = (u16::from_str_radix(hexs, 16), n.ends_with("Id")) {
                assert!(
                    reg.iter().any(|(rc, _, rn)| *rc == c && rn == n),
                    "SEAM-02 §3.2 names 0x00{hexs} `{n}`, which is not in id-kinds.v1.json"
                );
            }
        }
        // the declared types carry exactly the active rows
        let active: Vec<(u16, &str, &str)> = ID_REGISTRY
            .iter()
            .filter(|r| r.3)
            .map(|r| (r.0, r.1, r.2))
            .collect();
        assert_eq!(DECLARED_KINDS, active.as_slice());
        // non-vacuity without a hot count line (two seams adding kinds must not conflict, INV-WS-47's reason): the
        // registry spans every allocating block
        for probe in [
            0x0001, 0x0040, 0x0060, 0x0070, 0x0080, 0x0090, 0x00A0, 0x00B0, 0x00C0, 0x00D0, 0x00E0,
            0x00F0,
        ] {
            assert!(
                ID_REGISTRY.iter().any(|r| r.0 == probe),
                "no kind at {probe:#06x}"
            );
        }
    }

    /// `(code, prefix, name)` rows of the form "| 0x0001 | `tn` | `TenantId` |" in a seam document.
    fn rows(doc: &str) -> Vec<(u16, String, String)> {
        doc.lines()
            .filter_map(|l| {
                let c: Vec<&str> = l.split('|').map(str::trim).collect();
                let code = u16::from_str_radix(c.get(1)?.strip_prefix("0x")?, 16).ok()?;
                let prefix = c.get(2)?.strip_prefix('`')?.strip_suffix('`')?;
                let name = c.get(3)?.strip_prefix('`')?.strip_suffix('`')?;
                (prefix.len() == 2 && name.ends_with("Id"))
                    .then(|| (code, prefix.into(), name.into()))
            })
            .collect()
    }

    /// CT-DM-26: declared codes, prefixes and names are unique and non-zero.
    #[test]
    fn ct_dm_26_declared_kinds_are_unique() {
        let codes: BTreeSet<_> = DECLARED_KINDS.iter().map(|k| k.0).collect();
        let prefixes: BTreeSet<_> = DECLARED_KINDS.iter().map(|k| k.1).collect();
        let names: BTreeSet<_> = DECLARED_KINDS.iter().map(|k| k.2).collect();
        assert_eq!(codes.len(), DECLARED_KINDS.len());
        assert_eq!(prefixes.len(), DECLARED_KINDS.len());
        assert_eq!(names.len(), DECLARED_KINDS.len());
        assert!(!codes.contains(&0));
    }

    #[test]
    fn ct_dm_02_all_zero_is_rejected_and_text_round_trips() {
        assert_eq!(TenantId::from_bytes([0; 16]), Err(DomainError::InvalidId));
        let max = TenantId::from_bytes([0xff; 16]).unwrap();
        assert_eq!(max.to_text(), "tn_7zzzzzzzzzzzzzzzzzzzzzzzzz");
        assert_eq!(TenantId::parse_text(&max.to_text()), Ok(max));
        let one = NamespaceId::from_bytes(1u128.to_be_bytes()).unwrap();
        assert_eq!(one.to_string(), "ns_00000000000000000000000001");
        assert_eq!(format!("{one:?}"), one.to_string());
        assert_eq!(
            TenantId::parse_text("tn_00000000000000000000000000"),
            Err(DomainError::InvalidId)
        );
    }

    #[test]
    fn ct_dm_02_kinds_do_not_mix_and_prefix_is_checked() {
        let t = TenantId::from_bytes([7; 16]).unwrap();
        // The same digits under another kind's prefix are rejected.
        let as_ns = t.to_text().replacen("tn_", "ns_", 1);
        assert_eq!(
            TenantId::parse_text(&as_ns),
            Err(DomainError::NonCanonicalText)
        );
        assert!(NamespaceId::parse_text(&as_ns).is_ok());
    }

    struct Fixed(Vec<[u8; 16]>);
    impl IdEntropy for Fixed {
        fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
            *out = if self.0.is_empty() {
                [0; 16]
            } else {
                self.0.remove(0)
            };
            Ok(())
        }
    }

    /// CT-DM-02: generated IDs are non-zero; a zero draw is retried; a source that only returns zeros is an error
    /// after a bounded number of draws, never an endless loop.
    #[test]
    fn ct_dm_02_draw_rejects_zero_and_is_bounded() {
        assert_eq!(
            draw(&mut Fixed(vec![[0; 16], [5; 16]])).map(|i| *i.as_bytes()),
            Ok([5; 16])
        );
        assert_eq!(draw(&mut Fixed(vec![])), Err(DomainError::InvalidId));
        struct Failing;
        impl IdEntropy for Failing {
            fn fill(&mut self, _: &mut [u8; 16]) -> Result<(), DomainError> {
                Err(DomainError::MalformedEncoding)
            }
        }
        assert_eq!(draw(&mut Failing), Err(DomainError::MalformedEncoding));
    }

    #[test]
    fn ct_dm_22_cbe_is_16_raw_bytes() {
        let id = KmsMemberId::from_bytes([0xab; 16]).unwrap();
        assert_eq!(id.to_cbe_vec(), vec![0xab; 16]);
        assert_eq!(KmsMemberId::from_cbe_slice(&[0xab; 16]), Ok(id));
        assert_eq!(
            KmsMemberId::from_cbe_slice(&[0; 16]),
            Err(DomainError::InvalidId)
        );
        assert_eq!(
            KmsMemberId::from_cbe_slice(&[0xab; 15]),
            Err(DomainError::MalformedEncoding)
        );
        assert_eq!(
            KmsMemberId::from_cbe_slice(&[0xab; 17]),
            Err(DomainError::MalformedEncoding)
        );
    }
}
