//! The SigV4 call contract (SEAM-07 §3.6.4): the types through which CP-021 obtains a date-scoped signing key and never
//! a raw secret (MVP §12 L874). nv-stx-lb implements [`SigningKeyProvider`] as an adapter over SEAM-14's
//! `CredentialAuthority::derive`, reached through the SEAM-03 §3.16 `LookupCredential` operation (C2 method 4), so
//! nv-stx-auth never depends on nv-stx-s3 and nv-stx-s3 never on nv-stx-auth (SEAM-01 §3.3). WP-D0-16 sub-slice S1b
//! (owner nv-stx8, executor nv-stx7).
//!
//! The bounded value types validate in their constructors (the §3.6.4 sketch's bounds), so an out-of-bound access key
//! ID, date, region or restriction cannot be constructed.

use nv_stx_errors::NvStxError;
use nv_stx_types::context::EndpointBinding;
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId};
use nv_stx_types::{CredentialRef, NamespaceScope};
use zeroize::Zeroizing;

/// SEAM-07 §3.6.4: an access key ID is ASCII, at most 128 bytes.
pub const ACCESS_KEY_ID_MAX: usize = 128;
/// SEAM-07 §3.6.4, §3.5 `signing_region`: ASCII, at most 32 bytes.
pub const SIGNING_REGION_MAX: usize = 32;
/// SEAM-14 §3.8 credential record: at most 64 buckets and 64 actions in a restriction.
pub const RESTRICTION_MAX: usize = 64;
/// SEAM-14 §3.9 (SEAM-02 §3.13c): an `ActionId` is at most 128 bytes of text.
pub const ACTION_TEXT_MAX: usize = 128;

/// SEAM-07 owns the call contract. nv-stx-lb implements it over SEAM-14's `CredentialAuthority::derive`.
pub trait SigningKeyProvider: Send + Sync {
    /// The SigV4 derived signing key kSigning for (akid, date, region, "s3"), only if the access key is active, bound
    /// to `endpoint.scope.namespace`, and not revoked.
    ///
    /// # Errors
    /// [`SigningKeyError`] carrying the registered SEAM-20 code the adapter received (`AUZ_CREDENTIAL_UNKNOWN`,
    /// `AUZ_CREDENTIAL_REVOKED`, `AUZ_NAMESPACE_MISMATCH`, or an availability code).
    fn signing_key(
        &self,
        endpoint: &EndpointBindingRef,
        akid: &AccessKeyId,
        date: SigV4Date,
        region: &SigningRegion,
    ) -> Result<SigningKeyGrant, SigningKeyError>;
}

/// The endpoint a request arrived on (§3.5). Plain SEAM-02 data; SEAM-12 and SEAM-14 define no such type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EndpointBindingRef {
    /// `EndpointId` (0x0015) and `EndpointGeneration`.
    pub binding: EndpointBinding,
    /// Tenant and namespace.
    pub scope: NamespaceScope,
}

/// The grant: kSigning and its binding.
pub struct SigningKeyGrant {
    /// HMAC-SHA256 output; never logged.
    pub k_signing: Zeroizing<[u8; 32]>,
    /// `CredentialId` and `CredentialGeneration` (SEAM-02).
    pub credential: CredentialRef,
    /// The owner of the credential.
    pub principal: PrincipalId,
    /// Must equal `endpoint.scope.namespace`.
    pub namespace_id: NamespaceId,
    /// The credential's restriction, if any.
    pub restriction: Option<CredentialRestrictionView>,
    /// min(credential expiry, end of the SigV4 scope date + 7 days + 15 min), so presigned URLs verify for their full
    /// `X-Amz-Expires`.
    pub not_after_ms: u64,
}

impl core::fmt::Debug for SigningKeyGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKeyGrant")
            .field("k_signing", &"<redacted>")
            .field("credential", &self.credential)
            .field("namespace_id", &self.namespace_id)
            .field("not_after_ms", &self.not_after_ms)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: kSigning has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for SigningKeyGrant {}

/// A field-for-field copy of SEAM-14 `CredentialRestriction` (SEAM-14 §3.8); narrows only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialRestrictionView {
    buckets: Vec<BucketId>,
    actions: Vec<Box<str>>,
}

impl CredentialRestrictionView {
    /// At most 64 buckets and 64 actions; each action is SEAM-14 `ActionId` text (for example `s3:GetObject`) of
    /// 1..=128 bytes. `None` beyond a bound.
    pub fn new(buckets: Vec<BucketId>, actions: Vec<Box<str>>) -> Option<Self> {
        let actions_ok = actions
            .iter()
            .all(|a| !a.is_empty() && a.len() <= ACTION_TEXT_MAX);
        (buckets.len() <= RESTRICTION_MAX && actions.len() <= RESTRICTION_MAX && actions_ok)
            .then_some(Self { buckets, actions })
    }
    /// The allowed buckets.
    pub fn buckets(&self) -> &[BucketId] {
        &self.buckets
    }
    /// The allowed actions.
    pub fn actions(&self) -> &[Box<str>] {
        &self.actions
    }
}

/// The S3-owned error of the call contract: the registered SEAM-20 code the adapter received. CP-021 renders it
/// through SEAM-20 §3.20 and §3.23 like any other `NvStxError`.
#[derive(Debug)]
pub struct SigningKeyError(pub NvStxError);

/// An access key ID as received in the credential scope: printable ASCII, 1..=128 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AccessKeyId(Box<str>);

impl AccessKeyId {
    /// `None` when empty, longer than 128 bytes, or not printable ASCII.
    pub fn new(raw: &[u8]) -> Option<Self> {
        let ok = !raw.is_empty()
            && raw.len() <= ACCESS_KEY_ID_MAX
            && raw.iter().all(u8::is_ascii_graphic);
        if !ok {
            return None;
        }
        core::str::from_utf8(raw).ok().map(|s| Self(s.into()))
    }
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A SigV4 credential-scope date: ASCII `yyyymmdd`, a real calendar date in 1970..=9999.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SigV4Date([u8; 8]);

impl SigV4Date {
    /// `None` for anything but a real `yyyymmdd` date from 1970 on.
    pub fn new(raw: [u8; 8]) -> Option<Self> {
        let mut digits = [0u16; 8];
        for (d, c) in digits.iter_mut().zip(raw) {
            if !c.is_ascii_digit() {
                return None;
            }
            *d = u16::from(c.wrapping_sub(b'0'));
        }
        let [y0, y1, y2, y3, m0, m1, d0, d1] = digits;
        let year = y0
            .checked_mul(1000)?
            .checked_add(y1.checked_mul(100)?)?
            .checked_add(y2.checked_mul(10)?)?;
        let year = year.checked_add(y3)?;
        let month = m0.checked_mul(10)?.checked_add(m1)?;
        let day = d0.checked_mul(10)?.checked_add(d1)?;
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let dim = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (year >= 1970 && day >= 1 && day <= dim).then_some(Self(raw))
    }
    /// The eight ASCII bytes.
    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }
}

/// A signing region: printable ASCII without `/`, 1..=32 bytes (SEAM-07 §3.5 `signing_region`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SigningRegion(Box<str>);

impl SigningRegion {
    /// `None` when empty, longer than 32 bytes, not printable ASCII, or containing `/`.
    pub fn new(raw: &[u8]) -> Option<Self> {
        let ok = !raw.is_empty()
            && raw.len() <= SIGNING_REGION_MAX
            && raw.iter().all(|c| c.is_ascii_graphic() && *c != b'/');
        if !ok {
            return None;
        }
        core::str::from_utf8(raw).ok().map(|s| Self(s.into()))
    }
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// CT-TEL-03 (SEAM-18 §3.2): the grant is NeverEmit and its `Debug` names none of kSigning's bytes in any text, hex or
    /// byte-list form, while the credential generation and expiry it does show are still there.
    #[test]
    fn the_grant_never_emits_k_signing() {
        use nv_stx_types::generation::CredentialGeneration;
        use nv_stx_types::id::CredentialId;
        let k: [u8; 32] = core::array::from_fn(|i| 0x91 ^ u8::try_from(i).unwrap());
        let grant = SigningKeyGrant {
            k_signing: Zeroizing::new(k),
            credential: CredentialRef {
                id: CredentialId::from_bytes([1; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            principal: PrincipalId::from_bytes([2; 16]).unwrap(),
            namespace_id: NamespaceId::from_bytes([3; 16]).unwrap(),
            restriction: None,
            not_after_ms: 424_242,
        };
        assert!(nv_stx_telemetry::scope::debug_names_none_of(&grant, &k));
        assert!(format!("{grant:?}").contains("424242"));
    }

    #[test]
    fn access_key_id_bounds_both_ways() {
        assert!(AccessKeyId::new(b"AKIAIOSFODNN7EXAMPLE").is_some());
        assert!(AccessKeyId::new(&[b'A'; 128]).is_some());
        for bad in [
            &b""[..],
            &[b'A'; 129],
            b"AK IA",
            b"AK\x00",
            "AKÄ".as_bytes(),
        ] {
            assert!(AccessKeyId::new(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn sigv4_date_bounds_both_ways() {
        for ok in [*b"19700101", *b"20240229", *b"20261102", *b"99991231"] {
            assert!(SigV4Date::new(ok).is_some(), "{ok:?}");
        }
        for bad in [
            *b"19691231",
            *b"20230229",
            *b"20231301",
            *b"20230100",
            *b"2023-1-1",
            *b"21000229",
        ] {
            assert!(SigV4Date::new(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn signing_region_bounds_both_ways() {
        for ok in [&b"us-east-1"[..], b"US_EAST~1", &[b'r'; 32]] {
            assert!(SigningRegion::new(ok).is_some());
        }
        for bad in [&b""[..], &[b'r'; 33], b"us/east", b"us east", b"r\x7f"] {
            assert!(SigningRegion::new(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn restriction_bounds_both_ways() {
        let mut raw = [0u8; 16];
        raw[15] = 1;
        let b = BucketId::from_bytes(raw).unwrap();
        let act: Box<str> = "s3:GetObject".into();
        assert!(CredentialRestrictionView::new(vec![b; 64], vec![act.clone(); 64]).is_some());
        assert!(CredentialRestrictionView::new(vec![b; 65], vec![]).is_none());
        assert!(CredentialRestrictionView::new(vec![], vec![act; 65]).is_none());
        assert!(CredentialRestrictionView::new(vec![], vec!["".into()]).is_none());
        assert!(CredentialRestrictionView::new(vec![], vec!["a".repeat(129).into()]).is_none());
        assert!(CredentialRestrictionView::new(vec![], vec!["a".repeat(128).into()]).is_some());
    }
}
