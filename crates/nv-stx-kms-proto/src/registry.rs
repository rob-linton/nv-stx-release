//! Registries of the `nvkms/1` contract (SEAM-15 §3.1 `registry.rs`).
//!
//! This first slice carries the KMS transport profiles and the `hybrid-kms@1` TLS wire pins
//! (SEAM-15 §3.12.2; WP-M0-10 task 1). The pinned code points were checked against the pinned
//! `rustls` 0.23.46 source (`X25519MLKEM768 => 0x11ec`; PLANS/implementation/notes/
//! WP-M0-10-crypto-tls-pins-and-test-plan.md, fact A3). The rest of the registry (purposes,
//! release modes, wrap algorithms, feature bits) arrives with WP-M0-19 / WP-D3-15.

use core::fmt;

/// TLS protocol version code point for TLS 1.3 (RFC 8446).
pub const TLS_VERSION_1_3: u16 = 0x0304;
/// IANA TLS supported-group code point of the hybrid `X25519MLKEM768` group.
pub const TLS_GROUP_X25519MLKEM768: u16 = 0x11EC;
/// IANA TLS cipher-suite code point of `TLS_AES_256_GCM_SHA384`.
pub const TLS_SUITE_AES_256_GCM_SHA384: u16 = 0x1302;

/// KMS transport profile (SEAM-15 §3.12.2). The text forms are the `ProfileRef` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportProfile {
    /// `hybrid-kms@1`: TLS 1.3, exactly `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384`, mTLS (M1).
    HybridKms1,
    /// `pqc-authenticated-kms@1`: reserved for M2 (PQ authentication in both directions).
    PqcAuthenticatedKms1,
    /// `legacy-classical-only@1`: only when explicitly selected and audited; never a fallback.
    LegacyClassicalOnly1,
}

impl TransportProfile {
    /// Every profile this build knows, in registry order.
    pub const ALL: [TransportProfile; 3] = [
        TransportProfile::HybridKms1,
        TransportProfile::PqcAuthenticatedKms1,
        TransportProfile::LegacyClassicalOnly1,
    ];

    /// The `ProfileRef` text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            TransportProfile::HybridKms1 => "hybrid-kms@1",
            TransportProfile::PqcAuthenticatedKms1 => "pqc-authenticated-kms@1",
            TransportProfile::LegacyClassicalOnly1 => "legacy-classical-only@1",
        }
    }

    /// Parses a `ProfileRef` text form.
    ///
    /// SEAM-15 INV-KEY-25: an unknown profile is rejected before any key is issued; there is no
    /// default, no prefix match and no case folding.
    pub fn parse(text: &str) -> Result<Self, ProfileError> {
        // SEAM-15 INV-KEY-25: exact match against the registry only.
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == text)
            .ok_or(ProfileError::Unknown)
    }

    /// The TLS wire pins this profile requires.
    ///
    /// Only `hybrid-kms@1` is implemented. `pqc-authenticated-kms@1` is an M2 profile and is
    /// refused here; `legacy-classical-only@1` has no automatic pins because it may only be
    /// selected explicitly per namespace (SEAM-15 §3.12.2 "never a fallback").
    pub fn tls_pins(self) -> Result<TlsPins, ProfileError> {
        match self {
            // SEAM-15 INV-KEY-15: TLS 1.3 only, the hybrid group only, AES-256-GCM only.
            TransportProfile::HybridKms1 => Ok(HYBRID_KMS_1_PINS),
            TransportProfile::PqcAuthenticatedKms1 => Err(ProfileError::NotImplemented),
            // SEAM-15 INV-KEY-17: no weaker profile is ever chosen automatically.
            TransportProfile::LegacyClassicalOnly1 => Err(ProfileError::ExplicitSelectionRequired),
        }
    }
}

impl fmt::Display for TransportProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The negotiated values a TLS session must match exactly, checked by both sides before the
/// first application frame (SEAM-15 §3.12.2 post-handshake check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsPins {
    /// The only accepted protocol version.
    pub tls_version: u16,
    /// The only accepted key-exchange group.
    pub kx_group: u16,
    /// The only accepted cipher suite.
    pub cipher_suite: u16,
    /// Whether 0-RTT early data may be sent or accepted (always `false` for key operations).
    pub early_data: bool,
}

/// Pins of `hybrid-kms@1` (SEAM-15 §3.12.2).
pub const HYBRID_KMS_1_PINS: TlsPins = TlsPins {
    tls_version: TLS_VERSION_1_3,
    kx_group: TLS_GROUP_X25519MLKEM768,
    cipher_suite: TLS_SUITE_AES_256_GCM_SHA384,
    // SEAM-15 INV-KEY-16: 0-RTT is off for key operations.
    early_data: false,
};

/// Errors of the profile registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileError {
    /// The text is not a registered profile (SEAM-15 `PROFILE_UNSUPPORTED` → `KEY_PROFILE_UNSUPPORTED`).
    Unknown,
    /// The profile is registered but not implemented in this build (M2 profiles).
    NotImplemented,
    /// The profile needs an explicit, audited per-namespace selection and has no automatic pins.
    ExplicitSelectionRequired,
}

impl ProfileError {
    /// The SEAM-15 §6 error code this condition maps to.
    pub const fn code(self) -> &'static str {
        match self {
            ProfileError::Unknown
            | ProfileError::NotImplemented
            | ProfileError::ExplicitSelectionRequired => "KEY_PROFILE_UNSUPPORTED",
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            ProfileError::Unknown => "unknown KMS transport profile",
            ProfileError::NotImplemented => "KMS transport profile not implemented in this build",
            ProfileError::ExplicitSelectionRequired => {
                "KMS transport profile requires explicit per-namespace selection"
            }
        };
        write!(f, "{}: {what}", self.code())
    }
}

impl std::error::Error for ProfileError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_key_25_unknown_profile_rejected() {
        // DENY: unknown, near-miss and case-variant strings.
        for bad in [
            "",
            "hybrid-kms",
            "hybrid-kms@2",
            "HYBRID-KMS@1",
            " hybrid-kms@1",
            "hybrid-kms@1 ",
            "classical",
            "legacy-classical-only",
        ] {
            assert_eq!(
                TransportProfile::parse(bad),
                Err(ProfileError::Unknown),
                "{bad:?}"
            );
        }
        // PRESERVE: every registered name round-trips.
        for p in TransportProfile::ALL {
            assert_eq!(TransportProfile::parse(p.as_str()), Ok(p));
            assert_eq!(p.to_string(), p.as_str());
        }
    }

    #[test]
    fn hybrid_kms_1_pins_match_the_pinned_codepoints() {
        let pins = TransportProfile::HybridKms1.tls_pins();
        assert_eq!(
            pins,
            Ok(TlsPins {
                tls_version: 0x0304,
                kx_group: 0x11EC,
                cipher_suite: 0x1302,
                early_data: false,
            })
        );
    }

    #[test]
    fn non_hybrid_profiles_have_no_automatic_pins() {
        assert_eq!(
            TransportProfile::PqcAuthenticatedKms1.tls_pins(),
            Err(ProfileError::NotImplemented)
        );
        assert_eq!(
            TransportProfile::LegacyClassicalOnly1.tls_pins(),
            Err(ProfileError::ExplicitSelectionRequired)
        );
        // Every refusal maps to the documented SEAM-15 code.
        for e in [
            ProfileError::Unknown,
            ProfileError::NotImplemented,
            ProfileError::ExplicitSelectionRequired,
        ] {
            assert_eq!(e.code(), "KEY_PROFILE_UNSUPPORTED");
            assert!(e.to_string().starts_with("KEY_PROFILE_UNSUPPORTED: "));
        }
    }
}
