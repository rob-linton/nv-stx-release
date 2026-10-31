//! Admission inputs and the load-time build checks (SEAM-10 §3.2 steps 2-4, §3.14).

use std::path::PathBuf;

/// Signature state from the EXT package verifier.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SignatureState {
    Signed,
    UnsignedDevelopment,
}

/// Produced by the EXT package verifier (SEAM-16); the only way to obtain a loadable path (SEAM-10 §3.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedArtifact {
    pub path: PathBuf,
    pub sha256: [u8; 32],
    pub signature: SignatureState,
    pub vendor_pins_digest: [u8; 32],
}

/// The node's mode: production admission rejects test builds (SEAM-10 §3.2 step 4, §3.19; CT-FFI-25).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NodeMode {
    Production,
    Development,
}

/// `build_info.build_flags` bits (§3.13).
pub mod build_flags {
    pub const FAULT_INJECTION: u32 = 0x1;
    pub const NULL_BACKEND: u32 = 0x2;
    pub const SANITIZER: u32 = 0x4;
    pub const DEBUG: u32 = 0x8;
    pub const KNOWN: u32 = FAULT_INJECTION | NULL_BACKEND | SANITIZER | DEBUG;
}

/// Why an artifact was refused. Never carries an address or file content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    /// Group- or world-writable file (plan R4; S12): its bytes could change between hash and load.
    WritableFile,
    /// The bytes read from the open descriptor do not hash to `AdmittedArtifact::sha256`.
    DigestMismatch,
    /// `abi_major` differs from 1, or `abi_minor` is older than this wrapper needs.
    AbiMismatch { major: u16, minor: u16 },
    /// A `build_flags` bit this wrapper does not know (never stripped, INV-FFI-26).
    UnknownBuildFlags(u32),
    /// `vendor_pins_digest` differs from the admitted manifest's.
    VendorPinsMismatch,
    /// Production refuses FAULT_INJECTION, NULL_BACKEND and SANITIZER builds.
    TestBuildInProduction(u32),
    /// Production refuses an unsigned development artifact.
    UnsignedInProduction,
}

/// The minimum ABI minor this wrapper uses.
pub const REQUIRED_ABI_MINOR: u16 = 0;

/// §3.2 step 4. `seam_version` is deliberately not an input: it is diagnostic only (F50, D22).
pub fn check_build(
    mode: NodeMode,
    signature: SignatureState,
    abi_major: u16,
    abi_minor: u16,
    flags: u32,
    pins: &[u8; 32],
    admitted_pins: &[u8; 32],
) -> Result<(), AdmissionError> {
    // `checked_sub` is None exactly when abi_minor < REQUIRED_ABI_MINOR (kept for when the required minor rises).
    if abi_major != 1 || abi_minor.checked_sub(REQUIRED_ABI_MINOR).is_none() {
        return Err(AdmissionError::AbiMismatch {
            major: abi_major,
            minor: abi_minor,
        });
    }
    if flags & !build_flags::KNOWN != 0 {
        return Err(AdmissionError::UnknownBuildFlags(flags));
    }
    if pins != admitted_pins {
        return Err(AdmissionError::VendorPinsMismatch);
    }
    if mode == NodeMode::Production {
        // SEAM-10 INV-FFI-21: production never loads a test build, nor an unsigned one (INV-FFI-24).
        let test_bits = flags
            & (build_flags::FAULT_INJECTION | build_flags::NULL_BACKEND | build_flags::SANITIZER);
        if test_bits != 0 {
            return Err(AdmissionError::TestBuildInProduction(test_bits));
        }
        if signature != SignatureState::Signed {
            return Err(AdmissionError::UnsignedInProduction);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: [u8; 32] = [7; 32];

    #[test]
    fn ct_ffi_25_production_refuses_test_builds_development_accepts() {
        for bit in [
            build_flags::FAULT_INJECTION,
            build_flags::NULL_BACKEND,
            build_flags::SANITIZER,
        ] {
            assert_eq!(
                check_build(
                    NodeMode::Production,
                    SignatureState::Signed,
                    1,
                    0,
                    bit,
                    &P,
                    &P
                ),
                Err(AdmissionError::TestBuildInProduction(bit))
            );
            assert_eq!(
                check_build(
                    NodeMode::Development,
                    SignatureState::UnsignedDevelopment,
                    1,
                    0,
                    bit,
                    &P,
                    &P
                ),
                Ok(())
            );
        }
        // Paired positive: a signed, flag-free build is admitted in production; DEBUG alone is not a test build.
        assert_eq!(
            check_build(
                NodeMode::Production,
                SignatureState::Signed,
                1,
                0,
                0,
                &P,
                &P
            ),
            Ok(())
        );
        assert_eq!(
            check_build(
                NodeMode::Production,
                SignatureState::Signed,
                1,
                0,
                build_flags::DEBUG,
                &P,
                &P
            ),
            Ok(())
        );
        assert_eq!(
            check_build(
                NodeMode::Production,
                SignatureState::UnsignedDevelopment,
                1,
                0,
                0,
                &P,
                &P
            ),
            Err(AdmissionError::UnsignedInProduction)
        );
    }

    #[test]
    fn ct_ffi_01_abi_flags_and_pins_are_checked() {
        let ok = |maj, min, flags, pins: &[u8; 32]| {
            check_build(
                NodeMode::Development,
                SignatureState::Signed,
                maj,
                min,
                flags,
                pins,
                &P,
            )
        };
        assert_eq!(ok(1, 0, 0, &P), Ok(()));
        assert_eq!(ok(1, 3, 0, &P), Ok(())); // a newer minor is compatible
        assert_eq!(
            ok(2, 0, 0, &P),
            Err(AdmissionError::AbiMismatch { major: 2, minor: 0 })
        );
        assert_eq!(
            ok(0, 9, 0, &P),
            Err(AdmissionError::AbiMismatch { major: 0, minor: 9 })
        );
        assert_eq!(
            ok(1, 0, 0x10, &P),
            Err(AdmissionError::UnknownBuildFlags(0x10))
        );
        assert_eq!(
            ok(1, 0, 0, &[8; 32]),
            Err(AdmissionError::VendorPinsMismatch)
        );
    }
}
