//! Admission inputs and the load-time build checks of the fabric shim (SEAM-10 §3.24 "Loading", as §3.2).

use std::path::PathBuf;

/// Signature state from the EXT package verifier.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SignatureState {
    /// A signed artifact.
    Signed,
    /// An unsigned development artifact.
    UnsignedDevelopment,
}

/// An admitted fabric shim artifact: the only input `FabricShim::load` accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FabricArtifact {
    /// Where the admitted file is.
    pub path: PathBuf,
    /// SHA-256 of the admitted bytes; the open descriptor is re-hashed against it before `dlopen`.
    pub sha256: [u8; 32],
    /// The verifier's signature verdict.
    pub signature: SignatureState,
}

/// The node's mode: production admission refuses test builds (SEAM-10 §3.24, as INV-FFI-24).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NodeMode {
    /// A production node.
    Production,
    /// A node in development mode.
    Development,
}

/// `build_info.build_flags` bits (SEAM-10 §3.24).
pub mod build_flags {
    /// The null backend: opens nothing and reports no device.
    pub const NULL_BACKEND: u32 = nv_stx_fabric_sys::bindings_v0::NVSTX_FABRIC_BUILD_NULL_BACKEND;
    /// Every bit this wrapper knows.
    pub const KNOWN: u32 = NULL_BACKEND;
}

/// Why an artifact was refused. Never carries an address or file content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    /// Not a regular file.
    NotAFile,
    /// Group- or world-writable file: its bytes could change between hash and load.
    WritableFile,
    /// The bytes read from the open descriptor do not hash to `FabricArtifact::sha256`.
    DigestMismatch,
    /// `abi_major` differs from 0, or `abi_minor` is older than this wrapper needs.
    AbiMismatch {
        /// The shim's major.
        major: u32,
        /// The shim's minor.
        minor: u32,
    },
    /// A `build_flags` bit this wrapper does not know (never stripped, INV-FFI-26).
    UnknownBuildFlags(u32),
    /// Production refuses a null-backend build.
    NullBackendInProduction,
    /// Production refuses an unsigned development artifact.
    UnsignedInProduction,
}

/// The minimum ABI minor this wrapper uses (the v0.1 table: `build_info`, `probe`).
pub const REQUIRED_ABI_MINOR: u32 = 1;

/// The build checks. `seam_version` is deliberately not an input: it is diagnostic only (as SEAM-10 §3.2 step 4).
pub fn check_build(
    mode: NodeMode,
    signature: SignatureState,
    abi_major: u32,
    abi_minor: u32,
    flags: u32,
) -> Result<(), AdmissionError> {
    if abi_major != nv_stx_fabric_sys::bindings_v0::NVSTX_FABRIC_ABI_MAJOR
        || abi_minor < REQUIRED_ABI_MINOR
    {
        return Err(AdmissionError::AbiMismatch {
            major: abi_major,
            minor: abi_minor,
        });
    }
    if flags & !build_flags::KNOWN != 0 {
        return Err(AdmissionError::UnknownBuildFlags(flags));
    }
    if mode == NodeMode::Production {
        // SEAM-10 INV-FFI-24: production never loads a null-backend build (SEAM-10 §3.24), nor an unsigned one.
        if flags & build_flags::NULL_BACKEND != 0 {
            return Err(AdmissionError::NullBackendInProduction);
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
    use NodeMode::{Development, Production};
    use SignatureState::{Signed, UnsignedDevelopment};

    /// CT-FFI-37 (unit, admission): development admits the null build, production refuses it; the paired positive
    /// is a signed, flag-free build admitted in production.
    #[test]
    fn ct_ffi_37_admission_null_build() {
        let null = build_flags::NULL_BACKEND;
        assert_eq!(
            check_build(Production, Signed, 0, 1, null),
            Err(AdmissionError::NullBackendInProduction)
        );
        assert_eq!(
            check_build(Development, UnsignedDevelopment, 0, 1, null),
            Ok(())
        );
        assert_eq!(check_build(Production, Signed, 0, 1, 0), Ok(()));
        assert_eq!(
            check_build(Production, UnsignedDevelopment, 0, 1, 0),
            Err(AdmissionError::UnsignedInProduction)
        );
    }

    /// CT-FFI-37 (unit, ABI): a wrong major or a too-old minor is refused; an unknown flag is refused, never
    /// stripped, in either mode.
    #[test]
    fn ct_ffi_37_admission_abi_and_flags() {
        for (major, minor) in [(1, 0), (1, 1), (0, 0), (2, 1)] {
            assert_eq!(
                check_build(Development, Signed, major, minor, 0),
                Err(AdmissionError::AbiMismatch { major, minor })
            );
        }
        assert_eq!(check_build(Development, Signed, 0, 2, 0), Ok(())); // a newer minor serves the v0.1 table
        for mode in [Production, Development] {
            assert_eq!(
                check_build(mode, Signed, 0, 1, 0x2),
                Err(AdmissionError::UnknownBuildFlags(0x2))
            );
        }
    }
}
