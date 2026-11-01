//! `FabricShim`: an admitted, loaded fabric shim (SEAM-10 §3.24).

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;

use nv_stx_fabric_sys::bindings_v0::{
    NVSTX_FABRIC_E_ABI_MISMATCH, NVSTX_FABRIC_E_INTERNAL_EXCEPTION,
    NVSTX_FABRIC_E_INVALID_ARGUMENT, NVSTX_FABRIC_E_NO_MEMORY, NVSTX_FABRIC_E_NOT_IMPLEMENTED,
    nvstx_fabric_build_info_t,
};
use nv_stx_fabric_sys::{FabricHandle, LoadError};

use crate::admit::{
    AdmissionError, FabricArtifact, NodeMode, SignatureState, build_flags, check_build,
};
use crate::ffi::{self, CallError};
use crate::report::FabricReport;

/// A non-zero shim status. An unlisted value is `Unknown` and is still an error (SEAM-10 §3.24 "Statuses").
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FabricStatus {
    /// `NVSTX_FABRIC_E_INVALID_ARGUMENT`.
    InvalidArgument,
    /// `NVSTX_FABRIC_E_ABI_MISMATCH`.
    AbiMismatch,
    /// `NVSTX_FABRIC_E_NO_MEMORY`.
    NoMemory,
    /// `NVSTX_FABRIC_E_INTERNAL_EXCEPTION`: the guard caught an exception.
    InternalException,
    /// `NVSTX_FABRIC_E_NOT_IMPLEMENTED`.
    NotImplemented,
    /// Any other non-zero value.
    Unknown(u32),
}

impl FabricStatus {
    fn from_raw(s: u32) -> Self {
        match s {
            NVSTX_FABRIC_E_INVALID_ARGUMENT => Self::InvalidArgument,
            NVSTX_FABRIC_E_ABI_MISMATCH => Self::AbiMismatch,
            NVSTX_FABRIC_E_NO_MEMORY => Self::NoMemory,
            NVSTX_FABRIC_E_INTERNAL_EXCEPTION => Self::InternalException,
            NVSTX_FABRIC_E_NOT_IMPLEMENTED => Self::NotImplemented,
            other => Self::Unknown(other),
        }
    }
}

/// Why loading or probing failed. Never carries an address or file content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FabricError {
    /// Opening or reading the artifact failed (the `io::ErrorKind` text).
    Io(String),
    /// The admission checks refused the artifact or its build.
    Admission(AdmissionError),
    /// `dlopen`, the entry point or the ABI query failed.
    Load(LoadError),
    /// A table member is absent.
    MissingMember(&'static str),
    /// A table call returned a non-zero status.
    Call {
        /// Which call.
        op: &'static str,
        /// The status.
        status: FabricStatus,
    },
    /// The shim wrote a malformed build info or report.
    Malformed {
        /// Which call.
        op: &'static str,
        /// What was wrong.
        why: &'static str,
    },
}

impl fmt::Display for FabricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "fabric shim I/O: {e}"),
            Self::Admission(e) => write!(f, "fabric shim refused: {e:?}"),
            Self::Load(e) => write!(f, "fabric shim load: {e}"),
            Self::MissingMember(m) => write!(f, "fabric shim table has no {m}"),
            Self::Call { op, status } => write!(f, "fabric shim {op}: {status:?}"),
            Self::Malformed { op, why } => write!(f, "fabric shim {op}: {why}"),
        }
    }
}

impl std::error::Error for FabricError {}

impl From<AdmissionError> for FabricError {
    fn from(e: AdmissionError) -> Self {
        Self::Admission(e)
    }
}

fn call_err(op: &'static str, e: CallError) -> FabricError {
    match e {
        CallError::MissingMember => FabricError::MissingMember(op),
        CallError::Status(s) => FabricError::Call {
            op,
            status: FabricStatus::from_raw(s),
        },
    }
}

/// The shim's build information, owned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FabricBuildInfo {
    /// ABI major from the function table.
    pub abi_major: u32,
    /// ABI minor from the function table.
    pub abi_minor: u32,
    /// `NVSTX_FABRIC_BUILD_*` bits.
    pub build_flags: u32,
    /// The backend name (`null` in this version).
    pub backend: String,
    /// The seam document version the shim was stamped with (diagnostic only).
    pub seam_version: String,
}

impl FabricBuildInfo {
    /// Whether this is a null-backend build.
    pub fn is_null_backend(&self) -> bool {
        self.build_flags & build_flags::NULL_BACKEND != 0
    }
}

/// An admitted, loaded fabric shim. Never unloaded (INV-FFI-33).
pub struct FabricShim {
    handle: FabricHandle,
    build: FabricBuildInfo,
}

impl fmt::Debug for FabricShim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FabricShim")
            .field("build", &self.build)
            .finish_non_exhaustive()
    }
}

impl FabricShim {
    /// Admits and loads the shim: open, refuse a writable or non-regular file, re-hash the open descriptor, `dlopen`
    /// that descriptor, then the build checks (production refuses a null-backend or unsigned build).
    pub fn load(a: &FabricArtifact, mode: NodeMode) -> Result<Self, FabricError> {
        let mut file = File::open(&a.path).map_err(|e| FabricError::Io(e.kind().to_string()))?;
        let meta = file
            .metadata()
            .map_err(|e| FabricError::Io(e.kind().to_string()))?;
        if !meta.is_file() {
            return Err(AdmissionError::NotAFile.into());
        }
        // SEAM-10 INV-FFI-21: a group- or world-writable file could change between the hash and the load.
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(AdmissionError::WritableFile.into());
        }
        let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| FabricError::Io(e.kind().to_string()))?;
            if n == 0 {
                break;
            }
            ctx.update(&buf[..n]);
        }
        if ctx.finish().as_ref() != a.sha256 {
            return Err(AdmissionError::DigestMismatch.into());
        }
        let handle = FabricHandle::open(&file).map_err(FabricError::Load)?;
        Self::from_handle(handle, a.signature, mode)
    }

    /// The build checks, for a table obtained by `load` or by a unit test's mock table.
    pub(crate) fn from_handle(
        handle: FabricHandle,
        signature: SignatureState,
        mode: NodeMode,
    ) -> Result<Self, FabricError> {
        let raw = ffi::build_info(handle.table()).map_err(|e| call_err("build_info", e))?;
        let build = build_info_from_raw(&handle, &raw)?;
        check_build(
            mode,
            signature,
            build.abi_major,
            build.abi_minor,
            build.build_flags,
        )?;
        if build.seam_version != crate::SEAM_VERSION {
            // Diagnostic only: compatibility is the ABI version and the build flags (as SEAM-10 §3.2 step 4).
            tracing::warn!(shim_seam_version = %build.seam_version, crate_seam_version = crate::SEAM_VERSION,
                "fabric shim seam_version differs from the wrapper's (diagnostic only)");
        }
        Ok(Self { handle, build })
    }

    /// The shim's build information.
    pub fn build(&self) -> &FabricBuildInfo {
        &self.build
    }

    /// Runs the backend probe and returns the validated report.
    pub fn probe(&self) -> Result<FabricReport, FabricError> {
        let raw = ffi::probe(self.handle.table()).map_err(|e| call_err("probe", e))?;
        FabricReport::from_raw(&raw).map_err(|why| FabricError::Malformed { op: "probe", why })
    }
}

fn c_field(bytes: &[u8]) -> Result<String, &'static str> {
    let nul = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or("string is not NUL-terminated")?;
    let s = &bytes[..nul];
    if !s.is_ascii() {
        return Err("string is not ASCII");
    }
    String::from_utf8(s.to_vec()).map_err(|_| "string is not ASCII")
}

fn build_info_from_raw(
    handle: &FabricHandle,
    raw: &nvstx_fabric_build_info_t,
) -> Result<FabricBuildInfo, FabricError> {
    let bad = |why| FabricError::Malformed {
        op: "build_info",
        why,
    };
    if raw.struct_size < nvstx_fabric_build_info_t::sized().struct_size {
        return Err(bad("struct_size shorter than the v0.1 build info"));
    }
    Ok(FabricBuildInfo {
        abi_major: handle.table().abi_major,
        abi_minor: handle.table().abi_minor,
        build_flags: raw.build_flags,
        backend: c_field(&raw.backend).map_err(bad)?,
        seam_version: c_field(&raw.seam_version).map_err(bad)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::mock::{
        bi_null, bi_real, bi_throws, bi_unterminated, pr_bad, pr_null, pr_status, table,
    };
    use crate::report::Emulation;

    /// CT-FFI-37 (unit): a null build loads in development and probes to the null report; production refuses it;
    /// a non-null build is admitted in production (paired positive).
    #[test]
    fn ct_ffi_37_null_build_mock_table() {
        let s = FabricShim::from_handle(
            table(Some(bi_null), Some(pr_null)),
            SignatureState::UnsignedDevelopment,
            NodeMode::Development,
        )
        .unwrap();
        assert!(s.build().is_null_backend());
        assert_eq!(s.build().backend, "null");
        let r = s.probe().unwrap();
        assert_eq!((r.provider.as_str(), r.device_count), ("", 0));
        assert_eq!((r.write, r.read), (Emulation::Unknown, Emulation::Unknown));

        assert_eq!(
            FabricShim::from_handle(
                table(Some(bi_null), Some(pr_null)),
                SignatureState::Signed,
                NodeMode::Production
            )
            .unwrap_err(),
            FabricError::Admission(AdmissionError::NullBackendInProduction)
        );
        let real = FabricShim::from_handle(
            table(Some(bi_real), Some(pr_null)),
            SignatureState::Signed,
            NodeMode::Production,
        )
        .unwrap();
        assert!(!real.build().is_null_backend());
    }

    /// CT-FFI-37 (unit): statuses map to errors (an unknown one too), a missing member is refused, and malformed
    /// output is refused.
    #[test]
    fn ct_ffi_37_calls_fail_closed() {
        let dev = NodeMode::Development;
        let u = SignatureState::UnsignedDevelopment;
        assert_eq!(
            FabricShim::from_handle(table(Some(bi_throws), None), u, dev).unwrap_err(),
            FabricError::Call {
                op: "build_info",
                status: FabricStatus::InternalException
            }
        );
        assert_eq!(
            FabricShim::from_handle(table(None, None), u, dev).unwrap_err(),
            FabricError::MissingMember("build_info")
        );
        assert!(matches!(
            FabricShim::from_handle(table(Some(bi_unterminated), None), u, dev).unwrap_err(),
            FabricError::Malformed {
                op: "build_info",
                ..
            }
        ));
        let s = FabricShim::from_handle(table(Some(bi_null), Some(pr_bad)), u, dev).unwrap();
        assert!(matches!(
            s.probe().unwrap_err(),
            FabricError::Malformed { op: "probe", .. }
        ));
        let s = FabricShim::from_handle(table(Some(bi_null), Some(pr_status)), u, dev).unwrap();
        assert_eq!(
            s.probe().unwrap_err(),
            FabricError::Call {
                op: "probe",
                status: FabricStatus::Unknown(99)
            }
        );
        let s = FabricShim::from_handle(table(Some(bi_null), None), u, dev).unwrap();
        assert_eq!(s.probe().unwrap_err(), FabricError::MissingMember("probe"));
    }

    /// CT-FFI-37 (unit, loading): a writable file and a wrong digest are refused before dlopen; with the right
    /// digest on a 0644 file, dlopen is reached (and fails on the non-ELF: the paired positive of the checks).
    #[test]
    #[cfg(target_os = "linux")]
    fn ct_ffi_37_load_refuses_writable_and_mismatched_files() {
        let dir = std::env::temp_dir().join(format!("nv-stx-fabric-load-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("libnvstx_fabric_shim.so.0");
        let bytes = b"definitely not an ELF";
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let digest: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
            .as_ref()
            .try_into()
            .unwrap();
        let mut a = FabricArtifact {
            path: p.clone(),
            sha256: digest,
            signature: SignatureState::UnsignedDevelopment,
        };
        let reached = FabricShim::load(&a, NodeMode::Development).unwrap_err();
        a.sha256 = [0; 32];
        let wrong = FabricShim::load(&a, NodeMode::Development).unwrap_err();
        a.sha256 = digest;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        let writable = FabricShim::load(&a, NodeMode::Development).unwrap_err();
        let notfile = FabricShim::load(
            &FabricArtifact {
                path: dir.clone(),
                ..a.clone()
            },
            NodeMode::Development,
        )
        .unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(reached, FabricError::Load(LoadError::Dlopen(_))),
            "{reached:?}"
        );
        assert_eq!(
            wrong,
            FabricError::Admission(AdmissionError::DigestMismatch)
        );
        assert_eq!(
            writable,
            FabricError::Admission(AdmissionError::WritableFile)
        );
        assert_eq!(notfile, FabricError::Admission(AdmissionError::NotAFile));
    }
}
