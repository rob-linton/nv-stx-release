//! `ShimLibrary` and `NativeContext` (SEAM-10 §3.2, §3.12, §3.14; plan R4).

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use nv_stx_nvidia_sys::bindings_v1::{
    nvstx_ctx_config_t, nvstx_engine_caps_t, nvstx_handle_t, nvstx_name_t,
};
use nv_stx_nvidia_sys::{LoadError, ShimHandle};

use crate::admit::{AdmissionError, AdmittedArtifact, NodeMode, SignatureState, check_build};
use crate::ffi::{self, CallError};

/// Errors of this crate's loader surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeError {
    /// The artifact was refused (nothing was loaded, or the loaded build was rejected).
    Admission(AdmissionError),
    /// `dlopen`/`dlsym`/query failed.
    Load(LoadError),
    /// A shim call failed.
    Call { op: &'static str, error: CallError },
    /// Reading the artifact failed (OS error text only).
    Io(String),
    /// A device name is longer than 31 bytes or contains NUL.
    InvalidName,
}

impl From<AdmissionError> for NativeError {
    fn from(e: AdmissionError) -> Self {
        Self::Admission(e)
    }
}

/// `build_info` as seen by Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShimBuildInfo {
    pub abi_major: u16,
    pub abi_minor: u16,
    pub build_flags: u32,
    pub tree_digest: [u8; 32],
    pub vendor_pins_digest: [u8; 32],
    /// Diagnostic only: never decides compatibility (§3.2 step 4; F50).
    pub seam_version: String,
    pub vendor_profile: String,
    pub compiler: String,
}

fn c_string(bytes: &[core::ffi::c_char]) -> String {
    let v: Vec<u8> = bytes
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8_lossy(&v).into_owned()
}

/// A loaded, admitted shim. Never unloaded (SEAM-10 INV-FFI-33).
pub struct ShimLibrary {
    handle: ShimHandle,
    build: ShimBuildInfo,
    mode: NodeMode,
}

impl ShimLibrary {
    /// SEAM-10 INV-FFI-21: loads only an `AdmittedArtifact`. Opens the file once, refuses a group/world-writable
    /// file, hashes the bytes read through that descriptor, and loads the same descriptor, so the bytes loaded are
    /// the bytes verified (§3.2 steps 2-3). Then checks `build_info` (§3.2 step 4).
    pub fn load(a: &AdmittedArtifact, mode: NodeMode) -> Result<Arc<Self>, NativeError> {
        let mut file = File::open(&a.path).map_err(|e| NativeError::Io(e.kind().to_string()))?; // O_CLOEXEC
        let meta = file
            .metadata()
            .map_err(|e| NativeError::Io(e.kind().to_string()))?; // fstat of the open fd
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(AdmissionError::WritableFile.into());
        }
        let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| NativeError::Io(e.kind().to_string()))?;
            if n == 0 {
                break;
            }
            ctx.update(&buf[..n]);
        }
        if ctx.finish().as_ref() != a.sha256 {
            return Err(AdmissionError::DigestMismatch.into());
        }
        let handle = ShimHandle::open(&file).map_err(NativeError::Load)?;
        Self::from_handle(handle, a.signature, &a.vendor_pins_digest, mode)
    }

    /// The build-info checks, for a table obtained by `load` (or by a test's mock table).
    pub(crate) fn from_handle(
        handle: ShimHandle,
        signature: SignatureState,
        admitted_pins: &[u8; 32],
        mode: NodeMode,
    ) -> Result<Arc<Self>, NativeError> {
        let b = ffi::build_info(handle.table()).map_err(|error| NativeError::Call {
            op: "build_info",
            error,
        })?;
        let build = ShimBuildInfo {
            abi_major: b.abi_major,
            abi_minor: b.abi_minor,
            build_flags: b.build_flags,
            tree_digest: b.tree_digest,
            vendor_pins_digest: b.vendor_pins_digest,
            seam_version: c_string(&b.seam_version),
            vendor_profile: c_string(&b.vendor_profile),
            compiler: c_string(&b.compiler),
        };
        check_build(
            mode,
            signature,
            build.abi_major,
            build.abi_minor,
            build.build_flags,
            &build.vendor_pins_digest,
            admitted_pins,
        )?;
        if build.seam_version != crate::SEAM_VERSION {
            // Logged, never refused (F50, D22).
            tracing::warn!(shim_seam_version = %build.seam_version, crate_seam_version = crate::SEAM_VERSION,
                           "nvidia shim built for another SEAM-10 document version");
        }
        Ok(Arc::new(Self {
            handle,
            build,
            mode,
        }))
    }

    pub fn build_info(&self) -> &ShimBuildInfo {
        &self.build
    }

    pub fn mode(&self) -> NodeMode {
        self.mode
    }
}

/// Context limits (§3.6); `Default` is the seam's default set.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ContextConfig {
    pub max_devices: u32,
    pub max_regions: u32,
    pub max_engines: u32,
    pub max_keys: u32,
    pub max_peers: u32,
    pub log_ring_entries: u32,
    pub development_mode: bool,
}

impl Default for ContextConfig {
    fn default() -> Self {
        Self {
            max_devices: 4,
            max_regions: 4096,
            max_engines: 32,
            max_keys: 1024,
            max_peers: 256,
            log_ring_entries: 256,
            development_mode: false,
        }
    }
}

/// Capability support state (§3.12).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Support {
    Absent,
    Present,
    NotImplemented,
    ProbeFailed,
    Simulated,
    Unknown(u32),
}

impl Support {
    fn from_raw(v: u32) -> Self {
        match v {
            0 => Self::Absent,
            1 => Self::Present,
            2 => Self::NotImplemented,
            3 => Self::ProbeFailed,
            4 => Self::Simulated,
            other => Self::Unknown(other),
        }
    }
}

/// One engine's observed capability. A runtime observation, never device evidence (§3.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineObservation {
    pub engine_kind: u32,
    pub support: Support,
    pub max_task_bytes: u64,
    pub max_sge: u32,
    pub max_outstanding: u32,
}

impl EngineObservation {
    /// SEAM-10 INV-FFI-14: only PRESENT is usable in production; SIMULATED is usable only in development.
    pub fn usable(&self, mode: NodeMode) -> bool {
        match self.support {
            Support::Present => true,
            Support::Simulated => mode == NodeMode::Development,
            _ => false,
        }
    }
}

/// One discovered device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceObservation {
    pub name: String,
    pub link_layer: u32,
    pub engines: Vec<EngineObservation>,
}

/// The process's single native context (§3.2 step 5). Destroyed on drop.
pub struct NativeContext {
    lib: Arc<ShimLibrary>,
    handle: nvstx_handle_t,
}

fn to_name(s: &str) -> Result<nvstx_name_t, NativeError> {
    let b = s.as_bytes();
    if b.len() > 31 || b.contains(&0) {
        return Err(NativeError::InvalidName);
    }
    let mut n = nvstx_name_t { name: [0; 32] };
    for (dst, src) in n.name.iter_mut().zip(b) {
        *dst = *src as core::ffi::c_char;
    }
    Ok(n)
}

impl NativeContext {
    pub fn create(lib: Arc<ShimLibrary>, cfg: ContextConfig) -> Result<Self, NativeError> {
        let c = nvstx_ctx_config_t {
            hdr: nv_stx_nvidia_sys::bindings_v1::nvstx_hdr_t {
                struct_size: core::mem::size_of::<nvstx_ctx_config_t>() as u32,
                struct_version: 1,
                required_flags: 0,
            },
            flags: if cfg.development_mode { 1 } else { 0 },
            max_devices: cfg.max_devices,
            max_regions: cfg.max_regions,
            max_engines: cfg.max_engines,
            max_keys: cfg.max_keys,
            max_peers: cfg.max_peers,
            log_ring_entries: cfg.log_ring_entries,
            reserved: 0,
            fault_seed: 0,
        };
        let handle =
            ffi::ctx_create(lib.handle.table(), &c).map_err(|error| NativeError::Call {
                op: "ctx_create",
                error,
            })?;
        Ok(Self { lib, handle })
    }

    /// Discovery over the configured allowlist only (SEAM-10 INV-FFI-14): each allowed, present device is opened,
    /// its capabilities read, and closed again.
    pub fn discover(&self, allow: &[&str]) -> Result<Vec<DeviceObservation>, NativeError> {
        let t = self.lib.handle.table();
        let names = allow
            .iter()
            .map(|s| to_name(s))
            .collect::<Result<Vec<_>, _>>()?;
        let cap = u32::try_from(names.len()).map_err(|_| NativeError::InvalidName)?;
        let infos =
            ffi::dev_enumerate(t, self.handle, &names, cap).map_err(|error| NativeError::Call {
                op: "dev_enumerate",
                error,
            })?;
        let mut out = Vec::with_capacity(infos.len());
        for info in &infos {
            let dev = ffi::dev_open(t, self.handle, &nvstx_name_t { name: info.name }).map_err(
                |error| NativeError::Call {
                    op: "dev_open",
                    error,
                },
            )?;
            let caps = ffi::dev_capabilities(t, dev);
            let closed = ffi::dev_close(t, dev);
            let caps: Vec<nvstx_engine_caps_t> = caps.map_err(|error| NativeError::Call {
                op: "dev_capabilities",
                error,
            })?;
            closed.map_err(|error| NativeError::Call {
                op: "dev_close",
                error,
            })?;
            out.push(DeviceObservation {
                name: c_string(&info.name),
                link_layer: info.link_layer,
                engines: caps
                    .iter()
                    .map(|c| EngineObservation {
                        engine_kind: c.engine_kind,
                        support: Support::from_raw(c.support),
                        max_task_bytes: c.max_task_bytes,
                        max_sge: c.max_sge,
                        max_outstanding: c.max_outstanding,
                    })
                    .collect(),
            });
        }
        Ok(out)
    }

    pub fn library(&self) -> &Arc<ShimLibrary> {
        &self.lib
    }
}

impl Drop for NativeContext {
    fn drop(&mut self) {
        if let Err(e) = ffi::ctx_destroy(self.lib.handle.table(), self.handle) {
            tracing::warn!(status = ?e.status, message_id = e.message_id, "nvidia shim context not destroyed");
        }
    }
}

#[cfg(test)]
mod tests {
    //! Against the pure-Rust mock table (plan R5). The mock's behaviour is process-wide, so one test function runs the
    //! cases in sequence.
    use super::*;
    use crate::ffi::mock;
    use core::sync::atomic::Ordering;

    fn lib(mode: NodeMode, pins: u8) -> Result<Arc<ShimLibrary>, NativeError> {
        ShimLibrary::from_handle(
            ShimHandle::from_table(mock::table()),
            SignatureState::UnsignedDevelopment,
            &[pins; 32],
            mode,
        )
    }

    #[test]
    fn mock_table_admission_discovery_and_teardown() {
        // CT-FFI-25: production refuses the NULL_BACKEND build; development admits it (paired).
        assert_eq!(
            lib(NodeMode::Production, 7).err(),
            Some(NativeError::Admission(
                AdmissionError::TestBuildInProduction(2)
            ))
        );
        let dev_lib = lib(NodeMode::Development, 7).unwrap();
        assert_eq!(dev_lib.build_info().seam_version, "0.1");
        // Vendor pins must match the admitted manifest.
        assert_eq!(
            lib(NodeMode::Development, 8).err(),
            Some(NativeError::Admission(AdmissionError::VendorPinsMismatch))
        );
        // ABI major from the build info is enforced (independently of query_api).
        mock::ABI_MAJOR.store(2, Ordering::SeqCst);
        assert_eq!(
            lib(NodeMode::Development, 7).err(),
            Some(NativeError::Admission(AdmissionError::AbiMismatch {
                major: 2,
                minor: 0
            }))
        );
        mock::ABI_MAJOR.store(1, Ordering::SeqCst);
        // A signed, flag-free build passes in production (paired positive for the refusal above).
        mock::FLAGS.store(0, Ordering::SeqCst);
        let prod = ShimLibrary::from_handle(
            ShimHandle::from_table(mock::table()),
            SignatureState::Signed,
            &[7; 32],
            NodeMode::Production,
        );
        assert!(prod.is_ok());
        mock::FLAGS.store(2, Ordering::SeqCst);

        // Discovery: only allowlisted names; SIMULATED usable only in development (INV-FFI-14).
        let ctx = NativeContext::create(
            dev_lib.clone(),
            ContextConfig {
                development_mode: true,
                ..ContextConfig::default()
            },
        )
        .unwrap();
        assert!(ctx.discover(&["mlx5_0"]).unwrap().is_empty());
        let devs = ctx.discover(&["mlx5_0", "mock0"]).unwrap();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].name, "mock0");
        assert_eq!(
            mock::OPEN_DEVICES.load(Ordering::SeqCst),
            0,
            "discovery closes what it opens"
        );
        let dma = devs[0].engines.iter().find(|e| e.engine_kind == 4).unwrap();
        assert_eq!(dma.support, Support::Simulated);
        assert!(dma.usable(NodeMode::Development));
        assert!(!dma.usable(NodeMode::Production));
        let ec = devs[0].engines.iter().find(|e| e.engine_kind == 1).unwrap();
        assert!(!ec.usable(NodeMode::Development) && !ec.usable(NodeMode::Production));
        mock::DMA_SUPPORT.store(1, Ordering::SeqCst); // PRESENT
        let devs = ctx.discover(&["mock0"]).unwrap();
        assert!(devs[0].engines[0].usable(NodeMode::Production));
        mock::DMA_SUPPORT.store(4, Ordering::SeqCst);
        assert_eq!(
            ctx.discover(&["a-name-longer-than-thirty-one-bytes"]).err(),
            Some(NativeError::InvalidName)
        );

        // Drop destroys the context.
        let before = mock::CTX_DESTROYED.load(Ordering::SeqCst);
        drop(ctx);
        assert_eq!(mock::CTX_DESTROYED.load(Ordering::SeqCst), before + 1);

        // A failing shim call surfaces its status and message id.
        let busy = ShimLibrary::from_handle(
            ShimHandle::from_table(mock::table_busy_close()),
            SignatureState::UnsignedDevelopment,
            &[7; 32],
            NodeMode::Development,
        )
        .unwrap();
        let ctx = NativeContext::create(busy, ContextConfig::default()).unwrap();
        match ctx.discover(&["mock0"]) {
            Err(NativeError::Call {
                op: "dev_close",
                error,
            }) => {
                assert_eq!(error.status, crate::ShimStatus::Busy);
                assert_eq!(error.message_id, 19);
            }
            other => panic!("expected the dev_close BUSY error, got {other:?}"),
        }
    }

    #[test]
    fn load_refuses_writable_and_mismatched_files_before_dlopen() {
        let dir = std::env::temp_dir().join(format!("nvstx-admit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("not-a-shim.so");
        std::fs::write(&path, b"definitely not an ELF").unwrap();
        let digest: [u8; 32] =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"definitely not an ELF")
                .as_ref()
                .try_into()
                .unwrap();
        let mut a = AdmittedArtifact {
            path: path.clone(),
            sha256: digest,
            signature: SignatureState::UnsignedDevelopment,
            vendor_pins_digest: [0; 32],
        };
        // 0644 + right digest: the checks pass and dlopen is reached (it fails on the non-ELF: paired positive that
        // the hash and mode gates let a correct file through).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ShimLibrary::load(&a, NodeMode::Development),
            Err(NativeError::Load(LoadError::Dlopen(_)))
        ));
        // Wrong digest: refused before dlopen.
        a.sha256[0] ^= 1;
        assert_eq!(
            ShimLibrary::load(&a, NodeMode::Development).err(),
            Some(NativeError::Admission(AdmissionError::DigestMismatch))
        );
        a.sha256[0] ^= 1;
        // Group- or world-writable: refused before hashing (S12).
        for mode in [0o664, 0o646] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                ShimLibrary::load(&a, NodeMode::Development).err(),
                Some(NativeError::Admission(AdmissionError::WritableFile))
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
