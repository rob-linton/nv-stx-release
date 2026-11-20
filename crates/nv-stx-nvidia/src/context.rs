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
use crate::device::Device;
use crate::engine::EngineKind;
use crate::ffi::{self, CallError};
use crate::lifecycle::{FailStop, FailStopPolicy, LifecycleError, Quarantine, StdSync};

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
    /// Part B3b. A range outside its region, or an empty one, refused in Rust before any native call (INV-FFI-05).
    OutOfBounds,
    /// A region is pinned by an in-flight task, so CPU access or the requested change is refused (INV-FFI-06).
    Busy,
    /// An operation's shape is wrong before it reaches the shim (counts, sizes, codec), refused in Rust.
    InvalidOp(&'static str),
    /// S0.9 task 3. An operation above an engine's per-call limit (the cuObject server's 1 GiB and 10 ranges),
    /// refused in Rust before any native call; never split, never an object-size limit (SEAM-10 INV-FFI-20).
    LimitExceeded(&'static str),
    /// The shim broke the completion contract (unknown or repeated completion, pin underflow): INV-FFI-10. S16.
    ProtocolViolation(LifecycleError),
    /// S0.9 task 5 (CT-FFI-10). The engine or its context fail-stopped: memory went to the quarantine without proof
    /// of quiescence, so the provider is not ready and no new work is accepted until the process restarts
    /// (INV-FFI-08). Refused in Rust before any native call.
    FailStopped,
    /// S0.9 task 5. The context's fail-stop policy ends the process ([`FailStopPolicy::ExitProcess`], the product
    /// policy) and no quarantine-budget path exists yet, so it takes no data-path work: every submit is refused in
    /// Rust before any native call (INV-FFI-08). Discovery and capability queries stay allowed.
    DataPathUnbudgeted,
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
        // Portable across `c_char` = i8 (x86_64) and u8 (aarch64); see ffi::check.
        .map(|c| u8::from_ne_bytes(c.to_ne_bytes()))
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
    /// S0.9 task 5: what a fail-stop does. Default [`FailStopPolicy::ExitProcess`] with
    /// [`crate::lifecycle::FAIL_STOP_EXIT_STATUS`] (the product policy); harnesses and tests choose
    /// [`FailStopPolicy::Latch`].
    pub on_fail_stop: FailStopPolicy,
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
            on_fail_stop: FailStopPolicy::default(),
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

/// One engine's observed capability: every `nvstx_engine_caps_t` field (task 2a part ii, plan R1). A runtime
/// observation, never device evidence (§3.12). A limit of 0 means unavailable, not "no limit".
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EngineObservation {
    pub engine_kind: u32,
    pub support: Support,
    pub max_task_bytes: u64,
    pub max_sge: u32,
    pub max_outstanding: u32,
    /// `NVSTX_DIR_*` bits (§3.12 order).
    pub directions: u32,
    /// LZ4=bit0, DEFLATE=bit1, AES256_GCM=bit8, EC_MATRIX_<n>=bit16+n.
    pub algorithms: u64,
    pub max_ec_k: u16,
    pub max_ec_m: u16,
    pub min_alignment: u32,
    pub block_size_multiple: u32,
    pub max_token_len: u32,
    pub max_aad_len: u32,
    /// Per-limit bitmask: set = taken from the pinned `vendor-pins.toml` profile, not queried.
    pub limit_source: u32,
    pub plaintext_exposure: u32,
    /// Empty = the vendor library exposes none.
    pub vendor_lib_version: String,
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

/// One discovered device. Fields the vendor API does not expose are `None` (or empty `pci_bdf`): unavailable, never
/// guessed (§3.12).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceObservation {
    pub name: String,
    pub link_layer: u32,
    pub engines: Vec<EngineObservation>,
    pub pci_bdf: String,
    pub fw_version: Option<String>,
    pub psid: Option<String>,
    pub part_number: Option<String>,
}

fn non_empty(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

/// The process's single native context (§3.2 step 5). Devices, regions and engines share it (part B3b), so it is
/// destroyed when the last of them and this handle are gone.
pub struct NativeContext {
    shared: Arc<ContextShared>,
}

/// What a context's children share: the library, the context handle and the quarantine (SEAM-10 INV-FFI-06).
/// Quarantined items may hold references back to this value; such a context is then never destroyed, which is the
/// point: its memory may still be reachable by the device.
pub(crate) struct ContextShared {
    pub(crate) lib: Arc<ShimLibrary>,
    pub(crate) handle: nvstx_handle_t,
    pub(crate) quarantine: Quarantine<StdSync, Box<dyn Send + 'static>>,
    /// Address windows `[start, end)` of every live or quarantined registration. A new registration overlapping one
    /// is refused, so CPU access through one `Region` can never race device access through another (S16).
    pub(crate) windows: std::sync::Mutex<Vec<(usize, usize)>>,
    /// The fail-stop latch: the provider's readiness (S0.9 task 5, CT-FFI-10).
    pub(crate) fail_stop: FailStop,
    /// What the trip does next (S0.9 task 5): latch only, or end the process for a supervised restart.
    pub(crate) on_fail_stop: FailStopPolicy,
}

impl ContextShared {
    /// Closes readiness for the rest of the process, then (on the trip only) [`Self::fail_stopped`].
    pub(crate) fn trip_fail_stop(&self, why: &'static str, engine: EngineKind) {
        // SEAM-10 INV-FFI-08: memory quarantined without quiescence proof closes readiness until a restart.
        if self.fail_stop.trip() {
            self.fail_stopped(why, engine);
        }
    }

    /// After the call that tripped the latch: the one audit line, then the policy. Under
    /// [`FailStopPolicy::ExitProcess`] this never returns.
    pub(crate) fn fail_stopped(&self, why: &'static str, engine: EngineKind) {
        let (action, exit_status) = match self.on_fail_stop {
            FailStopPolicy::Latch => ("latch", None),
            FailStopPolicy::ExitProcess(s) => ("exit_process", Some(s)),
        };
        // The one audit line: no address, handle or path, only what the operator needs on the next boot.
        tracing::error!(
            reason = why,
            quarantined_bytes = self.quarantine.bytes(),
            engine_kind = ?engine,
            action,
            exit_status,
            "nvidia native context fail-stopped: provider not ready until the process restarts"
        );
        if let Some(status) = exit_status {
            // SEAM-10 INV-FFI-08: no quiescence proof means only process exit releases the quarantine; exit at once
            // (no atexit, no static destructors) so the supervisor restarts the role and discovery runs again.
            // SEAM-19 INV-DEP-24: the exit is not DMA completion; the memory stays mapped until the kernel's
            // teardown after every thread has stopped.
            ffi::exit_process(status);
        }
    }
}

impl ContextShared {
    /// Reserves `[start, start+len)`; false if it overlaps a registered window.
    pub(crate) fn reserve_window(&self, start: usize, len: usize) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        let mut w = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.iter().any(|&(s, e)| start < e && s < end) {
            return false;
        }
        w.push((start, end));
        true
    }

    /// Releases a window after a successful deregister (never for quarantined memory).
    pub(crate) fn release_window(&self, start: usize) {
        let mut w = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(i) = w.iter().position(|&(s, _)| s == start) {
            w.swap_remove(i);
        }
    }

    pub(crate) fn table(&self) -> &nv_stx_nvidia_sys::bindings_v1::nvstx_api_v1_t {
        self.lib.handle.table()
    }
}

impl Drop for ContextShared {
    fn drop(&mut self) {
        if let Err(e) = ffi::ctx_destroy(self.lib.handle.table(), self.handle) {
            tracing::warn!(status = ?e.status, message_id = e.message_id, "nvidia shim context not destroyed");
        }
    }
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
        Ok(Self {
            shared: Arc::new(ContextShared {
                lib,
                handle,
                quarantine: Quarantine::default(),
                windows: std::sync::Mutex::new(Vec::new()),
                fail_stop: FailStop::default(),
                on_fail_stop: cfg.on_fail_stop,
            }),
        })
    }

    /// Opens a device by name for regions and engines (part B3b). The device keeps this context alive.
    pub fn open_device(&self, name: &str) -> Result<Arc<Device>, NativeError> {
        let n = to_name(name)?;
        let h = ffi::dev_open(self.shared.table(), self.shared.handle, &n).map_err(|error| {
            NativeError::Call {
                op: "dev_open",
                error,
            }
        })?;
        Ok(Device::new(self.shared.clone(), h))
    }

    /// Bytes of registered memory that may still be reachable by a device and so are never freed (INV-FFI-06).
    pub fn quarantined_bytes(&self) -> u64 {
        self.shared.quarantine.bytes()
    }

    /// The provider's readiness (S0.9 task 5, CT-FFI-10): false once any engine of this context quarantined memory
    /// without proof of quiescence, for the rest of the process; every engine then refuses new work
    /// ([`NativeError::FailStopped`]). Under [`FailStopPolicy::ExitProcess`] the process ends at the trip instead.
    pub fn ready(&self) -> bool {
        self.shared.fail_stop.ready()
    }

    /// Discovery over the configured allowlist only (SEAM-10 INV-FFI-14): each allowed, present device is opened,
    /// its capabilities read, and closed again.
    pub fn discover(&self, allow: &[&str]) -> Result<Vec<DeviceObservation>, NativeError> {
        let t = self.shared.table();
        let names = allow
            .iter()
            .map(|s| to_name(s))
            .collect::<Result<Vec<_>, _>>()?;
        let cap = u32::try_from(names.len()).map_err(|_| NativeError::InvalidName)?;
        let infos = ffi::dev_enumerate(t, self.shared.handle, &names, cap).map_err(|error| {
            NativeError::Call {
                op: "dev_enumerate",
                error,
            }
        })?;
        let mut out = Vec::with_capacity(infos.len());
        for info in &infos {
            let dev = ffi::dev_open(t, self.shared.handle, &nvstx_name_t { name: info.name })
                .map_err(|error| NativeError::Call {
                    op: "dev_open",
                    error,
                })?;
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
                        directions: c.directions,
                        algorithms: c.algorithms,
                        max_ec_k: c.max_ec_k,
                        max_ec_m: c.max_ec_m,
                        min_alignment: c.min_alignment,
                        block_size_multiple: c.block_size_multiple,
                        max_token_len: c.max_token_len,
                        max_aad_len: c.max_aad_len,
                        limit_source: c.limit_source,
                        plaintext_exposure: c.plaintext_exposure,
                        vendor_lib_version: c_string(&c.vendor_lib_version),
                    })
                    .collect(),
                pci_bdf: c_string(&info.pci_bdf),
                fw_version: non_empty(c_string(&info.fw_version)),
                psid: non_empty(c_string(&info.psid)),
                part_number: non_empty(c_string(&info.part_number)),
            });
        }
        Ok(out)
    }

    pub fn library(&self) -> &Arc<ShimLibrary> {
        &self.shared.lib
    }
}

#[cfg(test)]
mod tests {
    //! Against the pure-Rust mock table (plan R5). The mock's behaviour is process-wide, so one test function runs the
    //! cases in sequence.
    use super::*;
    use crate::ffi::mock;
    use core::sync::atomic::Ordering;

    // The byte conversion is the same whether `c_char` is i8 (x86_64) or u8 (aarch64): a high-bit UTF-8 byte keeps its
    // value, and the string stops at the first NUL.
    #[test]
    fn c_string_keeps_high_bytes_and_stops_at_nul() {
        let raw: Vec<core::ffi::c_char> = [b'A', 0xC3, 0xA9, 0, b'B']
            .iter()
            .map(|b| core::ffi::c_char::from_ne_bytes(b.to_ne_bytes()))
            .collect();
        assert_eq!(c_string(&raw), "A\u{e9}");
    }

    /// The `version` of one seam in `schemas/workspace/seam-catalogue.toml`, read independently of the crate.
    fn catalogue_version(seam: &str) -> String {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/workspace/seam-catalogue.toml"
        );
        let text = std::fs::read_to_string(path).expect("the seam catalogue");
        let mut this = false;
        for l in text.lines().map(str::trim) {
            if l.starts_with("id ") || l.starts_with("id=") {
                this = l.ends_with(&format!("\"{seam}\""));
            }
            if this && (l.starts_with("version ") || l.starts_with("version=")) {
                return l.split('"').nth(1).expect("a quoted version").to_owned();
            }
        }
        panic!("{seam} is not in the seam catalogue");
    }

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
        // the shim's reported version passes through unchanged; the mock reports the constant, so the constant
        // itself is held to SEAM-10's catalogue version (a wrong constant fails here and in check-seams), never to
        // a literal, which every SEAM-01 0.57 stamp would break
        assert_eq!(dev_lib.build_info().seam_version, crate::SEAM_VERSION);
        assert_eq!(crate::SEAM_VERSION, catalogue_version("SEAM-10"));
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
                on_fail_stop: FailStopPolicy::Latch,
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

        // CT-FFI-10 (unit half): a context is ready until its fail-stop latch trips, then never again (paired).
        assert!(ctx.ready());
        // A Latch context carries on after the trip (it would not reach the next line under ExitProcess).
        ctx.shared.trip_fail_stop("unit test", EngineKind::Dma);
        assert!(!ctx.ready());
        ctx.shared
            .trip_fail_stop("unit test, again", EngineKind::Dma);
        assert!(!ctx.ready());

        // Drop destroys the context (a fail-stopped one too: its quarantine is empty here).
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
