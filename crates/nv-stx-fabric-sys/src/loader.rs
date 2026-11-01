//! Runtime loader of the fabric shim (SEAM-10 §3.24 "Loading", which is §3.2 for the NVIDIA shim).
//!
//! The caller (`nv-stx-fabric::FabricShim::load`) opens the admitted file, refuses a writable one, re-hashes that
//! open descriptor and hands the same descriptor here, so the bytes loaded are the bytes verified
//! (`/proc/self/fd/<n>`; no path race). The library is never unloaded (SEAM-10 INV-FFI-33): `FabricHandle` has no
//! `Drop` and never calls `dlclose`.

use core::ffi::c_void;
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::File;
use std::os::fd::AsRawFd;

use crate::bindings_v0::{
    NVSTX_FABRIC_ABI_MAJOR, NVSTX_FABRIC_ABI_MINOR, nvstx_fabric_api_v0_t, nvstx_fabric_status_t,
    query_api_fn,
};

/// Why a shim could not be loaded. Never carries an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// `dlopen` failed; the text is `dlerror()` (paths only, no addresses).
    Dlopen(String),
    /// The library does not export `nvstx_fabric_query_api`.
    MissingEntryPoint,
    /// `nvstx_fabric_query_api` returned this non-zero status (for example `NVSTX_FABRIC_E_ABI_MISMATCH`).
    Query(nvstx_fabric_status_t),
    /// The query succeeded but handed back no table.
    NullTable,
    /// The returned table is shorter than the v0 table this crate reads.
    TableTooShort(u32),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dlopen(e) => write!(f, "dlopen failed: {e}"),
            Self::MissingEntryPoint => write!(f, "nvstx_fabric_query_api not exported"),
            Self::Query(s) => write!(f, "nvstx_fabric_query_api returned {s}"),
            Self::NullTable => write!(f, "nvstx_fabric_query_api returned no table"),
            Self::TableTooShort(n) => write!(f, "function table too short ({n} bytes)"),
        }
    }
}

impl std::error::Error for LoadError {}

/// A loaded fabric shim: a copy of its ABI v0 function table.
pub struct FabricHandle {
    /// The `dlopen` handle, kept only so the library is visibly owned; never closed (INV-FFI-33).
    _library: *mut c_void,
    table: nvstx_fabric_api_v0_t,
}

// SAFETY: ownership: the handle owns nothing that is freed (no Drop, never dlclose'd), and `table` holds only
// function pointers into a library that stays mapped for the life of the process;
// bounds: no memory is reached through `_library`; aliasing: the table is copied by value and never mutated;
// lifetime: the shim's two functions keep no state and outlive every caller.
unsafe impl Send for FabricHandle {}
// SAFETY: ownership: shared references own nothing and free nothing; bounds: they reach no memory through
// `_library`; aliasing: they only read the table, which is never mutated after construction; lifetime: the library
// stays mapped for the process, and the shim's members are stateless and callable from any thread.
unsafe impl Sync for FabricHandle {}

impl FabricHandle {
    /// Loads the shim from an already-open, already-verified file descriptor and queries ABI 0.1.
    pub fn open(file: &File) -> Result<Self, LoadError> {
        let path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|_| LoadError::Dlopen("descriptor path".into()))?;
        // SAFETY: ownership: `path` is a live NUL-terminated CString owned by this frame; the returned handle is
        // owned by the FabricHandle and never released; bounds: dlopen reads only up to the NUL;
        // aliasing: no other reference to `path` is mutable; lifetime: `path` outlives the call.
        let lib = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if lib.is_null() {
            return Err(LoadError::Dlopen(last_dl_error()));
        }
        // SAFETY: ownership: `lib` is the live handle from dlopen above; the symbol name is a static C string;
        // bounds: dlsym reads the name up to its NUL; aliasing: nothing else uses `lib` yet;
        // lifetime: the library is never closed, so the symbol stays valid for the process.
        let sym = unsafe { libc::dlsym(lib, c"nvstx_fabric_query_api".as_ptr()) };
        if sym.is_null() {
            let _ = last_dl_error(); // consume the pending dlerror message
            return Err(LoadError::MissingEntryPoint);
        }
        // SAFETY: ownership: a code address inside the loaded library; bounds: not dereferenced as data;
        // aliasing: function pointers are Copy and immutable; lifetime: the library is never unloaded. The symbol's C
        // type is fixed by the ABI header (nvstx_fabric_query_api), which query_api_fn mirrors.
        let query: query_api_fn = unsafe { core::mem::transmute::<*mut c_void, query_api_fn>(sym) };
        let table = query_table(query)?;
        Ok(Self {
            _library: lib,
            table,
        })
    }

    /// Builds a handle around a table obtained some other way (unit tests use a pure-Rust mock table).
    pub fn from_table(table: nvstx_fabric_api_v0_t) -> Self {
        Self {
            _library: core::ptr::null_mut(),
            table,
        }
    }

    /// The function table.
    pub fn table(&self) -> &nvstx_fabric_api_v0_t {
        &self.table
    }
}

/// Calls `query(0, 1, ..)` and copies the v0 table the shim hands back.
pub fn query_table(query: query_api_fn) -> Result<nvstx_fabric_api_v0_t, LoadError> {
    let mut out: *const nvstx_fabric_api_v0_t = core::ptr::null();
    // SAFETY: ownership: `out` is a local the shim writes one pointer into; bounds: exactly one pointer-sized write;
    // aliasing: the only reference is the &mut passed here; lifetime: `out` outlives the call. `query` is the shim's
    // no-throw entry point (INV-FFI-01).
    let status = unsafe { query(NVSTX_FABRIC_ABI_MAJOR, NVSTX_FABRIC_ABI_MINOR, &mut out) };
    if status != 0 {
        return Err(LoadError::Query(status));
    }
    if out.is_null() {
        return Err(LoadError::NullTable);
    }
    // SAFETY: ownership: the table is a static of the loaded library, read here only; bounds: the first field is
    // a u32 at offset 0, inside any table; aliasing: the shim never mutates its table; lifetime: the library stays
    // mapped for the process (never dlclose'd).
    let size = unsafe { (*out).struct_size };
    let need = u32::try_from(core::mem::size_of::<nvstx_fabric_api_v0_t>())
        .map_err(|_| LoadError::TableTooShort(size))?;
    if size < need {
        return Err(LoadError::TableTooShort(size));
    }
    // SAFETY: ownership: copied by value out of the library's static table; bounds: the shim declared at least
    // `need` bytes, which is exactly sizeof(nvstx_fabric_api_v0_t); aliasing: read-only copy of immutable data;
    // lifetime: the copy is owned by the caller, and its function pointers stay valid because the library is never
    // unloaded.
    Ok(unsafe { out.read() })
}

fn last_dl_error() -> String {
    // SAFETY: ownership: dlerror returns a thread-local buffer owned by libc; bounds: read up to its NUL below;
    // aliasing: copied immediately; lifetime: valid until the next dl* call on this thread, and copied before it.
    let e = unsafe { libc::dlerror() };
    if e.is_null() {
        return "unknown error".into();
    }
    // SAFETY: ownership: borrowed libc buffer (see above); bounds: NUL-terminated by libc; aliasing: read-only;
    // lifetime: copied into an owned String before any further dl* call.
    let s = unsafe { CStr::from_ptr(e) };
    s.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bindings_v0::{NVSTX_FABRIC_E_ABI_MISMATCH, nvstx_fabric_build_info_t};

    static TABLE: nvstx_fabric_api_v0_t = nvstx_fabric_api_v0_t {
        struct_size: 32,
        abi_major: 0,
        abi_minor: 1,
        reserved0: 0,
        build_info: None,
        probe: None,
    };
    static SHORT: nvstx_fabric_api_v0_t = nvstx_fabric_api_v0_t {
        struct_size: 16,
        abi_major: 0,
        abi_minor: 1,
        reserved0: 0,
        build_info: None,
        probe: None,
    };

    unsafe extern "C" fn q_ok(
        major: u32,
        minor: u32,
        out: *mut *const nvstx_fabric_api_v0_t,
    ) -> nvstx_fabric_status_t {
        if major != 0 || minor > 1 {
            return NVSTX_FABRIC_E_ABI_MISMATCH;
        }
        // SAFETY: ownership: `out` is the caller's local; bounds: one pointer write; aliasing: the caller holds no
        // other reference; lifetime: TABLE is static.
        unsafe { out.write(&TABLE) };
        0
    }
    unsafe extern "C" fn q_mismatch(
        _: u32,
        _: u32,
        _: *mut *const nvstx_fabric_api_v0_t,
    ) -> nvstx_fabric_status_t {
        NVSTX_FABRIC_E_ABI_MISMATCH
    }
    unsafe extern "C" fn q_null(
        _: u32,
        _: u32,
        _: *mut *const nvstx_fabric_api_v0_t,
    ) -> nvstx_fabric_status_t {
        0
    }
    unsafe extern "C" fn q_short(
        _: u32,
        _: u32,
        out: *mut *const nvstx_fabric_api_v0_t,
    ) -> nvstx_fabric_status_t {
        // SAFETY: ownership: `out` is the caller's local; bounds: one pointer write; aliasing: none other;
        // lifetime: SHORT is static.
        unsafe { out.write(&SHORT) };
        0
    }

    /// CT-FFI-37 (unit): the query copies a full table, and refuses a mismatch, a missing table and a short table.
    #[test]
    fn ct_ffi_37_query_table() {
        let t = query_table(q_ok).unwrap();
        assert_eq!((t.struct_size, t.abi_major, t.abi_minor), (32, 0, 1));
        assert_eq!(
            query_table(q_mismatch).unwrap_err(),
            LoadError::Query(NVSTX_FABRIC_E_ABI_MISMATCH)
        );
        assert_eq!(query_table(q_null).unwrap_err(), LoadError::NullTable);
        assert_eq!(
            query_table(q_short).unwrap_err(),
            LoadError::TableTooShort(16)
        );
        // the sized() helpers carry the §3.24 sizes
        assert_eq!(nvstx_fabric_build_info_t::sized().struct_size, 32);
    }

    /// A file that is not an ELF is refused by dlopen, never loaded (the fd path is the one handed in).
    #[test]
    #[cfg(target_os = "linux")]
    fn open_refuses_a_non_elf_descriptor() {
        let dir = std::env::temp_dir().join(format!("nv-stx-fabric-sys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("not-an-elf.so");
        std::fs::write(&p, b"definitely not an ELF").unwrap();
        let f = File::open(&p).unwrap();
        let r = FabricHandle::open(&f);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(r, Err(LoadError::Dlopen(_))));
    }
}
