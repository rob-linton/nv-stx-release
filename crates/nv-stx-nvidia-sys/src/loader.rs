//! Runtime loader (SEAM-10 §3.2 steps 3-4; shim design note §2.5; plan R2).
//!
//! The caller (`nv-stx-nvidia::ShimLibrary::load`) opens the admitted file, re-hashes that open file descriptor and
//! hands the same descriptor here, so the bytes loaded are the bytes verified (`/proc/self/fd/<n>`; no path race).
//! The library is never unloaded (SEAM-10 INV-FFI-33): `ShimHandle` has no `Drop` and never calls `dlclose`.

use core::ffi::c_void;
use std::ffi::{CStr, CString};
use std::fmt;
use std::fs::File;
use std::os::fd::AsRawFd;

use crate::bindings_v1::{nvstx_api_v1_t, nvstx_status_t};

/// Signature of the single exported symbol (`nvstx_shim_query_api`, §3.6).
pub type QueryApiFn = unsafe extern "C" fn(u16, u16, *mut nvstx_api_v1_t, u32) -> nvstx_status_t;

/// Why a shim could not be loaded. Never carries an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// `dlopen` failed; the text is `dlerror()` (paths only, no addresses).
    Dlopen(String),
    /// The library does not export `nvstx_shim_query_api`.
    MissingEntryPoint,
    /// `nvstx_shim_query_api` returned this non-zero status (for example `NVSTX_E_ABI_MISMATCH`).
    Query(nvstx_status_t),
    /// The returned table is shorter than its fixed prefix.
    TableTooShort(u32),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dlopen(e) => write!(f, "dlopen failed: {e}"),
            Self::MissingEntryPoint => write!(f, "nvstx_shim_query_api not exported"),
            Self::Query(s) => write!(f, "nvstx_shim_query_api returned {s}"),
            Self::TableTooShort(n) => write!(f, "function table too short ({n} bytes)"),
        }
    }
}

impl std::error::Error for LoadError {}

/// A loaded shim: the ABI v1.0 function table. Members beyond `table.struct_size` are `None` (§3.6).
pub struct ShimHandle {
    /// The `dlopen` handle, kept only so the library is visibly owned; never closed (INV-FFI-33).
    _library: *mut c_void,
    table: nvstx_api_v1_t,
}

// SAFETY: ownership: the handle owns nothing that is freed (no Drop, never dlclose'd), and `table` holds only
// function pointers into a library that stays mapped for the life of the process;
// bounds: no memory is reached through `_library`; aliasing: the table is copied by value and never mutated;
// lifetime: the shim's functions are thread-safe by contract (SEAM-10 §3.17) and outlive every caller.
unsafe impl Send for ShimHandle {}
// SAFETY: ownership: shared references own nothing and free nothing; bounds: they reach no memory through
// `_library`; aliasing: they only read the table, which is never mutated after construction; lifetime: the library
// stays mapped for the process, and the shim's members may be called from any thread (SEAM-10 §3.17).
unsafe impl Sync for ShimHandle {}

impl ShimHandle {
    /// Loads the shim from an already-open, already-verified file descriptor and queries ABI 1.0.
    pub fn open(file: &File) -> Result<Self, LoadError> {
        let path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|_| LoadError::Dlopen("descriptor path".into()))?;
        // SAFETY: ownership: `path` is a live NUL-terminated CString owned by this frame; the returned handle is
        // owned by the ShimHandle and never released; bounds: dlopen reads only up to the NUL;
        // aliasing: no other reference to `path` is mutable; lifetime: `path` outlives the call.
        let lib = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if lib.is_null() {
            return Err(LoadError::Dlopen(last_dl_error()));
        }
        // SAFETY: ownership: `lib` is the live handle from dlopen above; the symbol name is a static C string;
        // bounds: dlsym reads the name up to its NUL; aliasing: nothing else uses `lib` yet;
        // lifetime: the library is never closed, so the symbol stays valid for the process.
        let sym = unsafe { libc::dlsym(lib, c"nvstx_shim_query_api".as_ptr()) };
        if sym.is_null() {
            let _ = last_dl_error(); // consume the pending dlerror message
            return Err(LoadError::MissingEntryPoint);
        }
        // SAFETY: ownership: a code address inside the loaded library; bounds: not dereferenced as data;
        // aliasing: function pointers are Copy and immutable; lifetime: the library is never unloaded. The symbol's C
        // type is fixed by the ABI header (nvstx_shim_query_api), which QueryApiFn mirrors.
        let query: QueryApiFn = unsafe { core::mem::transmute::<*mut c_void, QueryApiFn>(sym) };
        let table = query_table(query)?;
        Ok(Self {
            _library: lib,
            table,
        })
    }

    /// Builds a handle around a table obtained some other way (tests use a pure-Rust mock table, SEAM-10 §3.19 Miri row).
    pub fn from_table(table: nvstx_api_v1_t) -> Self {
        Self {
            _library: core::ptr::null_mut(),
            table,
        }
    }

    /// The function table.
    pub fn table(&self) -> &nvstx_api_v1_t {
        &self.table
    }
}

/// Calls `query(1, 0, ...)` into a zeroed table (so members beyond what the shim writes stay `None`).
pub fn query_table(query: QueryApiFn) -> Result<nvstx_api_v1_t, LoadError> {
    // SAFETY: ownership: the zeroed table is a local value; bounds: all-zero bytes are a valid nvstx_api_v1_t (u32
    // fields and Option<fn> fields, where zero is None); aliasing: no reference exists yet; lifetime: a local.
    let mut table: nvstx_api_v1_t = unsafe { core::mem::zeroed() };
    let size = u32::try_from(core::mem::size_of::<nvstx_api_v1_t>())
        .map_err(|_| LoadError::TableTooShort(0))?;
    // SAFETY: ownership: `table` is a local the shim writes into; bounds: the shim writes at most `size` bytes, which
    // is exactly sizeof(table) (§3.3); aliasing: the only reference is the &mut passed here; lifetime: `table`
    // outlives the call. `query` is the shim's no-throw entry point (INV-FFI-01).
    let status = unsafe { query(1, 0, &mut table, size) };
    if status != 0 {
        return Err(LoadError::Query(status));
    }
    if table.struct_size < 8 {
        return Err(LoadError::TableTooShort(table.struct_size));
    }
    Ok(table)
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
