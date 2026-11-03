//! CT-EXT-86 (SEAM-16 0.16 §3.19.4; WP-M0-15 F47 part 2): the provider C ABI header `schemas/ffi/ext-provider-abi.v1.h`
//! has the layout its hand-written golden `schemas/ffi/ext-provider-abi.v1.layout.json` states, as a strict C11 and a
//! C++17 compiler see it. The two T5-08 units (built by `build.rs`) export their `sizeof`/`offsetof` values as
//! `<struct>.<field>` pairs; this test requires the same key set on all three sides and equal values. Two independent
//! sources: the compilers' layout and numbers written by hand from the header text. An empty table is NO DATA and fails.
// SEAM-01 INV-WS-05: a test target of nv-stx-nvidia-sys, whose every module is allowlisted
// (schemas/workspace/unsafe-allowlist.toml); the unsafe here reads the units' static tables only.
#![allow(unsafe_code)]
#![allow(clippy::expect_used, clippy::panic)] // test code (helpers outside #[test] read the golden and the tables)

use std::collections::BTreeMap;
use std::ffi::{CStr, c_char};

// the units are static libraries bundled into this crate by build.rs; naming the crate makes rustc link it
use nv_stx_nvidia_sys as _;

#[repr(C)]
struct LayoutEntry {
    key: *const c_char,
    value: u64,
}

unsafe extern "C" {
    fn nvstx_provider_layout_c11(n: *mut u32) -> *const LayoutEntry;
    fn nvstx_provider_layout_cxx17(n: *mut u32) -> *const LayoutEntry;
}

const GOLDEN: &str = include_str!("../../../schemas/ffi/ext-provider-abi.v1.layout.json");

fn golden() -> BTreeMap<String, u64> {
    let v: serde_json::Value = serde_json::from_str(GOLDEN).expect("the layout golden parses");
    assert_eq!(
        v["x-nv-stx-seam"], "SEAM-16",
        "the golden names its owning seam"
    );
    v["layout"]
        .as_object()
        .expect("a `layout` object")
        .iter()
        .map(|(k, n)| (k.clone(), n.as_u64().expect("an unsigned layout value")))
        .collect()
}

fn read(table: *const LayoutEntry, n: u32) -> BTreeMap<String, u64> {
    assert!(
        !table.is_null() && n > 0,
        "NO DATA: a unit exported no layout entries"
    );
    let len = usize::try_from(n).expect("u32 fits usize");
    // SAFETY: ownership: the table is a static array inside the unit, never freed;
    // bounds: the unit reports its own element count `n`, and `len` elements are read;
    // aliasing: the table is immutable static data, read only;
    // lifetime: static storage outlives the process's use of it here.
    let entries = unsafe { std::slice::from_raw_parts(table, len) };
    entries
        .iter()
        .map(|e| {
            // SAFETY: ownership: each key is a string literal in the unit's static storage;
            // bounds: the literal is NUL-terminated by the C compiler;
            // aliasing: read only;
            // lifetime: static.
            let key = unsafe { CStr::from_ptr(e.key) };
            (key.to_str().expect("an ASCII key").to_owned(), e.value)
        })
        .collect()
}

#[test]
fn ct_ext_86_provider_abi_layout_equals_the_golden_in_c11_and_cxx17() {
    let want = golden();
    assert!(
        !want.is_empty(),
        "NO DATA: the golden lists no layout entries"
    );
    let mut n = 0u32;
    // SAFETY: ownership: `n` is a local the unit writes once; bounds: one u32; aliasing: no other reference during
    // the call; lifetime: the local outlives the call, and the unit keeps no pointer.
    let c11 = read(unsafe { nvstx_provider_layout_c11(&mut n) }, n);
    let mut m = 0u32;
    // SAFETY: ownership: `m` is a local the `noexcept` unit writes once; bounds: one u32; aliasing: no other
    // reference during the call; lifetime: the local outlives the call, and the unit keeps no pointer.
    let cxx = read(unsafe { nvstx_provider_layout_cxx17(&mut m) }, m);
    assert_eq!(
        c11, want,
        "C11 layout differs from schemas/ffi/ext-provider-abi.v1.layout.json"
    );
    assert_eq!(
        cxx, want,
        "C++17 layout differs from schemas/ffi/ext-provider-abi.v1.layout.json"
    );
}
