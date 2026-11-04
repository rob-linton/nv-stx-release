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

const HEADER: &str = include_str!("../../../schemas/ffi/ext-provider-abi.v1.h");

/// The name of each `#include "…"` in `text`, in order (`#  include` spacing allowed; `<…>` includes skipped).
fn quoted_includes(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|l| l.trim_start().strip_prefix('#'))
        .filter_map(|l| l.trim_start().strip_prefix("include"))
        .filter_map(|l| l.trim_start().strip_prefix('"'))
        .map(|l| l.split('"').next().unwrap_or(l))
        .collect()
}

#[test]
fn ct_ext_86_the_provider_header_includes_by_name_only() {
    // Rule (SEAM-16 §3.19.4, 0.22): the normative header names the shared header, never a path into this repository, so a
    // provider author can copy schemas/ffi/ elsewhere. The paired positive is the layout test above: it compiles this
    // header with native/include on the include path, so a by-name include that the build cannot resolve fails there.
    let names = quoted_includes(HEADER);
    // the scanner must see the shared header's include at all (by name or by path), or the path check is vacuous
    assert!(
        names.iter().any(|n| n.ends_with("nvstx_common.h")),
        "NO DATA: no quoted include of nvstx_common.h found in the header (found {names:?})"
    );
    let with_path: Vec<&str> = names.iter().copied().filter(|n| n.contains('/')).collect();
    assert!(
        with_path.is_empty(),
        "the provider header includes {with_path:?} by path; include by name and let the build supply the directory"
    );
    assert!(
        names.contains(&"nvstx_common.h"),
        "the provider header does not include nvstx_common.h by its exact name (found {names:?})"
    );
    // the scanner itself: a relative include is seen, and spacing after '#' does not hide it
    assert_eq!(
        quoted_includes("# include \"../../native/include/nvstx_common.h\"\n#include <stdint.h>\n"),
        ["../../native/include/nvstx_common.h"]
    );
}
