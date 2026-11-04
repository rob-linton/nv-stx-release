//! The only first-party build script (SEAM-01 §3.14; SEAM-10 §3.13, OD-FFI-07/-18): compiles the layout probe
//! `native/nvidia-shim/tests/layout_probe.c` against the ABI header with `cc`. The probe lives under `native/`
//! because first-party C/C++ lives only there (SEAM-01 INV-WS-02, CT-WS-26). Since SEAM-10 0.7 it also compiles the
//! two T5-08 header units (`common_header_c11.c`, `common_header_cxx17.cpp`), test code only. Nothing else: the shim
//! itself is built by CMake and loaded at run time, so Rust builds need no vendor header or library.

fn main() {
    let header_dir = "../../native/nvidia-shim/include";
    let probe = "../../native/nvidia-shim/tests/layout_probe.c";
    println!("cargo:rerun-if-changed={probe}");
    println!("cargo:rerun-if-changed={header_dir}/nvstx_nvidia_shim.h");
    // the shared convention header (since SEAM-10 0.7), which the shim header includes relative to itself
    println!("cargo:rerun-if-changed=../../native/include/nvstx_common.h");
    cc::Build::new()
        .file(probe)
        .include(header_dir)
        .flag_if_supported("-std=c11")
        .warnings(true)
        .compile("nvstx_layout_probe");
    // T5-08 precursor (WP-M0-15 F47): the shim, shared and provider headers in one strict C11 and one C++17 unit
    // (tests/common_header.rs, tests/ct_ext_86_provider_abi_layout.rs). The provider header is SEAM-16's
    // (schemas/ffi/ext-provider-abi.v1.h, since SEAM-16 0.16); this crate only compiles it into the test units.
    let provider_dir = "../../schemas/ffi";
    // the provider header includes `nvstx_common.h` by name (SEAM-16 0.22 §3.19.4); this is its directory
    let common_dir = "../../native/include";
    let c11 = "../../native/nvidia-shim/tests/common_header_c11.c";
    let cxx17 = "../../native/nvidia-shim/tests/common_header_cxx17.cpp";
    println!("cargo:rerun-if-changed={c11}");
    println!("cargo:rerun-if-changed={cxx17}");
    println!("cargo:rerun-if-changed={provider_dir}/ext-provider-abi.v1.h");
    cc::Build::new()
        .file(c11)
        .include(header_dir)
        .include(provider_dir)
        .include(common_dir)
        .flag("-std=c11")
        .flag("-pedantic")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("nvstx_common_header_c11");
    cc::Build::new()
        .cpp(true)
        .file(cxx17)
        .include(header_dir)
        .include(provider_dir)
        .include(common_dir)
        .flag("-std=c++17")
        .warnings(true)
        .warnings_into_errors(true)
        .compile("nvstx_common_header_cxx17");
}
