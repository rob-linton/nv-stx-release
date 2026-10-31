//! The only first-party build script (SEAM-01 §3.14; SEAM-10 §3.13, OD-FFI-07/-18): compiles the layout probe
//! `native/nvidia-shim/tests/layout_probe.c` against the ABI header with `cc`. The probe lives under `native/`
//! because first-party C/C++ lives only there (SEAM-01 INV-WS-02, CT-WS-26). It compiles nothing else; the shim
//! itself is built by CMake and loaded at run time, so Rust builds need no vendor header or library.

fn main() {
    let header_dir = "../../native/nvidia-shim/include";
    let probe = "../../native/nvidia-shim/tests/layout_probe.c";
    println!("cargo:rerun-if-changed={probe}");
    println!("cargo:rerun-if-changed={header_dir}/nvstx_nvidia_shim.h");
    cc::Build::new()
        .file(probe)
        .include(header_dir)
        .flag_if_supported("-std=c11")
        .warnings(true)
        .compile("nvstx_layout_probe");
}
