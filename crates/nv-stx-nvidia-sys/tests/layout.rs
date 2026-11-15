//! CT-FFI-01 (layout part, SEAM-10 §3.13; plan R3): every size and member offset of the bindgen types equals what the
//! C compiler computes for `native/nvidia-shim/include/nvstx_nvidia_shim.h` (`native/nvidia-shim/tests/
//! layout_probe.c`, built by build.rs). The C compiler is the independent oracle; the golden `schemas/ffi/nvstx-shim-abi.v1.layout.json`
//! arrives with the task 7 freeze.
// SEAM-01 INV-WS-05: a test target of nv-stx-nvidia-sys, whose every module is allowlisted
// (schemas/workspace/unsafe-allowlist.toml); the unsafe here reads the probe's static table only.
#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::mem::{offset_of, size_of};

use nv_stx_nvidia_sys::bindings_v1::*;

#[repr(C)]
struct LayoutEntry {
    name: *const std::ffi::c_char,
    value: usize,
}

unsafe extern "C" {
    fn nvstx_layout_probe_entries(count: *mut usize) -> *const LayoutEntry;
}

/// The same token list as native/nvidia-shim/tests/layout_probe.c.
macro_rules! layout {
    ($($kind:ident ( $($arg:tt)* )),* $(,)?) => {
        vec![$(layout!(@one $kind ($($arg)*))),*]
    };
    (@one S ($t:ident)) => { (format!("sizeof {}", stringify!($t)), size_of::<$t>()) };
    (@one O ($t:ident, $f:ident)) => { (format!("{}.{}", stringify!($t), stringify!($f)), offset_of!($t, $f)) };
}

fn rust_layout() -> Vec<(String, usize)> {
    layout![
        S(nvstx_hdr_t),
        O(nvstx_hdr_t, struct_size),
        O(nvstx_hdr_t, struct_version),
        O(nvstx_hdr_t, required_flags),
        S(nvstx_handle_t),
        O(nvstx_handle_t, raw),
        S(nvstx_error_detail_t),
        O(nvstx_error_detail_t, struct_size),
        O(nvstx_error_detail_t, struct_version),
        O(nvstx_error_detail_t, vendor_code),
        O(nvstx_error_detail_t, vendor_component),
        O(nvstx_error_detail_t, message_id),
        O(nvstx_error_detail_t, message),
        S(nvstx_name_t),
        O(nvstx_name_t, name),
        S(nvstx_ctx_config_t),
        O(nvstx_ctx_config_t, hdr),
        O(nvstx_ctx_config_t, flags),
        O(nvstx_ctx_config_t, max_devices),
        O(nvstx_ctx_config_t, max_regions),
        O(nvstx_ctx_config_t, max_engines),
        O(nvstx_ctx_config_t, max_keys),
        O(nvstx_ctx_config_t, max_peers),
        O(nvstx_ctx_config_t, log_ring_entries),
        O(nvstx_ctx_config_t, reserved),
        O(nvstx_ctx_config_t, fault_seed),
        S(nvstx_engine_config_t),
        O(nvstx_engine_config_t, hdr),
        O(nvstx_engine_config_t, max_outstanding),
        O(nvstx_engine_config_t, completion_ring),
        O(nvstx_engine_config_t, backend_id),
        O(nvstx_engine_config_t, flags),
        O(nvstx_engine_config_t, endpoint_family),
        O(nvstx_engine_config_t, endpoint_port),
        O(nvstx_engine_config_t, reserved1),
        O(nvstx_engine_config_t, endpoint_addr),
        S(nvstx_fence_result_t),
        O(nvstx_fence_result_t, hdr),
        O(nvstx_fence_result_t, outcome),
        O(nvstx_fence_result_t, tasks_synthesized),
        O(nvstx_fence_result_t, quarantined_bytes),
        O(nvstx_fence_result_t, reserved),
        S(nvstx_counter_t),
        O(nvstx_counter_t, id),
        O(nvstx_counter_t, unit),
        O(nvstx_counter_t, value),
        O(nvstx_counter_t, flags),
        O(nvstx_counter_t, reserved),
        S(nvstx_log_record_t),
        O(nvstx_log_record_t, struct_size),
        O(nvstx_log_record_t, level),
        O(nvstx_log_record_t, component),
        O(nvstx_log_record_t, message_id),
        O(nvstx_log_record_t, seq),
        O(nvstx_log_record_t, text),
        S(nvstx_build_info_t),
        O(nvstx_build_info_t, hdr),
        O(nvstx_build_info_t, abi_major),
        O(nvstx_build_info_t, abi_minor),
        O(nvstx_build_info_t, build_flags),
        O(nvstx_build_info_t, tree_digest),
        O(nvstx_build_info_t, vendor_pins_digest),
        O(nvstx_build_info_t, seam_version),
        O(nvstx_build_info_t, vendor_profile),
        O(nvstx_build_info_t, compiler),
        O(nvstx_build_info_t, reserved),
        S(nvstx_dev_info_t),
        O(nvstx_dev_info_t, hdr),
        O(nvstx_dev_info_t, name),
        O(nvstx_dev_info_t, pci_bdf),
        O(nvstx_dev_info_t, fw_version),
        O(nvstx_dev_info_t, psid),
        O(nvstx_dev_info_t, part_number),
        O(nvstx_dev_info_t, link_layer),
        O(nvstx_dev_info_t, flags),
        O(nvstx_dev_info_t, reserved),
        S(nvstx_engine_caps_t),
        O(nvstx_engine_caps_t, hdr),
        O(nvstx_engine_caps_t, engine_kind),
        O(nvstx_engine_caps_t, support),
        O(nvstx_engine_caps_t, directions),
        O(nvstx_engine_caps_t, reserved0),
        O(nvstx_engine_caps_t, algorithms),
        O(nvstx_engine_caps_t, max_task_bytes),
        O(nvstx_engine_caps_t, max_sge),
        O(nvstx_engine_caps_t, max_outstanding),
        O(nvstx_engine_caps_t, max_ec_k),
        O(nvstx_engine_caps_t, max_ec_m),
        O(nvstx_engine_caps_t, min_alignment),
        O(nvstx_engine_caps_t, block_size_multiple),
        O(nvstx_engine_caps_t, max_token_len),
        O(nvstx_engine_caps_t, max_aad_len),
        O(nvstx_engine_caps_t, limit_source),
        O(nvstx_engine_caps_t, plaintext_exposure),
        O(nvstx_engine_caps_t, vendor_lib_version),
        O(nvstx_engine_caps_t, reserved1),
        S(nvstx_range_t),
        O(nvstx_range_t, region),
        O(nvstx_range_t, offset),
        O(nvstx_range_t, length),
        S(nvstx_params_ec_t),
        O(nvstx_params_ec_t, k),
        O(nvstx_params_ec_t, m),
        O(nvstx_params_ec_t, block_size),
        O(nvstx_params_ec_t, matrix_kind),
        O(nvstx_params_ec_t, reserved),
        O(nvstx_params_ec_t, present_mask),
        O(nvstx_params_ec_t, target_mask),
        S(nvstx_params_compress_t),
        O(nvstx_params_compress_t, codec),
        O(nvstx_params_compress_t, reserved),
        O(nvstx_params_compress_t, expected_out),
        S(nvstx_params_aead_t),
        O(nvstx_params_aead_t, aad),
        O(nvstx_params_aead_t, aad_len),
        O(nvstx_params_aead_t, reserved),
        O(nvstx_params_aead_t, iv),
        O(nvstx_params_aead_t, tag_in),
        O(nvstx_params_aead_t, reserved2),
        S(nvstx_params_nixl_t),
        O(nvstx_params_nixl_t, remote_blob),
        O(nvstx_params_nixl_t, remote_blob_len),
        O(nvstx_params_nixl_t, reserved),
        O(nvstx_params_nixl_t, remote_offset),
        S(nvstx_params_cuobj_t),
        O(nvstx_params_cuobj_t, token),
        O(nvstx_params_cuobj_t, token_len),
        O(nvstx_params_cuobj_t, reserved),
        O(nvstx_params_cuobj_t, remote_offset),
        O(nvstx_params_cuobj_t, length),
        S(nvstx_op_params_t),
        O(nvstx_op_params_t, ec),
        O(nvstx_op_params_t, compress),
        O(nvstx_op_params_t, aead),
        O(nvstx_op_params_t, nixl),
        O(nvstx_op_params_t, cuobj),
        O(nvstx_op_params_t, raw),
        S(nvstx_op_t),
        O(nvstx_op_t, hdr),
        O(nvstx_op_t, op_kind),
        O(nvstx_op_t, op_flags),
        O(nvstx_op_t, correlation_id),
        O(nvstx_op_t, owner_tag),
        O(nvstx_op_t, key),
        O(nvstx_op_t, peer),
        O(nvstx_op_t, src),
        O(nvstx_op_t, dst),
        O(nvstx_op_t, n_src),
        O(nvstx_op_t, n_dst),
        O(nvstx_op_t, params),
        S(nvstx_completion_t),
        O(nvstx_completion_t, struct_size),
        O(nvstx_completion_t, struct_version),
        O(nvstx_completion_t, task),
        O(nvstx_completion_t, correlation_id),
        O(nvstx_completion_t, status),
        O(nvstx_completion_t, flags),
        O(nvstx_completion_t, vendor_code),
        O(nvstx_completion_t, vendor_component),
        O(nvstx_completion_t, reserved0),
        O(nvstx_completion_t, bytes_out),
        O(nvstx_completion_t, reserved1),
        O(nvstx_completion_t, tag),
        S(nvstx_api_v1_t),
        O(nvstx_api_v1_t, struct_size),
        O(nvstx_api_v1_t, reserved),
        O(nvstx_api_v1_t, build_info),
        O(nvstx_api_v1_t, ctx_create),
        O(nvstx_api_v1_t, ctx_destroy),
        O(nvstx_api_v1_t, dev_enumerate),
        O(nvstx_api_v1_t, dev_open),
        O(nvstx_api_v1_t, dev_capabilities),
        O(nvstx_api_v1_t, dev_counters),
        O(nvstx_api_v1_t, dev_fence),
        O(nvstx_api_v1_t, dev_close),
        O(nvstx_api_v1_t, region_register),
        O(nvstx_api_v1_t, region_deregister),
        O(nvstx_api_v1_t, region_rekey),
        O(nvstx_api_v1_t, region_relabel),
        O(nvstx_api_v1_t, region_export),
        O(nvstx_api_v1_t, key_create),
        O(nvstx_api_v1_t, key_destroy),
        O(nvstx_api_v1_t, engine_open),
        O(nvstx_api_v1_t, engine_close),
        O(nvstx_api_v1_t, peer_load),
        O(nvstx_api_v1_t, peer_unload),
        O(nvstx_api_v1_t, submit),
        O(nvstx_api_v1_t, poll),
        O(nvstx_api_v1_t, event_fd),
        O(nvstx_api_v1_t, cancel),
        O(nvstx_api_v1_t, engine_fence),
        O(nvstx_api_v1_t, log_drain),
        O(nvstx_api_v1_t, debug_snapshot),
    ]
}

fn c_layout() -> BTreeMap<String, usize> {
    let mut count = 0usize;
    // SAFETY: ownership: the probe returns a pointer to its own static array, never freed;
    // bounds: the probe writes `count` and the array has exactly `count` entries;
    // aliasing: the array is immutable static data, nothing writes it;
    // lifetime: static, valid for the whole test process.
    let entries = unsafe { nvstx_layout_probe_entries(&mut count) };
    assert!(
        !entries.is_null() && count > 0,
        "NO DATA: the probe returned no entries"
    );
    // SAFETY: ownership: borrowed from the probe's static array; bounds: `count` entries, as above;
    // aliasing: shared read-only view of immutable data; lifetime: static.
    let slice = unsafe { std::slice::from_raw_parts(entries, count) };
    slice
        .iter()
        .map(|e| {
            // SAFETY: ownership: string literal in the probe's static data; bounds: NUL-terminated by the C compiler;
            // aliasing: immutable; lifetime: static.
            let name = unsafe { CStr::from_ptr(e.name) };
            (name.to_string_lossy().into_owned(), e.value)
        })
        .collect()
}

/// Compares the two layouts; Ok(number of entries checked) or the first difference.
fn compare(rust: &[(String, usize)], c: &BTreeMap<String, usize>) -> Result<usize, String> {
    if rust.len() != c.len() {
        return Err(format!(
            "entry lists differ in length: Rust {} C {}",
            rust.len(),
            c.len()
        ));
    }
    for (name, value) in rust {
        match c.get(name) {
            None => return Err(format!("C probe has no entry {name}")),
            Some(expected) if expected != value => {
                return Err(format!("{name}: Rust {value} != C {expected}"));
            }
            Some(_) => {}
        }
    }
    Ok(rust.len())
}

#[test]
fn ct_ffi_01_rust_layout_equals_the_c_compiler() {
    assert_eq!(
        compare(&rust_layout(), &c_layout()),
        Ok(193), // ABI 1.1: + endpoint_family, endpoint_port, reserved1, endpoint_addr
        "regenerate both lists from the header if the count changed"
    );
}

#[test]
fn layout_comparison_detects_a_changed_offset_and_a_missing_entry() {
    // Falsification of the comparator: one moved field and one dropped entry must each be reported.
    let rust = rust_layout();
    let mut moved = c_layout();
    *moved.get_mut("nvstx_op_t.params").expect("entry") += 8;
    assert_eq!(
        compare(&rust, &moved),
        Err("nvstx_op_t.params: Rust 80 != C 88".to_string())
    );
    let mut dropped = c_layout();
    dropped.remove("nvstx_completion_t.bytes_out");
    assert!(compare(&rust, &dropped).is_err());
}

#[test]
fn stated_sizes_hold_on_the_rust_side() {
    // The sizes SEAM-10 states (§3.3-§3.8), independent of the C probe (paired with the probe test above).
    assert_eq!(size_of::<nvstx_hdr_t>(), 16);
    assert_eq!(size_of::<nvstx_error_detail_t>(), 120);
    assert_eq!(size_of::<nvstx_ctx_config_t>(), 56);
    assert_eq!(size_of::<nvstx_build_info_t>(), 256);
    assert_eq!(size_of::<nvstx_op_t>(), 272);
    assert_eq!(offset_of!(nvstx_op_t, params), 80);
    assert_eq!(size_of::<nvstx_completion_t>(), 80);
    assert_eq!(offset_of!(nvstx_completion_t, bytes_out), 48);
    assert_eq!(size_of::<nvstx_api_v1_t>(), 8 + 27 * size_of::<usize>());
    // ABI 1.1 (S0.9 task 3): the engine config grew by the cuObject endpoint, after the 1.0 fields (§3.3 growth).
    assert_eq!(size_of::<nvstx_engine_config_t>(), 56);
    assert_eq!(
        offset_of!(nvstx_engine_config_t, endpoint_family),
        NVSTX_ENGINE_CONFIG_SIZE_V1_0 as usize
    );
    assert_eq!(offset_of!(nvstx_engine_config_t, endpoint_addr), 40);
    assert_eq!(NVSTX_SHIM_ABI_MINOR, 1);
}
