/* Layout probe (SEAM-10 §3.13; plan R3): the C compiler's sizeof/offsetof for every struct and member of the ABI
 * header, compiled by crates/nv-stx-nvidia-sys/build.rs with `cc` (it lives here, under native/, because first-party
 * C/C++ lives only in native/nvidia-shim: SEAM-01 INV-WS-02, CT-WS-26). crates/nv-stx-nvidia-sys/tests/layout.rs
 * compares each entry with Rust's size_of/offset_of! on the bindgen types, so the C compiler is the independent
 * oracle for the Rust layout. The entry list is generated from the header's field declarations and is identical,
 * token for token, to the list in tests/layout.rs. */
#include <stddef.h>

#include "nvstx_nvidia_shim.h"

typedef struct nvstx_layout_entry {
  const char *name;
  size_t value;
} nvstx_layout_entry;

#define S(t) {"sizeof " #t, sizeof(t)}
#define O(t, f) {#t "." #f, offsetof(t, f)}

static const nvstx_layout_entry kEntries[] = {
 S(nvstx_hdr_t),  O(nvstx_hdr_t, struct_size),  O(nvstx_hdr_t, struct_version),  O(nvstx_hdr_t, required_flags),
 S(nvstx_handle_t),  O(nvstx_handle_t, raw),
 S(nvstx_error_detail_t),  O(nvstx_error_detail_t, struct_size),  O(nvstx_error_detail_t, struct_version),
 O(nvstx_error_detail_t, vendor_code),  O(nvstx_error_detail_t, vendor_component),  O(nvstx_error_detail_t, message_id),
 O(nvstx_error_detail_t, message),
 S(nvstx_name_t),  O(nvstx_name_t, name),
 S(nvstx_ctx_config_t),  O(nvstx_ctx_config_t, hdr),  O(nvstx_ctx_config_t, flags),  O(nvstx_ctx_config_t, max_devices),
 O(nvstx_ctx_config_t, max_regions),  O(nvstx_ctx_config_t, max_engines),  O(nvstx_ctx_config_t, max_keys),
 O(nvstx_ctx_config_t, max_peers),  O(nvstx_ctx_config_t, log_ring_entries),  O(nvstx_ctx_config_t, reserved),
 O(nvstx_ctx_config_t, fault_seed),
 S(nvstx_engine_config_t),  O(nvstx_engine_config_t, hdr),  O(nvstx_engine_config_t, max_outstanding),
 O(nvstx_engine_config_t, completion_ring),  O(nvstx_engine_config_t, backend_id),  O(nvstx_engine_config_t, flags),
 O(nvstx_engine_config_t, endpoint_family),  O(nvstx_engine_config_t, endpoint_port),
 O(nvstx_engine_config_t, reserved1),  O(nvstx_engine_config_t, endpoint_addr),
 S(nvstx_fence_result_t),  O(nvstx_fence_result_t, hdr),  O(nvstx_fence_result_t, outcome),
 O(nvstx_fence_result_t, tasks_synthesized),  O(nvstx_fence_result_t, quarantined_bytes),
 O(nvstx_fence_result_t, reserved),
 S(nvstx_counter_t),  O(nvstx_counter_t, id),  O(nvstx_counter_t, unit),  O(nvstx_counter_t, value),
 O(nvstx_counter_t, flags),  O(nvstx_counter_t, reserved),
 S(nvstx_log_record_t),  O(nvstx_log_record_t, struct_size),  O(nvstx_log_record_t, level),
 O(nvstx_log_record_t, component),  O(nvstx_log_record_t, message_id),  O(nvstx_log_record_t, seq),
 O(nvstx_log_record_t, text),
 S(nvstx_build_info_t),  O(nvstx_build_info_t, hdr),  O(nvstx_build_info_t, abi_major),  O(nvstx_build_info_t, abi_minor),
 O(nvstx_build_info_t, build_flags),  O(nvstx_build_info_t, tree_digest),  O(nvstx_build_info_t, vendor_pins_digest),
 O(nvstx_build_info_t, seam_version),  O(nvstx_build_info_t, vendor_profile),  O(nvstx_build_info_t, compiler),
 O(nvstx_build_info_t, reserved),
 S(nvstx_dev_info_t),  O(nvstx_dev_info_t, hdr),  O(nvstx_dev_info_t, name),  O(nvstx_dev_info_t, pci_bdf),
 O(nvstx_dev_info_t, fw_version),  O(nvstx_dev_info_t, psid),  O(nvstx_dev_info_t, part_number),
 O(nvstx_dev_info_t, link_layer),  O(nvstx_dev_info_t, flags),  O(nvstx_dev_info_t, reserved),
 S(nvstx_engine_caps_t),  O(nvstx_engine_caps_t, hdr),  O(nvstx_engine_caps_t, engine_kind),
 O(nvstx_engine_caps_t, support),  O(nvstx_engine_caps_t, directions),  O(nvstx_engine_caps_t, reserved0),
 O(nvstx_engine_caps_t, algorithms),  O(nvstx_engine_caps_t, max_task_bytes),  O(nvstx_engine_caps_t, max_sge),
 O(nvstx_engine_caps_t, max_outstanding),  O(nvstx_engine_caps_t, max_ec_k),  O(nvstx_engine_caps_t, max_ec_m),
 O(nvstx_engine_caps_t, min_alignment),  O(nvstx_engine_caps_t, block_size_multiple),
 O(nvstx_engine_caps_t, max_token_len),  O(nvstx_engine_caps_t, max_aad_len),  O(nvstx_engine_caps_t, limit_source),
 O(nvstx_engine_caps_t, plaintext_exposure),  O(nvstx_engine_caps_t, vendor_lib_version),
 O(nvstx_engine_caps_t, reserved1),
 S(nvstx_range_t),  O(nvstx_range_t, region),  O(nvstx_range_t, offset),  O(nvstx_range_t, length),
 S(nvstx_params_ec_t),  O(nvstx_params_ec_t, k),  O(nvstx_params_ec_t, m),  O(nvstx_params_ec_t, block_size),
 O(nvstx_params_ec_t, matrix_kind),  O(nvstx_params_ec_t, reserved),  O(nvstx_params_ec_t, present_mask),
 O(nvstx_params_ec_t, target_mask),
 S(nvstx_params_compress_t),  O(nvstx_params_compress_t, codec),  O(nvstx_params_compress_t, reserved),
 O(nvstx_params_compress_t, expected_out),
 S(nvstx_params_aead_t),  O(nvstx_params_aead_t, aad),  O(nvstx_params_aead_t, aad_len),
 O(nvstx_params_aead_t, reserved),  O(nvstx_params_aead_t, iv),  O(nvstx_params_aead_t, tag_in),
 O(nvstx_params_aead_t, reserved2),
 S(nvstx_params_nixl_t),  O(nvstx_params_nixl_t, remote_blob),  O(nvstx_params_nixl_t, remote_blob_len),
 O(nvstx_params_nixl_t, reserved),  O(nvstx_params_nixl_t, remote_offset),
 S(nvstx_params_cuobj_t),  O(nvstx_params_cuobj_t, token),  O(nvstx_params_cuobj_t, token_len),
 O(nvstx_params_cuobj_t, reserved),  O(nvstx_params_cuobj_t, remote_offset),  O(nvstx_params_cuobj_t, length),
 S(nvstx_op_params_t),  O(nvstx_op_params_t, ec),  O(nvstx_op_params_t, compress),  O(nvstx_op_params_t, aead),
 O(nvstx_op_params_t, nixl),  O(nvstx_op_params_t, cuobj),  O(nvstx_op_params_t, raw),
 S(nvstx_op_t),  O(nvstx_op_t, hdr),  O(nvstx_op_t, op_kind),  O(nvstx_op_t, op_flags),  O(nvstx_op_t, correlation_id),
 O(nvstx_op_t, owner_tag),  O(nvstx_op_t, key),  O(nvstx_op_t, peer),  O(nvstx_op_t, src),  O(nvstx_op_t, dst),
 O(nvstx_op_t, n_src),  O(nvstx_op_t, n_dst),  O(nvstx_op_t, params),
 S(nvstx_completion_t),  O(nvstx_completion_t, struct_size),  O(nvstx_completion_t, struct_version),
 O(nvstx_completion_t, task),  O(nvstx_completion_t, correlation_id),  O(nvstx_completion_t, status),
 O(nvstx_completion_t, flags),  O(nvstx_completion_t, vendor_code),  O(nvstx_completion_t, vendor_component),
 O(nvstx_completion_t, reserved0),  O(nvstx_completion_t, bytes_out),  O(nvstx_completion_t, reserved1),
 O(nvstx_completion_t, tag),
 S(nvstx_api_v1_t),  O(nvstx_api_v1_t, struct_size),  O(nvstx_api_v1_t, reserved),  O(nvstx_api_v1_t, build_info),
 O(nvstx_api_v1_t, ctx_create),  O(nvstx_api_v1_t, ctx_destroy),  O(nvstx_api_v1_t, dev_enumerate),
 O(nvstx_api_v1_t, dev_open),  O(nvstx_api_v1_t, dev_capabilities),  O(nvstx_api_v1_t, dev_counters),
 O(nvstx_api_v1_t, dev_fence),  O(nvstx_api_v1_t, dev_close),  O(nvstx_api_v1_t, region_register),
 O(nvstx_api_v1_t, region_deregister),  O(nvstx_api_v1_t, region_rekey),  O(nvstx_api_v1_t, region_relabel),
 O(nvstx_api_v1_t, region_export),  O(nvstx_api_v1_t, key_create),  O(nvstx_api_v1_t, key_destroy),
 O(nvstx_api_v1_t, engine_open),  O(nvstx_api_v1_t, engine_close),  O(nvstx_api_v1_t, peer_load),
 O(nvstx_api_v1_t, peer_unload),  O(nvstx_api_v1_t, submit),  O(nvstx_api_v1_t, poll),  O(nvstx_api_v1_t, event_fd),
 O(nvstx_api_v1_t, cancel),  O(nvstx_api_v1_t, engine_fence),  O(nvstx_api_v1_t, log_drain),
 O(nvstx_api_v1_t, debug_snapshot),
};

const nvstx_layout_entry *nvstx_layout_probe_entries(size_t *count) {
  *count = sizeof kEntries / sizeof kEntries[0];
  return kEntries;
}
