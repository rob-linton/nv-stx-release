// DOCA observation -> nvstx_engine_caps_t mapping (WP-M0-09 task 2a, plan D4). Pure: no DOCA include, so it builds
// and is unit-tested on every host (tests/doca_caps_tests.cpp). backend_doca.cpp fills an Observation from the DOCA
// capability queries (doca_devinfo only: no device open, no context) and calls map().
//
// SEAM-10 INV-FFI-14: the report states only what was observed. A query that failed makes its engine
// PROBE_FAILED; a field with no query stays 0 or empty (unavailable), never guessed (§3.12).
// SEAM-10 INV-FFI-23: what map() fills is a runtime observation of the queried device (the probe labels it
// runtime_observed), never hardware-measured evidence.
#pragma once
#include <cstdint>

#include "nvstx_nvidia_shim.h"

namespace nvstx {
namespace doca_caps {

// The DOCA error codes the mapping distinguishes (doca_error.h:38-44, DOCA 3.5.0098). The capability queries return
// DOCA_SUCCESS when the device supports the task and DOCA_ERROR_NOT_SUPPORTED when it does not (for example
// doca_erasure_coding.h:322-326); any other code is a failed query.
constexpr int kDocaSuccess = 0;
constexpr int kDocaNotSupported = 4;

// One DOCA query: whether it ran, its doca_error_t, and the value a limit query wrote. `skipped` marks a query the
// backend deliberately did not run (a limit or key-type query of a task the device does not support) and reads as
// No; a query that neither ran nor was skipped reads as Failed, so a forgotten query can never look like "absent".
struct Query {
  bool ran = false;
  bool skipped = false;
  int err = -1;
  uint64_t value = 0;
};

enum class Answer { Yes, No, Failed };
Answer answer(const Query &q) noexcept;

struct Observation {
  // EC (doca_erasure_coding.h): create = ENCODE, recover = DECODE; update has no §3.12 direction.
  Query ec_create, ec_recover, ec_update, ec_max_block_size, ec_max_buf_list_len;
  // COMPRESS (doca_compress.h). LZ4 stream is recorded by the probe but sets no algorithm bit: the shim's LZ4 codec
  // is the block framing (OD-FFI-15 default).
  Query compress_deflate, compress_deflate_max_buf, compress_deflate_max_list;
  Query decompress_deflate, decompress_deflate_max_buf, decompress_deflate_max_list;
  Query decompress_lz4_block, decompress_lz4_block_max_buf, decompress_lz4_block_max_list;
  Query decompress_lz4_stream, decompress_lz4_stream_max_buf, decompress_lz4_stream_max_list;
  // AES-GCM (doca_aes_gcm.h); key256_* = is_key_type_supported(DOCA_AES_GCM_KEY_256).
  Query gcm_encrypt, gcm_encrypt_key256, gcm_encrypt_max_buf, gcm_encrypt_max_list;
  Query gcm_decrypt, gcm_decrypt_key256, gcm_decrypt_max_buf, gcm_decrypt_max_list;
  // DMA (doca_dma.h).
  Query dma_memcpy, dma_max_buf, dma_max_list;
  // doca_version_runtime(), already length-checked by the caller: empty means unavailable.
  char vendor_lib_version[32] = {};
  // Task 2b-ii (plan E6): the build implements the EC engine. Not an observation: set by the backend.
  bool ec_engine = false;
  // WP-M0-09 task 2 (S0.9 PR B): the build implements the decompress engine (LZ4 block and raw DEFLATE). Not an
  // observation: set by the backend.
  bool decompress_engine = false;
};

// Fills one nvstx_engine_caps_t per engine kind 1..8, in kind order. Rules (plan D4):
//  - any task or limit query of the kind Failed            -> PROBE_FAILED (nothing else filled)
//  - no task query of the kind answered Yes                -> ABSENT
//  - at least one task Yes                                 -> NOT_IMPLEMENTED (the shim cannot run it yet), with the
//    observed directions, algorithms and limits; a limit query answering No leaves the field 0 (unavailable)
//  - kinds 5..8 (RDMA, NIXL, CUOBJ_SERVER, SHA)            -> NOT_IMPLEMENTED, nothing observed
//  - max_outstanding is 0 for every kind: its DOCA queries take a context (task 2a opens none)
//  - task 2b-ii: with `ec_engine` set and both the create and recover tasks observed, EC is PRESENT with the shim's
//    raw matrix kind cauchy-gf256-0x11d (algorithms bit 17), the shim's k/m limits (32/8) and block granularity
//    64 bytes (shim choices: DOCA's own alignment and k/m limits have no devinfo query; qualify in M0). PRESENT is
//    not qualification: vendor-pins.toml keeps matrix_kinds = "qualify-in-M0", so the report says
//    present_unqualified and production never uses it (SEAM-10 §3.12)
//  - S0.9 PR B: with `decompress_engine` set and the LZ4 block or the DEFLATE decompress task observed, COMPRESS is
//    PRESENT with direction DECOMPRESS only (the shim never runs COMPRESS on BF3, §3.7), the algorithm bits of the
//    observed decompress tasks only (LZ4 = the block task; LZ4 stream sets no bit, OD-FFI-15), max_task_bytes the
//    smaller of their observed max buffer sizes, and max_sge 1 (the shim submits one source and one destination
//    buffer). vendor-pins.toml pins fence_proof none (not vendor-documented), so the report says present_unqualified
void map(const Observation &o, nvstx_engine_caps_t *out8) noexcept;

}  // namespace doca_caps
}  // namespace nvstx
