// WP-M0-09 task 2a (plan D4, V1): the DOCA observation -> nvstx_engine_caps_t mapping, on synthetic observations.
// Pure code, so it runs on every host and under every sanitizer. One case per rule in doca_caps.hpp; every negative
// (ABSENT, PROBE_FAILED, a missing direction) is paired with the positive on the same observation. Zero cases exits 2
// (NO DATA). These results are mapping tests, not vendor evidence: the observation is made up here.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>

#include "doca_caps.hpp"

namespace {

int g_cases = 0, g_failures = 0;
#define CHECK(cond)                                              \
  do {                                                           \
    ++g_cases;                                                   \
    if (!(cond)) {                                               \
      ++g_failures;                                              \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                            \
  } while (0)

using nvstx::doca_caps::Observation;
using nvstx::doca_caps::Query;

Query yes(uint64_t value = 0) {
  Query q;
  q.ran = true;
  q.err = nvstx::doca_caps::kDocaSuccess;
  q.value = value;
  return q;
}
Query no() {
  Query q;
  q.ran = true;
  q.err = nvstx::doca_caps::kDocaNotSupported;
  return q;
}
Query failed(int err = 6 /* DOCA_ERROR_INVALID_VALUE */) {
  Query q;
  q.ran = true;
  q.err = err;
  return q;
}
Query skipped() {
  Query q;
  q.skipped = true;
  return q;
}

// Every query answered "not supported" (limits skipped): the device has none of the engines.
Observation all_absent() {
  Observation o;
  for (Query *q : {&o.ec_create, &o.ec_recover, &o.ec_update, &o.compress_deflate, &o.decompress_deflate,
                   &o.decompress_lz4_block, &o.decompress_lz4_stream, &o.gcm_encrypt, &o.gcm_decrypt, &o.dma_memcpy})
    *q = no();
  for (Query *q : {&o.ec_max_block_size, &o.ec_max_buf_list_len, &o.compress_deflate_max_buf,
                   &o.compress_deflate_max_list, &o.decompress_deflate_max_buf, &o.decompress_deflate_max_list,
                   &o.decompress_lz4_block_max_buf, &o.decompress_lz4_block_max_list, &o.decompress_lz4_stream_max_buf,
                   &o.decompress_lz4_stream_max_list, &o.gcm_encrypt_key256, &o.gcm_encrypt_max_buf,
                   &o.gcm_encrypt_max_list, &o.gcm_decrypt_key256, &o.gcm_decrypt_max_buf, &o.gcm_decrypt_max_list,
                   &o.dma_max_buf, &o.dma_max_list})
    *q = skipped();
  return o;
}

// A BF3-like observation: decompress (DEFLATE, LZ4 block and stream) but no compress; EC encode and decode;
// AES-GCM both directions with 256-bit keys; DMA memcpy. The values are made up, not BF3 facts.
Observation bf3_like() {
  Observation o = all_absent();
  o.ec_create = yes();
  o.ec_recover = yes();
  o.ec_max_block_size = yes(1u << 20);
  o.ec_max_buf_list_len = yes(16);
  o.decompress_deflate = yes();
  o.decompress_deflate_max_buf = yes(2u << 20);
  o.decompress_deflate_max_list = yes(8);
  o.decompress_lz4_block = yes();
  o.decompress_lz4_block_max_buf = yes(1u << 20);  // smaller than DEFLATE's: the engine field takes the minimum
  o.decompress_lz4_block_max_list = yes(4);
  o.decompress_lz4_stream = yes();
  o.decompress_lz4_stream_max_buf = yes(4u << 20);
  o.decompress_lz4_stream_max_list = yes(8);
  o.gcm_encrypt = yes();
  o.gcm_encrypt_key256 = yes();
  o.gcm_encrypt_max_buf = yes(1u << 21);
  o.gcm_encrypt_max_list = yes(1);
  o.gcm_decrypt = yes();
  o.gcm_decrypt_key256 = yes();
  o.gcm_decrypt_max_buf = yes(1u << 21);
  o.gcm_decrypt_max_list = yes(1);
  o.dma_memcpy = yes();
  o.dma_max_buf = yes(1u << 30);
  o.dma_max_list = yes(1);
  std::memcpy(o.vendor_lib_version, "3.5.0098", sizeof("3.5.0098"));
  return o;
}

void do_map(const Observation &o, nvstx_engine_caps_t *c) { nvstx::doca_caps::map(o, c); }
const nvstx_engine_caps_t &kind(const nvstx_engine_caps_t *c, uint32_t k) { return c[k - 1]; }

void test_headers_and_reserved_kinds() {
  nvstx_engine_caps_t c[8];
  do_map(bf3_like(), c);
  for (uint32_t k = 1; k <= 8; ++k) {
    CHECK(c[k - 1].hdr.struct_size == sizeof(nvstx_engine_caps_t) && c[k - 1].hdr.struct_version == 1);
    CHECK(c[k - 1].engine_kind == k && c[k - 1].reserved0 == 0 && c[k - 1].reserved1 == 0);
  }
  // Kinds with no DOCA discovery in task 2a: NOT_IMPLEMENTED and nothing observed.
  for (uint32_t k : {NVSTX_ENGINE_DOCA_RDMA, NVSTX_ENGINE_NIXL, NVSTX_ENGINE_CUOBJ_SERVER, NVSTX_ENGINE_DOCA_SHA}) {
    CHECK(kind(c, k).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
    CHECK(kind(c, k).directions == 0 && kind(c, k).algorithms == 0 && kind(c, k).max_task_bytes == 0);
    CHECK(kind(c, k).vendor_lib_version[0] == '\0');
  }
}

void test_absent_vs_observed() {
  nvstx_engine_caps_t c[8];
  do_map(all_absent(), c);
  for (uint32_t k = 1; k <= 4; ++k) {
    CHECK(kind(c, k).support == NVSTX_SUPPORT_ABSENT);
    CHECK(kind(c, k).directions == 0 && kind(c, k).algorithms == 0 && kind(c, k).max_task_bytes == 0);
  }
  // Paired positive: the same engines observed report NOT_IMPLEMENTED (the shim cannot run them yet), never PRESENT.
  do_map(bf3_like(), c);
  for (uint32_t k = 1; k <= 4; ++k) {
    CHECK(kind(c, k).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
    CHECK(kind(c, k).support != NVSTX_SUPPORT_PRESENT);
    CHECK(kind(c, k).max_outstanding == 0);  // needs a context: unavailable in 2a
    CHECK(kind(c, k).plaintext_exposure == NVSTX_EXPOSURE_ORDINARY_DEVICE_MEMORY);
    CHECK(std::strcmp(kind(c, k).vendor_lib_version, "3.5.0098") == 0);
  }
}

void test_not_run_is_failed_not_absent() {
  // Nothing ran (a backend that forgot every query): PROBE_FAILED, never ABSENT.
  nvstx_engine_caps_t c[8];
  do_map(Observation{}, c);
  for (uint32_t k = 1; k <= 4; ++k) CHECK(kind(c, k).support == NVSTX_SUPPORT_PROBE_FAILED);
  // One limit query of a supported task neither ran nor was skipped: that engine fails, the others do not.
  Observation o = bf3_like();
  o.dma_max_list = Query{};
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).support == NVSTX_SUPPORT_PROBE_FAILED);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).max_task_bytes == 0 && kind(c, NVSTX_ENGINE_DOCA_DMA).directions == 0);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_EC).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  // Paired: the same limit marked skipped leaves the field unavailable (0) and the engine observed.
  o.dma_max_list = skipped();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).max_sge == 0 && kind(c, NVSTX_ENGINE_DOCA_DMA).max_task_bytes == (1u << 30));
}

void test_failed_query_is_probe_failed() {
  nvstx_engine_caps_t c[8];
  Observation o = bf3_like();
  o.decompress_lz4_block = failed();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_PROBE_FAILED);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).directions == 0 && kind(c, NVSTX_ENGINE_DOCA_COMPRESS).algorithms == 0);
  // A failed extra query (LZ4 stream, no algorithm bit) also fails the engine: nothing is reported around a failure.
  o = bf3_like();
  o.decompress_lz4_stream_max_buf = failed(1 /* DOCA_ERROR_UNKNOWN */);
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_PROBE_FAILED);
  // Paired positive: the unmodified observation is reported.
  do_map(bf3_like(), c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
}

void test_compress_directions_and_minimum_limits() {
  nvstx_engine_caps_t c[8];
  do_map(bf3_like(), c);
  const nvstx_engine_caps_t &z = kind(c, NVSTX_ENGINE_DOCA_COMPRESS);
  CHECK(z.directions == NVSTX_DIR_DECOMPRESS);  // compress not observed: no COMPRESS bit (CT-FFI-12 shape)
  CHECK(z.algorithms == 0x3u);                  // LZ4 (block) | DEFLATE; LZ4 stream sets no bit
  CHECK(z.max_task_bytes == (1u << 20) && z.max_sge == 4);  // minimum over the supported tasks
  // Paired: with deflate compress observed, the COMPRESS direction appears.
  Observation o = bf3_like();
  o.compress_deflate = yes();
  o.compress_deflate_max_buf = yes(1u << 22);
  o.compress_deflate_max_list = yes(8);
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).directions == (NVSTX_DIR_COMPRESS | NVSTX_DIR_DECOMPRESS));
  // Only LZ4 stream observed: the engine is observed, but no algorithm bit claims a framing the shim uses.
  o = all_absent();
  o.decompress_lz4_stream = yes();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_ABSENT);
}

void test_ec_and_dma_directions() {
  nvstx_engine_caps_t c[8];
  Observation o = bf3_like();
  o.ec_recover = no();
  do_map(o, c);
  const nvstx_engine_caps_t &ec = kind(c, NVSTX_ENGINE_DOCA_EC);
  CHECK(ec.support == NVSTX_SUPPORT_NOT_IMPLEMENTED && ec.directions == NVSTX_DIR_ENCODE);
  CHECK(ec.algorithms == 0);  // matrix kinds are not observed in 2a: no EC_MATRIX bit is claimed
  CHECK(ec.max_task_bytes == (1u << 20) && ec.max_sge == 16 && ec.max_ec_k == 0 && ec.max_ec_m == 0);
  do_map(bf3_like(), c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_EC).directions == (NVSTX_DIR_ENCODE | NVSTX_DIR_DECODE));
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).directions == (NVSTX_DIR_READ | NVSTX_DIR_WRITE));
}

void test_aes_gcm_key_type() {
  nvstx_engine_caps_t c[8];
  do_map(bf3_like(), c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_AES_GCM).algorithms == (1ull << 8));
  CHECK(kind(c, NVSTX_ENGINE_DOCA_AES_GCM).directions == (NVSTX_DIR_ENCRYPT | NVSTX_DIR_DECRYPT));
  // Neither direction accepts 256-bit keys: the engine is observed, but AES256_GCM is not claimed.
  Observation o = bf3_like();
  o.gcm_encrypt_key256 = no();
  o.gcm_decrypt_key256 = no();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_AES_GCM).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_AES_GCM).algorithms == 0);
  // The key-type query failing is a failed probe, not "no 256-bit keys".
  o.gcm_encrypt_key256 = failed();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_AES_GCM).support == NVSTX_SUPPORT_PROBE_FAILED);
}

void test_limits_clamp_and_zero() {
  nvstx_engine_caps_t c[8];
  Observation o = bf3_like();
  o.dma_max_list = yes(uint64_t{1} << 40);  // wider than max_sge's u32: clamped, never wrapped
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).max_sge == UINT32_MAX);
  o.dma_max_buf = yes(0);  // a zero answer is "unavailable", not "zero-byte tasks"
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).max_task_bytes == 0);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
}

// Task 2b-ii (plan E6): PRESENT only with the engine implemented and both EC tasks observed; never otherwise.
void test_ec_engine_present() {
  nvstx_engine_caps_t c[8];
  Observation o = bf3_like();
  o.ec_engine = true;
  do_map(o, c);
  const nvstx_engine_caps_t &ec = kind(c, NVSTX_ENGINE_DOCA_EC);
  CHECK(ec.support == NVSTX_SUPPORT_PRESENT);
  CHECK(ec.algorithms == (1ull << 17));  // EC_MATRIX_1 = cauchy-gf256-0x11d
  CHECK(ec.max_ec_k == 32 && ec.max_ec_m == 8 && ec.block_size_multiple == 64 && ec.min_alignment == 1);
  CHECK(ec.max_task_bytes == (1u << 20) && ec.directions == (NVSTX_DIR_ENCODE | NVSTX_DIR_DECODE));
  // Other engines are untouched by the flag.
  CHECK(kind(c, NVSTX_ENGINE_DOCA_DMA).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  // Paired: without the flag the same observation stays NOT_IMPLEMENTED (task 2a behaviour).
  o.ec_engine = false;
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_EC).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  // Recover not offered: no PRESENT even with the engine implemented.
  o = bf3_like();
  o.ec_engine = true;
  o.ec_recover = no();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_EC).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  // A failed EC query stays PROBE_FAILED.
  o = bf3_like();
  o.ec_engine = true;
  o.ec_create = failed();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_EC).support == NVSTX_SUPPORT_PROBE_FAILED);
  // No EC at all: ABSENT, not PRESENT.
  o = all_absent();
  o.ec_engine = true;
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_EC).support == NVSTX_SUPPORT_ABSENT);
}

// S0.9 PR B: the decompress engine is PRESENT with only what it runs (LZ4 block, DEFLATE; decompress; one buffer);
// LZ4 stream and compress stay unreported however the device answers.
void test_decompress_engine_present() {
  nvstx_engine_caps_t c[8];
  Observation o = bf3_like();
  o.decompress_engine = true;
  do_map(o, c);
  const nvstx_engine_caps_t &cz = kind(c, NVSTX_ENGINE_DOCA_COMPRESS);
  CHECK(cz.support == NVSTX_SUPPORT_PRESENT);
  CHECK(cz.directions == NVSTX_DIR_DECOMPRESS && cz.algorithms == ((1ull << 0) | (1ull << 1)));
  CHECK(cz.max_task_bytes == (1u << 20) && cz.max_sge == 1);  // the smaller of LZ4 block's and DEFLATE's
  CHECK(kind(c, NVSTX_ENGINE_DOCA_EC).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);  // other engines untouched
  // Paired: without the flag the same observation stays NOT_IMPLEMENTED (task 2a behaviour).
  o.decompress_engine = false;
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  // LZ4 block only: LZ4 alone, its own limit.
  o = bf3_like();
  o.decompress_engine = true;
  o.decompress_deflate = no();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_PRESENT);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).algorithms == (1ull << 0));
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).max_task_bytes == (1u << 20));
  // Compress offered too: still decompress only (the engine runs no compress task).
  o = bf3_like();
  o.decompress_engine = true;
  o.compress_deflate = yes();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).directions == NVSTX_DIR_DECOMPRESS);
  // Compress and LZ4 stream offered, but neither decompress task the engine runs: observed, so NOT_IMPLEMENTED, never
  // PRESENT. (LZ4 stream alone maps to ABSENT: the 2a map counts it as a query, not a task.)
  o = all_absent();
  o.decompress_engine = true;
  o.compress_deflate = yes();
  o.decompress_lz4_stream = yes();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  // A failed compress query stays PROBE_FAILED.
  o = bf3_like();
  o.decompress_engine = true;
  o.decompress_lz4_block = failed();
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_PROBE_FAILED);
  // No compress engine at all: ABSENT.
  o = all_absent();
  o.decompress_engine = true;
  do_map(o, c);
  CHECK(kind(c, NVSTX_ENGINE_DOCA_COMPRESS).support == NVSTX_SUPPORT_ABSENT);
}

}  // namespace

int main() {
  test_headers_and_reserved_kinds();
  test_absent_vs_observed();
  test_not_run_is_failed_not_absent();
  test_failed_query_is_probe_failed();
  test_compress_directions_and_minimum_limits();
  test_ec_and_dma_directions();
  test_aes_gcm_key_type();
  test_limits_clamp_and_zero();
  test_ec_engine_present();
  test_decompress_engine_present();
  std::printf("doca_caps_tests cases=%d failures=%d\n", g_cases, g_failures);
  if (g_cases == 0) return 2;
  return g_failures == 0 ? 0 : 1;
}
