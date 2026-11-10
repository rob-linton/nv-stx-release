// DOCA observation -> nvstx_engine_caps_t mapping (WP-M0-09 task 2a, plan D4). See doca_caps.hpp.
#include "doca_caps.hpp"

#include <cstring>

#include "codec.hpp"
#include <initializer_list>

namespace nvstx {
namespace doca_caps {

Answer answer(const Query &q) noexcept {
  if (!q.ran) return q.skipped ? Answer::No : Answer::Failed;
  if (q.err == kDocaSuccess) return Answer::Yes;
  if (q.err == kDocaNotSupported) return Answer::No;
  return Answer::Failed;
}

namespace {

// One task of an engine: its support query, the direction and algorithm it adds, and its limit queries.
struct TaskSpec {
  const Query *supported;
  uint32_t direction;
  uint64_t algorithm;
  const Query *max_buf;   // may be null (no query for the task)
  const Query *max_list;  // may be null
};

void header(nvstx_engine_caps_t &c, uint32_t kind) noexcept {
  std::memset(&c, 0, sizeof c);
  c.hdr.struct_size = sizeof c;
  c.hdr.struct_version = 1;
  c.engine_kind = kind;
  c.support = NVSTX_SUPPORT_NOT_IMPLEMENTED;
}

bool any_failed(std::initializer_list<const Query *> qs) noexcept {
  for (const Query *q : qs)
    if (q != nullptr && answer(*q) == Answer::Failed) return true;
  return false;
}

// Smallest observed value over the supported tasks (the engine field is one number for every task kind).
void take_min(uint64_t *field, const Query *q) noexcept {
  if (q == nullptr || answer(*q) != Answer::Yes || q->value == 0) return;
  if (*field == 0 || q->value < *field) *field = q->value;
}

void fill(nvstx_engine_caps_t &c, const Observation &o, std::initializer_list<TaskSpec> tasks,
          std::initializer_list<const Query *> extra) noexcept {
  for (const TaskSpec &t : tasks)
    if (any_failed({t.supported, t.max_buf, t.max_list})) {
      c.support = NVSTX_SUPPORT_PROBE_FAILED;
      return;
    }
  if (any_failed(extra)) {
    c.support = NVSTX_SUPPORT_PROBE_FAILED;
    return;
  }
  bool any = false;
  uint64_t max_buf = 0, max_list = 0;
  for (const TaskSpec &t : tasks) {
    if (answer(*t.supported) != Answer::Yes) continue;
    any = true;
    c.directions |= t.direction;
    c.algorithms |= t.algorithm;
    take_min(&max_buf, t.max_buf);
    take_min(&max_list, t.max_list);
  }
  if (!any) {
    c.support = NVSTX_SUPPORT_ABSENT;
    c.directions = 0;
    c.algorithms = 0;
    return;
  }
  c.support = NVSTX_SUPPORT_NOT_IMPLEMENTED;
  c.max_task_bytes = max_buf;
  c.max_sge = max_list > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(max_list);
  c.max_outstanding = 0;  // needs a DOCA context (plan §1)
  c.limit_source = 0;     // every filled limit was queried, none taken from vendor-pins.toml
  c.plaintext_exposure = NVSTX_EXPOSURE_ORDINARY_DEVICE_MEMORY;
  std::memcpy(c.vendor_lib_version, o.vendor_lib_version, sizeof c.vendor_lib_version);
  c.vendor_lib_version[sizeof c.vendor_lib_version - 1] = '\0';
}

constexpr uint64_t kAlgLz4 = 1ull << 0;      // §3.12: LZ4=bit0
constexpr uint64_t kAlgDeflate = 1ull << 1;  // DEFLATE=bit1
constexpr uint64_t kAlgAes256Gcm = 1ull << 8;

}  // namespace

void map(const Observation &o, nvstx_engine_caps_t *out8) noexcept {
  for (uint32_t k = 1; k <= 8; ++k) header(out8[k - 1], k);

  // EC: matrix kinds stay unobserved (vendor-pins.toml real profile: matrix_kinds = "qualify-in-M0", CT-FFI-23), so
  // no EC_MATRIX bit is set; max_ec_k/m, min_alignment and block_size_multiple have no devinfo query.
  nvstx_engine_caps_t &ec = out8[NVSTX_ENGINE_DOCA_EC - 1];
  fill(ec, o,
       {{&o.ec_create, NVSTX_DIR_ENCODE, 0, &o.ec_max_block_size, &o.ec_max_buf_list_len},
        {&o.ec_recover, NVSTX_DIR_DECODE, 0, &o.ec_max_block_size, &o.ec_max_buf_list_len}},
       {&o.ec_update});
  // Task 2b-ii (plan E6): the engine is implemented, and the device offers both tasks.
  if (o.ec_engine && ec.support == NVSTX_SUPPORT_NOT_IMPLEMENTED && answer(o.ec_create) == Answer::Yes &&
      answer(o.ec_recover) == Answer::Yes) {
    ec.support = NVSTX_SUPPORT_PRESENT;
    ec.algorithms |= 1ull << (16 + codec::kEcMatrixCauchyGf256);
    ec.max_ec_k = static_cast<uint16_t>(codec::kEcMaxK);
    ec.max_ec_m = static_cast<uint16_t>(codec::kEcMaxM);
    ec.min_alignment = 1;
    ec.block_size_multiple = 64;
  }

  nvstx_engine_caps_t &cz = out8[NVSTX_ENGINE_DOCA_COMPRESS - 1];
  fill(cz, o,
       {{&o.compress_deflate, NVSTX_DIR_COMPRESS, kAlgDeflate, &o.compress_deflate_max_buf, &o.compress_deflate_max_list},
        {&o.decompress_deflate, NVSTX_DIR_DECOMPRESS, kAlgDeflate, &o.decompress_deflate_max_buf,
         &o.decompress_deflate_max_list},
        {&o.decompress_lz4_block, NVSTX_DIR_DECOMPRESS, kAlgLz4, &o.decompress_lz4_block_max_buf,
         &o.decompress_lz4_block_max_list}},
       {&o.decompress_lz4_stream, &o.decompress_lz4_stream_max_buf, &o.decompress_lz4_stream_max_list});
  // S0.9 PR B: the decompress engine is implemented; only what it runs is reported (doca_caps.hpp).
  const bool lz4 = answer(o.decompress_lz4_block) == Answer::Yes;
  const bool deflate = answer(o.decompress_deflate) == Answer::Yes;
  if (o.decompress_engine && cz.support == NVSTX_SUPPORT_NOT_IMPLEMENTED && (lz4 || deflate)) {
    cz.support = NVSTX_SUPPORT_PRESENT;
    cz.directions = NVSTX_DIR_DECOMPRESS;
    cz.algorithms = (lz4 ? kAlgLz4 : 0) | (deflate ? kAlgDeflate : 0);
    uint64_t max_buf = 0;
    if (lz4) take_min(&max_buf, &o.decompress_lz4_block_max_buf);
    if (deflate) take_min(&max_buf, &o.decompress_deflate_max_buf);
    cz.max_task_bytes = max_buf;
    cz.max_sge = 1;
  }

  // AES-GCM: AES256_GCM only where the 256-bit key type is accepted for that direction.
  nvstx_engine_caps_t &gcm = out8[NVSTX_ENGINE_DOCA_AES_GCM - 1];
  const uint64_t enc_alg = answer(o.gcm_encrypt_key256) == Answer::Yes ? kAlgAes256Gcm : 0;
  const uint64_t dec_alg = answer(o.gcm_decrypt_key256) == Answer::Yes ? kAlgAes256Gcm : 0;
  fill(gcm, o,
       {{&o.gcm_encrypt, NVSTX_DIR_ENCRYPT, enc_alg, &o.gcm_encrypt_max_buf, &o.gcm_encrypt_max_list},
        {&o.gcm_decrypt, NVSTX_DIR_DECRYPT, dec_alg, &o.gcm_decrypt_max_buf, &o.gcm_decrypt_max_list}},
       {&o.gcm_encrypt_key256, &o.gcm_decrypt_key256});

  nvstx_engine_caps_t &dma = out8[NVSTX_ENGINE_DOCA_DMA - 1];
  fill(dma, o, {{&o.dma_memcpy, NVSTX_DIR_READ | NVSTX_DIR_WRITE, 0, &o.dma_max_buf, &o.dma_max_list}}, {});
}

}  // namespace doca_caps
}  // namespace nvstx
