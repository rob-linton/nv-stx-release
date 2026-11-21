// Test-only fake DOCA (WP-M0-09 task 2b-ii, plan E7). Implements exactly the DOCA 3.5.0098 symbols
// src/backend_doca.cpp calls, compiled against the pinned headers (so every signature is checked by the compiler),
// and computes EC and decompress results with the shim's reference codec.
//
// What it proves: the engine's control flow (setup, buffers, submit, completion, reap, fence, teardown, error paths)
// through the real backend glue, and that the backend hands DOCA the raw matrix in the byte order the card showed.
// It interprets the raw matrix as DOCA 3.5.0098 was observed to (ColumnMajorByData, P[r][c] = raw[c * m + r]: card
// row 50s09-r2, 21 November 2026, EC VERDICT TRANSPOSED), so an encode through the backend equals codec::ec_encode
// only when the backend sends that layout. What it does NOT prove: anything about DOCA's arithmetic or recover rule.
// It assumes the surviving parity blocks are the lowest-numbered ones, the shim's own assumption (plan §1), and a
// recover computes with codec::ec_decode, so byte equality there is not vendor evidence.
// Decompress (S0.9 PR B) decodes LZ4 block and raw DEFLATE with codec::, so it says nothing about DOCA's framing
// (OD-FFI-15) or its output-length reporting: those are the card KATs' to prove.
// Linked only into test executables (CMake target nvstx_doca_engine_tests); never into libnvstx_nvidia_shim.so.
#include <doca_aes_gcm.h>
#include <doca_buf.h>
#include <doca_buf_inventory.h>
#include <doca_compress.h>
#include <doca_ctx.h>
#include <doca_dev.h>
#include <doca_dma.h>
#include <doca_erasure_coding.h>
#include <doca_error.h>
#include <doca_mmap.h>
#include <doca_pe.h>
#include <doca_types.h>
#include <doca_version.h>

#include <cstring>
#include <deque>
#include <vector>

#include "codec.hpp"
#include "fake_doca.hpp"

namespace {
fake_doca::Controls g_controls;
int g_live_buffers = 0, g_live_tasks = 0, g_devices_opened = 0, g_live_mmaps = 0, g_live_contexts = 0;
std::vector<uint8_t> g_last_raw;  // the bytes of the last doca_ec_matrix_create_from_raw call
}  // namespace

namespace fake_doca {
Controls &controls() noexcept { return g_controls; }
void reset() noexcept { g_controls = Controls{}; }
int live_buffers() noexcept { return g_live_buffers; }
int live_tasks() noexcept { return g_live_tasks; }
int devices_opened() noexcept { return g_devices_opened; }
int live_mmaps() noexcept { return g_live_mmaps; }
int live_contexts() noexcept { return g_live_contexts; }
const std::vector<uint8_t> &last_raw_matrix() noexcept { return g_last_raw; }
}  // namespace fake_doca

struct doca_devinfo {
  const char *name;
  const char *pci;
};
struct doca_dev {
  doca_devinfo *info;
};
struct doca_mmap {
  void *addr = nullptr;
  size_t len = 0;
  bool started = false;
  int bufs_out = 0;
};
struct doca_buf {
  doca_mmap *mm;
  doca_buf_inventory *inv;
  uint8_t *data;
  size_t data_len;
  size_t cap;  // bytes from data to the end of the buffer (what a decompress may write)
  doca_buf *next = nullptr;
  uint16_t ref = 1;
};
struct doca_buf_inventory {
  size_t cap = 0;
  size_t used = 0;
  bool started = false;
};
struct doca_ec;
struct doca_compress;
struct doca_pe;
enum class TaskKind : uint8_t { Create, Recover, Lz4Block, Deflate };
constexpr int kTaskKinds = 4;
// One context per EC or compress instance. Each task type has its own pool, sized by its set_conf num_tasks (as the
// DOCA per-task-type configuration), so a context can hold the sum of its configured pools.
struct doca_ctx {
  doca_ec *ec = nullptr;
  doca_compress *cmp = nullptr;
  union doca_data user_data {};
  bool started = false;
  doca_pe *pe = nullptr;
  uint32_t num_tasks[kTaskKinds] = {}, allocated[kTaskKinds] = {};
  bool any_allocated() const {
    for (uint32_t a : allocated)
      if (a != 0) return true;
    return false;
  }
};
struct doca_ec_matrix {
  uint32_t k = 0, m = 0;
  std::vector<uint8_t> raw;           // coding: k x m, column-major by data (P[r][c] = raw[c * m + r], as on the card)
  std::vector<uint32_t> missing;      // recover: the missing data indices, ascending
  const doca_ec_matrix *coding = nullptr;
};
struct doca_task {
  TaskKind kind;
  doca_ctx *ctx;
  const doca_ec_matrix *matrix;  // EC only
  const doca_buf *src;
  doca_buf *dst;
  union doca_data user_data;
};
// doca_task is the first member of every task type.
struct doca_ec_task_create {
  doca_task t;
};
struct doca_ec_task_recover {
  doca_task t;
};
struct doca_compress_task_decompress_lz4_block {
  doca_task t;
};
struct doca_compress_task_decompress_deflate {
  doca_task t;
};
struct doca_pe {
  std::deque<doca_task *> pending;
};
struct doca_ec {
  doca_dev *dev;
  doca_ctx ctx;
  doca_ec_task_create_completion_cb_t create_ok = nullptr, create_err = nullptr;
  doca_ec_task_recover_completion_cb_t recover_ok = nullptr, recover_err = nullptr;
};
struct doca_compress {
  doca_dev *dev;
  doca_ctx ctx;
  doca_compress_task_decompress_lz4_block_completion_cb_t lz4_ok = nullptr, lz4_err = nullptr;
  doca_compress_task_decompress_deflate_completion_cb_t deflate_ok = nullptr, deflate_err = nullptr;
};

namespace {
doca_devinfo g_dev0{"mlx5_0", "0000:03:00.0"};
doca_devinfo *g_list[1] = {&g_dev0};

// The chain as a vector of buffers.
std::vector<const doca_buf *> chain(const doca_buf *b) {
  std::vector<const doca_buf *> v;
  for (; b != nullptr; b = b->next) v.push_back(b);
  return v;
}

// One task from the context's pool for its type (alloc_fail refuses every allocation while set).
bool take_task(doca_ctx *ctx, TaskKind kind) {
  const int k = static_cast<int>(kind);
  if (g_controls.alloc_fail != 0 || ctx->allocated[k] == ctx->num_tasks[k]) return false;
  ++ctx->allocated[k];
  ++g_live_tasks;
  return true;
}

// One decompress task: one source buffer, one destination buffer; the output goes at the destination's data and its
// data length becomes the produced count. Malformed input or a destination too small fails the task.
bool run_decompress(doca_task *t) {
  const doca_buf *in = t->src;
  doca_buf *out = t->dst;
  if (in == nullptr || out == nullptr || in->next != nullptr || out->next != nullptr) return false;
  uint64_t produced = 0;
  const nvstx::codec::Result r =
      t->kind == TaskKind::Lz4Block
          ? nvstx::codec::lz4_block_decompress(in->data, in->data_len, out->data, out->cap, &produced)
          : nvstx::codec::inflate_raw(in->data, in->data_len, out->data, out->cap, &produced);
  if (r != nvstx::codec::Result::Ok) return false;
  out->data_len = static_cast<size_t>(produced);
  return true;
}

bool run(doca_task *t) {
  if (t->kind == TaskKind::Lz4Block || t->kind == TaskKind::Deflate) return run_decompress(t);
  const bool recover = t->kind == TaskKind::Recover;
  const doca_ec_matrix *coding = recover ? t->matrix->coding : t->matrix;
  const uint32_t k = coding->k, m = coding->m;
  std::vector<const doca_buf *> in = chain(t->src);
  std::vector<const doca_buf *> out = chain(t->dst);
  if (in.empty()) return false;
  const size_t block = in[0]->data_len;
  if (!recover) {
    if (in.size() != k || out.size() != m) return false;
    for (uint32_t r = 0; r < m; ++r) {
      auto *o = const_cast<doca_buf *>(out[r]);
      for (size_t b = 0; b < block; ++b) {
        uint8_t acc = 0;
        for (uint32_t c = 0; c < k; ++c) acc ^= nvstx::codec::gf_mul(coding->raw[c * m + r], in[c]->data[b]);
        o->data[b] = acc;
      }
      o->data_len = block;
    }
    return true;
  }
  const std::vector<uint32_t> &missing = t->matrix->missing;
  if (in.size() != k || out.size() != missing.size()) return false;
  // Survivors: the present data blocks ascending, then the lowest-numbered parity blocks (the shim's assumption).
  std::vector<uint32_t> present;
  for (uint32_t i = 0; i < k; ++i) {
    bool lost = false;
    for (uint32_t x : missing) lost = lost || x == i;
    if (!lost) present.push_back(i);
  }
  for (uint32_t i = 0; present.size() < k; ++i) present.push_back(k + i);
  std::vector<const uint8_t *> inp(k);
  std::vector<uint8_t *> outp(missing.size());
  for (uint32_t i = 0; i < k; ++i) inp[i] = in[i]->data;
  for (size_t i = 0; i < missing.size(); ++i) outp[i] = const_cast<doca_buf *>(out[i])->data;
  if (nvstx::codec::ec_decode(k, m, block, present.data(), inp.data(), static_cast<uint32_t>(missing.size()),
                              missing.data(), outp.data()) != nvstx::codec::Result::Ok)
    return false;
  for (const doca_buf *o : out) const_cast<doca_buf *>(o)->data_len = block;
  return true;
}
}  // namespace

extern "C" {

// ---- discovery (task 2a) ----
doca_error_t doca_devinfo_create_list(struct doca_devinfo ***dev_list, uint32_t *nb_devs) {
  *dev_list = g_list;
  *nb_devs = 1;
  return DOCA_SUCCESS;
}
doca_error_t doca_devinfo_get_ibdev_name(const struct doca_devinfo *d, char *name, uint32_t size) {
  if (size < std::strlen(d->name) + 1) return DOCA_ERROR_INVALID_VALUE;
  std::memcpy(name, d->name, std::strlen(d->name) + 1);
  return DOCA_SUCCESS;
}
doca_error_t doca_devinfo_get_pci_addr_str(const struct doca_devinfo *d, char *pci) {
  std::memcpy(pci, d->pci, std::strlen(d->pci) + 1);
  return DOCA_SUCCESS;
}
const char *doca_version_runtime(void) { return "3.5.0098-fake"; }
const char *doca_error_get_name(doca_error_t e) { return e == DOCA_SUCCESS ? "DOCA_SUCCESS" : "DOCA_ERROR_FAKE"; }

doca_error_t doca_ec_cap_task_create_is_supported(const struct doca_devinfo *) { return DOCA_SUCCESS; }
doca_error_t doca_ec_cap_task_recover_is_supported(const struct doca_devinfo *) { return DOCA_SUCCESS; }
doca_error_t doca_ec_cap_task_update_is_supported(const struct doca_devinfo *) { return DOCA_SUCCESS; }
doca_error_t doca_ec_cap_get_max_block_size(const struct doca_devinfo *, uint64_t *v) {
  *v = 1u << 20;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_cap_get_max_buf_list_len(const struct doca_devinfo *, uint32_t *v) {
  *v = 32;
  return DOCA_SUCCESS;
}
#define FAKE_NO(name) \
  doca_error_t name(const struct doca_devinfo *) { return DOCA_ERROR_NOT_SUPPORTED; }
#define FAKE_NO64(name) \
  doca_error_t name(const struct doca_devinfo *, uint64_t *) { return DOCA_ERROR_NOT_SUPPORTED; }
#define FAKE_NO32(name) \
  doca_error_t name(const struct doca_devinfo *, uint32_t *) { return DOCA_ERROR_NOT_SUPPORTED; }
FAKE_NO(doca_compress_cap_task_compress_deflate_is_supported)
FAKE_NO64(doca_compress_cap_task_compress_deflate_get_max_buf_size)
FAKE_NO32(doca_compress_cap_task_compress_deflate_get_max_buf_list_len)
// The fake device offers LZ4 block and DEFLATE decompress (1 MiB, one buffer); compress and LZ4 stream stay absent.
#define FAKE_YES(name) \
  doca_error_t name(const struct doca_devinfo *) { return DOCA_SUCCESS; }
#define FAKE_MAX_BUF(name)                                    \
  doca_error_t name(const struct doca_devinfo *, uint64_t *v) { \
    *v = 1u << 20;                                            \
    return DOCA_SUCCESS;                                      \
  }
#define FAKE_ONE_BUF(name)                                    \
  doca_error_t name(const struct doca_devinfo *, uint32_t *v) { \
    *v = 1;                                                   \
    return DOCA_SUCCESS;                                      \
  }
FAKE_YES(doca_compress_cap_task_decompress_deflate_is_supported)
FAKE_MAX_BUF(doca_compress_cap_task_decompress_deflate_get_max_buf_size)
FAKE_ONE_BUF(doca_compress_cap_task_decompress_deflate_get_max_buf_list_len)
FAKE_YES(doca_compress_cap_task_decompress_lz4_block_is_supported)
FAKE_MAX_BUF(doca_compress_cap_task_decompress_lz4_block_get_max_buf_size)
FAKE_ONE_BUF(doca_compress_cap_task_decompress_lz4_block_get_max_buf_list_len)
FAKE_NO(doca_compress_cap_task_decompress_lz4_stream_is_supported)
FAKE_NO64(doca_compress_cap_task_decompress_lz4_stream_get_max_buf_size)
FAKE_NO32(doca_compress_cap_task_decompress_lz4_stream_get_max_buf_list_len)
FAKE_NO(doca_aes_gcm_cap_task_encrypt_is_supported)
FAKE_NO64(doca_aes_gcm_cap_task_encrypt_get_max_buf_size)
FAKE_NO32(doca_aes_gcm_cap_task_encrypt_get_max_list_buf_num_elem)
FAKE_NO(doca_aes_gcm_cap_task_decrypt_is_supported)
FAKE_NO64(doca_aes_gcm_cap_task_decrypt_get_max_buf_size)
FAKE_NO32(doca_aes_gcm_cap_task_decrypt_get_max_list_buf_num_elem)
FAKE_NO(doca_dma_cap_task_memcpy_is_supported)
FAKE_NO64(doca_dma_cap_task_memcpy_get_max_buf_size)
FAKE_NO32(doca_dma_cap_task_memcpy_get_max_buf_list_len)
doca_error_t doca_aes_gcm_cap_task_encrypt_is_key_type_supported(const struct doca_devinfo *,
                                                                 enum doca_aes_gcm_key_type) {
  return DOCA_ERROR_NOT_SUPPORTED;
}
doca_error_t doca_aes_gcm_cap_task_decrypt_is_key_type_supported(const struct doca_devinfo *,
                                                                 enum doca_aes_gcm_key_type) {
  return DOCA_ERROR_NOT_SUPPORTED;
}

// ---- device, memory ----
doca_error_t doca_dev_open(struct doca_devinfo *info, struct doca_dev **dev) {
  *dev = new doca_dev{info};
  ++g_devices_opened;
  return DOCA_SUCCESS;
}
doca_error_t doca_mmap_create(struct doca_mmap **mm) {
  *mm = new doca_mmap;
  ++g_live_mmaps;
  return DOCA_SUCCESS;
}
doca_error_t doca_mmap_set_memrange(struct doca_mmap *mm, void *addr, size_t len) {
  mm->addr = addr;
  mm->len = len;
  return DOCA_SUCCESS;
}
doca_error_t doca_mmap_set_permissions(struct doca_mmap *, uint32_t) { return DOCA_SUCCESS; }
doca_error_t doca_mmap_add_dev(struct doca_mmap *, struct doca_dev *) { return DOCA_SUCCESS; }
doca_error_t doca_mmap_start(struct doca_mmap *mm) {
  mm->started = true;
  return DOCA_SUCCESS;
}
doca_error_t doca_mmap_stop(struct doca_mmap *mm) {
  if (g_controls.mmap_stop_fail != 0 || mm->bufs_out != 0) return DOCA_ERROR_IN_USE;
  mm->started = false;
  return DOCA_SUCCESS;
}
doca_error_t doca_mmap_destroy(struct doca_mmap *mm) {
  if (mm->started) return DOCA_ERROR_BAD_STATE;
  delete mm;
  --g_live_mmaps;
  return DOCA_SUCCESS;
}
doca_error_t doca_buf_inventory_create(size_t n, struct doca_buf_inventory **inv) {
  *inv = new doca_buf_inventory;
  (*inv)->cap = n;
  return DOCA_SUCCESS;
}
doca_error_t doca_buf_inventory_start(struct doca_buf_inventory *inv) {
  inv->started = true;
  return DOCA_SUCCESS;
}
doca_error_t doca_buf_inventory_destroy(struct doca_buf_inventory *inv) {
  if (inv->used != 0) return DOCA_ERROR_IN_USE;
  delete inv;
  return DOCA_SUCCESS;
}
doca_error_t doca_buf_inventory_buf_get_by_args(struct doca_buf_inventory *inv, struct doca_mmap *mm, void *addr,
                                                size_t len, void *data, size_t data_len, struct doca_buf **buf) {
  if (!inv->started || !mm->started || inv->used == inv->cap) return DOCA_ERROR_NO_MEMORY;
  auto *a = static_cast<uint8_t *>(addr);
  auto *base = static_cast<uint8_t *>(mm->addr);
  if (a < base || a + len > base + mm->len) return DOCA_ERROR_INVALID_VALUE;  // outside the mapped range
  auto *d = static_cast<uint8_t *>(data);
  if (d < a || d + data_len > a + len) return DOCA_ERROR_INVALID_VALUE;  // data outside the buffer
  *buf = new doca_buf{mm, inv, d, data_len, static_cast<size_t>(a + len - d)};
  ++inv->used;
  ++mm->bufs_out;
  ++g_live_buffers;
  return DOCA_SUCCESS;
}
doca_error_t doca_buf_chain_list(struct doca_buf *list1, struct doca_buf *list2) {
  while (list1->next != nullptr) list1 = list1->next;
  list1->next = list2;
  return DOCA_SUCCESS;
}
doca_error_t doca_buf_get_data_len(const struct doca_buf *b, size_t *len) {
  *len = b->data_len;
  return DOCA_SUCCESS;
}
doca_error_t doca_buf_dec_refcount(struct doca_buf *b, uint16_t *refcount) {
  if (b->ref == 0) return DOCA_ERROR_BAD_STATE;
  if (--b->ref == 0) {
    --b->inv->used;
    --b->mm->bufs_out;
    --g_live_buffers;
    delete b;
  }
  if (refcount != nullptr) *refcount = 0;
  return DOCA_SUCCESS;
}

// ---- context, progress engine ----
doca_error_t doca_ec_create(struct doca_dev *dev, struct doca_ec **ec) {
  *ec = new doca_ec;
  ++g_live_contexts;
  (*ec)->dev = dev;
  (*ec)->ctx.ec = *ec;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_destroy(struct doca_ec *ec) {
  if (ec->ctx.started || ec->ctx.any_allocated()) return DOCA_ERROR_BAD_STATE;
  delete ec;
  --g_live_contexts;
  return DOCA_SUCCESS;
}
struct doca_ctx *doca_ec_as_ctx(struct doca_ec *ec) { return &ec->ctx; }
doca_error_t doca_compress_create(struct doca_dev *dev, struct doca_compress **cmp) {
  *cmp = new doca_compress;
  ++g_live_contexts;
  (*cmp)->dev = dev;
  (*cmp)->ctx.cmp = *cmp;
  return DOCA_SUCCESS;
}
doca_error_t doca_compress_destroy(struct doca_compress *cmp) {
  if (cmp->ctx.started || cmp->ctx.any_allocated()) return DOCA_ERROR_BAD_STATE;
  delete cmp;
  --g_live_contexts;
  return DOCA_SUCCESS;
}
struct doca_ctx *doca_compress_as_ctx(struct doca_compress *cmp) { return &cmp->ctx; }
doca_error_t doca_ctx_set_user_data(struct doca_ctx *ctx, union doca_data ud) {
  ctx->user_data = ud;
  return DOCA_SUCCESS;
}
doca_error_t doca_ctx_start(struct doca_ctx *ctx) {
  if (ctx->pe == nullptr) return DOCA_ERROR_BAD_STATE;
  ctx->started = true;
  return DOCA_SUCCESS;
}
doca_error_t doca_ctx_stop(struct doca_ctx *ctx) {
  for (doca_task *t : ctx->pe->pending)
    if (t->ctx == ctx) return DOCA_ERROR_IN_USE;  // tasks still in the device
  ctx->started = false;
  return DOCA_SUCCESS;
}
doca_error_t doca_pe_create(struct doca_pe **pe) {
  *pe = new doca_pe;
  return DOCA_SUCCESS;
}
doca_error_t doca_pe_destroy(struct doca_pe *pe) {
  if (!pe->pending.empty()) return DOCA_ERROR_IN_USE;
  delete pe;
  return DOCA_SUCCESS;
}
doca_error_t doca_pe_connect_ctx(struct doca_pe *pe, struct doca_ctx *ctx) {
  ctx->pe = pe;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_task_create_set_conf(struct doca_ec *ec, doca_ec_task_create_completion_cb_t ok,
                                          doca_ec_task_create_completion_cb_t err, uint32_t num_tasks) {
  ec->create_ok = ok;
  ec->create_err = err;
  ec->ctx.num_tasks[static_cast<int>(TaskKind::Create)] = num_tasks;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_task_recover_set_conf(struct doca_ec *ec, doca_ec_task_recover_completion_cb_t ok,
                                           doca_ec_task_recover_completion_cb_t err, uint32_t num_tasks) {
  ec->recover_ok = ok;
  ec->recover_err = err;
  ec->ctx.num_tasks[static_cast<int>(TaskKind::Recover)] = num_tasks;
  return DOCA_SUCCESS;
}
doca_error_t doca_compress_task_decompress_lz4_block_set_conf(
    struct doca_compress *cmp, doca_compress_task_decompress_lz4_block_completion_cb_t ok,
    doca_compress_task_decompress_lz4_block_completion_cb_t err, uint32_t num_tasks) {
  cmp->lz4_ok = ok;
  cmp->lz4_err = err;
  cmp->ctx.num_tasks[static_cast<int>(TaskKind::Lz4Block)] = num_tasks;
  return DOCA_SUCCESS;
}
doca_error_t doca_compress_task_decompress_deflate_set_conf(
    struct doca_compress *cmp, doca_compress_task_decompress_deflate_completion_cb_t ok,
    doca_compress_task_decompress_deflate_completion_cb_t err, uint32_t num_tasks) {
  cmp->deflate_ok = ok;
  cmp->deflate_err = err;
  cmp->ctx.num_tasks[static_cast<int>(TaskKind::Deflate)] = num_tasks;
  return DOCA_SUCCESS;
}

// ---- matrices, tasks ----
doca_error_t doca_ec_matrix_create_from_raw(struct doca_ec *, uint8_t *data, size_t k, size_t m,
                                            struct doca_ec_matrix **matrix) {
  *matrix = new doca_ec_matrix;
  (*matrix)->k = static_cast<uint32_t>(k);
  (*matrix)->m = static_cast<uint32_t>(m);
  (*matrix)->raw.assign(data, data + k * m);
  g_last_raw = (*matrix)->raw;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_matrix_create_recover(struct doca_ec *, const struct doca_ec_matrix *coding,
                                           uint32_t missing_indices[], size_t n_missing,
                                           struct doca_ec_matrix **matrix) {
  for (size_t i = 1; i < n_missing; ++i)
    if (missing_indices[i - 1] >= missing_indices[i]) return DOCA_ERROR_INVALID_VALUE;  // must be ascending
  *matrix = new doca_ec_matrix;
  (*matrix)->k = coding->k;
  (*matrix)->m = coding->m;
  (*matrix)->missing.assign(missing_indices, missing_indices + n_missing);
  (*matrix)->coding = coding;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_matrix_destroy(struct doca_ec_matrix *matrix) {
  delete matrix;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_task_create_allocate_init(struct doca_ec *ec, const struct doca_ec_matrix *coding,
                                               const struct doca_buf *data, struct doca_buf *rdnc,
                                               union doca_data ud, struct doca_ec_task_create **task) {
  if (!take_task(&ec->ctx, TaskKind::Create)) return DOCA_ERROR_NO_MEMORY;
  *task = new doca_ec_task_create{doca_task{TaskKind::Create, &ec->ctx, coding, data, rdnc, ud}};
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_task_recover_allocate_init(struct doca_ec *ec, const struct doca_ec_matrix *recover,
                                                const struct doca_buf *available, struct doca_buf *recovered,
                                                union doca_data ud, struct doca_ec_task_recover **task) {
  if (!take_task(&ec->ctx, TaskKind::Recover)) return DOCA_ERROR_NO_MEMORY;
  *task = new doca_ec_task_recover{doca_task{TaskKind::Recover, &ec->ctx, recover, available, recovered, ud}};
  return DOCA_SUCCESS;
}
// A source or destination buffer above the advertised max buffer (1 MiB) is refused at task allocation. That DOCA
// checks the destination buffer's length this way is the fake's assumption (qualify on the card), not a vendor fact.
static bool over_max_buf(const doca_buf *src, const doca_buf *dst) {
  return src->data_len > (1u << 20) || dst->cap > (1u << 20);
}
doca_error_t doca_compress_task_decompress_lz4_block_alloc_init(struct doca_compress *cmp, struct doca_buf const *src,
                                                                struct doca_buf *dst, union doca_data ud,
                                                                struct doca_compress_task_decompress_lz4_block **task) {
  if (over_max_buf(src, dst)) return DOCA_ERROR_INVALID_VALUE;
  if (cmp->lz4_ok == nullptr || !take_task(&cmp->ctx, TaskKind::Lz4Block)) return DOCA_ERROR_NO_MEMORY;
  *task = new doca_compress_task_decompress_lz4_block{doca_task{TaskKind::Lz4Block, &cmp->ctx, nullptr, src, dst, ud}};
  return DOCA_SUCCESS;
}
doca_error_t doca_compress_task_decompress_deflate_alloc_init(struct doca_compress *cmp, struct doca_buf const *src,
                                                              struct doca_buf *dst, union doca_data ud,
                                                              struct doca_compress_task_decompress_deflate **task) {
  if (over_max_buf(src, dst)) return DOCA_ERROR_INVALID_VALUE;
  if (cmp->deflate_ok == nullptr || !take_task(&cmp->ctx, TaskKind::Deflate)) return DOCA_ERROR_NO_MEMORY;
  *task = new doca_compress_task_decompress_deflate{doca_task{TaskKind::Deflate, &cmp->ctx, nullptr, src, dst, ud}};
  return DOCA_SUCCESS;
}
struct doca_task *doca_ec_task_create_as_task(struct doca_ec_task_create *task) { return &task->t; }
struct doca_task *doca_ec_task_recover_as_task(struct doca_ec_task_recover *task) { return &task->t; }
struct doca_task *doca_compress_task_decompress_lz4_block_as_task(struct doca_compress_task_decompress_lz4_block *t) {
  return &t->t;
}
struct doca_task *doca_compress_task_decompress_deflate_as_task(struct doca_compress_task_decompress_deflate *t) {
  return &t->t;
}
doca_error_t doca_task_submit(struct doca_task *task) {
  if (g_controls.submit_fail != 0) return DOCA_ERROR_IO_FAILED;
  task->ctx->pe->pending.push_back(task);
  return DOCA_SUCCESS;
}
void doca_task_free(struct doca_task *task) {
  --task->ctx->allocated[static_cast<int>(task->kind)];
  --g_live_tasks;
  switch (task->kind) {
    case TaskKind::Create:
      delete reinterpret_cast<doca_ec_task_create *>(task);
      break;
    case TaskKind::Recover:
      delete reinterpret_cast<doca_ec_task_recover *>(task);
      break;
    case TaskKind::Lz4Block:
      delete reinterpret_cast<doca_compress_task_decompress_lz4_block *>(task);
      break;
    case TaskKind::Deflate:
      delete reinterpret_cast<doca_compress_task_decompress_deflate *>(task);
      break;
  }
}
static void complete_front(struct doca_pe *pe);
// One completion per call, or with batch set every pending task in one call (several callbacks, as a progress engine
// may deliver: the caller cannot bound how many completions one call writes).
uint8_t doca_pe_progress(struct doca_pe *pe) {
  if (g_controls.hold != 0 || pe->pending.empty()) return 0;
  if (g_controls.batch == 0) {
    complete_front(pe);
    return 1;
  }
  uint8_t n = 0;
  while (!pe->pending.empty() && n < 255) {
    complete_front(pe);
    ++n;
  }
  return n;
}
static void complete_front(struct doca_pe *pe) {
  doca_task *t = pe->pending.front();
  pe->pending.pop_front();
  bool ok = run(t);
  if (g_controls.error_next > 0) {
    --g_controls.error_next;
    ok = false;
  }
  const union doca_data cud = t->ctx->user_data;
  doca_ec *ec = t->ctx->ec;
  doca_compress *cmp = t->ctx->cmp;
  switch (t->kind) {
    case TaskKind::Create:
      (ok ? ec->create_ok : ec->create_err)(reinterpret_cast<doca_ec_task_create *>(t), t->user_data, cud);
      break;
    case TaskKind::Recover:
      (ok ? ec->recover_ok : ec->recover_err)(reinterpret_cast<doca_ec_task_recover *>(t), t->user_data, cud);
      break;
    case TaskKind::Lz4Block:
      (ok ? cmp->lz4_ok : cmp->lz4_err)(reinterpret_cast<doca_compress_task_decompress_lz4_block *>(t), t->user_data,
                                        cud);
      break;
    case TaskKind::Deflate:
      (ok ? cmp->deflate_ok : cmp->deflate_err)(reinterpret_cast<doca_compress_task_decompress_deflate *>(t),
                                                t->user_data, cud);
      break;
  }
}

}  // extern "C"
