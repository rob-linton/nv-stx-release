// Test-only fake DOCA (WP-M0-09 task 2b-ii, plan E7). Implements exactly the DOCA 3.5.0098 symbols
// src/backend_doca.cpp calls, compiled against the pinned headers (so every signature is checked by the compiler),
// and computes EC results with the shim's reference codec.
//
// What it proves: the engine's control flow (setup, buffers, submit, completion, reap, fence, teardown, error paths)
// through the real backend glue. What it does NOT prove: anything about DOCA's arithmetic, matrix layout or recover
// rule. It interprets the raw matrix as RowMajorByRedundancy and assumes the surviving parity blocks are the
// lowest-numbered ones, which are the shim's own assumptions (plan §1), so byte equality here is not vendor evidence.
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
}  // namespace

namespace fake_doca {
Controls &controls() noexcept { return g_controls; }
void reset() noexcept { g_controls = Controls{}; }
int live_buffers() noexcept { return g_live_buffers; }
int live_tasks() noexcept { return g_live_tasks; }
int devices_opened() noexcept { return g_devices_opened; }
int live_mmaps() noexcept { return g_live_mmaps; }
int live_contexts() noexcept { return g_live_contexts; }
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
  doca_buf *next = nullptr;
  uint16_t ref = 1;
};
struct doca_buf_inventory {
  size_t cap = 0;
  size_t used = 0;
  bool started = false;
};
struct doca_ec;
struct doca_ctx {
  doca_ec *ec;
  union doca_data user_data;
  bool started = false;
};
struct doca_ec_matrix {
  uint32_t k = 0, m = 0;
  std::vector<uint8_t> raw;           // coding: m x k, row-major by redundancy (the fake's assumption)
  std::vector<uint32_t> missing;      // recover: the missing data indices, ascending
  const doca_ec_matrix *coding = nullptr;
};
struct doca_task {
  bool recover;
  doca_ec *ec;
  const doca_ec_matrix *matrix;
  const doca_buf *src;
  doca_buf *dst;
  union doca_data user_data;
};
struct doca_ec_task_create {
  doca_task t;
};
struct doca_ec_task_recover {
  doca_task t;
};
struct doca_pe {
  std::deque<doca_task *> pending;
};
struct doca_ec {
  doca_dev *dev;
  doca_ctx ctx;
  doca_pe *pe = nullptr;
  doca_ec_task_create_completion_cb_t create_ok = nullptr, create_err = nullptr;
  doca_ec_task_recover_completion_cb_t recover_ok = nullptr, recover_err = nullptr;
  uint32_t num_tasks = 0, allocated = 0;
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

bool run(doca_task *t) {
  const doca_ec_matrix *coding = t->recover ? t->matrix->coding : t->matrix;
  const uint32_t k = coding->k, m = coding->m;
  std::vector<const doca_buf *> in = chain(t->src);
  std::vector<const doca_buf *> out = chain(t->dst);
  if (in.empty()) return false;
  const size_t block = in[0]->data_len;
  if (!t->recover) {
    if (in.size() != k || out.size() != m) return false;
    for (uint32_t r = 0; r < m; ++r) {
      auto *o = const_cast<doca_buf *>(out[r]);
      for (size_t b = 0; b < block; ++b) {
        uint8_t acc = 0;
        for (uint32_t c = 0; c < k; ++c) acc ^= nvstx::codec::gf_mul(coding->raw[r * k + c], in[c]->data[b]);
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
FAKE_NO(doca_compress_cap_task_decompress_deflate_is_supported)
FAKE_NO64(doca_compress_cap_task_decompress_deflate_get_max_buf_size)
FAKE_NO32(doca_compress_cap_task_decompress_deflate_get_max_buf_list_len)
FAKE_NO(doca_compress_cap_task_decompress_lz4_block_is_supported)
FAKE_NO64(doca_compress_cap_task_decompress_lz4_block_get_max_buf_size)
FAKE_NO32(doca_compress_cap_task_decompress_lz4_block_get_max_buf_list_len)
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
  *buf = new doca_buf{mm, inv, static_cast<uint8_t *>(data), data_len};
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
  if (ec->ctx.started || ec->allocated != 0) return DOCA_ERROR_BAD_STATE;
  delete ec;
  --g_live_contexts;
  return DOCA_SUCCESS;
}
struct doca_ctx *doca_ec_as_ctx(struct doca_ec *ec) { return &ec->ctx; }
doca_error_t doca_ctx_set_user_data(struct doca_ctx *ctx, union doca_data ud) {
  ctx->user_data = ud;
  return DOCA_SUCCESS;
}
doca_error_t doca_ctx_start(struct doca_ctx *ctx) {
  if (ctx->ec->pe == nullptr) return DOCA_ERROR_BAD_STATE;
  ctx->started = true;
  return DOCA_SUCCESS;
}
doca_error_t doca_ctx_stop(struct doca_ctx *ctx) {
  for (doca_task *t : ctx->ec->pe->pending)
    if (t->ec == ctx->ec) return DOCA_ERROR_IN_USE;  // tasks still in the device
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
  ctx->ec->pe = pe;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_task_create_set_conf(struct doca_ec *ec, doca_ec_task_create_completion_cb_t ok,
                                          doca_ec_task_create_completion_cb_t err, uint32_t num_tasks) {
  ec->create_ok = ok;
  ec->create_err = err;
  ec->num_tasks = num_tasks;
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_task_recover_set_conf(struct doca_ec *ec, doca_ec_task_recover_completion_cb_t ok,
                                           doca_ec_task_recover_completion_cb_t err, uint32_t num_tasks) {
  ec->recover_ok = ok;
  ec->recover_err = err;
  ec->num_tasks = num_tasks;
  return DOCA_SUCCESS;
}

// ---- matrices, tasks ----
doca_error_t doca_ec_matrix_create_from_raw(struct doca_ec *, uint8_t *data, size_t k, size_t m,
                                            struct doca_ec_matrix **matrix) {
  *matrix = new doca_ec_matrix;
  (*matrix)->k = static_cast<uint32_t>(k);
  (*matrix)->m = static_cast<uint32_t>(m);
  (*matrix)->raw.assign(data, data + k * m);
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
  if (g_controls.alloc_fail != 0 || ec->allocated == ec->num_tasks) return DOCA_ERROR_NO_MEMORY;
  ++ec->allocated;
  ++g_live_tasks;
  *task = new doca_ec_task_create{doca_task{false, ec, coding, data, rdnc, ud}};
  return DOCA_SUCCESS;
}
doca_error_t doca_ec_task_recover_allocate_init(struct doca_ec *ec, const struct doca_ec_matrix *recover,
                                                const struct doca_buf *available, struct doca_buf *recovered,
                                                union doca_data ud, struct doca_ec_task_recover **task) {
  if (g_controls.alloc_fail != 0 || ec->allocated == ec->num_tasks) return DOCA_ERROR_NO_MEMORY;
  ++ec->allocated;
  ++g_live_tasks;
  *task = new doca_ec_task_recover{doca_task{true, ec, recover, available, recovered, ud}};
  return DOCA_SUCCESS;
}
struct doca_task *doca_ec_task_create_as_task(struct doca_ec_task_create *task) { return &task->t; }
struct doca_task *doca_ec_task_recover_as_task(struct doca_ec_task_recover *task) { return &task->t; }
doca_error_t doca_task_submit(struct doca_task *task) {
  if (g_controls.submit_fail != 0) return DOCA_ERROR_IO_FAILED;
  task->ec->pe->pending.push_back(task);
  return DOCA_SUCCESS;
}
void doca_task_free(struct doca_task *task) {
  --task->ec->allocated;
  --g_live_tasks;
  // doca_task is the first member of both task types.
  if (task->recover)
    delete reinterpret_cast<doca_ec_task_recover *>(task);
  else
    delete reinterpret_cast<doca_ec_task_create *>(task);
}
uint8_t doca_pe_progress(struct doca_pe *pe) {
  if (g_controls.hold != 0 || pe->pending.empty()) return 0;
  doca_task *t = pe->pending.front();
  pe->pending.pop_front();
  bool ok = run(t);
  if (g_controls.error_next > 0) {
    --g_controls.error_next;
    ok = false;
  }
  doca_ec *ec = t->ec;
  if (t->recover) {
    auto *rt = reinterpret_cast<doca_ec_task_recover *>(t);
    (ok ? ec->recover_ok : ec->recover_err)(rt, t->user_data, ec->ctx.user_data);
  } else {
    auto *ct = reinterpret_cast<doca_ec_task_create *>(t);
    (ok ? ec->create_ok : ec->create_err)(ct, t->user_data, ec->ctx.user_data);
  }
  return 1;
}

}  // extern "C"
