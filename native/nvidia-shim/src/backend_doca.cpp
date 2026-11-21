// DOCA discovery backend (WP-M0-09 task 2a, plan D3). Built only with -DNVSTX_DOCA_BACKEND=ON on the aarch64 builder
// against the pinned DOCA 3.5.0098 sysroot (vendor-pins.toml profile dev-bf3-b3220-doca-3_5_0098).
//
// Scope (M0 plan F44; task 2a): device enumeration and capability queries through doca_devinfo only. It never calls
// doca_dev_open, never creates a DOCA context and never registers memory, so it may run over mlx5_0..mlx5_3 before
// WP-M0-04 delegates any function. No engine is implemented here: engine_create returns NOT_IMPLEMENTED, and the
// report says NOT_IMPLEMENTED with what the device was observed to offer (doca_caps.hpp).
// Since task 2b-ii the EC engine, and since S0.9 PR B the decompress engine (LZ4 block, raw DEFLATE), are
// implemented below; each opens the DOCA device at its first engine_open, never at discovery (F44).
//
// SEAM-10 INV-FFI-14: unexposed fields stay empty (fw_version, psid, part_number) or UNKNOWN (link_layer): DOCA
// 3.5.0098's doca_dev.h has no query for them. SEAM-10 INV-FFI-33: the device list lives until process exit.
// Every call here runs inside the calling API entry's NVSTX_GUARD (INV-FFI-01); DOCA is C and does not throw.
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

#include <new>

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "codec.hpp"
#include "doca_caps.hpp"
#ifdef NVSTX_HAVE_CUOBJ
// S0.9 task 3: CUOBJ_SERVER (engine kind 7) over libcuobjserver, compiled in with -DNVSTX_CUOBJ_BACKEND=ON.
#include "backend_cuobj.hpp"
#include "cuobj.hpp"
#endif
#include "doca_ec_plan.hpp"
#include "objects.hpp"

namespace nvstx {
namespace {

using doca_caps::Observation;
using doca_caps::Query;

Query ask(doca_error_t e) noexcept {
  Query q;
  q.ran = true;
  q.err = static_cast<int>(e);
  return q;
}
Query ask_u64(doca_error_t (*f)(const struct doca_devinfo *, uint64_t *), const struct doca_devinfo *d) noexcept {
  uint64_t v = 0;
  Query q = ask(f(d, &v));
  q.value = v;
  return q;
}
Query ask_u32(doca_error_t (*f)(const struct doca_devinfo *, uint32_t *), const struct doca_devinfo *d) noexcept {
  uint32_t v = 0;
  Query q = ask(f(d, &v));
  q.value = v;
  return q;
}
Query skip() noexcept {
  Query q;
  q.skipped = true;
  return q;
}
bool yes(const Query &q) noexcept { return doca_caps::answer(q) == doca_caps::Answer::Yes; }

// The limit queries of a task run only when its support query said Yes; otherwise they are skipped (read as No).
void task_limits(const Query &supported, Query *max_buf, doca_error_t (*f_buf)(const struct doca_devinfo *, uint64_t *),
                 Query *max_list, doca_error_t (*f_list)(const struct doca_devinfo *, uint32_t *),
                 const struct doca_devinfo *d) noexcept {
  if (yes(supported)) {
    *max_buf = ask_u64(f_buf, d);
    *max_list = ask_u32(f_list, d);
  } else {
    *max_buf = skip();
    *max_list = skip();
  }
}

Observation observe(const struct doca_devinfo *d, const char *version) noexcept {
  Observation o;
  // EC (doca_erasure_coding.h:328, :789, :555, :1041, :1058). Both limits are per device, shared by the tasks.
  o.ec_create = ask(doca_ec_cap_task_create_is_supported(d));
  o.ec_recover = ask(doca_ec_cap_task_recover_is_supported(d));
  o.ec_update = ask(doca_ec_cap_task_update_is_supported(d));
  if (yes(o.ec_create) || yes(o.ec_recover)) {
    o.ec_max_block_size = ask_u64(doca_ec_cap_get_max_block_size, d);
    o.ec_max_buf_list_len = ask_u32(doca_ec_cap_get_max_buf_list_len, d);
  } else {
    o.ec_max_block_size = skip();
    o.ec_max_buf_list_len = skip();
  }
  // COMPRESS (doca_compress.h:158, :378, :882, :599 and their limit queries).
  o.compress_deflate = ask(doca_compress_cap_task_compress_deflate_is_supported(d));
  task_limits(o.compress_deflate, &o.compress_deflate_max_buf, doca_compress_cap_task_compress_deflate_get_max_buf_size,
              &o.compress_deflate_max_list, doca_compress_cap_task_compress_deflate_get_max_buf_list_len, d);
  o.decompress_deflate = ask(doca_compress_cap_task_decompress_deflate_is_supported(d));
  task_limits(o.decompress_deflate, &o.decompress_deflate_max_buf,
              doca_compress_cap_task_decompress_deflate_get_max_buf_size, &o.decompress_deflate_max_list,
              doca_compress_cap_task_decompress_deflate_get_max_buf_list_len, d);
  o.decompress_lz4_block = ask(doca_compress_cap_task_decompress_lz4_block_is_supported(d));
  task_limits(o.decompress_lz4_block, &o.decompress_lz4_block_max_buf,
              doca_compress_cap_task_decompress_lz4_block_get_max_buf_size, &o.decompress_lz4_block_max_list,
              doca_compress_cap_task_decompress_lz4_block_get_max_buf_list_len, d);
  o.decompress_lz4_stream = ask(doca_compress_cap_task_decompress_lz4_stream_is_supported(d));
  task_limits(o.decompress_lz4_stream, &o.decompress_lz4_stream_max_buf,
              doca_compress_cap_task_decompress_lz4_stream_get_max_buf_size, &o.decompress_lz4_stream_max_list,
              doca_compress_cap_task_decompress_lz4_stream_get_max_buf_list_len, d);
  // AES-GCM (doca_aes_gcm.h:215, :579; key type :282, :646; limits :302, :321, :666, :685; DOCA_AES_GCM_KEY_256 :133).
  o.gcm_encrypt = ask(doca_aes_gcm_cap_task_encrypt_is_supported(d));
  o.gcm_encrypt_key256 =
      yes(o.gcm_encrypt) ? ask(doca_aes_gcm_cap_task_encrypt_is_key_type_supported(d, DOCA_AES_GCM_KEY_256)) : skip();
  task_limits(o.gcm_encrypt, &o.gcm_encrypt_max_buf, doca_aes_gcm_cap_task_encrypt_get_max_buf_size,
              &o.gcm_encrypt_max_list, doca_aes_gcm_cap_task_encrypt_get_max_list_buf_num_elem, d);
  o.gcm_decrypt = ask(doca_aes_gcm_cap_task_decrypt_is_supported(d));
  o.gcm_decrypt_key256 =
      yes(o.gcm_decrypt) ? ask(doca_aes_gcm_cap_task_decrypt_is_key_type_supported(d, DOCA_AES_GCM_KEY_256)) : skip();
  task_limits(o.gcm_decrypt, &o.gcm_decrypt_max_buf, doca_aes_gcm_cap_task_decrypt_get_max_buf_size,
              &o.gcm_decrypt_max_list, doca_aes_gcm_cap_task_decrypt_get_max_list_buf_num_elem, d);
  // DMA (doca_dma.h:136, :204, :185).
  o.dma_memcpy = ask(doca_dma_cap_task_memcpy_is_supported(d));
  task_limits(o.dma_memcpy, &o.dma_max_buf, doca_dma_cap_task_memcpy_get_max_buf_size, &o.dma_max_list,
              doca_dma_cap_task_memcpy_get_max_buf_list_len, d);
  std::memcpy(o.vendor_lib_version, version, sizeof o.vendor_lib_version);
  return o;
}

struct DocaDevice {
  char name[32] = {};
  char pci[16] = {};
  DeviceDesc desc{};
  Observation obs;
  struct doca_devinfo *info = nullptr;  // task 2b-ii: kept (the list lives for the process) for doca_dev_open
  struct doca_dev *dev = nullptr;       // task 2b-ii: opened at the first EC engine_open, never at discovery (F44)
};

// ---------------------------------------------------------------- task 2b-ii: the EC engine (plan E2-E5)

// The raw-matrix byte order doca_ec_matrix_create_from_raw reads is column-major by data (out[c * m + r] = P[r][c]).
// Observed on one BF3 development card, DOCA 3.5.0098 only (card row 50s09-r2, 21 November 2026, EC VERDICT
// TRANSPOSED): with the matrix sent RowMajorByRedundancy, the device's parity equalled the parity under the transposed
// reading in 4 of 4 m >= 2 encode cases, and the 2 m = 1 cases (where both orders coincide) matched codec::ec_encode.
// Decode builds its recover matrix from this same coding matrix (doca_ec_matrix_create_recover), so this one constant
// serves both directions; that row ran recover only at m = 1, so decode at m >= 2 is still to qualify on the card.
// Another DOCA release must be re-qualified, not assumed.
constexpr doca_ec::MatrixLayout kMatrixLayout = doca_ec::MatrixLayout::ColumnMajorByData;

// One submitted task's DOCA objects. Created in submit (allocation is allowed there), released in progress after
// the completion, never in a callback (INV-FFI-19).
struct DocaTask {
  Task *task = nullptr;
  struct doca_task *dt = nullptr;
  struct doca_ec_matrix *coding = nullptr;
  struct doca_ec_matrix *recover = nullptr;
  std::vector<struct doca_buf *> bufs;  // every buffer taken from the inventory (each released individually)
  std::vector<struct doca_buf *> dst;   // destination buffers: bytes produced = the sum of their data lengths
  bool ok = false;
};

struct DocaEngine {
  struct doca_dev *dev = nullptr;
  struct doca_ec *ec = nullptr;
  // S0.9 PR B: the decompress engine's context (ec stays null), and the decompress tasks configured at open (those
  // the device was observed to offer): LZ4 = the block task (OD-FFI-15 default), DEFLATE = raw deflate.
  struct doca_compress *cmp = nullptr;
  bool lz4 = false, deflate = false;
  // Each decompress task's observed max buffer (0 = unavailable: no cap). The destination buffer handed to DOCA is
  // capped at it; expected_out was validated against max_task_bytes, the smaller of the two, so it always fits.
  uint64_t lz4_max_buf = 0, deflate_max_buf = 0;
  struct doca_pe *pe = nullptr;
  struct doca_buf_inventory *inv = nullptr;
  bool started = false;
  uint32_t max_list = 0;  // observed doca_ec_cap_get_max_buf_list_len (0 = unavailable: no check)
  // Completion ring (INV-FFI-19): written only by the callbacks inside doca_pe_progress, with no allocation and no
  // lock (the engine lock is already held by the caller of progress). Its capacity is the sum of the num_tasks given
  // to DOCA over every configured task type (DOCA keeps a pool per type), the most tasks DOCA can have allocated, so
  // it cannot overflow by construction (plan §3a), even after a fence stopped counting quarantined tasks the device
  // still holds and one progress call delivers many completions (#1453 review L3).
  std::vector<DocaTask *> ring;
  size_t head = 0, count = 0;
  bool overflow = false;
};

struct DocaRegion {
  struct doca_mmap *mmap = nullptr;
  struct doca_dev *dev = nullptr;
};

void ring_push(union doca_data task_ud, union doca_data ctx_ud, bool ok) noexcept {
  auto *de = static_cast<DocaEngine *>(ctx_ud.ptr);
  auto *t = static_cast<DocaTask *>(task_ud.ptr);
  t->ok = ok;
  if (de->count == de->ring.size()) {
    de->overflow = true;  // unreachable by construction; the task stays in the device list and a fence quarantines it
    return;
  }
  de->ring[(de->head + de->count) % de->ring.size()] = t;
  ++de->count;
}
void on_create_ok(struct doca_ec_task_create *, union doca_data t, union doca_data c) noexcept { ring_push(t, c, true); }
void on_create_err(struct doca_ec_task_create *, union doca_data t, union doca_data c) noexcept { ring_push(t, c, false); }
void on_recover_ok(struct doca_ec_task_recover *, union doca_data t, union doca_data c) noexcept { ring_push(t, c, true); }
void on_recover_err(struct doca_ec_task_recover *, union doca_data t, union doca_data c) noexcept {
  ring_push(t, c, false);
}
void on_lz4_ok(struct doca_compress_task_decompress_lz4_block *, union doca_data t, union doca_data c) noexcept {
  ring_push(t, c, true);
}
void on_lz4_err(struct doca_compress_task_decompress_lz4_block *, union doca_data t, union doca_data c) noexcept {
  ring_push(t, c, false);
}
void on_deflate_ok(struct doca_compress_task_decompress_deflate *, union doca_data t, union doca_data c) noexcept {
  ring_push(t, c, true);
}
void on_deflate_err(struct doca_compress_task_decompress_deflate *, union doca_data t, union doca_data c) noexcept {
  ring_push(t, c, false);
}

// The engine's DOCA context: EC or compress, whichever the engine created (null before either exists).
struct doca_ctx *ctx_of(const DocaEngine *de) noexcept {
  if (de->ec != nullptr) return doca_ec_as_ctx(de->ec);
  if (de->cmp != nullptr) return doca_compress_as_ctx(de->cmp);
  return nullptr;
}

void release_task(DocaTask *t) noexcept {
  if (t->dt != nullptr) doca_task_free(t->dt);
  for (struct doca_buf *b : t->bufs) doca_buf_dec_refcount(b, nullptr);  // per buffer: qualify chain semantics
  if (t->recover != nullptr) doca_ec_matrix_destroy(t->recover);
  if (t->coding != nullptr) doca_ec_matrix_destroy(t->coding);
  delete t;
}

void teardown_engine(DocaEngine *de) noexcept {
  if (de->inv != nullptr) doca_buf_inventory_destroy(de->inv);
  struct doca_ctx *ctx = ctx_of(de);
  if (ctx != nullptr && de->started) doca_ctx_stop(ctx);
  if (de->ec != nullptr) doca_ec_destroy(de->ec);
  if (de->cmp != nullptr) doca_compress_destroy(de->cmp);
  if (de->pe != nullptr) doca_pe_destroy(de->pe);
  delete de;
}

class DocaBackend final : public Backend {
 public:
  nvstx_status_t discovery_status(const char **why) override {
    std::call_once(once_, [this] { discover(); });
    *why = why_.empty() ? nullptr : why_.c_str();
    return status_;
  }
  // 0 until discovery has finished: a reader (ctx_create sizing its table) never sees devices_ mid-construction.
  uint32_t device_count() const noexcept override {
    return ready_.load(std::memory_order_acquire) ? static_cast<uint32_t>(devices_.size()) : 0;
  }
  const DeviceDesc &device(uint32_t i) const noexcept override { return devices_[i].desc; }
  const char *device_pci(uint32_t i) const noexcept override { return devices_[i].pci; }
  uint32_t skipped_devices() const noexcept override { return skipped_; }
  void capabilities(uint32_t i, nvstx_engine_caps_t *out8) const noexcept override {
    Observation o = devices_[i].obs;
    o.ec_engine = true;          // task 2b-ii: this build implements the EC engine (plan E6)
    o.decompress_engine = true;  // S0.9 PR B: and the decompress engine
    doca_caps::map(o, out8);
#ifdef NVSTX_HAVE_CUOBJ
    // S0.9 task 3: the engine is implemented and libcuobjserver.so.2 is linked (the library loads only with it), so
    // the engine is PRESENT; its fence proof and limits stay qualify-in-M0 (vendor-pins.toml), so the report says
    // present_unqualified. The limits are the pinned ones (limit_source), max_outstanding has no vendor query (0),
    // and the version is the build pin: the library has no runtime version query (cuobj.hpp).
    cuobj::fill_caps(out8[NVSTX_ENGINE_CUOBJ_SERVER - 1], NVSTX_SUPPORT_PRESENT, 0, cuobj::kPinnedVersion);
#endif
  }
  bool engine_implemented(uint32_t kind) const noexcept override {
#ifdef NVSTX_HAVE_CUOBJ
    if (kind == NVSTX_ENGINE_CUOBJ_SERVER) return true;
#endif
    return kind == NVSTX_ENGINE_DOCA_EC || kind == NVSTX_ENGINE_DOCA_COMPRESS;
  }

  nvstx_status_t engine_open(Engine &e) noexcept override {
#ifdef NVSTX_HAVE_CUOBJ
    if (e.kind == NVSTX_ENGINE_CUOBJ_SERVER) return cuobj_backend::engine_open(e);
#endif
    if (e.kind == NVSTX_ENGINE_DOCA_COMPRESS) return open_decompress(e);
    if (e.kind != NVSTX_ENGINE_DOCA_EC) return NVSTX_E_UNSUPPORTED;
    DocaDevice &dd = devices_[e.dev->index];
    if (doca_caps::answer(dd.obs.ec_create) != doca_caps::Answer::Yes ||
        doca_caps::answer(dd.obs.ec_recover) != doca_caps::Answer::Yes)
      return NVSTX_E_UNSUPPORTED;
    struct doca_dev *dev = open_device(dd);
    if (dev == nullptr) return NVSTX_E_DEVICE_ERROR;
    auto *de = new (std::nothrow) DocaEngine;
    if (de == nullptr) return NVSTX_E_NO_MEMORY;
    try {
      de->ring.assign(static_cast<size_t>(e.max_outstanding) * 2, nullptr);  // the create and recover pools
    } catch (...) {
      delete de;
      return NVSTX_E_NO_MEMORY;
    }
    de->dev = dev;
    de->max_list = static_cast<uint32_t>(dd.obs.ec_max_buf_list_len.value);
    doca_error_t r = doca_ec_create(dev, &de->ec);
    if (r == DOCA_SUCCESS) r = doca_pe_create(&de->pe);
    struct doca_ctx *ctx = r == DOCA_SUCCESS ? doca_ec_as_ctx(de->ec) : nullptr;
    if (r == DOCA_SUCCESS && ctx == nullptr) r = DOCA_ERROR_UNKNOWN;
    union doca_data ud;
    ud.ptr = de;
    if (r == DOCA_SUCCESS) r = doca_ctx_set_user_data(ctx, ud);
    if (r == DOCA_SUCCESS)
      r = doca_ec_task_create_set_conf(de->ec, on_create_ok, on_create_err, e.max_outstanding);
    if (r == DOCA_SUCCESS)
      r = doca_ec_task_recover_set_conf(de->ec, on_recover_ok, on_recover_err, e.max_outstanding);
    if (r == DOCA_SUCCESS) r = doca_pe_connect_ctx(de->pe, ctx);
    if (r == DOCA_SUCCESS) r = doca_ctx_start(ctx);  // whether EC's start is synchronous: qualify (2b-card)
    if (r == DOCA_SUCCESS) de->started = true;
    // Each task takes at most k + m buffers.
    if (r == DOCA_SUCCESS)
      r = doca_buf_inventory_create(static_cast<size_t>(e.max_outstanding) * (codec::kEcMaxK + codec::kEcMaxM),
                                    &de->inv);
    if (r == DOCA_SUCCESS) r = doca_buf_inventory_start(de->inv);
    if (r != DOCA_SUCCESS) {
      teardown_engine(de);
      return NVSTX_E_DEVICE_ERROR;
    }
    e.backend_state = de;
    return NVSTX_OK;
  }

  void engine_close(Engine &e) noexcept override {
#ifdef NVSTX_HAVE_CUOBJ
    if (e.kind == NVSTX_ENGINE_CUOBJ_SERVER) return cuobj_backend::engine_close(e);
#endif
    auto *de = static_cast<DocaEngine *>(e.backend_state);
    if (de == nullptr) return;
    // Completions that arrived after a fence quarantined their tasks: their DOCA objects can go now.
    while (doca_pe_progress(de->pe) != 0) {
    }
    while (de->count > 0) {
      release_task(de->ring[de->head]);
      de->head = (de->head + 1) % de->ring.size();
      --de->count;
    }
    // If the context will not stop, the device may still own tasks: keep every object (never freed while the
    // device may use it); the engine handle still closes.
    if (doca_ctx_stop(ctx_of(de)) != DOCA_SUCCESS) {
      e.backend_state = nullptr;
      return;
    }
    de->started = false;
    teardown_engine(de);
    e.backend_state = nullptr;
  }

  nvstx_status_t submit(Engine &e, Task &t) noexcept override {
#ifdef NVSTX_HAVE_CUOBJ
    if (e.kind == NVSTX_ENGINE_CUOBJ_SERVER) return cuobj_backend::submit(e, t);
#endif
    auto *de = static_cast<DocaEngine *>(e.backend_state);
    if (de == nullptr) return NVSTX_E_INTERNAL;
    if (t.op_kind == NVSTX_OP_DECOMPRESS && de->cmp != nullptr) return submit_decompress(de, t);
    if (t.op_kind != NVSTX_OP_EC_ENCODE && t.op_kind != NVSTX_OP_EC_DECODE) return NVSTX_E_UNSUPPORTED;
    if (de->ec == nullptr) return NVSTX_E_UNSUPPORTED;
    const nvstx_params_ec_t &p = t.ec;
    // SEAM-10 INV-FFI-20: never split; above the device's buffer-list limit the task is refused.
    if (de->max_list != 0 && (t.src.size() > de->max_list || t.dst.size() > de->max_list))
      return NVSTX_E_LIMIT_EXCEEDED;
    doca_ec::RecoverPlan plan;
    if (t.op_kind == NVSTX_OP_EC_DECODE) {
      const doca_ec::PlanResult pr = doca_ec::recover_plan(p, &plan);
      if (pr == doca_ec::PlanResult::BadMasks) return NVSTX_E_INTERNAL;  // validated at submit
      if (pr != doca_ec::PlanResult::Ok) return NVSTX_E_UNSUPPORTED;  // parity target/selection, partial targets
    }
    auto *dt = new (std::nothrow) DocaTask;
    if (dt == nullptr) return NVSTX_E_NO_MEMORY;
    dt->task = &t;
    nvstx_status_t st = NVSTX_OK;
    struct doca_buf *src = nullptr, *dst = nullptr;
    try {
      for (const RangeRef &r : t.src)
        if ((st = add_buf(de, r, true, dt, &src)) != NVSTX_OK) break;
      for (size_t i = 0; st == NVSTX_OK && i < t.dst.size(); ++i)
        st = add_buf(de, t.dst[i], false, dt, &dst);
    } catch (...) {
      st = NVSTX_E_NO_MEMORY;
    }
    uint8_t raw[codec::kEcMaxK * codec::kEcMaxM];
    if (st == NVSTX_OK && !doca_ec::raw_parity_matrix(p.k, p.m, kMatrixLayout, raw, sizeof raw))
      st = NVSTX_E_INTERNAL;
    doca_error_t r = DOCA_SUCCESS;
    union doca_data ud;
    ud.ptr = dt;
    if (st == NVSTX_OK) r = doca_ec_matrix_create_from_raw(de->ec, raw, p.k, p.m, &dt->coding);
    if (st == NVSTX_OK && r == DOCA_SUCCESS && t.op_kind == NVSTX_OP_EC_ENCODE) {
      struct doca_ec_task_create *ct = nullptr;
      r = doca_ec_task_create_allocate_init(de->ec, dt->coding, src, dst, ud, &ct);
      if (r == DOCA_SUCCESS) dt->dt = doca_ec_task_create_as_task(ct);
    } else if (st == NVSTX_OK && r == DOCA_SUCCESS) {
      r = doca_ec_matrix_create_recover(de->ec, dt->coding, plan.missing_data, plan.n_missing_data, &dt->recover);
      struct doca_ec_task_recover *rt = nullptr;
      if (r == DOCA_SUCCESS) r = doca_ec_task_recover_allocate_init(de->ec, dt->recover, src, dst, ud, &rt);
      if (r == DOCA_SUCCESS) dt->dt = doca_ec_task_recover_as_task(rt);
    }
    if (st == NVSTX_OK && r == DOCA_SUCCESS && dt->dt == nullptr) r = DOCA_ERROR_UNKNOWN;
    if (st == NVSTX_OK && r == DOCA_SUCCESS) r = doca_task_submit(dt->dt);
    if (st == NVSTX_OK && r != DOCA_SUCCESS) st = r == DOCA_ERROR_NO_MEMORY ? NVSTX_E_NO_MEMORY : NVSTX_E_DEVICE_ERROR;
    if (st != NVSTX_OK) {
      release_task(dt);  // the device never saw it
      return st;
    }
    return NVSTX_OK;
  }

  uint32_t progress(Engine &e, Done *out, uint32_t cap) noexcept override {
#ifdef NVSTX_HAVE_CUOBJ
    if (e.kind == NVSTX_ENGINE_CUOBJ_SERVER) return cuobj_backend::progress(e, out, cap);
#endif
    auto *de = static_cast<DocaEngine *>(e.backend_state);
    if (de == nullptr) return 0;
    while (de->count < de->ring.size() && doca_pe_progress(de->pe) != 0) {
    }
    uint32_t n = 0;
    while (n < cap && de->count > 0) {
      DocaTask *t = de->ring[de->head];
      de->head = (de->head + 1) % de->ring.size();
      --de->count;
      Done &o = out[n++];
      o.task = t->task;
      o.produced = 0;
      if (t->ok) {
        for (struct doca_buf *b : t->dst) {
          size_t len = 0;
          if (doca_buf_get_data_len(b, &len) == DOCA_SUCCESS) o.produced += len;
        }
        o.status = NVSTX_OK;
        o.quiesced = true;
      } else {
        // An error completion while fence_proof is none: no proof the device is done (INV-FFI-08).
        o.status = NVSTX_E_DEVICE_ERROR;
        o.quiesced = false;
      }
      release_task(t);
    }
    return n;
  }

  nvstx_status_t region_release(Region &r) noexcept override {
    std::lock_guard<std::mutex> lock(mmap_mu_);
    auto *dr = static_cast<DocaRegion *>(r.backend_state);
    if (dr == nullptr) return NVSTX_OK;
    if (dr->mmap != nullptr) {
      if (doca_mmap_stop(dr->mmap) != DOCA_SUCCESS) return NVSTX_E_DEVICE_ERROR;  // still mapped: quarantine
      if (doca_mmap_destroy(dr->mmap) != DOCA_SUCCESS) return NVSTX_E_DEVICE_ERROR;
    }
    delete dr;
    r.backend_state = nullptr;
    return NVSTX_OK;
  }

 private:
  // S0.9 PR B: the decompress engine (doca_compress), set up like the EC engine: one context and progress engine per
  // engine, the observed decompress tasks configured with the engine's depth, two buffers per task.
  nvstx_status_t open_decompress(Engine &e) noexcept {
    DocaDevice &dd = devices_[e.dev->index];
    const bool lz4 = doca_caps::answer(dd.obs.decompress_lz4_block) == doca_caps::Answer::Yes;
    const bool deflate = doca_caps::answer(dd.obs.decompress_deflate) == doca_caps::Answer::Yes;
    if (!lz4 && !deflate) return NVSTX_E_UNSUPPORTED;
    struct doca_dev *dev = open_device(dd);
    if (dev == nullptr) return NVSTX_E_DEVICE_ERROR;
    auto *de = new (std::nothrow) DocaEngine;
    if (de == nullptr) return NVSTX_E_NO_MEMORY;
    try {
      // One pool per configured decompress task type.
      de->ring.assign(static_cast<size_t>(e.max_outstanding) * ((lz4 ? 1 : 0) + (deflate ? 1 : 0)), nullptr);
    } catch (...) {
      delete de;
      return NVSTX_E_NO_MEMORY;
    }
    de->dev = dev;
    de->lz4 = lz4;
    de->deflate = deflate;
    if (lz4 && doca_caps::answer(dd.obs.decompress_lz4_block_max_buf) == doca_caps::Answer::Yes)
      de->lz4_max_buf = dd.obs.decompress_lz4_block_max_buf.value;
    if (deflate && doca_caps::answer(dd.obs.decompress_deflate_max_buf) == doca_caps::Answer::Yes)
      de->deflate_max_buf = dd.obs.decompress_deflate_max_buf.value;
    doca_error_t r = doca_compress_create(dev, &de->cmp);
    if (r == DOCA_SUCCESS) r = doca_pe_create(&de->pe);
    struct doca_ctx *ctx = r == DOCA_SUCCESS ? doca_compress_as_ctx(de->cmp) : nullptr;
    if (r == DOCA_SUCCESS && ctx == nullptr) r = DOCA_ERROR_UNKNOWN;
    union doca_data ud;
    ud.ptr = de;
    if (r == DOCA_SUCCESS) r = doca_ctx_set_user_data(ctx, ud);
    if (r == DOCA_SUCCESS && lz4)
      r = doca_compress_task_decompress_lz4_block_set_conf(de->cmp, on_lz4_ok, on_lz4_err, e.max_outstanding);
    if (r == DOCA_SUCCESS && deflate)
      r = doca_compress_task_decompress_deflate_set_conf(de->cmp, on_deflate_ok, on_deflate_err, e.max_outstanding);
    if (r == DOCA_SUCCESS) r = doca_pe_connect_ctx(de->pe, ctx);
    if (r == DOCA_SUCCESS) r = doca_ctx_start(ctx);  // whether compress's start is synchronous: qualify on the card
    if (r == DOCA_SUCCESS) de->started = true;
    if (r == DOCA_SUCCESS) r = doca_buf_inventory_create(static_cast<size_t>(e.max_outstanding) * 2, &de->inv);
    if (r == DOCA_SUCCESS) r = doca_buf_inventory_start(de->inv);
    if (r != DOCA_SUCCESS) {
      teardown_engine(de);
      return NVSTX_E_DEVICE_ERROR;
    }
    e.backend_state = de;
    return NVSTX_OK;
  }

  // One DECOMPRESS task: one source buffer holding the compressed bytes, one empty destination buffer the size of the
  // destination range. bytes_out is the destination's data length at the completion (INV-FFI-07 compares it with
  // expected_out). A codec the device does not offer is refused, never emulated in software.
  nvstx_status_t submit_decompress(DocaEngine *de, Task &t) noexcept {
    const uint32_t codec = t.compress.codec;
    if (!((codec == NVSTX_CODEC_LZ4 && de->lz4) || (codec == NVSTX_CODEC_DEFLATE && de->deflate)))
      return NVSTX_E_UNSUPPORTED;
    if (t.src.size() != 1 || t.dst.size() != 1) return NVSTX_E_INTERNAL;  // validated at submit
    auto *dt = new (std::nothrow) DocaTask;
    if (dt == nullptr) return NVSTX_E_NO_MEMORY;
    dt->task = &t;
    nvstx_status_t st = NVSTX_OK;
    struct doca_buf *src = nullptr, *dst = nullptr;
    // SEAM-10 INV-FFI-20: the destination buffer never exceeds the task's observed max buffer (a pooled destination
    // range may be larger than the device takes); the task itself is never split.
    const uint64_t max_buf = codec == NVSTX_CODEC_LZ4 ? de->lz4_max_buf : de->deflate_max_buf;
    try {
      st = add_buf(de, t.src[0], true, dt, &src);
      if (st == NVSTX_OK) st = add_buf(de, t.dst[0], false, dt, &dst, max_buf);
    } catch (...) {
      st = NVSTX_E_NO_MEMORY;
    }
    doca_error_t r = DOCA_SUCCESS;
    union doca_data ud;
    ud.ptr = dt;
    if (st == NVSTX_OK && codec == NVSTX_CODEC_LZ4) {
      struct doca_compress_task_decompress_lz4_block *lt = nullptr;
      r = doca_compress_task_decompress_lz4_block_alloc_init(de->cmp, src, dst, ud, &lt);
      if (r == DOCA_SUCCESS) dt->dt = doca_compress_task_decompress_lz4_block_as_task(lt);
    } else if (st == NVSTX_OK) {
      struct doca_compress_task_decompress_deflate *ft = nullptr;
      r = doca_compress_task_decompress_deflate_alloc_init(de->cmp, src, dst, ud, &ft);
      if (r == DOCA_SUCCESS) dt->dt = doca_compress_task_decompress_deflate_as_task(ft);
    }
    if (st == NVSTX_OK && r == DOCA_SUCCESS && dt->dt == nullptr) r = DOCA_ERROR_UNKNOWN;
    if (st == NVSTX_OK && r == DOCA_SUCCESS) r = doca_task_submit(dt->dt);
    if (st == NVSTX_OK && r != DOCA_SUCCESS) st = r == DOCA_ERROR_NO_MEMORY ? NVSTX_E_NO_MEMORY : NVSTX_E_DEVICE_ERROR;
    if (st != NVSTX_OK) {
      release_task(dt);  // the device never saw it
      return st;
    }
    return NVSTX_OK;
  }

  struct doca_dev *open_device(DocaDevice &dd) noexcept {
    std::lock_guard<std::mutex> lock(dev_mu_);
    if (dd.dev == nullptr && dd.info != nullptr && doca_dev_open(dd.info, &dd.dev) != DOCA_SUCCESS) dd.dev = nullptr;
    return dd.dev;
  }

  // The region's doca_mmap for `dev`, created at first use (plan E3).
  struct doca_mmap *region_mmap(Region &r, struct doca_dev *dev) noexcept {
    std::lock_guard<std::mutex> lock(mmap_mu_);
    auto *dr = static_cast<DocaRegion *>(r.backend_state);
    if (dr != nullptr) return dr->dev == dev ? dr->mmap : nullptr;
    dr = new (std::nothrow) DocaRegion;
    if (dr == nullptr) return nullptr;
    dr->dev = dev;
    const uint32_t perm = (r.access & NVSTX_ACCESS_LOCAL_WRITE) != 0 ? DOCA_ACCESS_FLAG_LOCAL_READ_WRITE
                                                                    : DOCA_ACCESS_FLAG_LOCAL_READ_ONLY;
    doca_error_t e = doca_mmap_create(&dr->mmap);
    if (e == DOCA_SUCCESS) e = doca_mmap_set_memrange(dr->mmap, r.addr, static_cast<size_t>(r.len));
    if (e == DOCA_SUCCESS) e = doca_mmap_set_permissions(dr->mmap, perm);
    if (e == DOCA_SUCCESS) e = doca_mmap_add_dev(dr->mmap, dev);
    if (e == DOCA_SUCCESS) e = doca_mmap_start(dr->mmap);
    if (e != DOCA_SUCCESS) {
      if (dr->mmap != nullptr) doca_mmap_destroy(dr->mmap);
      delete dr;
      return nullptr;
    }
    r.backend_state = dr;
    return dr->mmap;
  }

  // One buffer for one range, appended to the task's chain. Sources carry their data; destinations start empty. A
  // nonzero cap shortens the buffer to at most cap bytes from the range's start (a destination only).
  nvstx_status_t add_buf(DocaEngine *de, const RangeRef &rr, bool source, DocaTask *dt, struct doca_buf **head,
                         uint64_t cap = 0) {
    struct doca_mmap *mm = region_mmap(*rr.region, de->dev);
    if (mm == nullptr) return NVSTX_E_DEVICE_ERROR;
    void *addr = rr.region->addr + rr.offset;
    const size_t len = static_cast<size_t>(cap != 0 && rr.length > cap ? cap : rr.length);
    struct doca_buf *b = nullptr;
    if (doca_buf_inventory_buf_get_by_args(de->inv, mm, addr, len, addr, source ? len : 0, &b) != DOCA_SUCCESS)
      return NVSTX_E_RESOURCE_EXHAUSTED;
    dt->bufs.push_back(b);
    if (!source) dt->dst.push_back(b);
    if (*head == nullptr) {
      *head = b;
    } else if (doca_buf_chain_list(*head, b) != DOCA_SUCCESS) {
      return NVSTX_E_LIMIT_EXCEEDED;
    }
    return NVSTX_OK;
  }
  void discover() {
    // doca_version_runtime() (doca_version.h:104): kept only if it fits the 32-byte field, never truncated.
    char version[32] = {};
    const char *v = doca_version_runtime();
    if (v != nullptr && std::strlen(v) < sizeof version) std::memcpy(version, v, std::strlen(v) + 1);

    struct doca_devinfo **list = nullptr;
    uint32_t n = 0;
    const doca_error_t e = doca_devinfo_create_list(&list, &n);  // doca_dev.h:96
    if (e != DOCA_SUCCESS) {
      status_ = NVSTX_E_DEVICE_ERROR;
      why_ = std::string("doca_devinfo_create_list: ") + doca_error_get_name(e);
      return;
    }
    devices_.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
      char ibdev[DOCA_DEVINFO_IBDEV_NAME_SIZE] = {};  // 64 (doca_dev.h:339)
      char pci[DOCA_DEVINFO_PCI_ADDR_SIZE] = {};      // 13 (doca_dev.h:343)
      if (doca_devinfo_get_ibdev_name(list[i], ibdev, sizeof ibdev) != DOCA_SUCCESS) {
        ++skipped_;
        continue;
      }
      ibdev[sizeof ibdev - 1] = '\0';
      DocaDevice dev;
      // A name that does not fit nvstx_dev_info_t.name[32] is skipped, never truncated (plan D3, S18).
      if (std::strlen(ibdev) >= sizeof dev.name) {
        ++skipped_;
        continue;
      }
      std::memcpy(dev.name, ibdev, std::strlen(ibdev) + 1);
      // The PCI address is optional (empty = unavailable); 13 bytes always fit pci_bdf[16].
      if (doca_devinfo_get_pci_addr_str(list[i], pci) == DOCA_SUCCESS) {  // doca_dev.h:367
        pci[sizeof pci - 1] = '\0';
        std::memcpy(dev.pci, pci, std::strlen(pci) + 1);
      }
      dev.obs = observe(list[i], version);
      dev.info = list[i];
      devices_.push_back(dev);
    }
    // The pointers in DeviceDesc refer into devices_, so they are set after the vector stops growing.
    for (DocaDevice &d : devices_) d.desc = DeviceDesc{d.name, NVSTX_LINK_UNKNOWN};
    // Task 2b-ii (plan E2): the list stays alive for the process, because doca_dev_open takes a devinfo from it.
    // Discovery still opens no device (F44).
    list_ = list;
    ready_.store(true, std::memory_order_release);  // publishes devices_ (never modified again)
  }

  struct doca_devinfo **list_ = nullptr;
  std::mutex dev_mu_;   // guards DocaDevice::dev
  std::mutex mmap_mu_;  // guards Region::backend_state (DocaRegion)
  std::once_flag once_;
  std::atomic<bool> ready_{false};
  nvstx_status_t status_ = NVSTX_OK;
  std::string why_;
  std::vector<DocaDevice> devices_;
  uint32_t skipped_ = 0;
};

}  // namespace

Backend &backend() noexcept {
  static DocaBackend b;
  return b;
}

}  // namespace nvstx
