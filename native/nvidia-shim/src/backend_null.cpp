// Null backend (SEAM-10 §3.19; plan N1, part B3a E5). Software stand-in for the vendor stack: one device, a memcpy
// DMA engine, a reference Reed-Solomon EC engine and an LZ4-block/raw-DEFLATE decompression engine. Every result is
// SIMULATED and never integration evidence. AES_GCM stays NOT_IMPLEMENTED: its software library would be AWS-LC for
// the shim, new vendored source gated on SEAM-01 0.4 (B3 plan §0); NIXL waits for task 4; RDMA and SHA are reserved.
// S0.9 task 3: CUOBJ_SERVER is emulated: the shim's validation and the one-task-per-token rule run unchanged, and an
// accepted task completes QUIESCED with bytes_out == length without moving any byte (no client exists). SIMULATED.
#include <atomic>
#include <cstring>

#include "api_internal.hpp"
#include "codec.hpp"
#include "cuobj.hpp"
#include "objects.hpp"

namespace nvstx {
namespace {

constexpr DeviceDesc kDevices[] = {{"nvstx_null0", NVSTX_LINK_ETH}};

#ifdef NVSTX_SHIM_TESTING
std::atomic<bool> g_lazy{false};       // test_null_lazy_discovery: devices hidden until discovery_status runs
std::atomic<bool> g_discovered{true};
#endif

class NullBackend final : public Backend {
 public:
#ifdef NVSTX_SHIM_TESTING
  nvstx_status_t discovery_status(const char **why) override {
    *why = nullptr;
    g_discovered.store(true);
    return NVSTX_OK;
  }
  uint32_t device_count() const noexcept override { return (g_lazy.load() && !g_discovered.load()) ? 0 : 1; }
#else
  uint32_t device_count() const noexcept override { return 1; }
#endif
  const DeviceDesc &device(uint32_t i) const noexcept override { return kDevices[i]; }

  void capabilities(uint32_t, nvstx_engine_caps_t *out8) const noexcept override {
    for (uint32_t k = 1; k <= kEngineKinds; ++k) {
      nvstx_engine_caps_t &c = out8[k - 1];
      std::memset(&c, 0, sizeof c);
      c.hdr.struct_size = sizeof c;
      c.hdr.struct_version = 1;
      c.engine_kind = k;
      c.support = NVSTX_SUPPORT_NOT_IMPLEMENTED;
      if (k == NVSTX_ENGINE_DOCA_DMA) {
        c.support = NVSTX_SUPPORT_SIMULATED;
        c.directions = NVSTX_DIR_READ | NVSTX_DIR_WRITE;  // local copy (task 2a: was 1, an unassigned bit)
        c.max_task_bytes = 1ull << 30;  // 1 GiB per task: a null-backend choice, not a vendor limit
        c.max_sge = 1;
        c.max_outstanding = 256;
        c.min_alignment = 1;
        c.block_size_multiple = 1;
        c.limit_source = 0;             // not from vendor-pins.toml
        c.plaintext_exposure = NVSTX_EXPOSURE_ORDINARY_DEVICE_MEMORY;
        std::memcpy(c.vendor_lib_version, "null-backend", sizeof("null-backend"));
      } else if (k == NVSTX_ENGINE_DOCA_EC) {
        // Part B3a: reference Reed-Solomon (codec_ec.cpp). Every limit is a null-backend choice, not a vendor limit.
        c.support = NVSTX_SUPPORT_SIMULATED;
        c.directions = NVSTX_DIR_ENCODE | NVSTX_DIR_DECODE;
        c.algorithms = 1ull << (16 + codec::kEcMatrixCauchyGf256);  // EC_MATRIX_<n> = bit 16+n
        c.max_task_bytes = 64ull << 20;  // per block
        c.max_sge = codec::kEcMaxK;
        c.max_outstanding = 256;
        c.max_ec_k = codec::kEcMaxK;
        c.max_ec_m = codec::kEcMaxM;
        c.min_alignment = 1;
        c.block_size_multiple = 64;
        c.limit_source = 0;
        c.plaintext_exposure = NVSTX_EXPOSURE_ORDINARY_DEVICE_MEMORY;
        std::memcpy(c.vendor_lib_version, "null-backend", sizeof("null-backend"));
      } else if (k == NVSTX_ENGINE_DOCA_COMPRESS) {
        // Part B3a: LZ4 block and raw DEFLATE decompression only (codec_lz4.cpp, codec_inflate.cpp); COMPRESS is
        // UNSUPPORTED, mirroring the BF3 contract (SEAM-10 §3.7).
        c.support = NVSTX_SUPPORT_SIMULATED;
        c.directions = NVSTX_DIR_DECOMPRESS;
        c.algorithms = (1ull << (NVSTX_CODEC_LZ4 - 1)) | (1ull << (NVSTX_CODEC_DEFLATE - 1));  // LZ4=bit0, DEFLATE=bit1
        c.max_task_bytes = 64ull << 20;
        c.max_sge = 1;
        c.max_outstanding = 256;
        c.min_alignment = 1;
        c.block_size_multiple = 1;
        c.limit_source = 0;
        c.plaintext_exposure = NVSTX_EXPOSURE_ORDINARY_DEVICE_MEMORY;
        std::memcpy(c.vendor_lib_version, "null-backend", sizeof("null-backend"));
      } else if (k == NVSTX_ENGINE_CUOBJ_SERVER) {
        // S0.9 task 3: the real engine's pinned limits (1 GiB, 10 SGEs, 4096-byte tokens), so the off-card tests
        // exercise exactly the refusals the card will; the engine itself is emulated (no data movement).
        cuobj::fill_caps(c, NVSTX_SUPPORT_SIMULATED, 256, "null-backend");
      }
    }
  }

  bool engine_implemented(uint32_t kind) const noexcept override {
    return kind == NVSTX_ENGINE_DOCA_DMA || kind == NVSTX_ENGINE_DOCA_EC || kind == NVSTX_ENGINE_DOCA_COMPRESS ||
           kind == NVSTX_ENGINE_CUOBJ_SERVER;
  }

  // Task 2b-i (plan A2): the software device finishes a task at the next `progress`, in submit order. The FIFO is the
  // engine's `backend_fifo`, touched only with `e.mu` held (run_queue_locked); no state of its own.
  nvstx_status_t submit(Engine &e, Task &t) noexcept override {
    try {
      e.backend_fifo.push_back(&t);
    } catch (...) {
      return NVSTX_E_NO_MEMORY;  // the device never saw it
    }
    return NVSTX_OK;
  }

  uint32_t progress(Engine &e, Done *out, uint32_t cap) noexcept override {
    uint32_t n = 0;
    while (n < cap && !e.backend_fifo.empty()) {
      Task *t = e.backend_fifo.front();
      e.backend_fifo.pop_front();
      out[n].task = t;
      out[n].produced = 0;
      out[n].status = run(*t, &out[n].produced);
      ++n;
    }
    return n;
  }

 private:
  // The work itself, unchanged from the synchronous backend (parts B1, B3a).
  static nvstx_status_t run(const Task &t, uint64_t *bytes_out) noexcept {
    *bytes_out = 0;
    if (t.op_kind == NVSTX_OP_CUOBJ_PULL || t.op_kind == NVSTX_OP_CUOBJ_PUSH) {
      // SIMULATED: no client and no RDMA. The task is reported done with its full length; no local byte changes.
      *bytes_out = t.expected_bytes;
      return NVSTX_OK;
    }
    if (t.op_kind == NVSTX_OP_DMA_COPY) {
      // memmove semantics for IN_PLACE overlap (lengths equal, validated).
      const RangeRef &s = t.src[0], &d = t.dst[0];
      std::memmove(d.region->addr + d.offset, s.region->addr + s.offset, static_cast<size_t>(s.length));
      *bytes_out = s.length;
      return NVSTX_OK;
    }
    codec::Result r = codec::Result::Malformed;
    if (t.op_kind == NVSTX_OP_DECOMPRESS) {
      const RangeRef &s = t.src[0], &d = t.dst[0];
      const uint8_t *in = s.region->addr + s.offset;
      uint8_t *out = d.region->addr + d.offset;
      r = t.compress.codec == NVSTX_CODEC_LZ4 ? codec::lz4_block_decompress(in, s.length, out, d.length, bytes_out)
                                              : codec::inflate_raw(in, s.length, out, d.length, bytes_out);
    } else if (t.op_kind == NVSTX_OP_EC_ENCODE || t.op_kind == NVSTX_OP_EC_DECODE) {
      const uint8_t *in[codec::kEcMaxK];
      uint8_t *out[codec::kEcMaxM];
      if (t.src.size() > codec::kEcMaxK || t.dst.size() > codec::kEcMaxM) return NVSTX_E_INTERNAL;  // validated
      for (size_t i = 0; i < t.src.size(); ++i) in[i] = t.src[i].region->addr + t.src[i].offset;
      for (size_t i = 0; i < t.dst.size(); ++i) out[i] = t.dst[i].region->addr + t.dst[i].offset;
      const nvstx_params_ec_t &p = t.ec;
      if (t.op_kind == NVSTX_OP_EC_ENCODE) {
        r = codec::ec_encode(p.k, p.m, p.block_size, in, out);
      } else {
        // Present and target blocks in index order (SEAM-10 §3.7: "present blocks in index order").
        uint32_t present[codec::kEcMaxK], target[codec::kEcMaxM], np = 0, nt = 0;
        for (uint32_t i = 0; i < 64u; ++i) {
          if ((p.present_mask >> i) & 1u) {
            if (np == codec::kEcMaxK) return NVSTX_E_INTERNAL;  // validated at submit
            present[np++] = i;
          }
          if ((p.target_mask >> i) & 1u) {
            if (nt == codec::kEcMaxM) return NVSTX_E_INTERNAL;
            target[nt++] = i;
          }
        }
        if (np != p.k || nt != t.dst.size()) return NVSTX_E_INTERNAL;  // validated at submit
        r = codec::ec_decode(p.k, p.m, p.block_size, present, in, nt, target, out);
      }
      if (r == codec::Result::Ok) *bytes_out = static_cast<uint64_t>(t.dst.size()) * p.block_size;
    }
    return r == codec::Result::Ok ? NVSTX_OK : NVSTX_E_DATA_INTEGRITY;
  }
};

}  // namespace

Backend &backend() noexcept {
  static NullBackend b;
  return b;
}

#ifdef NVSTX_SHIM_TESTING
void test_null_lazy_discovery(bool on) noexcept {
  g_lazy.store(on);
  g_discovered.store(!on);
}
#endif

}  // namespace nvstx
