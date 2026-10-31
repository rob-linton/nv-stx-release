// Null backend (SEAM-10 §3.19; plan N1). Software stand-in for the vendor stack: one device, a memcpy DMA engine.
// Every result is SIMULATED and never integration evidence. EC, COMPRESS and AES_GCM report NOT_IMPLEMENTED until
// part B2 adds pinned software implementations; NIXL and CUOBJ_SERVER until tasks 3-4; RDMA and SHA are reserved.
#include <cstring>

#include "objects.hpp"

namespace nvstx {
namespace {

constexpr DeviceDesc kDevices[] = {{"nvstx_null0", NVSTX_LINK_ETH}};

class NullBackend final : public Backend {
 public:
  uint32_t device_count() const noexcept override { return 1; }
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
        c.directions = 1;               // local copy
        c.max_task_bytes = 1ull << 30;  // 1 GiB per task: a null-backend choice, not a vendor limit
        c.max_sge = 1;
        c.max_outstanding = 256;
        c.min_alignment = 1;
        c.block_size_multiple = 1;
        c.limit_source = 0;             // not from vendor-pins.toml
        c.plaintext_exposure = NVSTX_EXPOSURE_ORDINARY_DEVICE_MEMORY;
        std::memcpy(c.vendor_lib_version, "null-backend", sizeof("null-backend"));
      }
    }
  }

  bool engine_implemented(uint32_t kind) const noexcept override { return kind == NVSTX_ENGINE_DOCA_DMA; }

  void dma_copy(uint8_t *dst, const uint8_t *src, uint64_t len) override {
    std::memmove(dst, src, static_cast<size_t>(len));
  }
};

}  // namespace

Backend &backend() noexcept {
  static NullBackend b;
  return b;
}

}  // namespace nvstx
