// DOCA discovery backend (WP-M0-09 task 2a, plan D3). Built only with -DNVSTX_DOCA_BACKEND=ON on the aarch64 builder
// against the pinned DOCA 3.5.0098 sysroot (vendor-pins.toml profile dev-bf3-b3220-doca-3_5_0098).
//
// Scope (M0 plan F44; task 2a): device enumeration and capability queries through doca_devinfo only. It never calls
// doca_dev_open, never creates a DOCA context and never registers memory, so it may run over mlx5_0..mlx5_3 before
// WP-M0-04 delegates any function. No engine is implemented here: engine_create returns NOT_IMPLEMENTED, and the
// report says NOT_IMPLEMENTED with what the device was observed to offer (doca_caps.hpp).
//
// SEAM-10 INV-FFI-14: unexposed fields stay empty (fw_version, psid, part_number) or UNKNOWN (link_layer): DOCA
// 3.5.0098's doca_dev.h has no query for them. SEAM-10 INV-FFI-33: the device list lives until process exit.
// Every call here runs inside the calling API entry's NVSTX_GUARD (INV-FFI-01); DOCA is C and does not throw.
#include <doca_aes_gcm.h>
#include <doca_compress.h>
#include <doca_dev.h>
#include <doca_dma.h>
#include <doca_erasure_coding.h>
#include <doca_error.h>
#include <doca_version.h>

#include <atomic>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "doca_caps.hpp"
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
};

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
    doca_caps::map(devices_[i].obs, out8);
  }
  bool engine_implemented(uint32_t) const noexcept override { return false; }
  void dma_copy(uint8_t *, const uint8_t *, uint64_t) override {}  // unreachable: no engine is implemented
  nvstx_status_t execute(const Task &, uint64_t *bytes_out) noexcept override {
    *bytes_out = 0;
    return NVSTX_E_INTERNAL;  // unreachable: engine_create refuses every kind
  }

 private:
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
      devices_.push_back(dev);
    }
    // The pointers in DeviceDesc refer into devices_, so they are set after the vector stops growing.
    for (DocaDevice &d : devices_) d.desc = DeviceDesc{d.name, NVSTX_LINK_UNKNOWN};
    // Every needed answer is copied out, so the list is destroyed here (doca_dev.h:113); no devinfo is kept.
    doca_devinfo_destroy_list(list);
    ready_.store(true, std::memory_order_release);  // publishes devices_ (never modified again)
  }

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
