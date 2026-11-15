// cuObject server engine, vendor-free half (see cuobj.hpp).
#include "cuobj.hpp"

#include <cstring>

namespace nvstx {
namespace cuobj {
namespace {

int hex_digit(uint8_t c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// `n` (1..16) hex digits at `p` into *out.
bool hex_field(const uint8_t *p, size_t n, uint64_t *out) noexcept {
  if (n == 0 || n > 16) return false;
  uint64_t v = 0;
  for (size_t i = 0; i < n; ++i) {
    const int d = hex_digit(p[i]);
    if (d < 0) return false;
    v = (v << 4) | static_cast<uint64_t>(d);
  }
  *out = v;
  return true;
}

}  // namespace

bool parse_descriptor(const uint8_t *text, size_t len, Descriptor *out) noexcept {
  if (text == nullptr || out == nullptr || len != kDescriptorLen) return false;
  // Seven fields of fixed width, six colons between them, nothing else (any other colon changes a width).
  constexpr size_t kWidths[7] = {16, 8, 8, 4, 6, 1, 32};
  size_t starts[7];
  size_t pos = 0;
  for (size_t f = 0; f < 7; ++f) {
    starts[f] = pos;
    for (size_t i = 0; i < kWidths[f]; ++i)
      if (text[pos + i] == ':') return false;
    pos += kWidths[f];
    if (f < 6) {
      if (text[pos] != ':') return false;
      ++pos;
    }
  }
  if (pos != len) return false;
  Descriptor d;
  uint64_t v = 0;
  if (!hex_field(text + starts[0], 16, &d.addr)) return false;
  if (!hex_field(text + starts[1], 8, &v)) return false;
  d.size = static_cast<uint32_t>(v);  // 8 hex digits always fit 32 bits
  if (!hex_field(text + starts[2], 8, &v)) return false;
  d.rkey = static_cast<uint32_t>(v);
  if (!hex_field(text + starts[3], 4, &v)) return false;
  d.lid = static_cast<uint16_t>(v);
  if (!hex_field(text + starts[4], 6, &v)) return false;
  d.dctn = static_cast<uint32_t>(v);
  const uint8_t flag = text[starts[5]];
  if (flag != '0' && flag != '1') return false;
  d.gid_present = flag == '1';
  bool gid_zero = true;
  for (size_t i = 0; i < 16; ++i) {
    if (!hex_field(text + starts[6] + 2 * i, 2, &v)) return false;
    d.gid[i] = static_cast<uint8_t>(v);
    gid_zero = gid_zero && d.gid[i] == 0;
  }
  if (d.size == 0 || d.rkey == 0 || d.dctn == 0 || (!d.gid_present && !gid_zero)) return false;
  // SEAM-10 INV-FFI-05: the region's end must not overflow 64 bits.
  if (d.addr > UINT64_MAX - d.size) return false;
  *out = d;
  return true;
}

bool window_inside(const Descriptor &d, uint64_t offset, uint64_t len, uint64_t *remote_start) noexcept {
  // SEAM-10 INV-FFI-05: overflow-checked; [offset, offset + len) inside [0, size).
  if (offset > d.size || len > static_cast<uint64_t>(d.size) - offset) return false;
  // d.addr + d.size does not overflow (parse_descriptor), and offset <= d.size, so this sum cannot either.
  *remote_start = d.addr + offset;
  return true;
}

bool endpoint_valid(uint16_t family, uint16_t port, const uint8_t addr[16]) noexcept {
  if (port == 0 || addr == nullptr) return false;
  bool any = false;
  for (size_t i = 0; i < 16; ++i) any = any || addr[i] != 0;
  if (!any) return false;  // the unspecified address names no RDMA device
  if (family == NVSTX_ENDPOINT_IPV4) {
    for (size_t i = 4; i < 16; ++i)
      if (addr[i] != 0) return false;
    return true;
  }
  return family == NVSTX_ENDPOINT_IPV6;
}

void fill_caps(nvstx_engine_caps_t &c, uint32_t support, uint32_t max_outstanding, const char *version) noexcept {
  std::memset(&c, 0, sizeof c);
  c.hdr.struct_size = sizeof c;
  c.hdr.struct_version = 1;
  c.engine_kind = NVSTX_ENGINE_CUOBJ_SERVER;
  c.support = support;
  c.directions = NVSTX_DIR_PULL | NVSTX_DIR_PUSH;
  c.max_task_bytes = kMaxCallBytes;
  c.max_sge = kMaxSge;
  c.max_outstanding = max_outstanding;
  c.max_token_len = kMaxTokenLen;
  c.limit_source = NVSTX_LIMIT_SRC_MAX_TASK_BYTES | NVSTX_LIMIT_SRC_MAX_SGE;
  c.plaintext_exposure = NVSTX_EXPOSURE_ORDINARY_DEVICE_MEMORY;  // the engine moves payload bytes
  const size_t n = version == nullptr ? 0 : std::strlen(version);
  if (n < sizeof c.vendor_lib_version) std::memcpy(c.vendor_lib_version, version, n);  // never truncated
}

}  // namespace cuobj
}  // namespace nvstx
