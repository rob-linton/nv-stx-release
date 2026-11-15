// cuObject server engine, vendor-free half (S0.9 task 3, WP-M0-09 task 3): the call limits, the P-5 RDMA descriptor
// parser, the endpoint check and the engine's capability row. Pure: no vendor header, so it builds and is unit-tested
// on every host. backend_null.cpp (SIMULATED) and backend_cuobj.cpp (libcuobjserver, aarch64) both use it, and
// engine.cpp validates CUOBJ_PULL/CUOBJ_PUSH with it before any vendor call (SEAM-10 §3.7 rule 8).
#pragma once
#include <cstddef>
#include <cstdint>

#include "nvstx_nvidia_shim.h"

namespace nvstx {
namespace cuobj {

// SEAM-10 INV-FFI-20: the pinned per-call limits of cuObject server 2.0.0 (vendor-pins.toml CUOBJ_SERVER
// max_call_bytes, max_sge: documented for server 2.0.0, MVP §2 L66; confirming them for 2.0.0.109 is qualify-in-M0).
// A task above them is refused with LIMIT_EXCEEDED, never split; they are never object-size limits.
constexpr uint64_t kMaxCallBytes = 1073741824ull;  // 1 GiB
constexpr uint32_t kMaxSge = 10;
// The shim's token cap (SEAM-10 §3.7 rule 8; proposed 4096 bytes; no vendor discovery call exists).
constexpr uint32_t kMaxTokenLen = 4096;
// The pinned library version (vendor-pins.toml cuobject_server). libcuobjserver exposes no runtime version query
// (cuobjserver.h has only CUOBJ_SERVER_MAJOR/MINOR_VERSION 2.0), so this is the build pin, not an observation.
constexpr const char *kPinnedVersion = "2.0.0.109";

// The cuObject RDMA descriptor (x-amz-rdma-token), WP-M0-09 vendor facts P-5: 81 ASCII characters, colon-separated:
// 16 hex remote base address, 8 hex max region size (u32), 8 hex rkey, 4 hex LID, 6 hex DCT number, 1 GID-present
// flag, 32 hex GID. Same strictness as nv_stx_transport::cuobject::Descriptor::parse: hex in either case, flag 0/1,
// nonzero size, rkey and DCT number, a zero GID when the flag is 0, and a region end that does not overflow 64 bits.
constexpr size_t kDescriptorLen = 81;
struct Descriptor {
  uint64_t addr = 0;
  uint32_t size = 0;
  uint32_t rkey = 0;
  uint16_t lid = 0;
  uint32_t dctn = 0;
  bool gid_present = false;
  uint8_t gid[16] = {};
};
bool parse_descriptor(const uint8_t *text, size_t len, Descriptor *out) noexcept;

// Whether [offset, offset + len) lies inside the descriptor's region (overflow-checked). On success *remote_start is
// the address the vendor call takes (descriptor base + offset).
bool window_inside(const Descriptor &d, uint64_t offset, uint64_t len, uint64_t *remote_start) noexcept;

// The ABI 1.1 endpoint of an engine config: family IPV4 (bytes 4..15 zero) or IPV6, a nonzero port, and an address
// that is not all zero (cuObjServer binds to the RDMA device that owns the address). Returns false otherwise.
bool endpoint_valid(uint16_t family, uint16_t port, const uint8_t addr[16]) noexcept;

// The engine 7 capability row: directions PULL|PUSH, the pinned limits above (limit_source marks max_task_bytes and
// max_sge as taken from vendor-pins.toml; max_token_len is the shim's own cap), and `support`/`version` from the
// backend (null: SIMULATED, "null-backend"; real: PRESENT, kPinnedVersion). max_outstanding is `max_outstanding`
// (0 = unavailable: libcuobjserver has no query for it).
void fill_caps(nvstx_engine_caps_t &c, uint32_t support, uint32_t max_outstanding, const char *version) noexcept;

}  // namespace cuobj
}  // namespace nvstx
