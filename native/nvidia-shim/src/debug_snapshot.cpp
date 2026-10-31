// debug_snapshot (SEAM-10 §3.18; plan N6). Layout `debug-snapshot.v1` [PROPOSED here; S9 for SEAM-10 0.2], all
// fields little endian, no implicit padding:
//
//   header (32 bytes):  char magic[4] = "NVDS"; u16 version = 1; u16 flags (bit0 = addresses included);
//                       u32 entry_count; u32 engine_count; u32 total_len; u32 reserved[3] = 0
//   entry  (48 bytes):  u8 kind (NVSTX_HK_*); u8 state (1 = live); u16 reserved; u32 slot; u32 generation;
//                       u32 inflight; u64 owner_tag; u32 epoch; u32 fence_state; u64 address (0 unless flags.bit0);
//                       u64 length (regions, else 0)
//   engine (528 bytes): u64 engine handle; u32 count (<= 64); u32 reserved; u64 last_correlation_ids[64]
//                       (oldest first; unused entries 0)
//
// Addresses only with NVSTX_CTX_DEVELOPMENT_MODE; payload and key bytes never (no field can carry them).
// A buffer smaller than total_len: NVSTX_E_LIMIT_EXCEEDED, *len = total_len, nothing written.
#include <cstring>
#include <vector>

#include "guard.hpp"
#include "messages.hpp"
#include "objects.hpp"

namespace nvstx {
namespace {

constexpr uint32_t kHeader = 32, kEntry = 48, kEngine = 528;

void put16(std::vector<uint8_t> &b, uint16_t v) {
  for (int i = 0; i < 2; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
void put32(std::vector<uint8_t> &b, uint32_t v) {
  for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}
void put64(std::vector<uint8_t> &b, uint64_t v) {
  for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

void entry(std::vector<uint8_t> &b, nvstx_handle_t h, uint32_t inflight, uint64_t owner, uint32_t epoch,
           uint32_t fence, uint64_t addr, uint64_t len) {
  b.push_back(static_cast<uint8_t>(h.raw >> 56));
  b.push_back(1);
  put16(b, 0);
  put32(b, static_cast<uint32_t>((h.raw >> 32) & 0xFFFFFFu));
  put32(b, static_cast<uint32_t>(h.raw & 0xFFFFFFFFu));
  put32(b, inflight);
  put64(b, owner);
  put32(b, epoch);
  put32(b, fence);
  put64(b, addr);
  put64(b, len);
}

}  // namespace

nvstx_status_t write_debug_snapshot(Context &ctx, uint8_t *out, uint32_t cap, uint32_t *len,
                                    nvstx_error_detail_t *d) {
  if (len == nullptr || (cap > 0 && out == nullptr))
    return detail_fill(d, NVSTX_E_INVALID_ARGUMENT, NVSTX_VC_SHIM, msg::kNullArgument, "null output");
  const bool addrs = ctx.development_mode;
  std::vector<uint8_t> body;
  uint32_t entries = 0;
  ctx.devices.for_each([&](nvstx_handle_t h, const Device &) {
    entry(body, h, 0, 0, 0, 0, 0, 0);
    ++entries;
  });
  ctx.regions.for_each([&](nvstx_handle_t h, const Region &r) {
    const uint32_t inflight = r.inflight.load(std::memory_order_acquire) & 0x3FFFFFFFu;  // without dead/locked bits
    entry(body, h, inflight, r.owner_tag.load(std::memory_order_acquire), r.epoch.load(std::memory_order_acquire), 0,
          addrs ? reinterpret_cast<uint64_t>(r.addr) : 0, r.len);
    ++entries;
  });
  std::vector<std::shared_ptr<Engine>> engines;
  // Engines need their own lock for counts and history: collect references first (table lock), then read each.
  // entry_count counts exactly the entries written, so a concurrent close cannot make header and body disagree.
  {
    std::vector<nvstx_handle_t> hs;
    ctx.engines.for_each([&](nvstx_handle_t h, const Engine &) { hs.push_back(h); });
    for (nvstx_handle_t h : hs) {
      std::shared_ptr<Engine> e;
      if (ctx.engines.lookup(h, &e).status == NVSTX_OK) engines.push_back(std::move(e));
    }
  }
  std::vector<uint8_t> tail;
  for (const auto &e : engines) {
    std::lock_guard<std::mutex> lock(e->mu);
    entry(body, e->handle, e->outstanding, 0, 0, e->fence_state, 0, 0);
    ++entries;
    put64(tail, e->handle.raw);
    put32(tail, e->history_count);
    put32(tail, 0);
    const uint32_t start = (e->history_next + 64 - e->history_count) % 64;
    for (uint32_t i = 0; i < 64; ++i) put64(tail, i < e->history_count ? e->history[(start + i) % 64] : 0);
  }
  const uint64_t total = uint64_t{kHeader} + uint64_t{entries} * kEntry + uint64_t{engines.size()} * kEngine;
  if (total > 0xFFFFFFFFu)
    return detail_fill(d, NVSTX_E_LIMIT_EXCEEDED, NVSTX_VC_SHIM, msg::kBufferTooSmall, "snapshot too large");
  *len = static_cast<uint32_t>(total);
  if (cap < total)
    return detail_fill(d, NVSTX_E_LIMIT_EXCEEDED, NVSTX_VC_SHIM, msg::kBufferTooSmall, "buffer too small");
  std::vector<uint8_t> head;
  head.insert(head.end(), {'N', 'V', 'D', 'S'});
  put16(head, 1);
  put16(head, addrs ? 1 : 0);
  put32(head, entries);
  put32(head, static_cast<uint32_t>(engines.size()));
  put32(head, static_cast<uint32_t>(total));
  put32(head, 0);
  put32(head, 0);
  put32(head, 0);
  std::memcpy(out, head.data(), head.size());
  std::memcpy(out + head.size(), body.data(), body.size());
  std::memcpy(out + head.size() + body.size(), tail.data(), tail.size());
  return NVSTX_OK;
}

}  // namespace nvstx
