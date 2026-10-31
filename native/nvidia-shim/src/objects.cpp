// Log ring, Context and the process context slot (part B1, plan N2, N5).
#include "objects.hpp"

#include <cstring>

#include "guard.hpp"

namespace nvstx {

void LogRing::push(uint32_t level, uint32_t component, uint32_t message_id, const char *text) noexcept {
  nvstx_log_record_t r;
  std::memset(&r, 0, sizeof r);
  r.struct_size = sizeof r;
  r.level = level;
  r.component = component;
  r.message_id = message_id;
  // Text is shim-authored or scrubbed by the caller; copy bounded and NUL-terminated (no addresses, keys, tokens).
  if (text != nullptr) {
    size_t n = std::strlen(text);
    if (n > sizeof r.text - 1) n = sizeof r.text - 1;
    std::memcpy(r.text, text, n);
  }
  try {
    std::lock_guard<std::mutex> lock(mu_);
    r.seq = next_seq_++;
    if (capacity_ == 0) return;
    if (ring_.size() >= capacity_) ring_.pop_front();  // overflow drops the oldest; the gap shows in `seq`
    ring_.push_back(r);
  } catch (...) {
    // Logging must never fail an operation (bad_alloc while appending: the record is lost, `seq` shows the gap).
  }
}

uint32_t LogRing::drain(nvstx_log_record_t *out, uint32_t cap) noexcept {
  std::lock_guard<std::mutex> lock(mu_);
  uint32_t n = 0;
  while (n < cap && !ring_.empty()) {
    out[n++] = ring_.front();
    ring_.pop_front();
  }
  return n;
}

Context::Context(const nvstx_ctx_config_t &c)
    : config(c),
      development_mode((c.flags & NVSTX_CTX_DEVELOPMENT_MODE) != 0),
      devices(NVSTX_HK_DEV, c.max_devices),
      regions(NVSTX_HK_REGION, c.max_regions),
      engines(NVSTX_HK_ENGINE, c.max_engines),
      // Tasks: up to max_engines engines of at most 256 outstanding each (the DMA capability), bounded by 2^24-1.
      tasks(NVSTX_HK_TASK, c.max_engines > kMaxSlots / 256 ? kMaxSlots : c.max_engines * 256u),
      log(c.log_ring_entries),
      device_open(backend().device_count(), false) {}

namespace {
std::mutex g_ctx_mu;
std::shared_ptr<Context> g_ctx;
}  // namespace

std::shared_ptr<Context> current_context() noexcept {
  std::lock_guard<std::mutex> lock(g_ctx_mu);
  return g_ctx;
}

void set_current_context(std::shared_ptr<Context> c) noexcept {
  std::shared_ptr<Context> old;
  {
    std::lock_guard<std::mutex> lock(g_ctx_mu);
    old = std::move(g_ctx);
    g_ctx = std::move(c);
  }
}

}  // namespace nvstx
