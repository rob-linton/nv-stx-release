// libFuzzer target (SEAM-10 §3.19 `fuzz_op_validate`; part B3a, plan E10): an arbitrary nvstx_op_t and range arrays
// submitted to each null engine over a fixed set of registered regions (two owner tags). Whatever submit accepts is
// drained, so every accepted task completes; ASan/UBSan catch any out-of-bounds access, and a completion that claims
// success without QUIESCED or with bytes_out beyond the destination ranges aborts.
// S0.9 task 3: the CUOBJ_SERVER engine is the fourth target; its token points at a P-5 descriptor template the input
// may mutate, or at raw input bytes, with a fuzzed length (up to past max_token_len).
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "nvstx_nvidia_shim.h"

namespace {

constexpr int kEngines = 4;
nvstx_api_v1_t T;
nvstx_handle_t g_eng[kEngines];
nvstx_handle_t g_regions[4];
uint8_t g_mem[4][4096];

// Setup failures are harness failures: report which call failed and its status before aborting.
bool report(const char *call, nvstx_status_t st) {
  std::fprintf(stderr, "fuzz_op_validate setup: %s returned %d\n", call, static_cast<int>(st));
  return false;
}

bool setup() {
  nvstx_status_t st = nvstx_shim_query_api(1, 0, &T, sizeof T);
  if (st != NVSTX_OK) return report("query_api", st);
  nvstx_ctx_config_t c;
  std::memset(&c, 0, sizeof c);
  c.hdr.struct_size = sizeof c;
  c.hdr.struct_version = 1;
  c.max_devices = 1;
  c.max_regions = 8;
  c.max_engines = 4;
  c.max_keys = 4;   // nonzero limits, as the unit tests use (ctx_create refuses a zero limit)
  c.max_peers = 4;
  c.log_ring_entries = 8;
  nvstx_handle_t ctx{}, dev{};
  nvstx_name_t n;
  std::memset(&n, 0, sizeof n);
  std::strcpy(n.name, "nvstx_null0");
  if ((st = T.ctx_create(&c, &ctx, nullptr)) != NVSTX_OK) return report("ctx_create", st);
  if ((st = T.dev_open(ctx, &n, 0, &dev, nullptr)) != NVSTX_OK) return report("dev_open", st);
  const uint32_t kinds[kEngines] = {NVSTX_ENGINE_DOCA_DMA, NVSTX_ENGINE_DOCA_EC, NVSTX_ENGINE_DOCA_COMPRESS,
                                    NVSTX_ENGINE_CUOBJ_SERVER};
  for (int i = 0; i < kEngines; ++i) {
    nvstx_engine_config_t e;
    std::memset(&e, 0, sizeof e);
    e.hdr.struct_size = sizeof e;
    e.hdr.struct_version = 1;
    e.max_outstanding = 64;
    e.completion_ring = 64;
    e.endpoint_family = NVSTX_ENDPOINT_IPV4;  // ABI 1.1: needed by CUOBJ_SERVER, ignored by the others
    e.endpoint_port = 4242;
    e.endpoint_addr[0] = 10;
    e.endpoint_addr[3] = 1;
    if ((st = T.engine_open(dev, kinds[i], &e, &g_eng[i], nullptr)) != NVSTX_OK) return report("engine_open", st);
  }
  for (int r = 0; r < 4; ++r) {
    const uint32_t access = r == 3 ? NVSTX_ACCESS_LOCAL_READ : (NVSTX_ACCESS_LOCAL_READ | NVSTX_ACCESS_LOCAL_WRITE);
    if ((st = T.region_register(dev, g_mem[r], sizeof g_mem[r], access, r < 2 ? 1 : 2, &g_regions[r], nullptr)) !=
        NVSTX_OK)
      return report("region_register", st);
  }
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const bool ok = setup();
  if (!ok) std::abort();
  if (size < 1 + sizeof(nvstx_op_t)) return 0;
  const uint32_t which = data[0] % kEngines;
  nvstx_op_t op;
  std::memcpy(&op, data + 1, sizeof op);
  // Ranges: 12 bytes each from the rest of the input (region index, offset u32, length u32 + 3 spare).
  nvstx_range_t ranges[48];
  const uint8_t *rest = data + 1 + sizeof op;
  size_t left = size - 1 - sizeof op, nr = 0;
  while (left >= 12 && nr < 48) {
    uint32_t off, len;
    std::memcpy(&off, rest + 1, 4);
    std::memcpy(&len, rest + 5, 4);
    ranges[nr].region = g_regions[rest[0] % 4];
    ranges[nr].offset = off % 8192;  // sometimes past the 4 KiB region
    ranges[nr].length = len % 8192;
    ++nr;
    rest += 12;
    left -= 12;
  }
  // The array pointers are always valid for the counts given (the ABI makes the caller responsible for that);
  // the counts themselves are fuzzed within the array.
  op.src = ranges;
  op.dst = ranges + nr / 2;
  op.n_src = nr == 0 ? op.n_src % 2 : op.n_src % static_cast<uint32_t>(nr / 2 + 1);
  op.n_dst = nr == 0 ? op.n_dst % 2 : op.n_dst % static_cast<uint32_t>(nr - nr / 2 + 1);
  if (nr == 0) op.src = op.dst = nullptr;
  op.hdr.struct_size = data[1] & 1 ? sizeof op : op.hdr.struct_size;
  op.params.aead.aad = nullptr;  // pointer fields would be dereferenced by AES-GCM (not implemented) only
  if (which == 3) {
    // The token pointer is always valid for max_token_len (4096) bytes; the shim must never read past token_len.
    static uint8_t tok[4096];
    static const char kP5[] = "0000000000001000:00100000:0000abcd:0000:00c0de:0:00000000000000000000000000000000";
    std::memset(tok, 0, sizeof tok);
    if (data[1] & 2) {
      std::memcpy(tok, kP5, sizeof kP5 - 1);  // a valid descriptor (81 bytes), then up to two mutated characters
      if (data[1] & 4) tok[data[2] % 81] = data[3];
      if (data[1] & 8) tok[data[4] % 81] = data[5];
      op.params.cuobj.token_len = (data[1] & 16) ? op.params.cuobj.token_len % 4200 : 81;
    } else {
      std::memcpy(tok, data + 1, sizeof op < sizeof tok ? sizeof op : sizeof tok);
      op.params.cuobj.token_len %= 4200;  // past 4096: LIMIT_EXCEEDED before the bytes are read
    }
    op.params.cuobj.token = tok;
  }
  nvstx_handle_t task{};
  T.submit(g_eng[which], &op, &task, nullptr);
  nvstx_fence_result_t fr;
  std::memset(&fr, 0, sizeof fr);
  fr.hdr.struct_size = sizeof fr;
  T.engine_fence(g_eng[which], NVSTX_FENCE_MODE_DRAIN, &fr, nullptr);
  nvstx_completion_t c[64];
  uint32_t n = 0;
  while (T.poll(g_eng[which], c, 64, &n, nullptr) == NVSTX_OK && n > 0)
    for (uint32_t i = 0; i < n; ++i)
      if (c[i].status == NVSTX_OK && ((c[i].flags & NVSTX_CF_QUIESCED) == 0 || c[i].bytes_out > 48u * 8192u))
        std::abort();
  return 0;
}
