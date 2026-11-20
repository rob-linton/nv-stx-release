// Part B1 behaviour tests (plan §3): devices, regions, DMA engine, completion contract, cancel, fences, event_fd,
// log ring, debug snapshot, fault injection, and the 4-thread engine race under TSan. Every negative case is paired
// with the positive one on the same path. A run with zero cases exits 2 (NO DATA). Results are SIMULATED.
// CT IDs: CT-FFI-06/-07 (validation), CT-FFI-08 (BUSY destroy), CT-FFI-09 (one completion, QUIESCED), CT-FFI-12
// (null half), CT-FFI-15 (sanitizer suite), CT-FFI-04 (fault injection, FI build).
#include <poll.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include <mutex>

#include "api_internal.hpp"
#include "codec_vectors.inc"  // generated into the build tree (part B3a, plan E8)
#include "fault.hpp"
#include "guard.hpp"
#include "messages.hpp"
#include "nvstx_nvidia_shim.h"

namespace {

int g_cases = 0, g_failures = 0;
#define CHECK(cond)                                              \
  do {                                                           \
    ++g_cases;                                                   \
    if (!(cond)) {                                               \
      ++g_failures;                                              \
      std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); \
    }                                                            \
  } while (0)

nvstx_api_v1_t T;

nvstx_ctx_config_t config(uint32_t flags = 0) {
  nvstx_ctx_config_t c;
  std::memset(&c, 0, sizeof c);
  c.hdr.struct_size = sizeof c;
  c.hdr.struct_version = 1;
  c.flags = flags;
  c.max_devices = 4;
  c.max_regions = 64;
  c.max_engines = 8;
  c.max_keys = 4;
  c.max_peers = 4;
  c.log_ring_entries = 8;
  return c;
}

nvstx_name_t name(const char *s) {
  nvstx_name_t n;
  std::memset(&n, 0, sizeof n);
  std::strncpy(n.name, s, sizeof n.name - 1);
  return n;
}

nvstx_engine_config_t ecfg(uint32_t depth) {
  nvstx_engine_config_t e;
  std::memset(&e, 0, sizeof e);
  e.hdr.struct_size = sizeof e;
  e.hdr.struct_version = 1;
  e.max_outstanding = depth;
  e.completion_ring = depth;
  return e;
}

struct Fixture {
  nvstx_handle_t ctx{}, dev{}, eng{};
  bool ok = false;
  explicit Fixture(uint32_t depth = 16, uint32_t ctx_flags = 0, uint32_t kind = NVSTX_ENGINE_DOCA_DMA) {
    nvstx_ctx_config_t c = config(ctx_flags);
    nvstx_name_t n = name("nvstx_null0");
    ok = T.ctx_create(&c, &ctx, nullptr) == NVSTX_OK && T.dev_open(ctx, &n, 0, &dev, nullptr) == NVSTX_OK;
    nvstx_engine_config_t e = ecfg(depth);
    ok = ok && T.engine_open(dev, kind, &e, &eng, nullptr) == NVSTX_OK;
  }
  ~Fixture() {
    // Drain anything left, then tear down in order; each step is checked by the tests that care.
    nvstx_fence_result_t fr{};
    fr.hdr.struct_size = sizeof fr;
    nvstx_completion_t c[64];
    uint32_t n = 0;
    if (eng.raw) {
      T.engine_fence(eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr);
      while (T.poll(eng, c, 64, &n, nullptr) == NVSTX_OK && n > 0) {
      }
      T.engine_close(eng, nullptr);
    }
    for (auto r : regions) T.region_deregister(r, nullptr);
    if (dev.raw) T.dev_close(dev, nullptr);
    if (ctx.raw) T.ctx_destroy(ctx, nullptr);
  }
  std::vector<nvstx_handle_t> regions;
  nvstx_handle_t reg(void *p, uint64_t len, uint32_t access, uint64_t owner) {
    nvstx_handle_t h{};
    if (T.region_register(dev, p, len, access, owner, &h, nullptr) == NVSTX_OK) regions.push_back(h);
    return h;
  }
  void forget(nvstx_handle_t h) {
    for (auto it = regions.begin(); it != regions.end(); ++it)
      if (it->raw == h.raw) {
        regions.erase(it);
        return;
      }
  }
};

constexpr uint32_t RW = NVSTX_ACCESS_LOCAL_READ | NVSTX_ACCESS_LOCAL_WRITE;

nvstx_op_t dma(const nvstx_range_t *src, const nvstx_range_t *dst, uint64_t owner, uint64_t corr = 0) {
  nvstx_op_t op;
  std::memset(&op, 0, sizeof op);
  op.hdr.struct_size = sizeof op;
  op.hdr.struct_version = 1;
  op.op_kind = NVSTX_OP_DMA_COPY;
  op.correlation_id = corr;
  op.owner_tag = owner;
  op.src = src;
  op.dst = dst;
  op.n_src = 1;
  op.n_dst = 1;
  return op;
}

nvstx_error_detail_t det() {
  nvstx_error_detail_t d;
  std::memset(&d, 0, sizeof d);
  d.struct_size = sizeof d;
  return d;
}

uint32_t drain(nvstx_handle_t eng, std::vector<nvstx_completion_t> *all) {
  nvstx_completion_t c[32];
  uint32_t n = 0, total = 0;
  while (T.poll(eng, c, 32, &n, nullptr) == NVSTX_OK && n > 0) {
    for (uint32_t i = 0; i < n; ++i) all->push_back(c[i]);
    total += n;
  }
  return total;
}

// ---------------------------------------------------------------- discovery
void test_discovery() {
  nvstx_ctx_config_t c = config();
  nvstx_handle_t ctx{};
  CHECK(T.ctx_create(&c, &ctx, nullptr) == NVSTX_OK);
  nvstx_dev_info_t info[2];
  uint32_t n = 99;
  // Empty allowlist discovers nothing (fail closed); the allowed name discovers the device (paired).
  CHECK(T.dev_enumerate(ctx, nullptr, 0, info, 2, &n, nullptr) == NVSTX_OK && n == 0);
  nvstx_name_t allow[2] = {name("mlx5_9"), name("nvstx_null0")};
  CHECK(T.dev_enumerate(ctx, allow, 2, info, 2, &n, nullptr) == NVSTX_OK && n == 1);
  CHECK(std::strcmp(info[0].name, "nvstx_null0") == 0 && info[0].fw_version[0] == '\0' && info[0].psid[0] == '\0');
  nvstx_error_detail_t d = det();
  CHECK(T.dev_enumerate(ctx, allow, 2, info, 0, &n, &d) == NVSTX_E_LIMIT_EXCEEDED && n == 1);
  nvstx_name_t bad;
  std::memset(&bad, 'x', sizeof bad);  // not NUL-terminated
  CHECK(T.dev_enumerate(ctx, &bad, 1, info, 2, &n, nullptr) == NVSTX_E_INVALID_ARGUMENT);

  nvstx_handle_t dev{}, dev2{};
  nvstx_name_t missing = name("mlx5_9"), ok = name("nvstx_null0");
  CHECK(T.dev_open(ctx, &missing, 0, &dev, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  CHECK(T.dev_open(ctx, &ok, 1, &dev, nullptr) == NVSTX_E_INVALID_ARGUMENT);  // unknown flags
  CHECK(T.dev_open(ctx, &ok, 0, &dev, nullptr) == NVSTX_OK);
  CHECK(T.dev_open(ctx, &ok, 0, &dev2, nullptr) == NVSTX_E_BUSY);  // one open handle per device

  nvstx_engine_caps_t caps[8];
  CHECK(T.dev_capabilities(dev, caps, 7, &n, nullptr) == NVSTX_E_LIMIT_EXCEEDED && n == 8);
  CHECK(T.dev_capabilities(dev, caps, 8, &n, nullptr) == NVSTX_OK && n == 8);
  CHECK(caps[NVSTX_ENGINE_DOCA_DMA - 1].support == NVSTX_SUPPORT_SIMULATED);
  // Part B3a: the software EC and decompression engines exist, so they report SIMULATED (with their algorithms).
  CHECK(caps[NVSTX_ENGINE_DOCA_EC - 1].support == NVSTX_SUPPORT_SIMULATED);
  CHECK(caps[NVSTX_ENGINE_DOCA_EC - 1].algorithms == (1ull << 17) && caps[NVSTX_ENGINE_DOCA_EC - 1].max_ec_k == 32 &&
        caps[NVSTX_ENGINE_DOCA_EC - 1].max_ec_m == 8 && caps[NVSTX_ENGINE_DOCA_EC - 1].limit_source == 0);
  CHECK(caps[NVSTX_ENGINE_DOCA_COMPRESS - 1].support == NVSTX_SUPPORT_SIMULATED);
  CHECK(caps[NVSTX_ENGINE_DOCA_COMPRESS - 1].algorithms == 0x3u);  // LZ4 | DEFLATE, decompress only
  // Task 2a: directions use the §3.12 bits (NVSTX_DIR_*), exactly what each software engine implements.
  CHECK(caps[NVSTX_ENGINE_DOCA_DMA - 1].directions == (NVSTX_DIR_READ | NVSTX_DIR_WRITE));
  CHECK(caps[NVSTX_ENGINE_DOCA_EC - 1].directions == (NVSTX_DIR_ENCODE | NVSTX_DIR_DECODE));
  CHECK(caps[NVSTX_ENGINE_DOCA_COMPRESS - 1].directions == NVSTX_DIR_DECOMPRESS);  // no COMPRESS (BF3 contract)
  // Not implemented engines say so; nothing claims SIMULATED or PRESENT without an implementation.
  CHECK(caps[NVSTX_ENGINE_DOCA_AES_GCM - 1].support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  CHECK(caps[NVSTX_ENGINE_NIXL - 1].support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  // S0.9 task 3: the null backend emulates the cuObject server engine (test_cuobj_* below).
  CHECK(caps[NVSTX_ENGINE_CUOBJ_SERVER - 1].support == NVSTX_SUPPORT_SIMULATED);
  nvstx_counter_t ctr[4];
  CHECK(T.dev_counters(dev, ctr, 4, &n, nullptr) == NVSTX_OK && n == 0);  // absent, not zero

  nvstx_engine_config_t e = ecfg(16);
  nvstx_handle_t eng{};
  CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_AES_GCM, &e, &eng, nullptr) == NVSTX_E_UNSUPPORTED);  // not implemented
  CHECK(T.engine_open(dev, 0, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e.backend_id = 1;
  CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e = ecfg(16);
  e.completion_ring = 8;
  CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e = ecfg(100000);  // clamped to the capability (256)
  CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_OK);

  // Destroy preconditions: BUSY while an engine is open, and nothing changed; then success (paired).
  CHECK(T.dev_close(dev, nullptr) == NVSTX_E_BUSY);
  CHECK(T.ctx_destroy(ctx, nullptr) == NVSTX_E_BUSY);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  CHECK(T.dev_close(dev, nullptr) == NVSTX_OK);
  CHECK(T.dev_close(dev, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(T.ctx_destroy(ctx, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- S0.9 task 3: CUOBJ_SERVER (null backend, SIMULATED)
// A P-5 cuObject RDMA descriptor (WP-M0-09 vendor facts P-5): addr:size:rkey:lid:dctn:gid_flag:gid.
std::string p5(uint64_t addr, uint32_t size, uint32_t rkey = 0xabcd, uint32_t dctn = 0xc0de, char flag = '0',
               const char *gid = "00000000000000000000000000000000") {
  char b[128];
  std::snprintf(b, sizeof b, "%016llx:%08x:%08x:%04x:%06x:%c:%s", static_cast<unsigned long long>(addr), size, rkey,
                0u, dctn, flag, gid);
  return std::string(b);
}

nvstx_engine_config_t cuobj_cfg(uint32_t depth) {
  nvstx_engine_config_t e = ecfg(depth);
  e.endpoint_family = NVSTX_ENDPOINT_IPV4;
  e.endpoint_port = 4242;
  const uint8_t a[4] = {192, 0, 2, 7};
  std::memcpy(e.endpoint_addr, a, sizeof a);
  return e;
}

nvstx_op_t cuobj_op(uint32_t kind, const nvstx_range_t *local, uint32_t n, const std::string &tok, uint64_t off,
                    uint64_t len, uint64_t owner, uint64_t corr = 0) {
  nvstx_op_t op;
  std::memset(&op, 0, sizeof op);
  op.hdr.struct_size = sizeof op;
  op.hdr.struct_version = 1;
  op.op_kind = kind;
  op.correlation_id = corr;
  op.owner_tag = owner;
  if (kind == NVSTX_OP_CUOBJ_PUSH) {
    op.src = local;
    op.n_src = n;
  } else {
    op.dst = local;
    op.n_dst = n;
  }
  op.params.cuobj.token = reinterpret_cast<const uint8_t *>(tok.data());
  op.params.cuobj.token_len = static_cast<uint32_t>(tok.size());
  op.params.cuobj.remote_offset = off;
  op.params.cuobj.length = len;
  return op;
}

// ABI 1.1 engine_open: CUOBJ_SERVER needs a valid endpoint; other engines ignore it; reserved1 must be zero.
void test_cuobj_engine_open() {
  nvstx_ctx_config_t c = config();
  nvstx_name_t n = name("nvstx_null0");
  nvstx_handle_t ctx{}, dev{}, eng{};
  CHECK(T.ctx_create(&c, &ctx, nullptr) == NVSTX_OK && T.dev_open(ctx, &n, 0, &dev, nullptr) == NVSTX_OK);
  nvstx_engine_caps_t caps[8];
  uint32_t nc = 0;
  CHECK(T.dev_capabilities(dev, caps, 8, &nc, nullptr) == NVSTX_OK);
  const nvstx_engine_caps_t &k7 = caps[NVSTX_ENGINE_CUOBJ_SERVER - 1];
  CHECK(k7.support == NVSTX_SUPPORT_SIMULATED && k7.directions == (NVSTX_DIR_PULL | NVSTX_DIR_PUSH));
  CHECK(k7.max_task_bytes == (1ull << 30) && k7.max_sge == 10 && k7.max_token_len == 4096);
  CHECK(k7.limit_source == (NVSTX_LIMIT_SRC_MAX_TASK_BYTES | NVSTX_LIMIT_SRC_MAX_SGE));
  CHECK(std::strcmp(k7.vendor_lib_version, "null-backend") == 0);  // never the vendor's version on the null backend
  nvstx_error_detail_t d = det();
  nvstx_engine_config_t e = ecfg(8);  // a 1.1 struct without an endpoint
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, &d) == NVSTX_E_INVALID_ARGUMENT);
  CHECK(d.message_id == nvstx::msg::kCuobjEndpoint);
  e = cuobj_cfg(8);
  e.hdr.struct_size = NVSTX_ENGINE_CONFIG_SIZE_V1_0;  // a 1.0 caller: the endpoint bytes are never read
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e = cuobj_cfg(8);
  e.endpoint_port = 0;
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e = cuobj_cfg(8);
  e.endpoint_addr[9] = 1;  // IPv4 with bytes beyond the first four
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e = cuobj_cfg(8);
  e.endpoint_family = 5;
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e = cuobj_cfg(8);
  std::memset(e.endpoint_addr, 0, sizeof e.endpoint_addr);  // the unspecified address names no device
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e = cuobj_cfg(8);
  e.reserved1 = 1;
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  e = ecfg(8);
  e.reserved1 = 1;  // reserved stays zero for every engine
  CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  // Paired positives: IPv4 and IPv6 endpoints open; a DMA engine ignores an endpoint and still opens from a 1.0 struct.
  e = cuobj_cfg(8);
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  e = cuobj_cfg(8);
  e.endpoint_family = NVSTX_ENDPOINT_IPV6;
  e.endpoint_addr[15] = 1;
  CHECK(T.engine_open(dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  e = cuobj_cfg(8);
  CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  e = ecfg(8);
  e.hdr.struct_size = NVSTX_ENGINE_CONFIG_SIZE_V1_0;
  CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  e.hdr.struct_size = NVSTX_ENGINE_CONFIG_SIZE_V1_0 - 1;
  CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  CHECK(T.dev_close(dev, nullptr) == NVSTX_OK && T.ctx_destroy(ctx, nullptr) == NVSTX_OK);
}

// CT-FFI-21 (off-card half, SIMULATED) and SEAM-10 §3.7 rule 8: the 1 GiB and 10-SGE call limits are refused with
// LIMIT_EXCEEDED and no completion, after a 1 GiB - 1 call over 10 ranges was accepted and completed on the same
// engine; token and window rules. The local memory is a PROT_NONE reservation: any byte the null engine touched
// would fault, so a completion proves no data moved.
void test_cuobj_limits_and_token() {
  constexpr uint64_t kGiB = 1ull << 30;
  const size_t span = static_cast<size_t>(kGiB + (64u << 10));
  void *mem = ::mmap(nullptr, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  CHECK(mem != MAP_FAILED);
  if (mem == MAP_FAILED) return;
  static uint8_t ro[256];
  {
    Fixture f(16);  // only for its teardown order; the CUOBJ engine is opened below on its device
    CHECK(f.ok);
    nvstx_engine_config_t e = cuobj_cfg(16);
    nvstx_handle_t eng{};
    CHECK(T.engine_open(f.dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_OK);
    const nvstx_handle_t big = f.reg(mem, span, RW, 7), rd = f.reg(ro, sizeof ro, NVSTX_ACCESS_LOCAL_READ, 7);
    CHECK(big.raw && rd.raw);
    const std::string tok = p5(0x7f0000000000ull, 0x50000000u);  // a 1.25 GiB client region
    std::vector<nvstx_completion_t> all;
    nvstx_error_detail_t d = det();
    nvstx_handle_t task{};

    // 1 GiB - 1 over 10 ranges: accepted and completed QUIESCED with bytes_out == length (paired positive first).
    nvstx_range_t r10[10];
    const uint64_t part = (kGiB - 1) / 10;
    uint64_t off = 0;
    for (int i = 0; i < 10; ++i) {
      const uint64_t len = i < 9 ? part : (kGiB - 1) - 9 * part;
      r10[i] = nvstx_range_t{big, off, len};
      off += len;
    }
    nvstx_op_t op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, r10, 10, tok, 0, kGiB - 1, 7, 1);
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
    CHECK(drain(eng, &all) == 1 && all[0].status == NVSTX_OK && (all[0].flags & NVSTX_CF_QUIESCED) &&
          all[0].bytes_out == kGiB - 1 && all[0].correlation_id == 1);
    // Exactly 1 GiB is still within the limit (the limit is inclusive), as a PULL into the same ranges.
    r10[9].length += 1;
    op = cuobj_op(NVSTX_OP_CUOBJ_PULL, r10, 10, tok, 0, kGiB, 7, 2);
    all.clear();
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
    CHECK(drain(eng, &all) == 1 && all[0].status == NVSTX_OK && all[0].bytes_out == kGiB);
    // 1 GiB + 1: LIMIT_EXCEEDED, refused before anything else, and no completion ever comes (never split).
    r10[9].length += 1;
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, r10, 10, tok, 0, kGiB + 1, 7, 3);
    CHECK(T.submit(eng, &op, &task, &d) == NVSTX_E_LIMIT_EXCEEDED && d.message_id == nvstx::msg::kTaskTooLarge);
    all.clear();
    CHECK(drain(eng, &all) == 0);
    // 11 ranges: LIMIT_EXCEEDED, no completion.
    nvstx_range_t r11[11];
    for (int i = 0; i < 11; ++i) r11[i] = nvstx_range_t{big, static_cast<uint64_t>(i) * 4096u, 4096};
    op = cuobj_op(NVSTX_OP_CUOBJ_PULL, r11, 11, tok, 0, 11 * 4096, 7, 4);
    d = det();
    CHECK(T.submit(eng, &op, &task, &d) == NVSTX_E_LIMIT_EXCEEDED && d.message_id == nvstx::msg::kTaskTooLarge);
    CHECK(drain(eng, &all) == 0);
    op = cuobj_op(NVSTX_OP_CUOBJ_PULL, r11, 10, tok, 0, 10 * 4096, 7, 5);  // paired: ten of them are accepted
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK && drain(eng, &all) == 1 && all[0].status == NVSTX_OK);

    // Token rules (rule 8): non-null, 1..max_token_len, a P-5 descriptor, the window inside its region.
    nvstx_range_t one{big, 0, 4096};
    auto refused = [&](const nvstx_op_t &o, nvstx_status_t want, uint32_t msg_id) {
      nvstx_error_detail_t dd = det();
      nvstx_handle_t tt{};
      const nvstx_status_t st = T.submit(eng, &o, &tt, &dd);
      if (st != want || dd.message_id != msg_id) std::printf("  cuobj refusal: got %d message %u\n", st, dd.message_id);
      return st == want && dd.message_id == msg_id;
    };
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4096, 7);
    op.params.cuobj.token = nullptr;
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kNullArgument));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4096, 7);
    op.params.cuobj.token_len = 0;
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kNullArgument));
    const std::string longtok(4097, 'a');
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, longtok, 0, 4096, 7);
    CHECK(refused(op, NVSTX_E_LIMIT_EXCEEDED, nvstx::msg::kCuobjToken));
    const std::string opaque(80, 'a');  // not P-5: refused, never passed on unchecked (fail closed)
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, opaque, 0, 4096, 7);
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    std::string bad = tok;
    bad[16] = '-';  // a field separator replaced
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, bad, 0, 4096, 7);
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    bad = tok;
    bad[3] = 'g';  // not a hex digit
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, bad, 0, 4096, 7);
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    const std::string zero_size = p5(0x1000, 0), zero_rkey = p5(0x1000, 4096, 0), zero_dct = p5(0x1000, 4096, 1, 0);
    for (const std::string *z : {&zero_size, &zero_rkey, &zero_dct}) {
      op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, *z, 0, 4096, 7);
      CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    }
    const std::string stray_gid = p5(0x1000, 8192, 1, 1, '0', "000000000000000000000000000000ff");
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, stray_gid, 0, 4096, 7);
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    const std::string wraps = p5(0xfffffffffffff000ull, 0x2000);  // the region's end overflows 64 bits
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, wraps, 0, 4096, 7);
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    const std::string small = p5(0x1000, 8192);
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, small, 4097, 4096, 7);  // window end 8193 > 8192
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, small, UINT64_MAX, 4096, 7);  // offset + length overflows
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    // Paired positives: the window ending exactly at the region's end; a GID-routed (RoCE) descriptor in upper case.
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, small, 4096, 4096, 7, 9);
    all.clear();
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK && drain(eng, &all) == 1 && all[0].bytes_out == 4096);
    const std::string roce = p5(0xABCDEF000000ull, 8192, 0xBEEF, 0x1234, '1', "FE800000000000000000000000000001");
    op = cuobj_op(NVSTX_OP_CUOBJ_PULL, &one, 1, roce, 0, 4096, 7, 10);
    all.clear();
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK && drain(eng, &all) == 1 && all[0].status == NVSTX_OK);

    // Shape rules: length equals the local total; ranges on one side only; access, owner and reserved bytes.
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4095, 7);
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kInvalidOp));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 0, 7);
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kCuobjToken));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4096, 7);
    op.dst = &one;
    op.n_dst = 1;
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kInvalidOp));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 0, tok, 0, 4096, 7);
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kNullArgument));
    nvstx_range_t rdr{rd, 0, 128};
    op = cuobj_op(NVSTX_OP_CUOBJ_PULL, &rdr, 1, tok, 0, 128, 7);  // a PULL writes local memory: LOCAL_WRITE needed
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kAccessDenied));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &rdr, 1, tok, 0, 128, 7, 11);  // paired: a PUSH only reads it
    all.clear();
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK && drain(eng, &all) == 1 && all[0].status == NVSTX_OK);
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4096, 8);
    CHECK(refused(op, NVSTX_E_OWNER_MISMATCH, nvstx::msg::kOwnerMismatch));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4096, 7);
    op.params.cuobj.reserved = 1;
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kReservedNonZero));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4096, 7);
    op.params.raw[40] = 1;  // past the cuObject parameter block
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kReservedNonZero));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4096, 7);
    op.op_kind = NVSTX_OP_DMA_COPY;
    CHECK(refused(op, NVSTX_E_INVALID_ARGUMENT, nvstx::msg::kInvalidOp));
    op = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &one, 1, tok, 0, 4096, 7);
    op.dst = &one;
    op.n_dst = 1;  // a cuObject op on the DMA engine is not that engine's op
    CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_INVALID_ARGUMENT);
    all.clear();
    CHECK(drain(eng, &all) == 0);  // none of the refusals produced a completion
    CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  }
  ::munmap(mem, span);
}

// CT-FFI-35 (off-card half, SIMULATED) and SEAM-10 INV-FFI-32: a second task on a token while one is outstanding is
// BUSY and changes nothing; another token is unaffected; once the first task's QUIESCED completion is reaped, the
// token is accepted again.
void test_cuobj_one_task_per_token() {
  Fixture f(16);
  CHECK(f.ok);
  nvstx_engine_config_t e = cuobj_cfg(16);
  nvstx_handle_t eng{};
  CHECK(T.engine_open(f.dev, NVSTX_ENGINE_CUOBJ_SERVER, &e, &eng, nullptr) == NVSTX_OK);
  static uint8_t buf[4 * 4096];
  const nvstx_handle_t r = f.reg(buf, sizeof buf, RW, 3);
  CHECK(r.raw != 0);
  const std::string t1 = p5(0x10000, 65536), t2 = p5(0x20000, 65536);
  nvstx_range_t a{r, 0, 4096}, b{r, 4096, 4096}, c{r, 8192, 4096};
  nvstx_handle_t ta{}, tb{}, tc{};
  nvstx_op_t opa = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &a, 1, t1, 0, 4096, 3, 1);
  CHECK(T.submit(eng, &opa, &ta, nullptr) == NVSTX_OK);
  // Same token, outstanding first task: BUSY, whatever the direction or window.
  nvstx_op_t opb = cuobj_op(NVSTX_OP_CUOBJ_PULL, &b, 1, t1, 8192, 4096, 3, 2);
  nvstx_error_detail_t d = det();
  CHECK(T.submit(eng, &opb, &tb, &d) == NVSTX_E_BUSY && d.message_id == nvstx::msg::kCuobjTokenBusy);
  const std::string t1_copy = t1;  // a copied token is the same token (the bytes decide)
  opb = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &b, 1, t1_copy, 0, 4096, 3, 2);
  CHECK(T.submit(eng, &opb, &tb, nullptr) == NVSTX_E_BUSY);
  // Another token is not affected.
  nvstx_op_t opc = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &c, 1, t2, 0, 4096, 3, 3);
  CHECK(T.submit(eng, &opc, &tc, nullptr) == NVSTX_OK);
  std::vector<nvstx_completion_t> all;
  CHECK(drain(eng, &all) == 2);  // the first and the third: the refused one never completes
  bool saw2 = false;
  for (const nvstx_completion_t &x : all) saw2 = saw2 || x.correlation_id == 2;
  CHECK(!saw2 && all[0].status == NVSTX_OK && (all[0].flags & NVSTX_CF_QUIESCED) && all[1].status == NVSTX_OK);
  // Reaped QUIESCED: the token is free again (paired positive).
  opb = cuobj_op(NVSTX_OP_CUOBJ_PULL, &b, 1, t1, 8192, 4096, 3, 4);
  CHECK(T.submit(eng, &opb, &tb, nullptr) == NVSTX_OK);
  // A cancelled (never started) task also releases its token when its completion is reaped.
  nvstx_op_t opd = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &c, 1, t2, 0, 4096, 3, 5);
  nvstx_handle_t td{};
  CHECK(T.submit(eng, &opd, &td, nullptr) == NVSTX_OK && T.cancel(td, nullptr) == NVSTX_OK);
  all.clear();
  CHECK(drain(eng, &all) == 2);
  opd = cuobj_op(NVSTX_OP_CUOBJ_PUSH, &c, 1, t2, 0, 4096, 3, 6);
  CHECK(T.submit(eng, &opd, &td, nullptr) == NVSTX_OK);
  all.clear();
  CHECK(drain(eng, &all) == 1 && all[0].status == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// Task 2a (/check-your-work finding): a lazily discovering backend (DOCA) has no devices when ctx_create sizes the
// context's open table. The null backend's test hook reproduces that order: devices appear only at discovery. The
// device must still open and close, and a second open is still BUSY (the table grew, it was not bypassed).
void test_discovery_after_ctx_create() {
  nvstx::test_null_lazy_discovery(true);
  nvstx_ctx_config_t c = config();
  nvstx_handle_t ctx{};
  CHECK(T.ctx_create(&c, &ctx, nullptr) == NVSTX_OK);  // table sized while no device is visible
  nvstx_dev_info_t info[2];
  uint32_t n = 99;
  nvstx_name_t allow = name("nvstx_null0");
  CHECK(T.dev_enumerate(ctx, &allow, 1, info, 2, &n, nullptr) == NVSTX_OK && n == 1);  // discovery runs here
  nvstx_handle_t dev{}, dev2{};
  CHECK(T.dev_open(ctx, &allow, 0, &dev, nullptr) == NVSTX_OK);
  CHECK(T.dev_open(ctx, &allow, 0, &dev2, nullptr) == NVSTX_E_BUSY);
  CHECK(T.dev_close(dev, nullptr) == NVSTX_OK);
  CHECK(T.dev_open(ctx, &allow, 0, &dev, nullptr) == NVSTX_OK);  // reopen after close (the slot was cleared)
  CHECK(T.dev_close(dev, nullptr) == NVSTX_OK);
  CHECK(T.ctx_destroy(ctx, nullptr) == NVSTX_OK);
  nvstx::test_null_lazy_discovery(false);
}

// Task 2b-i (plan V3): completions arrive in submit order. Written before the async backend refactor so it pins the
// behaviour the refactor must keep; a backend that returned them in any other order fails it.
void test_completion_order_is_submit_order() {
  Fixture f;
  CHECK(f.ok);
  static uint8_t a[8 * 64], b[8 * 64];
  for (size_t i = 0; i < sizeof a; ++i) a[i] = static_cast<uint8_t>(i * 13 + 1);
  std::memset(b, 0, sizeof b);
  nvstx_handle_t ra = f.reg(a, sizeof a, RW, 42), rb = f.reg(b, sizeof b, RW, 42);
  CHECK(ra.raw && rb.raw);
  nvstx_range_t s[8], t[8];
  for (uint32_t i = 0; i < 8; ++i) {
    s[i] = nvstx_range_t{ra, i * 64u, 64};
    t[i] = nvstx_range_t{rb, i * 64u, 64};
    nvstx_op_t op = dma(&s[i], &t[i], 42, i + 1);
    nvstx_handle_t task{};
    CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_OK);
  }
  std::vector<nvstx_completion_t> all;
  CHECK(drain(f.eng, &all) == 8);
  bool in_order = all.size() == 8;
  for (size_t i = 0; in_order && i < all.size(); ++i) in_order = all[i].correlation_id == i + 1;
  CHECK(in_order);
  CHECK(std::memcmp(a, b, sizeof a) == 0);  // paired: every copy really happened
}

// ---------------------------------------------------------------- validation, copy, completion contract
void test_dma_validation_and_copy() {
  Fixture f;
  CHECK(f.ok);
  static uint8_t a[4096], b[4096];
  for (int i = 0; i < 4096; ++i) a[i] = static_cast<uint8_t>(i * 7);
  std::memset(b, 0, sizeof b);
  nvstx_handle_t ra = f.reg(a, sizeof a, RW, 42), rb = f.reg(b, sizeof b, RW, 42);
  nvstx_handle_t ro = f.reg(b, sizeof b, NVSTX_ACCESS_LOCAL_READ, 42), other = f.reg(a, sizeof a, RW, 43);
  CHECK(ra.raw && rb.raw && ro.raw && other.raw);
  nvstx_handle_t task{};
  nvstx_error_detail_t d = det();

  // Bounds: exactly the end accepted; one past rejected; u64 overflow rejected.
  nvstx_range_t s{ra, 4000, 96}, t{rb, 4000, 96};
  nvstx_op_t op = dma(&s, &t, 42, 1);
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_OK);
  nvstx_range_t s2{ra, 4000, 97};
  op = dma(&s2, &t, 42);
  CHECK(T.submit(f.eng, &op, &task, &d) == NVSTX_E_OUT_OF_BOUNDS && d.message_id == nvstx::msg::kOutOfBounds);
  nvstx_range_t s3{ra, UINT64_MAX, 2};
  op = dma(&s3, &t, 42);
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_OUT_OF_BOUNDS);
  // Owner tag (INV-FFI-18): mismatch refused; owner checked before bounds (an over-long range on a foreign region
  // reports OWNER_MISMATCH, so a foreign caller learns nothing about the region's size).
  nvstx_range_t so{other, 0, 64}, to{rb, 0, 64};
  op = dma(&so, &to, 42);
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_OWNER_MISMATCH);
  nvstx_range_t so2{other, 0, 999999};
  op = dma(&so2, &to, 42);
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_OWNER_MISMATCH);
  // Access: destination without LOCAL_WRITE refused.
  nvstx_range_t sa{ra, 0, 64}, ta{ro, 0, 64};
  op = dma(&sa, &ta, 42);
  CHECK(T.submit(f.eng, &op, &task, &d) == NVSTX_E_INVALID_ARGUMENT && d.message_id == nvstx::msg::kAccessDenied);
  // Lengths differ, zero length, more than max_sge, unknown op flag, wrong op kind, nonzero params, key set.
  nvstx_range_t sl{ra, 0, 64}, tl{rb, 0, 65};
  op = dma(&sl, &tl, 42);
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  nvstx_range_t sz{ra, 0, 0};
  op = dma(&sz, &sz, 42);
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  nvstx_range_t two[2] = {{ra, 0, 8}, {ra, 8, 8}};
  op = dma(two, two, 42);
  op.n_src = 2;
  op.n_dst = 2;
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_LIMIT_EXCEEDED);
  nvstx_range_t s4{ra, 0, 64}, t4{rb, 0, 64};
  op = dma(&s4, &t4, 42);
  op.op_flags = 0x80;
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  op = dma(&s4, &t4, 42);
  op.op_kind = NVSTX_OP_EC_ENCODE;
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  op = dma(&s4, &t4, 42);
  op.params.raw[100] = 1;
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  op = dma(&s4, &t4, 42);
  op.hdr.required_flags = 1;
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_ABI_MISMATCH);
  // Overlap in one region without IN_PLACE refused; with IN_PLACE accepted (paired).
  nvstx_range_t ov1{ra, 0, 64}, ov2{ra, 32, 64};
  op = dma(&ov1, &ov2, 42);
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  op.op_flags = NVSTX_OPF_IN_PLACE;
  CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_OK);

  // Completions: exactly one per accepted submit (2 accepted above), status 0 + QUIESCED + bytes_out == length.
  std::vector<nvstx_completion_t> all;
  CHECK(drain(f.eng, &all) == 2);
  bool all_ok = all.size() == 2;
  for (const auto &c : all)
    all_ok = all_ok && c.status == NVSTX_OK && (c.flags & NVSTX_CF_QUIESCED) && c.bytes_out == (c.correlation_id == 1 ? 96u : 64u);
  CHECK(all_ok);
  CHECK(std::memcmp(a + 4000, b + 4000, 96) == 0);  // the copy really happened
  CHECK(all[0].task.raw != 0);
  CHECK(T.cancel(all[0].task, nullptr) == NVSTX_E_STALE_HANDLE);  // stale once returned
}

// ---------------------------------------------------------------- BUSY, QUEUE_FULL, cancel, fence, event_fd
void test_lifecycle() {
  Fixture f(2);
  CHECK(f.ok);
  static uint8_t a[256], b[256];
  nvstx_handle_t ra = f.reg(a, sizeof a, RW, 7), rb = f.reg(b, sizeof b, RW, 7);
  nvstx_range_t s{ra, 0, 16}, t{rb, 0, 16};
  nvstx_op_t op = dma(&s, &t, 7, 11);
  nvstx_handle_t t1{}, t2{}, t3{};
  CHECK(T.submit(f.eng, &op, &t1, nullptr) == NVSTX_OK);
  op.correlation_id = 12;
  CHECK(T.submit(f.eng, &op, &t2, nullptr) == NVSTX_OK);
  CHECK(T.submit(f.eng, &op, &t3, nullptr) == NVSTX_E_QUEUE_FULL);  // depth 2

  // event_fd: not readable before work completes.
  int32_t fd = -1;
  CHECK(T.event_fd(f.eng, &fd, nullptr) == NVSTX_OK && fd >= 0);
  pollfd pfd{fd, POLLIN, 0};
  CHECK(::poll(&pfd, 1, 0) == 0);

  // Destroy while busy: BUSY and nothing changed.
  nvstx_error_detail_t d = det();
  CHECK(T.region_deregister(ra, &d) == NVSTX_E_BUSY && d.message_id == nvstx::msg::kBusy);
  CHECK(T.engine_close(f.eng, nullptr) == NVSTX_E_BUSY);
  CHECK(T.region_rekey(ra, nullptr) == NVSTX_E_BUSY);
  CHECK(T.region_relabel(ra, 8, nullptr) == NVSTX_E_BUSY);

  // Cancel a queued task: CANCELLED + NOT_STARTED + QUIESCED; after it ran: NOT_CANCELLABLE.
  CHECK(T.cancel(t1, nullptr) == NVSTX_OK);
  nvstx_fence_result_t fr{};
  fr.hdr.struct_size = sizeof fr;
  CHECK(T.engine_fence(f.eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr) == NVSTX_OK && fr.outcome == NVSTX_FENCE_FENCED);
  CHECK(T.cancel(t2, nullptr) == NVSTX_E_NOT_CANCELLABLE);
  CHECK(::poll(&pfd, 1, 0) == 1);  // readable: completions pending
  std::vector<nvstx_completion_t> all;
  CHECK(drain(f.eng, &all) == 2);
  CHECK(::poll(&pfd, 1, 0) == 0);  // drained
  bool seen_cancel = false, seen_ok = false;
  for (const auto &c : all) {
    if (c.correlation_id == 11)
      seen_cancel = c.status == NVSTX_E_CANCELLED && (c.flags & NVSTX_CF_NOT_STARTED) && (c.flags & NVSTX_CF_QUIESCED);
    if (c.correlation_id == 12) seen_ok = c.status == NVSTX_OK && (c.flags & NVSTX_CF_QUIESCED) && c.bytes_out == 16;
  }
  CHECK(seen_cancel && seen_ok);
  // After reaping: queue has room again, and the destroy preconditions hold (paired positives).
  CHECK(T.submit(f.eng, &op, &t3, nullptr) == NVSTX_OK);
  CHECK(T.engine_fence(f.eng, NVSTX_FENCE_MODE_STOP, &fr, nullptr) == NVSTX_OK);
  all.clear();
  CHECK(drain(f.eng, &all) == 1 && all[0].status == NVSTX_E_CANCELLED);  // STOP cancels the queue
  CHECK(T.region_rekey(ra, nullptr) == NVSTX_OK);
  CHECK(T.region_relabel(ra, 8, nullptr) == NVSTX_OK);
  op.owner_tag = 7;
  CHECK(T.submit(f.eng, &op, &t3, nullptr) == NVSTX_E_OWNER_MISMATCH);  // relabel took effect
  CHECK(T.region_deregister(ra, nullptr) == NVSTX_OK);
  f.forget(ra);
  CHECK(T.region_deregister(ra, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(T.engine_fence(f.eng, 9, &fr, nullptr) == NVSTX_E_INVALID_ARGUMENT);
}

// ---------------------------------------------------------------- log ring and debug snapshot
void test_log_and_snapshot() {
  for (uint32_t mode : {0u, static_cast<uint32_t>(NVSTX_CTX_DEVELOPMENT_MODE)}) {
    Fixture f(4, mode);
    CHECK(f.ok);
    static uint8_t a[128];
    nvstx_handle_t ra = f.reg(a, sizeof a, RW, 5);
    nvstx_range_t s{ra, 0, 8}, t{ra, 64, 8};
    nvstx_op_t op = dma(&s, &t, 5, 77);
    nvstx_handle_t task{};
    CHECK(T.submit(f.eng, &op, &task, nullptr) == NVSTX_OK);
    std::vector<nvstx_completion_t> all;
    CHECK(drain(f.eng, &all) == 1);
    // Log ring: 9 refusals (dev_close is BUSY while the engine is open) into an 8-entry ring keep the newest 8,
    // with a seq gap of one.
    for (int i = 0; i < 9; ++i) CHECK(T.dev_close(f.dev, nullptr) == NVSTX_E_BUSY);
    nvstx_log_record_t recs[16];
    uint32_t n = 0;
    CHECK(T.log_drain(f.ctx, recs, 16, &n, nullptr) == NVSTX_OK && n == 8);
    CHECK(n == 8 && recs[0].seq > 1 && recs[7].seq == recs[0].seq + 7);
    CHECK(T.log_drain(f.ctx, recs, 16, &n, nullptr) == NVSTX_OK && n == 0);
    std::vector<nvstx_completion_t> rest;
    drain(f.eng, &rest);

    uint32_t len = 0;
    nvstx_error_detail_t d = det();
    uint8_t small[16];
    CHECK(T.debug_snapshot(f.ctx, small, sizeof small, &len, &d) == NVSTX_E_LIMIT_EXCEEDED && len > 32);
    std::vector<uint8_t> buf(len);
    const bool got = T.debug_snapshot(f.ctx, buf.data(), len, &len, nullptr) == NVSTX_OK;
    CHECK(got);
    // A failed earlier step must show as FAIL lines, never as a crash while parsing a short buffer.
    CHECK(buf.size() >= 32 + 3 * 48 + 528);
    if (!got || buf.size() < 32 + 3 * 48 + 528) continue;
    CHECK(std::memcmp(buf.data(), "NVDS", 4) == 0);
    uint32_t entries, engines, total;
    std::memcpy(&entries, buf.data() + 8, 4);
    std::memcpy(&engines, buf.data() + 12, 4);
    std::memcpy(&total, buf.data() + 16, 4);
    CHECK(engines == 1 && entries == 3 && total == len && total == 32 + entries * 48 + engines * 528);
    uint16_t flags;
    std::memcpy(&flags, buf.data() + 6, 2);
    // Region entry (second entry): address field only in DEVELOPMENT_MODE.
    uint64_t addr;
    std::memcpy(&addr, buf.data() + 32 + 48 + 32, 8);
    if (mode) CHECK((flags & 1) == 1 && addr == reinterpret_cast<uint64_t>(a));
    else CHECK(flags == 0 && addr == 0);
    // The engine's correlation history holds the reaped task's id.
    uint64_t first;
    std::memcpy(&first, buf.data() + 32 + entries * 48 + 16, 8);
    CHECK(first == 77);
  }
}

// ---------------------------------------------------------------- the 4-thread engine race (TSan build)
void run_race(int threads, int ops) {
  Fixture f(64);
  CHECK(f.ok);
  static uint8_t a[1 << 16], b[1 << 16];
  nvstx_handle_t ra = f.reg(a, sizeof a, RW, 9), rb = f.reg(b, sizeof b, RW, 9);
  std::atomic<uint64_t> accepted{0}, completed{0}, bad{0};
  std::atomic<uint64_t> next_corr{1};
  std::vector<std::thread> ts;
  for (int k = 0; k < threads; ++k) {
    ts.emplace_back([&, k]() {
      std::mt19937 rng(static_cast<unsigned>(k + 1));
      std::vector<nvstx_handle_t> mine;
      nvstx_completion_t c[16];
      for (int i = 0; i < ops / threads; ++i) {
        const unsigned r = static_cast<unsigned>(rng() % 10);
        if (r < 5) {
          const uint64_t off = (rng() % 1000) * 64;
          nvstx_range_t s{ra, off, 64}, t{rb, off, 64};
          nvstx_op_t op = dma(&s, &t, 9, next_corr.fetch_add(1));
          nvstx_handle_t h{};
          const nvstx_status_t st = T.submit(f.eng, &op, &h, nullptr);
          if (st == NVSTX_OK) {
            accepted.fetch_add(1);
            mine.push_back(h);
          } else if (st != NVSTX_E_QUEUE_FULL) {
            bad.fetch_add(1);
          }
        } else if (r < 8) {
          uint32_t n = 0;
          if (T.poll(f.eng, c, 16, &n, nullptr) != NVSTX_OK) bad.fetch_add(1);
          for (uint32_t j = 0; j < n; ++j) {
            completed.fetch_add(1);
            if (!(c[j].flags & NVSTX_CF_QUIESCED)) bad.fetch_add(1);
          }
        } else if (r < 9) {
          if (!mine.empty()) {
            const nvstx_status_t st = T.cancel(mine.back(), nullptr);
            if (st != NVSTX_OK && st != NVSTX_E_NOT_CANCELLABLE && st != NVSTX_E_STALE_HANDLE) bad.fetch_add(1);
            mine.pop_back();
          }
        } else {
          nvstx_fence_result_t fr{};
          fr.hdr.struct_size = sizeof fr;
          if (T.engine_fence(f.eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr) != NVSTX_OK) bad.fetch_add(1);
        }
      }
    });
  }
  for (auto &t : ts) t.join();
  std::vector<nvstx_completion_t> rest;
  nvstx_fence_result_t fr{};
  fr.hdr.struct_size = sizeof fr;
  CHECK(T.engine_fence(f.eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr) == NVSTX_OK);
  completed += drain(f.eng, &rest);
  CHECK(bad.load() == 0);
  CHECK(accepted.load() > 0);
  CHECK(completed.load() == accepted.load());  // exactly one completion per accepted submit (INV-FFI-10)
  // Every reference released: the regions deregister (INV-FFI-06), and the engine closes.
  CHECK(T.region_deregister(ra, nullptr) == NVSTX_OK);
  CHECK(T.region_deregister(rb, nullptr) == NVSTX_OK);
  f.forget(ra);
  f.forget(rb);
}

void test_engine_race() {
  run_race(1, 4000);   // paired: single-threaded
  run_race(4, 20000);  // 4 threads, 20 000 operations
}

// Relabel against submit (INV-FFI-17/-18): a relabel succeeds only on an idle region, and while any submit holds a
// reference the tag cannot change; every status stays in the allowed set and the regions end idle.
void test_relabel_vs_submit() {
  Fixture f(64);
  CHECK(f.ok);
  static uint8_t a[4096], b[4096];
  nvstx_handle_t ra = f.reg(a, sizeof a, RW, 1), rb = f.reg(b, sizeof b, RW, 1);
  std::atomic<bool> stop{false};
  std::atomic<int> bad{0}, accepted{0}, relabelled{0};
  // Handshake windows (plan WP-M0-09-relabel-test-sync). On a loaded CPU the two threads interleave coarsely, and
  // in a fixed loop either side could miss every chance: relabel always BUSY because a task is in flight whenever it
  // runs, or every submit finding the tags mid-flip (both captured under load). The windows give each side a turn;
  // between them the race runs free and `bad` is accounted exactly as before. All waits are bounded.
  std::atomic<int> idle_req{0}, idle_ack{0}, submit_req{0}, submit_ack{0};
  std::atomic<int> idle_windows{0}, submit_windows{0}, attempts{0}, owner_refused{0};
  using clock = std::chrono::steady_clock;
  const auto window = std::chrono::milliseconds(200);
  std::thread relabeller([&]() {
    uint64_t tag = 1;
    while (!stop.load()) {
      const int want_idle = idle_req.load();  // read before the attempt: a pending window means nothing is in flight
      const uint64_t next = tag == 1 ? 2 : 1;
      attempts.fetch_add(1);
      const nvstx_status_t s1 = T.region_relabel(ra, next, nullptr);
      const nvstx_status_t s2 = T.region_relabel(rb, next, nullptr);
      if ((s1 != NVSTX_OK && s1 != NVSTX_E_BUSY) || (s2 != NVSTX_OK && s2 != NVSTX_E_BUSY)) bad.fetch_add(1);
      const bool both = s1 == NVSTX_OK && s2 == NVSTX_OK;
      if (both) {
        tag = next;
        const int r = relabelled.fetch_add(1) + 1;
        if (tag == 1 && r % 256 == 0) {
          // Submit window: park with both regions at tag 1 until main has submitted once (bounded). Idle requests
          // are acknowledged meanwhile, so main never waits on a parked thread.
          const int req = submit_req.fetch_add(1) + 1;
          const auto until = clock::now() + window;
          while (submit_ack.load() < req && !stop.load() && clock::now() < until) {
            const int pending = idle_req.load();
            if (idle_ack.load() < pending) idle_ack.store(pending);
            std::this_thread::yield();
          }
        }
      } else {  // put both back in step
        T.region_relabel(ra, tag, nullptr);
        T.region_relabel(rb, tag, nullptr);
      }
      if (idle_ack.load() < want_idle) {  // this pair ran inside main's idle window
        if (both) idle_windows.fetch_add(1);
        idle_ack.store(want_idle);
      }
    }
  });
  nvstx_completion_t c[16];
  const auto submit_once = [&]() {
    nvstx_range_t s{ra, 0, 64}, t{rb, 0, 64};
    nvstx_op_t op = dma(&s, &t, 1);
    nvstx_handle_t h{};
    const nvstx_status_t st = T.submit(f.eng, &op, &h, nullptr);
    if (st == NVSTX_OK) accepted.fetch_add(1);
    else if (st == NVSTX_E_OWNER_MISMATCH) owner_refused.fetch_add(1);
    else if (st != NVSTX_E_BUSY && st != NVSTX_E_QUEUE_FULL) bad.fetch_add(1);
    uint32_t n = 0;
    if (T.poll(f.eng, c, 16, &n, nullptr) != NVSTX_OK) bad.fetch_add(1);
    return st;
  };
  // At least 5000 iterations, and until both sides have run (10 s deadline: a miss fails the check below).
  const auto deadline = clock::now() + std::chrono::seconds(10);
  for (int i = 0; (i < 5000 || accepted.load() == 0 || relabelled.load() == 0) && clock::now() < deadline; ++i) {
    const int sreq = submit_req.load();
    if (submit_ack.load() < sreq) {  // the relabel thread is parked with both tags at 1
      if (submit_once() == NVSTX_OK) submit_windows.fetch_add(1);
      submit_ack.store(sreq);
      continue;
    }
    if (i % 256 == 255) {  // idle window: nothing in flight while the relabel thread takes a turn
      std::vector<nvstx_completion_t> done;
      drain(f.eng, &done);
      const int req = idle_req.fetch_add(1) + 1;
      const auto until = clock::now() + window;
      while (idle_ack.load() < req && clock::now() < until) std::this_thread::yield();
    }
    submit_once();
  }
  stop.store(true);
  relabeller.join();
  std::vector<nvstx_completion_t> rest;
  drain(f.eng, &rest);
  CHECK(bad.load() == 0);
  if (!(accepted.load() > 0 && relabelled.load() > 0))
    std::printf("DIAG relabel_vs_submit accepted=%d relabelled=%d attempts=%d owner_refused=%d idle_windows=%d/%d "
                "submit_windows=%d/%d\n",
                accepted.load(), relabelled.load(), attempts.load(), owner_refused.load(), idle_windows.load(),
                idle_req.load(), submit_windows.load(), submit_req.load());
  CHECK(accepted.load() > 0 && relabelled.load() > 0);  // both sides really ran
  CHECK(T.region_deregister(ra, nullptr) == NVSTX_OK && T.region_deregister(rb, nullptr) == NVSTX_OK);
  f.forget(ra);
  f.forget(rb);
}

// ---------------------------------------------------------------- fault injection
void test_fault_plan_ignored_without_fi() {
  if (nvstx::fault::compiled_in()) return;
  ::setenv("NVSTX_FAULT_PLAN", "submit=throw_runtime", 1);
  {
    Fixture f;
    CHECK(f.ok);
    static uint8_t a[64];
    nvstx_handle_t ra = f.reg(a, sizeof a, RW, 1);
    nvstx_range_t s{ra, 0, 8}, t{ra, 32, 8};
    nvstx_op_t op = dma(&s, &t, 1);
    nvstx_handle_t h{};
    CHECK(T.submit(f.eng, &op, &h, nullptr) == NVSTX_OK);  // the plan has no effect in a non-FI build
    nvstx_build_info_t bi;
    std::memset(&bi, 0, sizeof bi);
    bi.hdr.struct_size = sizeof bi;
    CHECK(T.build_info(&bi, nullptr) == NVSTX_OK && (bi.build_flags & NVSTX_BUILD_FAULT_INJECTION) == 0);
  }
  ::unsetenv("NVSTX_FAULT_PLAN");
}

#ifdef NVSTX_FAULT_INJECTION
struct FiCase {
  const char *plan;
};

void test_fault_injection() {
  nvstx_build_info_t bi;
  std::memset(&bi, 0, sizeof bi);
  bi.hdr.struct_size = sizeof bi;
  CHECK(T.build_info(&bi, nullptr) == NVSTX_OK && (bi.build_flags & NVSTX_BUILD_FAULT_INJECTION) != 0);
  // An invalid plan fails ctx_create closed; a valid one is accepted (paired).
  ::setenv("NVSTX_FAULT_PLAN", "submit=explode", 1);
  nvstx_ctx_config_t c = config();
  nvstx_handle_t ctx{};
  CHECK(T.ctx_create(&c, &ctx, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  ::unsetenv("NVSTX_FAULT_PLAN");

  static uint8_t a[256], b[256];
  // Each throw type at submit: bounded status, no task accepted, no reference held; the engine is fail-stopped for
  // runtime/other but not for bad_alloc (paired: a second engine on the same device keeps working).
  struct {
    const char *plan;
    nvstx_status_t st;
    bool engine_failed;
  } throws[] = {{"submit=throw_runtime@1", NVSTX_E_INTERNAL_EXCEPTION, true},
                {"submit=throw_other@1", NVSTX_E_INTERNAL_EXCEPTION, true},
                {"submit=throw_bad_alloc@1", NVSTX_E_NO_MEMORY, false}};
  for (const auto &tc : throws) {
    ::setenv("NVSTX_FAULT_PLAN", tc.plan, 1);
    Fixture f;
    ::unsetenv("NVSTX_FAULT_PLAN");
    CHECK(f.ok);
    nvstx_engine_config_t e = ecfg(4);
    nvstx_handle_t eng2{};
    CHECK(T.engine_open(f.dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng2, nullptr) == NVSTX_OK);
    nvstx_handle_t ra = f.reg(a, sizeof a, RW, 3), rb = f.reg(b, sizeof b, RW, 3);
    nvstx_range_t s{ra, 0, 16}, t{rb, 0, 16};
    nvstx_op_t op = dma(&s, &t, 3);
    nvstx_handle_t h{};
    CHECK(T.submit(f.eng, &op, &h, nullptr) == tc.st);
    CHECK(T.submit(f.eng, &op, &h, nullptr) == (tc.engine_failed ? NVSTX_E_INTERNAL : NVSTX_OK));
    CHECK(T.submit(eng2, &op, &h, nullptr) == NVSTX_OK);  // the other engine is unaffected
    nvstx_fence_result_t fr{};
    fr.hdr.struct_size = sizeof fr;
    CHECK(T.engine_fence(eng2, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr) == NVSTX_OK);
    std::vector<nvstx_completion_t> all;
    drain(eng2, &all);
    drain(f.eng, &all);
    CHECK(T.engine_close(eng2, nullptr) == NVSTX_OK);
    CHECK(T.engine_close(f.eng, nullptr) == NVSTX_OK);  // teardown works on a fail-stopped engine
    f.eng.raw = 0;
  }

  // execute=throw_runtime: the task completes not-started (one completion), the engine fail-stops, queued tasks are
  // cancelled, and the regions are released (deregister succeeds).
  {
    ::setenv("NVSTX_FAULT_PLAN", "execute=throw_runtime@1", 1);
    Fixture f;
    ::unsetenv("NVSTX_FAULT_PLAN");
    nvstx_handle_t ra = f.reg(a, sizeof a, RW, 3), rb = f.reg(b, sizeof b, RW, 3);
    nvstx_range_t s{ra, 0, 16}, t{rb, 0, 16};
    nvstx_op_t op = dma(&s, &t, 3);
    nvstx_handle_t h{};
    CHECK(T.submit(f.eng, &op, &h, nullptr) == NVSTX_OK);
    CHECK(T.submit(f.eng, &op, &h, nullptr) == NVSTX_OK);
    nvstx_completion_t comp[4];
    uint32_t n = 0;
    CHECK(T.poll(f.eng, comp, 4, &n, nullptr) == NVSTX_E_INTERNAL_EXCEPTION);
    std::vector<nvstx_completion_t> all;
    CHECK(drain(f.eng, &all) == 2);
    CHECK(all.size() == 2 && all[0].status == NVSTX_E_INTERNAL_EXCEPTION && (all[0].flags & NVSTX_CF_NOT_STARTED) &&
          all[1].status == NVSTX_E_CANCELLED);
    CHECK(T.submit(f.eng, &op, &h, nullptr) == NVSTX_E_INTERNAL);
    CHECK(T.region_deregister(ra, nullptr) == NVSTX_OK && T.region_deregister(rb, nullptr) == NVSTX_OK);
    f.forget(ra);
    f.forget(rb);
  }

  // vendor_error: DEVICE_ERROR, QUIESCED, no bytes; regions released.
  {
    ::setenv("NVSTX_FAULT_PLAN", "execute=vendor_error@1", 1);
    Fixture f;
    ::unsetenv("NVSTX_FAULT_PLAN");
    nvstx_handle_t ra = f.reg(a, sizeof a, RW, 3);
    nvstx_range_t s{ra, 0, 16}, t{ra, 64, 16};
    nvstx_op_t op = dma(&s, &t, 3);
    nvstx_handle_t h{};
    CHECK(T.submit(f.eng, &op, &h, nullptr) == NVSTX_OK);
    std::vector<nvstx_completion_t> all;
    CHECK(drain(f.eng, &all) == 1 && all[0].status == NVSTX_E_DEVICE_ERROR && (all[0].flags & NVSTX_CF_QUIESCED) &&
          all[0].bytes_out == 0 && all[0].vendor_component == NVSTX_VC_DOCA);
  }

  // withhold_quiesced, drop_completion and a vendor error completion (CT-FFI-10, no fence proof): never
  // success-with-release. The regions stay pinned (deregister BUSY), and a fence over a dropped completion
  // synthesizes FENCE_UNPROVEN without QUIESCED (INV-FFI-08).
  for (const char *plan :
       {"complete=withhold_quiesced@1", "complete=drop_completion@1", "complete=vendor_error@1"}) {
    ::setenv("NVSTX_FAULT_PLAN", plan, 1);
    Fixture f;
    ::unsetenv("NVSTX_FAULT_PLAN");
    nvstx_handle_t ra = f.reg(a, sizeof a, RW, 3);
    nvstx_range_t s{ra, 0, 16}, t{ra, 64, 16};
    nvstx_op_t op = dma(&s, &t, 3);
    nvstx_handle_t h{};
    CHECK(T.submit(f.eng, &op, &h, nullptr) == NVSTX_OK);
    std::vector<nvstx_completion_t> all;
    const bool dropped = std::strstr(plan, "drop") != nullptr;
    const bool vendor = std::strstr(plan, "vendor_error") != nullptr;
    CHECK(drain(f.eng, &all) == (dropped ? 0u : 1u));
    nvstx_fence_result_t fr{};
    fr.hdr.struct_size = sizeof fr;
    const nvstx_status_t fst = T.engine_fence(f.eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr);
    if (dropped) {
      CHECK(fst == NVSTX_E_FENCE_UNPROVEN && fr.outcome == NVSTX_FENCE_UNPROVEN && fr.tasks_synthesized == 1 &&
            fr.quarantined_bytes == 32);
      CHECK(drain(f.eng, &all) == 1 && all[0].status == NVSTX_E_FENCE_UNPROVEN &&
            (all[0].flags & NVSTX_CF_SYNTHESIZED) && !(all[0].flags & NVSTX_CF_QUIESCED));
    } else if (vendor) {
      CHECK(fst == NVSTX_OK && all.size() == 1 && all[0].status == NVSTX_E_DEVICE_ERROR &&
            !(all[0].flags & NVSTX_CF_QUIESCED) && all[0].bytes_out == 0 && all[0].vendor_component == NVSTX_VC_DOCA);
    } else {
      CHECK(fst == NVSTX_OK && all.size() == 1 && all[0].status == NVSTX_OK && !(all[0].flags & NVSTX_CF_QUIESCED));
    }
    CHECK(T.region_deregister(ra, nullptr) == NVSTX_E_BUSY);  // pinned: quarantine
    f.forget(ra);                                              // stays registered; the process restarts in production
    CHECK(T.engine_close(f.eng, nullptr) == NVSTX_OK);
    f.eng.raw = 0;
    CHECK(T.dev_close(f.dev, nullptr) == NVSTX_E_BUSY);        // the pinned region keeps the device open
    // Test-only cleanup: the context table is process-wide, so restart the shim state for the next case.
    f.dev.raw = 0;
    f.ctx.raw = 0;
    nvstx::test_reset_process_state();
  }

  // delay: the completion appears on the poll after the one that produced it.
  {
    ::setenv("NVSTX_FAULT_PLAN", "complete=delay@1", 1);
    Fixture f;
    ::unsetenv("NVSTX_FAULT_PLAN");
    nvstx_handle_t ra = f.reg(a, sizeof a, RW, 3);
    nvstx_range_t s{ra, 0, 16}, t{ra, 64, 16};
    nvstx_op_t op = dma(&s, &t, 3);
    nvstx_handle_t h{};
    CHECK(T.submit(f.eng, &op, &h, nullptr) == NVSTX_OK);
    nvstx_completion_t comp[4];
    uint32_t n = 9;
    CHECK(T.poll(f.eng, comp, 4, &n, nullptr) == NVSTX_OK && n == 0);
    CHECK(T.poll(f.eng, comp, 4, &n, nullptr) == NVSTX_OK && n == 1 && (comp[0].flags & NVSTX_CF_QUIESCED));
  }

  // dev_open / engine_open throws are context scope: only teardown accepted afterwards.
  {
    ::setenv("NVSTX_FAULT_PLAN", "engine_open=throw_runtime@1", 1);
    nvstx_ctx_config_t cc = config();
    nvstx_handle_t ctx2{}, dev{}, eng{};
    nvstx_name_t nm = name("nvstx_null0");
    CHECK(T.ctx_create(&cc, &ctx2, nullptr) == NVSTX_OK);
    ::unsetenv("NVSTX_FAULT_PLAN");
    CHECK(T.dev_open(ctx2, &nm, 0, &dev, nullptr) == NVSTX_OK);
    nvstx_engine_config_t e = ecfg(4);
    CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_E_INTERNAL_EXCEPTION);
    CHECK(nvstx::context_failed());
    CHECK(T.engine_open(dev, NVSTX_ENGINE_DOCA_DMA, &e, &eng, nullptr) == NVSTX_E_INTERNAL);
    CHECK(T.dev_close(dev, nullptr) == NVSTX_OK);
    CHECK(T.ctx_destroy(ctx2, nullptr) == NVSTX_OK);
    nvstx::reset_fail_stop_for_tests();
  }
}
#endif

// ---------------------------------------------------------------- part B3a: EC and decompression engines
nvstx_op_t ec_op(uint32_t kind, const nvstx_range_t *src, uint32_t ns, const nvstx_range_t *dst, uint32_t nd,
                 uint64_t owner, uint16_t k, uint16_t m, uint32_t block, uint64_t present = 0, uint64_t target = 0) {
  nvstx_op_t op = dma(src, dst, owner, 7);
  op.op_kind = kind;
  op.n_src = ns;
  op.n_dst = nd;
  op.params.ec.k = k;
  op.params.ec.m = m;
  op.params.ec.block_size = block;
  op.params.ec.matrix_kind = 1;  // cauchy-gf256-0x11d (null profile)
  op.params.ec.present_mask = present;
  op.params.ec.target_mask = target;
  return op;
}

nvstx_status_t submit_one(nvstx_handle_t eng, const nvstx_op_t &op, nvstx_completion_t *c) {
  nvstx_handle_t task{};
  const nvstx_status_t st = T.submit(eng, &op, &task, nullptr);
  if (st != NVSTX_OK) return st;
  std::vector<nvstx_completion_t> all;
  if (drain(eng, &all) != 1) return NVSTX_E_INTERNAL;
  *c = all[0];
  return NVSTX_OK;
}

void test_ec_engine() {
  Fixture f(16, 0, NVSTX_ENGINE_DOCA_EC);
  CHECK(f.ok);
  constexpr uint32_t B = kEcBlock;  // 64 bytes, the engine's granularity
  const EcVector &v = kEcVectors[1];  // k=4, m=2
  CHECK(v.k == 4 && v.m == 2);
  static uint8_t buf[8 * 64];
  std::memset(buf, 0, sizeof buf);
  std::memcpy(buf, v.data, 4 * B);
  const nvstx_handle_t r = f.reg(buf, sizeof buf, RW, 9);
  nvstx_range_t blk[8];
  for (uint32_t i = 0; i < 8; ++i) blk[i] = nvstx_range_t{r, i * B, B};

  // Encode 4 data blocks into blocks 4-5: one completion, QUIESCED, bytes_out = 2 blocks, golden parity.
  nvstx_completion_t c{};
  nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 4, 2, 9, 4, 2, B);
  CHECK(submit_one(f.eng, op, &c) == NVSTX_OK && c.status == NVSTX_OK && (c.flags & NVSTX_CF_QUIESCED) &&
        c.bytes_out == 2 * B);
  CHECK(std::memcmp(buf + 4 * B, v.parity, 2 * B) == 0);

  // Decode with data block 1 and parity block 4 lost: present {0,2,3,5}, targets {1,4} into scratch blocks 6-7.
  const nvstx_range_t present[4] = {blk[0], blk[2], blk[3], blk[5]};
  op = ec_op(NVSTX_OP_EC_DECODE, present, 4, blk + 6, 2, 9, 4, 2, B, 0x2Du, 0x12u);
  CHECK(submit_one(f.eng, op, &c) == NVSTX_OK && c.status == NVSTX_OK && (c.flags & NVSTX_CF_QUIESCED) &&
        c.bytes_out == 2 * B);
  CHECK(std::memcmp(buf + 6 * B, v.data + B, B) == 0 && std::memcmp(buf + 7 * B, v.parity, B) == 0);

  // Validation, each refused at submit (the two submits above are the paired positives).
  nvstx_handle_t task{};
  nvstx_error_detail_t d = det();
  auto refused = [&](nvstx_op_t o) { return T.submit(f.eng, &o, &task, &d); };
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 4, 2, 9, 4, 2, B);
  op.params.ec.matrix_kind = 2;
  CHECK(refused(op) == NVSTX_E_UNSUPPORTED && d.message_id == nvstx::msg::kUnsupportedAlgorithm);
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 4, 2, 9, 33, 2, B);
  CHECK(refused(op) == NVSTX_E_LIMIT_EXCEEDED);  // k above max_ec_k: refused, never split
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 4, 2, 9, 4, 9, B);
  CHECK(refused(op) == NVSTX_E_LIMIT_EXCEEDED);  // m above max_ec_m
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 4, 2, 9, 4, 2, B + 1);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // not a multiple of block_size_multiple
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 3, blk + 4, 2, 9, 4, 2, B);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // n_src != k
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 3, 2, 9, 4, 2, B);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // a destination overlaps a source
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 4, 2, 9, 4, 2, B, 1, 0);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // masks on an encode
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 4, 2, 9, 4, 2, B);
  op.params.ec.reserved = 1;
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT && d.message_id == nvstx::msg::kReservedNonZero);
  op = ec_op(NVSTX_OP_EC_DECODE, present, 4, blk + 6, 2, 9, 4, 2, B, 0x0Du, 0x12u);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // present names 3 blocks, not k
  op = ec_op(NVSTX_OP_EC_DECODE, present, 4, blk + 6, 2, 9, 4, 2, B, 0x2Du, 0x03u);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // a target that is present
  op = ec_op(NVSTX_OP_EC_DECODE, present, 4, blk + 6, 1, 9, 4, 2, B, 0x2Du, 0x12u);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // n_dst != popcount(target)
  op = ec_op(NVSTX_OP_EC_ENCODE, blk, 4, blk + 4, 2, 10, 4, 2, B);
  CHECK(refused(op) == NVSTX_E_OWNER_MISMATCH);  // INV-FFI-18 over every range
  nvstx_range_t shortblk[4] = {blk[0], blk[1], blk[2], nvstx_range_t{r, 3 * B, B - 1}};
  op = ec_op(NVSTX_OP_EC_ENCODE, shortblk, 4, blk + 4, 2, 9, 4, 2, B);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // a range length != block_size
  op = dma(blk, blk + 4, 9);
  CHECK(refused(op) == NVSTX_E_INVALID_ARGUMENT);  // a DMA op on the EC engine
  // References went back at reap: the region deregisters (paired with the BUSY rule tested in B1).
  CHECK(T.region_deregister(r, nullptr) == NVSTX_OK);
  f.forget(r);
}

nvstx_op_t dec_op(uint32_t codec, const nvstx_range_t *src, const nvstx_range_t *dst, uint64_t owner, uint64_t expect) {
  nvstx_op_t op = dma(src, dst, owner, 11);
  op.op_kind = NVSTX_OP_DECOMPRESS;
  op.params.compress.codec = codec;
  op.params.compress.expected_out = expect;
  return op;
}

const CodecVector *find_vector(const CodecVector *v, size_t n, const char *name) {
  for (size_t i = 0; i < n; ++i)
    if (std::strcmp(v[i].name, name) == 0) return &v[i];
  return nullptr;
}

void test_decompress_engine() {
  Fixture f(16, 0, NVSTX_ENGINE_DOCA_COMPRESS);
  CHECK(f.ok);
  const CodecVector *dv = find_vector(kDeflateVectors, sizeof kDeflateVectors / sizeof kDeflateVectors[0],
                                      "deflate_text_l6");
  const CodecVector *lv = find_vector(kLz4Vectors, sizeof kLz4Vectors / sizeof kLz4Vectors[0], "lz4_multi");
  CHECK(dv != nullptr && lv != nullptr);
  if (dv == nullptr || lv == nullptr) return;
  static std::vector<uint8_t> in, out;
  in.assign(dv->in, dv->in + dv->in_len);
  out.assign(dv->out_len + 64, 0);
  const nvstx_handle_t ri = f.reg(in.data(), in.size(), NVSTX_ACCESS_LOCAL_READ, 3);
  const nvstx_handle_t ro = f.reg(out.data(), out.size(), RW, 3);
  nvstx_range_t s{ri, 0, in.size()}, t{ro, 0, out.size()};
  nvstx_completion_t c{};
  // DEFLATE: bytes_out == expected_out, content equals Python zlib's input.
  CHECK(submit_one(f.eng, dec_op(NVSTX_CODEC_DEFLATE, &s, &t, 3, dv->out_len), &c) == NVSTX_OK &&
        c.status == NVSTX_OK && (c.flags & NVSTX_CF_QUIESCED) && c.bytes_out == dv->out_len &&
        std::memcmp(out.data(), dv->out, dv->out_len) == 0);
  // SEAM-10 INV-FFI-07: a decode producing more or fewer bytes than expected_out is DATA_INTEGRITY, QUIESCED.
  CHECK(submit_one(f.eng, dec_op(NVSTX_CODEC_DEFLATE, &s, &t, 3, dv->out_len - 1), &c) == NVSTX_OK &&
        c.status == NVSTX_E_DATA_INTEGRITY && (c.flags & NVSTX_CF_QUIESCED) && c.bytes_out == 0);
  nvstx_range_t half{ri, 0, in.size() / 2};  // a truncated stream
  CHECK(submit_one(f.eng, dec_op(NVSTX_CODEC_DEFLATE, &half, &t, 3, dv->out_len), &c) == NVSTX_OK &&
        c.status == NVSTX_E_DATA_INTEGRITY && (c.flags & NVSTX_CF_QUIESCED));
  // LZ4 block through the same engine.
  static std::vector<uint8_t> lin;
  lin.assign(lv->in, lv->in + lv->in_len);
  const nvstx_handle_t rl = f.reg(lin.data(), lin.size(), NVSTX_ACCESS_LOCAL_READ, 3);
  nvstx_range_t ls{rl, 0, lin.size()};
  CHECK(submit_one(f.eng, dec_op(NVSTX_CODEC_LZ4, &ls, &t, 3, lv->out_len), &c) == NVSTX_OK && c.status == NVSTX_OK &&
        c.bytes_out == lv->out_len && std::memcmp(out.data(), lv->out, lv->out_len) == 0);

  nvstx_handle_t task{};
  nvstx_error_detail_t d = det();
  auto refused = [&](nvstx_op_t o) { return T.submit(f.eng, &o, &task, &d); };
  nvstx_op_t op = dec_op(NVSTX_CODEC_DEFLATE, &s, &t, 3, dv->out_len);
  op.op_kind = NVSTX_OP_COMPRESS;
  CHECK(refused(op) == NVSTX_E_UNSUPPORTED);  // BF3 contract: no compression engine
  CHECK(refused(dec_op(3, &s, &t, 3, dv->out_len)) == NVSTX_E_UNSUPPORTED);  // unknown codec
  CHECK(refused(dec_op(NVSTX_CODEC_DEFLATE, &s, &t, 3, 0)) == NVSTX_E_INVALID_ARGUMENT);
  CHECK(refused(dec_op(NVSTX_CODEC_DEFLATE, &s, &t, 3, out.size() + 1)) == NVSTX_E_INVALID_ARGUMENT);
  op = dec_op(NVSTX_CODEC_DEFLATE, &s, &t, 3, dv->out_len);
  op.n_src = 2;
  CHECK(refused(op) == NVSTX_E_LIMIT_EXCEEDED);  // more ranges than max_sge, never split
  nvstx_range_t o1{ro, 0, 64}, o2{ro, 32, 64};
  CHECK(refused(dec_op(NVSTX_CODEC_LZ4, &o1, &o2, 3, 8)) == NVSTX_E_INVALID_ARGUMENT);  // overlap
  CHECK(refused(dec_op(NVSTX_CODEC_DEFLATE, &s, &t, 4, dv->out_len)) == NVSTX_E_OWNER_MISMATCH);
  // Failed decodes released their references too (QUIESCED): every region deregisters.
  CHECK(T.region_deregister(ri, nullptr) == NVSTX_OK && T.region_deregister(ro, nullptr) == NVSTX_OK &&
        T.region_deregister(rl, nullptr) == NVSTX_OK);
  f.forget(ri);
  f.forget(ro);
  f.forget(rl);
}

#ifdef NVSTX_FAULT_INJECTION
// The relabel lock, deterministically (plan E7; the B1 residual LOW): a submit is held after taking its region
// references and before the owner re-check; relabel must be BUSY there.
struct PauseLatch {
  std::mutex mu;
  std::condition_variable cv;
  bool reached = false, release = false;
};
void pause_hook(void *arg) noexcept {
  auto *l = static_cast<PauseLatch *>(arg);
  std::unique_lock<std::mutex> g(l->mu);
  l->reached = true;
  l->cv.notify_all();
  l->cv.wait(g, [&] { return l->release; });
}

void test_relabel_lock_deterministic() {
  Fixture f(16);
  CHECK(f.ok);
  static uint8_t a[4096], b[4096];
  const nvstx_handle_t ra = f.reg(a, sizeof a, RW, 5), rb = f.reg(b, sizeof b, RW, 5);
  PauseLatch l;
  nvstx::fault::test_set_pause_hook(nvstx::fault::Pause::SubmitRefsTaken, pause_hook, &l);
  nvstx_range_t s{ra, 0, 64}, t{rb, 0, 64};
  const nvstx_op_t op = dma(&s, &t, 5, 77);
  std::atomic<nvstx_status_t> sub{-999};
  nvstx_handle_t task{};
  std::thread th([&] { sub = T.submit(f.eng, &op, &task, nullptr); });
  {
    std::unique_lock<std::mutex> g(l.mu);
    l.cv.wait(g, [&] { return l.reached; });
  }
  // The task holds references on both regions and has not re-checked the tags: relabel is refused.
  CHECK(T.region_relabel(ra, 6, nullptr) == NVSTX_E_BUSY);
  {
    std::lock_guard<std::mutex> g(l.mu);
    l.release = true;
  }
  l.cv.notify_all();
  th.join();
  CHECK(sub.load() == NVSTX_OK);  // the re-check saw the unchanged tag
  std::vector<nvstx_completion_t> all;
  CHECK(drain(f.eng, &all) == 1 && all[0].status == NVSTX_OK && (all[0].flags & NVSTX_CF_QUIESCED));
  CHECK(T.region_relabel(ra, 6, nullptr) == NVSTX_OK);  // paired positive: idle, the relabel goes through

  // The lock itself (the B1 residual): a relabel is held while it owns the region lock; a submit naming that region
  // is refused BUSY ("being relabelled"), never accepted under a tag that is about to change.
  CHECK(T.region_relabel(rb, 6, nullptr) == NVSTX_OK);  // both regions under tag 6, so only the lock can refuse
  PauseLatch l2;
  nvstx::fault::test_set_pause_hook(nvstx::fault::Pause::RelabelLocked, pause_hook, &l2);
  std::atomic<nvstx_status_t> rel{-999};
  std::thread th2([&] { rel = T.region_relabel(ra, 7, nullptr); });
  {
    std::unique_lock<std::mutex> g(l2.mu);
    l2.cv.wait(g, [&] { return l2.reached; });
  }
  nvstx_range_t s6{ra, 0, 64}, t6{rb, 0, 64};
  nvstx_op_t op6 = dma(&s6, &t6, 6, 78);
  nvstx_error_detail_t d6 = det();
  const nvstx_status_t locked_st = T.submit(f.eng, &op6, &task, &d6);
  if (locked_st != NVSTX_E_BUSY) std::printf("  submit under the relabel lock returned %d (message %u)\n", locked_st, d6.message_id);
  CHECK(locked_st == NVSTX_E_BUSY && d6.message_id == nvstx::msg::kBusy);
  {
    std::lock_guard<std::mutex> g(l2.mu);
    l2.release = true;
  }
  l2.cv.notify_all();
  th2.join();
  CHECK(rel.load() == NVSTX_OK);
  // Paired positive: with the lock released, a submit under the new tag (rb relabelled to match) is accepted.
  CHECK(T.region_relabel(rb, 7, nullptr) == NVSTX_OK);
  op6 = dma(&s6, &t6, 7, 79);
  CHECK(T.submit(f.eng, &op6, &task, nullptr) == NVSTX_OK);
  all.clear();
  CHECK(drain(f.eng, &all) == 1 && all[0].status == NVSTX_OK);
}
#endif

}  // namespace

int main() {
  CHECK(nvstx_shim_query_api(1, 0, &T, sizeof T) == NVSTX_OK);
  test_ec_engine();
  test_decompress_engine();
#ifdef NVSTX_FAULT_INJECTION
  test_relabel_lock_deterministic();
#endif
  test_discovery();
  test_discovery_after_ctx_create();
  test_dma_validation_and_copy();
  test_completion_order_is_submit_order();
  test_cuobj_engine_open();
  test_cuobj_limits_and_token();
  test_cuobj_one_task_per_token();
  test_lifecycle();
  test_log_and_snapshot();
  test_engine_race();
  test_relabel_vs_submit();
  test_fault_plan_ignored_without_fi();
#ifdef NVSTX_FAULT_INJECTION
  test_fault_injection();
#endif
  std::printf("backend_tests cases=%d failures=%d fault_injection=%d\n", g_cases, g_failures,
              nvstx::fault::compiled_in() ? 1 : 0);
  if (g_cases == 0) return 2;
  return g_failures == 0 ? 0 : 1;
}
