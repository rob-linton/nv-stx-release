// WP-M0-09 task 2b-ii (plan V2): the DOCA EC engine glue (src/backend_doca.cpp) through the public ABI, against the
// test-only fake DOCA (tests/fake_doca/). Built only where the pinned DOCA headers are (NVSTX_VENDOR_SYSROOT).
//
// What this proves: the shim's control flow and status contract over the DOCA glue (SEAM-10 §3.8-§3.10: one
// completion per accepted task, QUIESCED only with proof, pinned memory never released early, fence without proof is
// FENCE_UNPROVEN, teardown never fails open), and that the raw EC matrix goes to DOCA in the byte order the card showed
// (test_matrix_layout; the fake reads it as card row 50s09-r2 observed). What it does not prove: anything about DOCA's
// arithmetic or recover rule (the fake computes with codec::, under the shim's own assumptions), or about the real
// device's fence behaviour. Results are SIMULATED. Every negative case is paired with a positive one on the same
// path; a run with zero cases exits 2 (NO DATA).
//
// One context per process (msg::kOneContextPerProcess): every case shares one context and one device; the cases that
// quarantine memory on purpose run last, on regions of their own, and those regions are never freed.
#include <cstdio>
#include <cstring>
#include <vector>

#include "codec.hpp"
#include "fake_doca.hpp"
#include "nvstx_nvidia_shim.h"

#if defined(__SANITIZE_ADDRESS__)
#define NVSTX_TEST_LSAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define NVSTX_TEST_LSAN 1
#endif
#endif
#ifdef NVSTX_TEST_LSAN
#include <sanitizer/lsan_interface.h>
#endif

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
nvstx_handle_t g_ctx{}, g_dev{};

constexpr uint32_t RW = NVSTX_ACCESS_LOCAL_READ | NVSTX_ACCESS_LOCAL_WRITE;
constexpr uint32_t B = 64;     // block size (the engine's block_size_multiple)
constexpr uint64_t kOwner = 9;

nvstx_name_t name(const char *s) {
  nvstx_name_t n;
  std::memset(&n, 0, sizeof n);
  std::strncpy(n.name, s, sizeof n.name - 1);
  return n;
}

nvstx_handle_t open_engine(uint32_t kind = NVSTX_ENGINE_DOCA_EC, uint32_t depth = 16,
                           nvstx_status_t *st_out = nullptr) {
  nvstx_engine_config_t e;
  std::memset(&e, 0, sizeof e);
  e.hdr.struct_size = sizeof e;
  e.hdr.struct_version = 1;
  e.max_outstanding = depth;
  e.completion_ring = depth;
  nvstx_handle_t h{};
  const nvstx_status_t st = T.engine_open(g_dev, kind, &e, &h, nullptr);
  if (st_out != nullptr) *st_out = st;
  return h;
}

nvstx_handle_t reg(void *p, uint64_t len) {
  nvstx_handle_t h{};
  if (T.region_register(g_dev, p, len, RW, kOwner, &h, nullptr) != NVSTX_OK) h.raw = 0;
  return h;
}

nvstx_op_t ec_op(uint32_t kind, const nvstx_range_t *src, uint32_t ns, const nvstx_range_t *dst, uint32_t nd,
                 uint16_t k, uint16_t m, uint64_t present = 0, uint64_t target = 0) {
  nvstx_op_t op;
  std::memset(&op, 0, sizeof op);
  op.hdr.struct_size = sizeof op;
  op.hdr.struct_version = 1;
  op.op_kind = kind;
  op.correlation_id = 7;
  op.owner_tag = kOwner;
  op.src = src;
  op.dst = dst;
  op.n_src = ns;
  op.n_dst = nd;
  op.params.ec.k = k;
  op.params.ec.m = m;
  op.params.ec.block_size = B;
  op.params.ec.matrix_kind = 1;  // cauchy-gf256-0x11d
  op.params.ec.present_mask = present;
  op.params.ec.target_mask = target;
  return op;
}

std::vector<nvstx_completion_t> poll_all(nvstx_handle_t eng) {
  std::vector<nvstx_completion_t> all;
  nvstx_completion_t c[32];
  uint32_t n = 0;
  while (T.poll(eng, c, 32, &n, nullptr) == NVSTX_OK && n > 0)
    for (uint32_t i = 0; i < n; ++i) all.push_back(c[i]);
  return all;
}

// One stripe of k data blocks plus m parity blocks plus scratch, in one region.
struct Stripe {
  uint8_t mem[16 * B];
  nvstx_handle_t r{};
  nvstx_range_t blk[16];
  void init(uint32_t k, uint32_t seed) {
    std::memset(mem, 0, sizeof mem);
    for (uint32_t i = 0; i < k * B; ++i) mem[i] = static_cast<uint8_t>((i * 131u + seed * 17u + 7u) & 0xFFu);
    r = reg(mem, sizeof mem);
    for (uint32_t i = 0; i < 16; ++i) blk[i] = nvstx_range_t{r, i * B, B};
  }
};

// The oracle: codec::ec_encode over the stripe's data blocks.
void expected_parity(const Stripe &s, uint32_t k, uint32_t m, uint8_t *out) {
  const uint8_t *data[32];
  uint8_t *par[8];
  for (uint32_t i = 0; i < k; ++i) data[i] = s.mem + i * B;
  for (uint32_t i = 0; i < m; ++i) par[i] = out + i * B;
  nvstx::codec::ec_encode(k, m, B, data, par);
}

bool is_quiesced(const nvstx_completion_t &c) { return (c.flags & NVSTX_CF_QUIESCED) != 0; }

// ---------------------------------------------------------------- discovery (E2, E6)
void test_discovery() {
  nvstx_dev_info_t info[2];
  uint32_t n = 0;
  nvstx_name_t allow = name("mlx5_0");
  CHECK(T.dev_enumerate(g_ctx, &allow, 1, info, 2, &n, nullptr) == NVSTX_OK && n == 1);
  CHECK(n == 1 && std::strcmp(info[0].name, "mlx5_0") == 0);
  // F44: discovery and dev_open open no DOCA device; only the first EC engine_open does.
  CHECK(fake_doca::devices_opened() == 0);
  nvstx_engine_caps_t caps[8];
  CHECK(T.dev_capabilities(g_dev, caps, 8, &n, nullptr) == NVSTX_OK && n == 8);
  const nvstx_engine_caps_t &ec = caps[NVSTX_ENGINE_DOCA_EC - 1];
  CHECK(ec.support == NVSTX_SUPPORT_PRESENT);
  CHECK(ec.algorithms == (1ull << 17) && ec.max_ec_k == 32 && ec.max_ec_m == 8 && ec.block_size_multiple == 64);
  CHECK(ec.directions == (NVSTX_DIR_ENCODE | NVSTX_DIR_DECODE));
  CHECK(ec.max_task_bytes == (1u << 20) && ec.max_sge == 32);
  // S0.9 PR B: the fake offers LZ4 block and DEFLATE decompress (no compress, no LZ4 stream): only what the engine
  // runs is PRESENT, decompress only, one buffer, the smaller observed max buffer.
  const nvstx_engine_caps_t &cz = caps[NVSTX_ENGINE_DOCA_COMPRESS - 1];
  CHECK(cz.support == NVSTX_SUPPORT_PRESENT);
  CHECK(cz.directions == NVSTX_DIR_DECOMPRESS && cz.algorithms == ((1ull << 0) | (1ull << 1)));
  CHECK(cz.max_task_bytes == (1u << 20) && cz.max_sge == 1);
  // Paired: what the fake device does not offer stays ABSENT; nothing becomes PRESENT without an implementation.
  CHECK(caps[NVSTX_ENGINE_DOCA_DMA - 1].support == NVSTX_SUPPORT_ABSENT);
  CHECK(caps[NVSTX_ENGINE_NIXL - 1].support == NVSTX_SUPPORT_NOT_IMPLEMENTED);
  nvstx_status_t st = NVSTX_OK;
  nvstx_handle_t dma = open_engine(NVSTX_ENGINE_DOCA_DMA, 16, &st);
  CHECK(st == NVSTX_E_UNSUPPORTED && dma.raw == 0);
  CHECK(fake_doca::devices_opened() == 0);
  nvstx_handle_t eng = open_engine(NVSTX_ENGINE_DOCA_EC, 16, &st);
  CHECK(st == NVSTX_OK && eng.raw != 0);
  CHECK(fake_doca::devices_opened() == 1 && fake_doca::live_contexts() == 1);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  CHECK(fake_doca::live_contexts() == 0);
  // A second engine reuses the opened device (one doca_dev per device).
  eng = open_engine();
  CHECK(eng.raw != 0 && fake_doca::devices_opened() == 1);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- encode and decode round trips (E3, E4)
void test_encode_decode() {
  nvstx_handle_t eng = open_engine();
  static Stripe s;
  s.init(4, 1);
  nvstx_handle_t task{};
  // Encode 4 data blocks into blocks 4-5.
  nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, s.blk, 4, s.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  std::vector<nvstx_completion_t> c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == 2 * B);
  uint8_t want[8 * B];
  expected_parity(s, 4, 2, want);
  CHECK(std::memcmp(s.mem + 4 * B, want, 2 * B) == 0);
  // Every DOCA object of the task went back at the completion.
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);

  // Decode one lost data block (1) from data {0,2,3} and parity 4 into scratch block 6.
  const nvstx_range_t one[4] = {s.blk[0], s.blk[2], s.blk[3], s.blk[4]};
  op = ec_op(NVSTX_OP_EC_DECODE, one, 4, s.blk + 6, 1, 4, 2, 0x1Du, 0x02u);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == B);
  CHECK(std::memcmp(s.mem + 6 * B, s.mem + 1 * B, B) == 0);
  // Decode two lost data blocks (1, 2) from data {0,3} and parity {4,5} into scratch blocks 7-8.
  const nvstx_range_t two[4] = {s.blk[0], s.blk[3], s.blk[4], s.blk[5]};
  op = ec_op(NVSTX_OP_EC_DECODE, two, 4, s.blk + 7, 2, 4, 2, 0x39u, 0x06u);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == 2 * B);
  CHECK(std::memcmp(s.mem + 7 * B, s.mem + 1 * B, 2 * B) == 0);

  // A larger stripe (k=10, m=4) through the same path.
  static Stripe w;
  w.init(10, 2);
  op = ec_op(NVSTX_OP_EC_ENCODE, w.blk, 10, w.blk + 10, 4, 10, 4);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == 4 * B);
  expected_parity(w, 10, 4, want);
  CHECK(std::memcmp(w.mem + 10 * B, want, 4 * B) == 0);

  // References and DOCA mappings went back: both regions deregister, and the mmaps were stopped.
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  CHECK(T.region_deregister(s.r, nullptr) == NVSTX_OK);
  CHECK(T.region_deregister(w.r, nullptr) == NVSTX_OK);
  CHECK(fake_doca::live_mmaps() == 0);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- the raw matrix byte order (card row 50s09-r2)
// DOCA 3.5.0098 reads the raw coding matrix column-major by data (card row 50s09-r2, 21 November 2026, EC VERDICT
// TRANSPOSED). The oracle is codec::ec_parity_coef itself, not doca_ec::raw_parity_matrix (which the backend calls):
// the bytes handed to doca_ec_matrix_create_from_raw must be P[r][c] at c * m + r, and for m >= 2 that order differs
// from the row-major one, so the old layout fails here, and the fake (which reads the bytes the same way) then turns
// them into codec::ec_encode's parity.
void test_matrix_layout() {
  nvstx_handle_t eng = open_engine();
  const uint32_t shapes[][2] = {{4, 2}, {8, 3}};
  for (const auto &sh : shapes) {
    const uint32_t k = sh[0], m = sh[1];
    static Stripe s;
    s.init(k, 3 + k);
    nvstx_handle_t task{};
    nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, s.blk, k, s.blk + k, m, static_cast<uint16_t>(k),
                          static_cast<uint16_t>(m));
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
    std::vector<nvstx_completion_t> c = poll_all(eng);
    CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == m * B);
    const std::vector<uint8_t> &raw = fake_doca::last_raw_matrix();
    const bool sized = raw.size() == static_cast<size_t>(k) * m;
    CHECK(sized);
    bool column_major = sized, row_major = sized;
    for (uint32_t r = 0; sized && r < m; ++r)
      for (uint32_t col = 0; col < k; ++col) {
        const uint8_t want = nvstx::codec::ec_parity_coef(k, r, col);
        column_major = column_major && raw[col * m + r] == want;
        row_major = row_major && raw[r * k + col] == want;
      }
    CHECK(column_major);
    CHECK(!row_major);  // paired: at m >= 2 the two orders differ, so this case tells them apart
    uint8_t want[8 * B];
    expected_parity(s, k, m, want);
    CHECK(std::memcmp(s.mem + k * B, want, m * B) == 0);
    CHECK(T.region_deregister(s.r, nullptr) == NVSTX_OK);
  }
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- recover refusals (E1 rules at the DOCA path)
void test_recover_refusals() {
  nvstx_handle_t eng = open_engine();
  static Stripe s;
  s.init(4, 3);
  nvstx_handle_t task{};
  const uint8_t before = s.mem[6 * B];
  // Surviving parity 5 instead of the lowest-numbered 4: DOCA's recover rule is unqualified, so UNSUPPORTED.
  const nvstx_range_t sel[4] = {s.blk[0], s.blk[2], s.blk[3], s.blk[5]};
  nvstx_op_t op = ec_op(NVSTX_OP_EC_DECODE, sel, 4, s.blk + 6, 1, 4, 2, 0x2Du, 0x02u);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);  // valid by the ABI; refused by the DOCA path
  std::vector<nvstx_completion_t> c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_UNSUPPORTED && is_quiesced(c[0]) && c[0].bytes_out == 0);
  // A parity target (block 4) from the four data blocks: DOCA's recover rebuilds data blocks only.
  op = ec_op(NVSTX_OP_EC_DECODE, s.blk, 4, s.blk + 6, 1, 4, 2, 0x0Fu, 0x10u);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_UNSUPPORTED && is_quiesced(c[0]));
  // Neither reached the device or wrote anything.
  CHECK(s.mem[6 * B] == before && fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  // Paired positive on the same stripe: the lowest-numbered parity is accepted.
  op = ec_op(NVSTX_OP_EC_ENCODE, s.blk, 4, s.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK);
  const nvstx_range_t low[4] = {s.blk[0], s.blk[2], s.blk[3], s.blk[4]};
  op = ec_op(NVSTX_OP_EC_DECODE, low, 4, s.blk + 6, 1, 4, 2, 0x1Du, 0x02u);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && std::memcmp(s.mem + 6 * B, s.mem + B, B) == 0);
  CHECK(T.region_deregister(s.r, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- submit-time failures (E4)
void test_submit_failures() {
  nvstx_handle_t eng = open_engine();
  static Stripe s;
  s.init(4, 4);
  nvstx_handle_t task{};
  nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, s.blk, 4, s.blk + 4, 2, 4, 2);
  // doca_task_submit fails: the device never saw the task, so the completion is QUIESCED and the region is free.
  fake_doca::controls().submit_fail = 1;
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  std::vector<nvstx_completion_t> c = poll_all(eng);
  fake_doca::controls().submit_fail = 0;
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_DEVICE_ERROR && is_quiesced(c[0]) && c[0].bytes_out == 0);
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  // DOCA task allocation fails: NO_MEMORY, never in the device.
  fake_doca::controls().alloc_fail = 1;
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  fake_doca::controls().alloc_fail = 0;
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_NO_MEMORY && is_quiesced(c[0]));
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  // A block above the device's observed max block size (1 MiB in the fake) is refused at submit, never split.
  nvstx_op_t big = op;
  big.params.ec.block_size = 2u << 20;
  CHECK(T.submit(eng, &big, &task, nullptr) == NVSTX_E_LIMIT_EXCEEDED);
  // Paired positive: the same op succeeds once the injection is off, and the region deregisters.
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]));
  CHECK(T.region_deregister(s.r, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- delayed completions and the callback ring (E4)
void test_delayed_and_batched() {
  nvstx_handle_t eng = open_engine(NVSTX_ENGINE_DOCA_EC, 8);
  static Stripe s[8];
  for (uint32_t i = 0; i < 8; ++i) s[i].init(4, 10 + i);
  nvstx_handle_t task{};
  // Held in the device: no completion, the region stays pinned (deregister BUSY).
  fake_doca::controls().hold = 1;
  for (uint32_t i = 0; i < 8; ++i) {
    nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, s[i].blk, 4, s[i].blk + 4, 2, 4, 2);
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  }
  CHECK(poll_all(eng).empty());
  CHECK(T.region_deregister(s[0].r, nullptr) == NVSTX_E_BUSY);
  CHECK(fake_doca::live_tasks() == 8);
  // Released: all eight complete in one progress pass (the ring holds num_tasks), each exactly once, with QUIESCED.
  fake_doca::controls().hold = 0;
  std::vector<nvstx_completion_t> c = poll_all(eng);
  CHECK(c.size() == 8);
  uint32_t ok = 0;
  for (const nvstx_completion_t &x : c) ok += (x.status == NVSTX_OK && is_quiesced(x) && x.bytes_out == 2 * B) ? 1 : 0;
  CHECK(ok == 8);
  CHECK(poll_all(eng).empty());  // no second completion
  uint8_t want[2 * B];
  for (uint32_t i = 0; i < 8; ++i) {
    expected_parity(s[i], 4, 2, want);
    CHECK(std::memcmp(s[i].mem + 4 * B, want, 2 * B) == 0);
    CHECK(T.region_deregister(s[i].r, nullptr) == NVSTX_OK);  // paired positive of the BUSY above
  }
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- decompress (S0.9 PR B)
// Hand vectors: an LZ4 block (4 literals "abcd", an 8-byte match at offset 4, then the literal "x") and a raw DEFLATE
// stored block ("hello"). Both decode with codec:: in the fake, so this proves the glue, not DOCA's framing.
const uint8_t kLz4[] = {0x44, 'a', 'b', 'c', 'd', 0x04, 0x00, 0x10, 'x'};
const char kLz4Out[] = "abcdabcdabcdx";  // 13 bytes
const uint8_t kDeflate[] = {0x01, 0x05, 0x00, 0xFA, 0xFF, 'h', 'e', 'l', 'l', 'o'};
const uint8_t kLz4Bad[] = {0x10, 'x', 0x00, 0x00, 0x00};  // match offset 0: malformed

// One region: the compressed input at 0, the output range at 64 (64 bytes).
struct Cbuf {
  uint8_t mem[128];
  nvstx_handle_t r{};
  void init(const uint8_t *in, size_t n) {
    std::memset(mem, 0, sizeof mem);
    std::memcpy(mem, in, n);
    r = reg(mem, sizeof mem);
  }
};

nvstx_op_t dz_op(const nvstx_range_t *src, const nvstx_range_t *dst, uint32_t codec, uint64_t expected_out,
                 uint32_t kind = NVSTX_OP_DECOMPRESS) {
  nvstx_op_t op;
  std::memset(&op, 0, sizeof op);
  op.hdr.struct_size = sizeof op;
  op.hdr.struct_version = 1;
  op.op_kind = kind;
  op.correlation_id = 11;
  op.owner_tag = kOwner;
  op.src = src;
  op.dst = dst;
  op.n_src = 1;
  op.n_dst = 1;
  op.params.compress.codec = codec;
  op.params.compress.expected_out = expected_out;
  return op;
}

void test_decompress() {
  nvstx_status_t st = NVSTX_OK;
  nvstx_handle_t eng = open_engine(NVSTX_ENGINE_DOCA_COMPRESS, 8, &st);
  CHECK(st == NVSTX_OK && eng.raw != 0 && fake_doca::live_contexts() == 1);
  static Cbuf lz, df;
  lz.init(kLz4, sizeof kLz4);
  df.init(kDeflate, sizeof kDeflate);
  nvstx_handle_t task{};
  const nvstx_range_t lz_in{lz.r, 0, sizeof kLz4}, lz_out{lz.r, 64, 64};
  const nvstx_range_t df_in{df.r, 0, sizeof kDeflate}, df_out{df.r, 64, 64};
  // LZ4 block: QUIESCED, bytes_out the decoded length, the bytes in the destination.
  nvstx_op_t op = dz_op(&lz_in, &lz_out, NVSTX_CODEC_LZ4, 13);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  std::vector<nvstx_completion_t> c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == 13);
  CHECK(std::memcmp(lz.mem + 64, kLz4Out, 13) == 0);
  // DEFLATE through the same engine.
  op = dz_op(&df_in, &df_out, NVSTX_CODEC_DEFLATE, 5);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == 5);
  CHECK(std::memcmp(df.mem + 64, "hello", 5) == 0);
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  // INV-FFI-07: the device produced 13 bytes where 12 were expected: DATA_INTEGRITY, QUIESCED, no bytes reported.
  std::memset(lz.mem + 64, 0, 64);
  op = dz_op(&lz_in, &lz_out, NVSTX_CODEC_LZ4, 12);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_DATA_INTEGRITY && is_quiesced(c[0]) && c[0].bytes_out == 0);
  // COMPRESS is refused at submit (no compress engine), and so is an unknown codec; neither reaches the device.
  op = dz_op(&lz_in, &lz_out, NVSTX_CODEC_LZ4, 13, NVSTX_OP_COMPRESS);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_E_UNSUPPORTED);
  op = dz_op(&lz_in, &lz_out, 9, 13);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_E_UNSUPPORTED);
  // DOCA task allocation fails: NO_MEMORY, QUIESCED (the device never saw it).
  fake_doca::controls().alloc_fail = 1;
  op = dz_op(&lz_in, &lz_out, NVSTX_CODEC_LZ4, 13);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  fake_doca::controls().alloc_fail = 0;
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_NO_MEMORY && is_quiesced(c[0]));
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  // Paired positive after the refusals: the same op decodes, and both regions deregister.
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && c[0].bytes_out == 13 && std::memcmp(lz.mem + 64, kLz4Out, 13) == 0);
  CHECK(T.region_deregister(lz.r, nullptr) == NVSTX_OK);
  CHECK(T.region_deregister(df.r, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  CHECK(fake_doca::live_contexts() == 0);
}

// A destination range larger than the device's max buffer (a pooled buffer): the buffer handed to DOCA is capped at
// the task's observed max buffer, never above it, and expected_out (validated against max_task_bytes) still fits.
void test_decompress_large_destination() {
  nvstx_handle_t eng = open_engine(NVSTX_ENGINE_DOCA_COMPRESS, 8);
  static uint8_t mem[(2u << 20) + 64];
  std::memset(mem, 0, sizeof mem);
  std::memcpy(mem, kLz4, sizeof kLz4);
  const nvstx_handle_t r = reg(mem, sizeof mem);
  const nvstx_range_t in{r, 0, sizeof kLz4}, out{r, 64, 2u << 20};
  nvstx_handle_t task{};
  nvstx_op_t op = dz_op(&in, &out, NVSTX_CODEC_LZ4, 13);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  std::vector<nvstx_completion_t> c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == 13);
  CHECK(std::memcmp(mem + 64, kLz4Out, 13) == 0);
  // Paired: a destination exactly the max buffer goes through uncapped.
  const nvstx_range_t exact{r, 64, 1u << 20};
  std::memset(mem + 64, 0, 64);
  op = dz_op(&in, &exact, NVSTX_CODEC_LZ4, 13);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && c[0].bytes_out == 13 && std::memcmp(mem + 64, kLz4Out, 13) == 0);
  CHECK(fake_doca::live_tasks() == 0 && fake_doca::live_buffers() == 0);
  CHECK(T.region_deregister(r, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// A malformed input fails in the device: an error completion without fence proof, so no QUIESCED and the region
// stays pinned (INV-FFI-08); paired with a good task on the same engine. Quarantines memory: runs in the late group.
void test_decompress_error_completion() {
  nvstx_handle_t eng = open_engine(NVSTX_ENGINE_DOCA_COMPRESS, 8);
  static Cbuf bad, good;
  bad.init(kLz4Bad, sizeof kLz4Bad);
  good.init(kLz4, sizeof kLz4);
  nvstx_handle_t task{};
  const nvstx_range_t bad_in{bad.r, 0, sizeof kLz4Bad}, bad_out{bad.r, 64, 64};
  nvstx_op_t op = dz_op(&bad_in, &bad_out, NVSTX_CODEC_LZ4, 5);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  std::vector<nvstx_completion_t> c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_DEVICE_ERROR && !is_quiesced(c[0]) && c[0].bytes_out == 0);
  CHECK(T.region_deregister(bad.r, nullptr) == NVSTX_E_BUSY);  // pinned
  const nvstx_range_t good_in{good.r, 0, sizeof kLz4}, good_out{good.r, 64, 64};
  op = dz_op(&good_in, &good_out, NVSTX_CODEC_LZ4, 13);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]) && c[0].bytes_out == 13);
  CHECK(T.region_deregister(good.r, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- teardown never fails open (E3)
void test_mmap_stop_failure() {
  nvstx_handle_t eng = open_engine();
  static Stripe good, bad;
  good.init(4, 20);
  bad.init(4, 21);
  nvstx_handle_t task{};
  for (Stripe *s : {&good, &bad}) {
    nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, s->blk, 4, s->blk + 4, 2, 4, 2);
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
    std::vector<nvstx_completion_t> c = poll_all(eng);
    CHECK(c.size() == 1 && c[0].status == NVSTX_OK);
  }
  // Paired positive first: a clean deregister succeeds and stops the mapping.
  const int mmaps = fake_doca::live_mmaps();
  CHECK(T.region_deregister(good.r, nullptr) == NVSTX_OK && fake_doca::live_mmaps() == mmaps - 1);
  // doca_mmap_stop fails: DEVICE_ERROR, the mapping stays, and the region is quarantined (never reported free).
  fake_doca::controls().mmap_stop_fail = 1;
  nvstx_error_detail_t d;
  std::memset(&d, 0, sizeof d);
  d.struct_size = sizeof d;
  CHECK(T.region_deregister(bad.r, &d) == NVSTX_E_DEVICE_ERROR);
  fake_doca::controls().mmap_stop_fail = 0;
  CHECK(fake_doca::live_mmaps() == mmaps - 1);
  // Quarantined for good: a later deregister is refused and the region takes no new task.
  CHECK(T.region_deregister(bad.r, nullptr) == NVSTX_E_BUSY);
  nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, bad.blk, 4, bad.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) != NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- error completion: no proof, memory pinned (E5)
void test_error_completion() {
  nvstx_handle_t eng = open_engine();
  static Stripe err, ok;
  err.init(4, 30);
  ok.init(4, 31);
  nvstx_handle_t task{};
  fake_doca::controls().error_next = 1;
  nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, err.blk, 4, err.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  std::vector<nvstx_completion_t> c = poll_all(eng);
  // fence_proof is none: an error completion is no proof the device is done (INV-FFI-08).
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_DEVICE_ERROR && !is_quiesced(c[0]) && c[0].bytes_out == 0);
  CHECK(T.region_deregister(err.r, nullptr) == NVSTX_E_BUSY);  // pinned
  // Paired positive on the same engine: the next task completes and its region deregisters.
  op = ec_op(NVSTX_OP_EC_ENCODE, ok.blk, 4, ok.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]));
  CHECK(T.region_deregister(ok.r, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- DRAIN waits; STOP with a task in the device (E5)
void test_drain_waits() {
  nvstx_handle_t eng = open_engine();
  static Stripe s;
  s.init(4, 39);
  nvstx_handle_t task{};
  nvstx_fence_result_t fr;
  std::memset(&fr, 0, sizeof fr);
  fr.hdr.struct_size = sizeof fr;
  // A DRAIN fence while a healthy device still holds a task: BUSY, nothing synthesized, nothing released.
  fake_doca::controls().hold = 1;
  nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, s.blk, 4, s.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  CHECK(T.engine_fence(eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr) == NVSTX_E_BUSY);
  CHECK(fr.tasks_synthesized == 0 && fr.quarantined_bytes == 0 && fr.outcome == 0);
  CHECK(poll_all(eng).empty());
  CHECK(T.region_deregister(s.r, nullptr) == NVSTX_E_BUSY);  // still in the device
  // The device finishes: the task's own completion arrives (QUIESCED), then DRAIN is FENCED and memory is free.
  fake_doca::controls().hold = 0;
  std::vector<nvstx_completion_t> c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]));
  CHECK(T.engine_fence(eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr) == NVSTX_OK && fr.outcome == NVSTX_FENCE_FENCED);
  CHECK(T.region_deregister(s.r, nullptr) == NVSTX_OK);
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

void test_fence_unproven() {
  nvstx_handle_t eng = open_engine();
  static Stripe held, later;
  held.init(4, 40);
  later.init(4, 41);
  nvstx_handle_t task{};
  nvstx_fence_result_t fr;
  std::memset(&fr, 0, sizeof fr);
  fr.hdr.struct_size = sizeof fr;
  // Paired positive first: a fence on an idle engine is FENCED.
  CHECK(T.engine_fence(eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr) == NVSTX_OK && fr.outcome == NVSTX_FENCE_FENCED);
  fake_doca::controls().hold = 1;
  nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, held.blk, 4, held.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  CHECK(poll_all(eng).empty() && fake_doca::live_tasks() == 1);  // in the device (a STOP cancels queued tasks)
  // STOP with the task in the device and no vendor quiescence proof: FENCE_UNPROVEN and quarantine.
  CHECK(T.engine_fence(eng, NVSTX_FENCE_MODE_STOP, &fr, nullptr) == NVSTX_E_FENCE_UNPROVEN);
  CHECK(fr.outcome == NVSTX_FENCE_UNPROVEN && fr.tasks_synthesized == 1 && fr.quarantined_bytes == 6 * B);
  std::vector<nvstx_completion_t> c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_E_FENCE_UNPROVEN && (c[0].flags & NVSTX_CF_SYNTHESIZED) != 0 &&
        !is_quiesced(c[0]));
  CHECK(T.region_deregister(held.r, nullptr) == NVSTX_E_BUSY);  // quarantined
  // The device finishes later: no second completion, and the quarantined region stays pinned.
  fake_doca::controls().hold = 0;
  op = ec_op(NVSTX_OP_EC_ENCODE, later.blk, 4, later.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  c = poll_all(eng);
  CHECK(c.size() == 1 && c[0].status == NVSTX_OK && is_quiesced(c[0]));  // only the new task's completion
  CHECK(T.region_deregister(held.r, nullptr) == NVSTX_E_BUSY);
  CHECK(T.region_deregister(later.r, nullptr) == NVSTX_OK);
  CHECK(fake_doca::live_tasks() == 0);  // the late DOCA completion's objects went back with the next progress
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- the completion ring after a fence (#1453 L3)
// A STOP fence quarantines tasks the device still holds; they stay allocated in DOCA while new tasks of the other EC
// type (DOCA keeps a pool per task type) join them. One progress call may deliver all of them, so the ring must hold
// every configured pool: no completion is lost. Quarantines memory: runs in the late group.
void test_ring_holds_every_pool() {
  constexpr uint32_t N = 4;
  nvstx_handle_t eng = open_engine(NVSTX_ENGINE_DOCA_EC, N);
  static Stripe good[N], held[N];
  nvstx_handle_t task{};
  for (uint32_t i = 0; i < N; ++i) {
    good[i].init(4, 60 + i);
    held[i].init(4, 70 + i);
    nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, good[i].blk, 4, good[i].blk + 4, 2, 4, 2);
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  }
  CHECK(poll_all(eng).size() == N);  // parity for the decodes below
  // N encodes held in the device, then STOP: FENCE_UNPROVEN, quarantined, still allocated in DOCA.
  fake_doca::controls().hold = 1;
  for (uint32_t i = 0; i < N; ++i) {
    nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, held[i].blk, 4, held[i].blk + 4, 2, 4, 2);
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  }
  CHECK(poll_all(eng).empty() && fake_doca::live_tasks() == static_cast<int>(N));
  nvstx_fence_result_t fr;
  std::memset(&fr, 0, sizeof fr);
  fr.hdr.struct_size = sizeof fr;
  CHECK(T.engine_fence(eng, NVSTX_FENCE_MODE_STOP, &fr, nullptr) == NVSTX_E_FENCE_UNPROVEN && fr.tasks_synthesized == N);
  CHECK(poll_all(eng).size() == N);  // the synthesized completions
  // N decodes (the recover pool) join them in the device.
  for (uint32_t i = 0; i < N; ++i) {
    const nvstx_range_t in[4] = {good[i].blk[0], good[i].blk[2], good[i].blk[3], good[i].blk[4]};
    nvstx_op_t op = ec_op(NVSTX_OP_EC_DECODE, in, 4, good[i].blk + 6, 1, 4, 2, 0x1Du, 0x02u);
    CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  }
  CHECK(poll_all(eng).empty() && fake_doca::live_tasks() == static_cast<int>(2 * N));
  // One progress call delivers all 2N: every decode completes exactly once; the late encodes are released silently.
  fake_doca::controls().batch = 1;
  fake_doca::controls().hold = 0;
  std::vector<nvstx_completion_t> c = poll_all(eng);
  fake_doca::controls().batch = 0;
  uint32_t ok = 0;
  for (const nvstx_completion_t &x : c) ok += (x.status == NVSTX_OK && is_quiesced(x) && x.bytes_out == B) ? 1 : 0;
  CHECK(c.size() == N && ok == N);
  if (c.size() != N || ok != N)
    for (const nvstx_completion_t &x : c)
      std::printf("DIAG ring: status=%d flags=0x%x bytes_out=%llu corr=%llu\n", static_cast<int>(x.status), x.flags,
                  static_cast<unsigned long long>(x.bytes_out), static_cast<unsigned long long>(x.correlation_id));
  for (uint32_t i = 0; i < N; ++i) CHECK(std::memcmp(good[i].mem + 6 * B, good[i].mem + B, B) == 0);
  CHECK(fake_doca::live_tasks() == 0);
  for (uint32_t i = 0; i < N; ++i) {
    CHECK(T.region_deregister(good[i].r, nullptr) == NVSTX_OK);
    CHECK(T.region_deregister(held[i].r, nullptr) == NVSTX_E_BUSY);  // quarantined for good
  }
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
}

// ---------------------------------------------------------------- close while the device still holds a task (E2)
void test_close_with_task_in_device() {
  nvstx_handle_t eng = open_engine();
  static Stripe held;
  held.init(4, 50);
  nvstx_handle_t task{};
  const int contexts = fake_doca::live_contexts();
  fake_doca::controls().hold = 1;
  nvstx_op_t op = ec_op(NVSTX_OP_EC_ENCODE, held.blk, 4, held.blk + 4, 2, 4, 2);
  CHECK(T.submit(eng, &op, &task, nullptr) == NVSTX_OK);
  // A STOP fence cancels queued tasks (NOT_STARTED); the poll first hands this one to the device.
  CHECK(poll_all(eng).empty() && fake_doca::live_tasks() == 1);
  nvstx_fence_result_t fr;
  std::memset(&fr, 0, sizeof fr);
  fr.hdr.struct_size = sizeof fr;
  CHECK(T.engine_fence(eng, NVSTX_FENCE_MODE_STOP, &fr, nullptr) == NVSTX_E_FENCE_UNPROVEN);
  CHECK(poll_all(eng).size() == 1);
  // doca_ctx_stop refuses while the device holds the task: every DOCA object is kept, never freed under the device.
  CHECK(T.engine_close(eng, nullptr) == NVSTX_OK);
  CHECK(fake_doca::live_tasks() == 1 && fake_doca::live_buffers() == 6 && fake_doca::live_contexts() == contexts);
  fake_doca::controls().hold = 0;
  // Paired positive: a clean close released its context (test_discovery: live_contexts back to 0).
}

}  // namespace

int main() {
  CHECK(nvstx_shim_query_api(1, 0, &T, sizeof T) == NVSTX_OK);
  nvstx_ctx_config_t c;
  std::memset(&c, 0, sizeof c);
  c.hdr.struct_size = sizeof c;
  c.hdr.struct_version = 1;
  c.max_devices = 4;
  c.max_regions = 64;
  c.max_engines = 8;
  c.max_keys = 4;
  c.max_peers = 4;
  c.log_ring_entries = 8;
  nvstx_name_t n = name("mlx5_0");
  CHECK(T.ctx_create(&c, &g_ctx, nullptr) == NVSTX_OK);
  CHECK(T.dev_open(g_ctx, &n, 0, &g_dev, nullptr) == NVSTX_OK);
  if (g_failures == 0) {
    test_discovery();
    test_encode_decode();
    test_matrix_layout();
    test_recover_refusals();
    test_submit_failures();
    test_delayed_and_batched();
    test_drain_waits();
    test_decompress();
    test_decompress_large_destination();
    // These quarantine memory on purpose (their regions are never freed), so they run last. What they keep is the
    // contract (INV-FFI-06/08/09: nothing the device may still use is freed), so LeakSanitizer ignores allocations
    // made inside them only; the cases above run with leak detection on, and the fake's counters check them too.
#ifdef NVSTX_TEST_LSAN
    __lsan_disable();
#endif
    test_error_completion();
    test_decompress_error_completion();
    test_mmap_stop_failure();
    test_fence_unproven();
    test_ring_holds_every_pool();
    test_close_with_task_in_device();
#ifdef NVSTX_TEST_LSAN
    __lsan_enable();
#endif
  }
  std::printf("doca_engine_tests cases=%d failures=%d (SIMULATED: fake DOCA)\n", g_cases, g_failures);
  if (g_cases == 0) return 2;
  return g_failures == 0 ? 0 : 1;
}
