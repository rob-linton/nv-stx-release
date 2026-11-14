// Unit tests for WP-M0-09 task 1 part A (plan A6). No third-party framework: each CASE counts, failures print, and
// a run with zero cases exits 2 (NO DATA). Every negative assertion is paired with a positive one on the same path.
// CT IDs: CT-FFI-01 (query/table shape, null build), CT-FFI-03 (exception containment), CT-FFI-06 (stale handles,
// F48 generation exhaustion).
#include <atomic>
#include <cstdio>
#include <cstring>
#include <new>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "api_internal.hpp"
#include "guard.hpp"
#include "handles.hpp"
#include "messages.hpp"
#include "nvstx_nvidia_shim.h"

namespace {

int g_cases = 0;
int g_failures = 0;

#define CHECK(cond)                                                       \
  do {                                                                    \
    ++g_cases;                                                            \
    if (!(cond)) {                                                        \
      ++g_failures;                                                       \
      std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond);          \
    }                                                                     \
  } while (0)

nvstx_error_detail_t fresh_detail() {
  nvstx_error_detail_t d;
  std::memset(&d, 0xA5, sizeof d);
  d.struct_size = sizeof d;
  return d;
}

nvstx_ctx_config_t valid_config() {
  nvstx_ctx_config_t c;
  std::memset(&c, 0, sizeof c);
  c.hdr.struct_size = sizeof c;
  c.hdr.struct_version = 1;
  c.max_devices = 4;
  c.max_regions = 4096;
  c.max_engines = 32;
  c.max_keys = 1024;
  c.max_peers = 256;
  c.log_ring_entries = 256;
  return c;
}

nvstx_api_v1_t table() {
  nvstx_api_v1_t t;
  std::memset(&t, 0, sizeof t);
  nvstx_status_t st = nvstx_shim_query_api(1, 0, &t, sizeof t);
  CHECK(st == NVSTX_OK);
  return t;
}

// ---------------------------------------------------------------- query_api (CT-FFI-01, §3.3, §3.6)
void test_query_api() {
  nvstx_api_v1_t t;
  std::memset(&t, 0, sizeof t);
  CHECK(nvstx_shim_query_api(2, 0, &t, sizeof t) == NVSTX_E_ABI_MISMATCH);   // other major
  CHECK(nvstx_shim_query_api(0, 0, &t, sizeof t) == NVSTX_E_ABI_MISMATCH);
  CHECK(nvstx_shim_query_api(1, NVSTX_SHIM_ABI_MINOR + 1, &t, sizeof t) == NVSTX_E_ABI_MISMATCH);  // newer minor
  CHECK(nvstx_shim_query_api(1, 0, nullptr, sizeof t) == NVSTX_E_INVALID_ARGUMENT);
  CHECK(nvstx_shim_query_api(1, 0, &t, 7) == NVSTX_E_INVALID_ARGUMENT);
  CHECK(t.struct_size == 0 && t.build_info == nullptr);                       // rejections wrote nothing

  // Paired positive: the full table, every one of the 27 members present.
  CHECK(nvstx_shim_query_api(1, 0, &t, sizeof t) == NVSTX_OK);
  CHECK(t.struct_size == sizeof t);
  CHECK(t.reserved == 0);
  const void *const *members = reinterpret_cast<const void *const *>(reinterpret_cast<const char *>(&t) + 8);
  int present = 0;
  for (int i = 0; i < 27; ++i) present += members[i] != nullptr ? 1 : 0;
  CHECK(present == 27);
  // ABI 1.1 (S0.9 task 3): a caller that needs minor 1 is served by this shim (paired with the newer-minor refusal).
  nvstx_api_v1_t t11;
  std::memset(&t11, 0, sizeof t11);
  CHECK(NVSTX_SHIM_ABI_MINOR == 1u && nvstx_shim_query_api(1, 1, &t11, sizeof t11) == NVSTX_OK);

  // Truncation: an older caller with room for 3 members gets exactly 8 + 3 pointers; bytes beyond are untouched.
  unsigned char buf[sizeof(nvstx_api_v1_t)];
  std::memset(buf, 0xCC, sizeof buf);
  const uint32_t small = 8 + 3 * sizeof(void *);
  CHECK(nvstx_shim_query_api(1, 0, reinterpret_cast<nvstx_api_v1_t *>(buf), small) == NVSTX_OK);
  uint32_t written;
  std::memcpy(&written, buf, sizeof written);
  CHECK(written == small);
  bool tail_untouched = true;
  for (size_t i = small; i < sizeof buf; ++i) tail_untouched = tail_untouched && buf[i] == 0xCC;
  CHECK(tail_untouched);
}

// ---------------------------------------------------------------- detail writer (§3.5)
void test_detail_fill() {
  // NULL detail is allowed and never dereferenced.
  CHECK(nvstx::detail_fill(nullptr, NVSTX_E_BUSY, NVSTX_VC_SHIM, 1, "x") == NVSTX_E_BUSY);
  // A struct_size below the first field set leaves the caller's buffer untouched.
  nvstx_error_detail_t tiny = fresh_detail();
  tiny.struct_size = 16;
  CHECK(nvstx::detail_fill(&tiny, NVSTX_E_BUSY, NVSTX_VC_SHIM, 1, "x") == NVSTX_E_BUSY);
  CHECK(tiny.struct_size == 16 && tiny.message_id == 0xA5A5A5A5u);
  // A short (older) record gets exactly struct_size bytes.
  unsigned char buf[sizeof(nvstx_error_detail_t)];
  std::memset(buf, 0xCC, sizeof buf);
  uint32_t short_size = 40;
  std::memcpy(buf, &short_size, sizeof short_size);
  nvstx::detail_fill(reinterpret_cast<nvstx_error_detail_t *>(buf), NVSTX_E_BUSY, NVSTX_VC_SHIM, 7, "abcdefghijklmnopqrstuvwxyz");
  bool tail = true;
  for (size_t i = 40; i < sizeof buf; ++i) tail = tail && buf[i] == 0xCC;
  CHECK(tail);
  // Paired positive: a full record is written completely.
  nvstx_error_detail_t d = fresh_detail();
  nvstx::detail_fill(&d, NVSTX_E_BUSY, NVSTX_VC_SHIM, 7, "busy");
  CHECK(d.struct_size == sizeof d && d.struct_version == 1 && d.message_id == 7 && d.vendor_code == 0);
  CHECK(std::strcmp(d.message, "busy") == 0);
  // Over-long messages are truncated and NUL-terminated.
  std::string longmsg(300, 'z');
  nvstx::detail_fill(&d, NVSTX_E_BUSY, NVSTX_VC_SHIM, 7, longmsg.c_str());
  CHECK(std::strlen(d.message) == sizeof d.message - 1);
}

// ---------------------------------------------------------------- guard (CT-FFI-03, INV-FFI-01, §3.11)
void test_guard() {
  using nvstx::FailScope;
  nvstx::reset_fail_stop_for_tests();

  nvstx_error_detail_t d = fresh_detail();
  nvstx_status_t st = nvstx::guard(&d, FailScope::Context, []() -> nvstx_status_t { throw std::bad_alloc(); });
  CHECK(st == NVSTX_E_NO_MEMORY && d.message_id == nvstx::msg::kNoMemory);
  CHECK(!nvstx::context_failed());  // bad_alloc is not a fail-stop
  CHECK(nvstx::guard(&d, FailScope::Context, []() -> nvstx_status_t { return NVSTX_OK; }) == NVSTX_OK);  // paired

  d = fresh_detail();
  st = nvstx::guard(&d, FailScope::Engine,
                    []() -> nvstx_status_t { throw std::runtime_error("boom at 0x7ffdeadbeef\x01 end"); });
  CHECK(st == NVSTX_E_INTERNAL_EXCEPTION && d.message_id == nvstx::msg::kException);
  CHECK(std::strstr(d.message, "dead") == nullptr);           // address scrubbed
  CHECK(std::strstr(d.message, "0x?") != nullptr);
  CHECK(std::strchr(d.message, '\x01') == nullptr);           // non-printable replaced
  // Part B1 (plan N4 amendment): an engine-scope fail-stop is engine-local; the engine-call wrapper marks the engine
  // (tested in backend_tests.cpp: test_engine_fail_stop). The context stays usable.
  CHECK(!nvstx::context_failed());
  nvstx::reset_fail_stop_for_tests();
  CHECK(nvstx::guard(&d, FailScope::Engine, []() -> nvstx_status_t { return NVSTX_OK; }) == NVSTX_OK);  // paired

  d = fresh_detail();
  st = nvstx::guard(&d, FailScope::Context, []() -> nvstx_status_t { throw 42; });
  CHECK(st == NVSTX_E_INTERNAL_EXCEPTION && d.message_id == nvstx::msg::kUnknownException);
  CHECK(nvstx::context_failed());
  nvstx::reset_fail_stop_for_tests();

  // FailScope::None records no fail-stop; a NULL detail does not crash.
  st = nvstx::guard(nullptr, FailScope::None, []() -> nvstx_status_t { throw std::logic_error("x"); });
  CHECK(st == NVSTX_E_INTERNAL_EXCEPTION);
  CHECK(!nvstx::context_failed());
  CHECK(nvstx::guard(nullptr, FailScope::None, []() -> nvstx_status_t { return NVSTX_OK; }) == NVSTX_OK);  // paired
}

// ---------------------------------------------------------------- handles (CT-FFI-06, F48, INV-FFI-04)
struct Obj {
  int v;
};
constexpr uint8_t kKind = 0x10;

nvstx::HandleResult make(nvstx::HandleTable<Obj> &t, int v, nvstx_handle_t *h) {
  return t.create(std::make_shared<Obj>(Obj{v}), h);
}

void test_handle_validation_order() {
  nvstx::HandleTable<Obj> t(kKind, 4);
  nvstx_handle_t h{};
  CHECK(make(t, 7, &h).status == NVSTX_OK);
  std::shared_ptr<Obj> o;
  CHECK(t.lookup(h, &o).status == NVSTX_OK && o != nullptr && o->v == 7);  // paired positive

  nvstx_handle_t null_h{NVSTX_HANDLE_NULL_RAW};
  CHECK(t.lookup(null_h, &o).status == NVSTX_E_INVALID_ARGUMENT);
  nvstx_handle_t other_kind{nvstx::encode_handle(0x11, 0, 1)};
  CHECK(t.lookup(other_kind, &o).status == NVSTX_E_WRONG_HANDLE_KIND);
  nvstx_handle_t far_slot{nvstx::encode_handle(kKind, 1000, 1)};
  CHECK(t.lookup(far_slot, &o).status == NVSTX_E_STALE_HANDLE);
  nvstx_handle_t wrong_gen{h.raw + 1};
  CHECK(t.lookup(wrong_gen, &o).status == NVSTX_E_STALE_HANDLE);
  // Kind is checked before the slot: wrong kind AND bad slot reports WRONG_HANDLE_KIND.
  nvstx_handle_t both{nvstx::encode_handle(0x11, 1000, 99)};
  CHECK(t.lookup(both, &o).status == NVSTX_E_WRONG_HANDLE_KIND);

  CHECK(t.destroy(h).status == NVSTX_OK);
  CHECK(t.destroy(h).status == NVSTX_E_STALE_HANDLE);  // double destroy
  CHECK(t.lookup(h, &o).status == NVSTX_E_STALE_HANDLE);
  CHECK(t.live() == 0);
}

void test_handle_fifo() {
  nvstx::HandleTable<Obj> t(kKind, 3);
  nvstx_handle_t a{}, b{}, c{}, x{}, y{};
  CHECK(make(t, 1, &a).status == NVSTX_OK);
  CHECK(make(t, 2, &b).status == NVSTX_OK);
  CHECK(make(t, 3, &c).status == NVSTX_OK);
  CHECK(t.destroy(a).status == NVSTX_OK);
  CHECK(t.destroy(b).status == NVSTX_OK);
  CHECK(make(t, 4, &x).status == NVSTX_OK);
  CHECK(make(t, 5, &y).status == NVSTX_OK);
  const auto slot = [](nvstx_handle_t h) { return static_cast<uint32_t>((h.raw >> 32) & 0xFFFFFFu); };
  const auto gen = [](nvstx_handle_t h) { return static_cast<uint32_t>(h.raw & 0xFFFFFFFFu); };
  CHECK(slot(x) == slot(a) && slot(y) == slot(b));  // first freed, first reused
  CHECK(gen(x) == gen(a) + 1 && x.raw != a.raw);    // never the same value
}

void test_handle_generation_exhaustion() {
  // F48: generations 1..0xFFFFFFFE are issued; the slot retires at 0xFFFFFFFF and never returns.
  nvstx::HandleTable<Obj> t(kKind, 2);
  t.test_seed_generation(0, 0xFFFFFFFDu);
  nvstx_handle_t h1{}, h2{}, h3{}, h4{};
  CHECK(make(t, 1, &h1).status == NVSTX_OK);
  CHECK((h1.raw & 0xFFFFFFFFu) == 0xFFFFFFFDu);
  CHECK(t.destroy(h1).status == NVSTX_OK);
  CHECK(make(t, 2, &h2).status == NVSTX_OK);         // the last issuable generation still works
  CHECK((h2.raw & 0xFFFFFFFFu) == 0xFFFFFFFEu);
  std::shared_ptr<Obj> o;
  CHECK(t.lookup(h2, &o).status == NVSTX_OK && o->v == 2);
  CHECK(t.retired() == 0);
  CHECK(t.destroy(h2).status == NVSTX_OK);           // reaching 0xFFFFFFFF retires the slot
  CHECK(t.retired() == 1);
  CHECK(t.lookup(h1, &o).status == NVSTX_E_STALE_HANDLE);
  CHECK(t.lookup(h2, &o).status == NVSTX_E_STALE_HANDLE);
  nvstx_handle_t forged{nvstx::encode_handle(kKind, 0, 0xFFFFFFFFu)};
  CHECK(t.lookup(forged, &o).status == NVSTX_E_STALE_HANDLE);  // the retired generation is never live
  CHECK(make(t, 3, &h3).status == NVSTX_OK);         // the other slot
  CHECK(((h3.raw >> 32) & 0xFFFFFFu) == 1u);
  const nvstx::HandleResult full = make(t, 4, &h4);  // capacity 2, one retired, one live: full
  CHECK(full.status == NVSTX_E_RESOURCE_EXHAUSTED && full.message_id == nvstx::msg::kHandleCapacityRetired);

  // Paired: a full table without retired slots reports the plain "table full".
  nvstx::HandleTable<Obj> u(kKind, 1);
  nvstx_handle_t g1{}, g2{};
  CHECK(make(u, 1, &g1).status == NVSTX_OK);
  const nvstx::HandleResult r = make(u, 2, &g2);
  CHECK(r.status == NVSTX_E_RESOURCE_EXHAUSTED && r.message_id == nvstx::msg::kHandleTableFull);
}

// Concurrency: the table's mutex serialises create/lookup/destroy (run under TSan in the sanitizer build).
void test_handle_concurrency() {
  constexpr int kThreads = 4;
  constexpr int kRounds = 5000;
  nvstx::HandleTable<Obj> t(kKind, 64);
  std::atomic<int> errors{0};
  std::atomic<uint64_t> last_freed{0};
  std::vector<std::thread> ts;
  for (int k = 0; k < kThreads; ++k) {
    ts.emplace_back([&, k]() {
      for (int i = 0; i < kRounds; ++i) {
        nvstx_handle_t h{};
        if (make(t, k, &h).status != NVSTX_OK) {
          errors.fetch_add(1);
          continue;
        }
        std::shared_ptr<Obj> o;
        if (t.lookup(h, &o).status != NVSTX_OK || o->v != k) errors.fetch_add(1);
        if (t.destroy(h).status != NVSTX_OK) errors.fetch_add(1);
        // A handle another thread freed must be stale here, never live for someone else's object.
        nvstx_handle_t other{last_freed.exchange(h.raw)};
        if (other.raw != 0 && t.lookup(other, &o).status != NVSTX_E_STALE_HANDLE) errors.fetch_add(1);
      }
    });
  }
  for (auto &th : ts) th.join();
  CHECK(errors.load() == 0);
  CHECK(t.live() == 0);
  nvstx_handle_t h{};
  CHECK(make(t, 1, &h).status == NVSTX_OK);  // paired: the table still works after the storm
}

// ---------------------------------------------------------------- build_info, contexts, log_drain
void test_build_info() {
  nvstx_api_v1_t t = table();
  nvstx_build_info_t b;
  std::memset(&b, 0xEE, sizeof b);
  b.hdr.struct_size = sizeof b - 1;
  b.hdr.required_flags = 0;
  nvstx_error_detail_t d = fresh_detail();
  CHECK(t.build_info(&b, &d) == NVSTX_E_INVALID_ARGUMENT && d.message_id == nvstx::msg::kBadStructSize);
  CHECK(t.build_info(nullptr, nullptr) == NVSTX_E_INVALID_ARGUMENT);
  b.hdr.struct_size = sizeof b;
  b.hdr.required_flags = 1;
  CHECK(t.build_info(&b, &d) == NVSTX_E_ABI_MISMATCH && d.message_id == nvstx::msg::kUnknownRequiredFlag);
  b.hdr.required_flags = 0;
  CHECK(t.build_info(&b, &d) == NVSTX_OK);  // paired
  CHECK(b.hdr.struct_size == sizeof b && b.abi_major == 1 && b.abi_minor == 1);  // ABI 1.1 (S0.9 task 3)
  CHECK((b.build_flags & NVSTX_BUILD_NULL_BACKEND) != 0);
#ifdef NVSTX_FAULT_INJECTION
  CHECK((b.build_flags & NVSTX_BUILD_FAULT_INJECTION) != 0);  // FI builds say so (production rejects them)
#else
  CHECK((b.build_flags & NVSTX_BUILD_FAULT_INJECTION) == 0);
#endif
  CHECK(std::strcmp(b.seam_version, "1.0") == 0);
  CHECK(std::strlen(b.vendor_profile) > 0 && std::strlen(b.compiler) > 0);
  bool zero = true;
  for (uint8_t x : b.reserved) zero = zero && x == 0;
  CHECK(zero);
  bool pins_set = false;
  for (uint8_t x : b.vendor_pins_digest) pins_set = pins_set || x != 0;
  CHECK(pins_set);  // vendor-pins.toml digest is always embedded
}

void test_contexts() {
  nvstx::reset_fail_stop_for_tests();
  nvstx_api_v1_t t = table();
  nvstx_handle_t ctx{};
  nvstx_error_detail_t d = fresh_detail();

  CHECK(t.ctx_create(nullptr, &ctx, &d) == NVSTX_E_INVALID_ARGUMENT);
  nvstx_ctx_config_t c = valid_config();
  CHECK(t.ctx_create(&c, nullptr, &d) == NVSTX_E_INVALID_ARGUMENT);
  c.hdr.struct_size = 48;
  CHECK(t.ctx_create(&c, &ctx, &d) == NVSTX_E_INVALID_ARGUMENT && d.message_id == nvstx::msg::kBadStructSize);
  c = valid_config();
  c.hdr.required_flags = 0x8000000000000000ull;
  CHECK(t.ctx_create(&c, &ctx, &d) == NVSTX_E_ABI_MISMATCH);
  c = valid_config();
  c.reserved = 1;
  CHECK(t.ctx_create(&c, &ctx, &d) == NVSTX_E_INVALID_ARGUMENT && d.message_id == nvstx::msg::kReservedNonZero);
  c = valid_config();
  c.max_devices = 0;
  CHECK(t.ctx_create(&c, &ctx, &d) == NVSTX_E_INVALID_ARGUMENT && d.message_id == nvstx::msg::kConfigLimit);
  c = valid_config();
  c.max_regions = 1u << 24;
  CHECK(t.ctx_create(&c, &ctx, &d) == NVSTX_E_INVALID_ARGUMENT && d.message_id == nvstx::msg::kConfigLimit);
  CHECK(ctx.raw == NVSTX_HANDLE_NULL_RAW);  // no rejected call produced a handle

  // Paired positive, then one context per process.
  c = valid_config();
  CHECK(t.ctx_create(&c, &ctx, &d) == NVSTX_OK && ctx.raw != NVSTX_HANDLE_NULL_RAW);
  CHECK(static_cast<uint8_t>(ctx.raw >> 56) == NVSTX_HK_CTX);
  nvstx_handle_t second{};
  CHECK(t.ctx_create(&c, &second, &d) == NVSTX_E_RESOURCE_EXHAUSTED &&
        d.message_id == nvstx::msg::kOneContextPerProcess);

  // log_drain: validated context, zero records in part A.
  uint32_t n = 99;
  nvstx_log_record_t recs[2];
  CHECK(t.log_drain(ctx, recs, 2, &n, &d) == NVSTX_OK && n == 0);
  CHECK(t.log_drain(ctx, recs, 2, nullptr, &d) == NVSTX_E_INVALID_ARGUMENT);
  CHECK(t.log_drain(ctx, nullptr, 2, &n, &d) == NVSTX_E_INVALID_ARGUMENT);
  CHECK(t.log_drain(ctx, nullptr, 0, &n, &d) == NVSTX_OK);
  nvstx_handle_t not_ctx{nvstx::encode_handle(NVSTX_HK_DEV, 0, 1)};
  CHECK(t.log_drain(not_ctx, recs, 2, &n, &d) == NVSTX_E_WRONG_HANDLE_KIND);

  // Fail-stop: only teardown is accepted afterwards.
  nvstx::fail_stop(nvstx::FailScope::Context);
  CHECK(t.log_drain(ctx, recs, 2, &n, &d) == NVSTX_E_INTERNAL && d.message_id == nvstx::msg::kContextFailed);
  CHECK(t.ctx_destroy(ctx, &d) == NVSTX_OK);
  CHECK(t.ctx_create(&c, &second, &d) == NVSTX_E_INTERNAL);
  nvstx::reset_fail_stop_for_tests();

  // The destroyed handle is stale; a new context gets a different handle value.
  CHECK(t.ctx_destroy(ctx, &d) == NVSTX_E_STALE_HANDLE);
  CHECK(d.message_id == nvstx::msg::kStaleHandle && std::strcmp(d.message, "stale handle") == 0);
  CHECK(t.log_drain(ctx, recs, 2, &n, &d) == NVSTX_E_STALE_HANDLE);
  nvstx_handle_t again{};
  CHECK(t.ctx_create(&c, &again, &d) == NVSTX_OK && again.raw != ctx.raw);
  CHECK(t.ctx_destroy(again, &d) == NVSTX_OK);
}

// ---------------------------------------------------------------- unimplemented members
void expect_unsupported(nvstx_status_t with_detail, const nvstx_error_detail_t &d, nvstx_status_t without_detail) {
  CHECK(with_detail == NVSTX_E_UNSUPPORTED && d.message_id == nvstx::msg::kNotImplemented);
  CHECK(without_detail == NVSTX_E_UNSUPPORTED);
}

void test_unimplemented() {
  nvstx_api_v1_t t = table();
  nvstx_handle_t h{nvstx::encode_handle(NVSTX_HK_DEV, 0, 1)}, out{};
  nvstx_error_detail_t d = fresh_detail();
  uint32_t n = 0;
  uint8_t bytes[16] = {};
  nvstx_fence_result_t fr{};
  int32_t fd = -1;
  // Part B1: five members remain unimplemented (export: NIXL task 4; keys: AES-GCM part B2; peers: NIXL task 4).
#define UNSUP(call_d, call_null) expect_unsupported((d = fresh_detail(), call_d), d, call_null)
  UNSUP(t.region_export(h, 0, bytes, sizeof bytes, &n, &d), t.region_export(h, 0, bytes, sizeof bytes, &n, nullptr));
  UNSUP(t.key_create(h, 0, bytes, sizeof bytes, 0, &out, &d), t.key_create(h, 0, bytes, sizeof bytes, 0, &out, nullptr));
  UNSUP(t.key_destroy(h, &d), t.key_destroy(h, nullptr));
  UNSUP(t.peer_load(h, bytes, sizeof bytes, 0, &out, &d), t.peer_load(h, bytes, sizeof bytes, 0, &out, nullptr));
  UNSUP(t.peer_unload(h, &d), t.peer_unload(h, nullptr));
#undef UNSUP
  // Without a context, every handle-taking member returns a bounded status (no crash, NULL detail tolerated).
  nvstx_handle_t ctx_forged{nvstx::encode_handle(NVSTX_HK_CTX, 0, 7)};
  nvstx_handle_t eng{nvstx::encode_handle(NVSTX_HK_ENGINE, 0, 1)}, task{nvstx::encode_handle(NVSTX_HK_TASK, 0, 1)};
  nvstx_handle_t reg{nvstx::encode_handle(NVSTX_HK_REGION, 0, 1)};
  CHECK(t.dev_enumerate(ctx_forged, nullptr, 0, nullptr, 0, &n, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.dev_open(ctx_forged, nullptr, 0, &out, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.dev_capabilities(h, nullptr, 0, &n, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.dev_counters(h, nullptr, 0, &n, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.dev_fence(h, &fr, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.dev_close(h, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.region_register(h, bytes, sizeof bytes, 1, 0, &out, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.region_deregister(reg, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.region_rekey(reg, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.region_relabel(reg, 1, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.engine_open(h, NVSTX_ENGINE_DOCA_DMA, nullptr, &out, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.engine_close(eng, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.submit(eng, nullptr, &out, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.poll(eng, nullptr, 0, &n, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.event_fd(eng, &fd, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.cancel(task, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.engine_fence(eng, NVSTX_FENCE_MODE_DRAIN, &fr, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.log_drain(ctx_forged, nullptr, 0, &n, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(t.debug_snapshot(ctx_forged, bytes, sizeof bytes, &n, nullptr) == NVSTX_E_STALE_HANDLE);
  CHECK(out.raw == NVSTX_HANDLE_NULL_RAW && fd == -1);  // nothing was produced
}

}  // namespace

int main() {
  test_query_api();
  test_detail_fill();
  test_guard();
  test_handle_validation_order();
  test_handle_fifo();
  test_handle_generation_exhaustion();
  test_handle_concurrency();
  test_build_info();
  test_contexts();
  test_unimplemented();
  std::printf("unit_tests cases=%d failures=%d\n", g_cases, g_failures);
  if (g_cases == 0) return 2;  // NO DATA
  return g_failures == 0 ? 0 : 1;
}
