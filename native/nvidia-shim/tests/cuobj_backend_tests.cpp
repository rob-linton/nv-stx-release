// S0.9 task 3: the cuObject server glue (src/backend_cuobj.cpp) against the test-only fake cuObjServer
// (tests/fake_cuobj/). It drives the backend hooks directly with hand-built Engine and Task objects, as engine.cpp
// would after validation. Evidence class: SIMULATED control flow (the fake models the documented API, never the
// vendor's behaviour). Every refusal is paired with the accepted case. A run with zero cases exits 2 (NO DATA).
// CT IDs: CT-FFI-09 (one completion, QUIESCED only with proof), CT-FFI-21 (glue half: one registration per task,
// <= 10 entries), CT-FFI-35 (glue half: buffers live until the vendor's completion).
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "backend_cuobj.hpp"
#include "cuobj.hpp"
#include "fake_cuobj.hpp"
#include "nvstx_nvidia_shim.h"

#include <cuobjserver.h>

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

using nvstx::Done;
using nvstx::Engine;
using nvstx::RangeRef;
using nvstx::Region;
using nvstx::Task;
namespace cb = nvstx::cuobj_backend;

constexpr uint32_t RW = NVSTX_ACCESS_LOCAL_READ | NVSTX_ACCESS_LOCAL_WRITE;
const std::string kToken = "00007f0000001000:00100000:0000abcd:0000:00c0de:0:00000000000000000000000000000000";

struct Bed {
  std::shared_ptr<nvstx::Device> dev = std::make_shared<nvstx::Device>();
  Engine e;
  std::vector<uint8_t> mem = std::vector<uint8_t>(4096);
  std::shared_ptr<Region> region;
  explicit Bed(uint16_t family = NVSTX_ENDPOINT_IPV4) {
    dev->index = 0;
    e.dev = dev;
    e.kind = NVSTX_ENGINE_CUOBJ_SERVER;
    e.max_outstanding = 8;
    e.endpoint_family = family;
    e.endpoint_port = 4242;
    if (family == NVSTX_ENDPOINT_IPV4) {
      const uint8_t a[4] = {192, 0, 2, 7};
      std::memcpy(e.endpoint_addr, a, sizeof a);
    } else {
      e.endpoint_addr[0] = 0xfd;
      e.endpoint_addr[15] = 1;
    }
    region = std::make_shared<Region>(dev, mem.data(), mem.size(), RW, 1);
  }
  // A validated task, as engine.cpp's validate_cuobj leaves it.
  std::unique_ptr<Task> task(uint32_t op, std::vector<std::pair<uint64_t, uint64_t>> ranges, uint64_t corr = 1) {
    auto t = std::make_unique<Task>();
    t->op_kind = op;
    t->correlation_id = corr;
    uint64_t total = 0;
    for (const auto &r : ranges) {
      RangeRef rr{region, r.first, r.second};
      (op == NVSTX_OP_CUOBJ_PUSH ? t->src : t->dst).push_back(rr);
      total += r.second;
    }
    t->cuobj_token = kToken;
    t->cuobj_remote = 0x00007f0000001000ull + 64;
    t->expected_bytes = total;
    return t;
  }
};

uint32_t progress(Engine &e, Done *out, uint32_t cap = 16) { return cb::progress(e, out, cap); }

// ---------------------------------------------------------------- engine open and close
void test_open_and_close() {
  fake_cuobj::reset();
  {
    Bed b;
    fake_cuobj::controls().connected = false;  // a failed session start still constructs (API §1.4)
    CHECK(cb::engine_open(b.e) == NVSTX_E_DEVICE_ERROR);
    CHECK(b.e.open_why != nullptr && b.e.open_component == NVSTX_VC_CUOBJ && b.e.backend_state == nullptr);
    CHECK(fake_cuobj::live_servers() == 0 && fake_cuobj::live_channels() == 0);  // nothing left behind
  }
  fake_cuobj::reset();
  {
    Bed b;
    fake_cuobj::controls().throw_in_ctor = true;  // a vendor exception never escapes the noexcept hook
    CHECK(cb::engine_open(b.e) == NVSTX_E_DEVICE_ERROR && fake_cuobj::live_servers() == 0);
  }
  fake_cuobj::reset();
  {
    Bed b;
    fake_cuobj::controls().channel = UINT16_MAX;  // INVALID_CHANNEL_ID
    CHECK(cb::engine_open(b.e) == NVSTX_E_RESOURCE_EXHAUSTED && fake_cuobj::live_servers() == 0);
  }
  fake_cuobj::reset();
  {
    // Paired positive, IPv4 and IPv6: one server and one channel per engine, both gone at close.
    Bed b;
    CHECK(cb::engine_open(b.e) == NVSTX_OK && b.e.backend_state != nullptr);
    CHECK(fake_cuobj::live_servers() == 1 && fake_cuobj::live_channels() == 1);
    cb::engine_close(b.e);
    CHECK(fake_cuobj::live_servers() == 0 && fake_cuobj::live_channels() == 0 && b.e.backend_state == nullptr);
    Bed b6(NVSTX_ENDPOINT_IPV6);
    CHECK(cb::engine_open(b6.e) == NVSTX_OK);
    cb::engine_close(b6.e);
    CHECK(fake_cuobj::live_servers() == 0);
  }
}

// ---------------------------------------------------------------- the success path: PUSH and PULL
void test_push_and_pull() {
  fake_cuobj::reset();
  Bed b;
  CHECK(cb::engine_open(b.e) == NVSTX_OK);
  Done out[16];
  // PUSH = handleGetObject (RDMA WRITE to the client) of one local range.
  auto push = b.task(NVSTX_OP_CUOBJ_PUSH, {{128, 1000}});
  CHECK(cb::submit(b.e, *push) == NVSTX_OK);
  CHECK(fake_cuobj::calls().size() == 1);
  const fake_cuobj::Call c = fake_cuobj::calls()[0];
  CHECK(c.get && c.remote == push->cuobj_remote && c.size == 1000 && c.descr == kToken && c.channel == 3);
  CHECK(c.local_offset == 0 && !c.status_ptr && c.handle != nullptr && c.entries == 1 && c.reg_bytes == 1000);
  CHECK(fake_cuobj::live_buffers() == 1);
  // No event yet: nothing is reported, and the buffer stays registered (SEAM-10 INV-FFI-06).
  CHECK(progress(b.e, out) == 0 && fake_cuobj::live_buffers() == 1);
  fake_cuobj::complete(c.handle, IBV_WC_SUCCESS);
  CHECK(progress(b.e, out) == 1);
  CHECK(out[0].task == push.get() && out[0].status == NVSTX_OK && out[0].quiesced && out[0].produced == 1000);
  CHECK(out[0].vendor_component == NVSTX_VC_CUOBJ && fake_cuobj::live_buffers() == 0);  // deregistered after it

  // PULL = handlePutObject (RDMA READ from the client) into three local ranges: one scatter-gather registration.
  auto pull = b.task(NVSTX_OP_CUOBJ_PULL, {{0, 100}, {512, 200}, {2048, 300}}, 2);
  CHECK(cb::submit(b.e, *pull) == NVSTX_OK);
  CHECK(fake_cuobj::calls().size() == 2);
  const fake_cuobj::Call p = fake_cuobj::calls()[1];
  CHECK(!p.get && p.size == 600 && p.entries == 3 && p.reg_bytes == 600 && p.handle != nullptr);
  fake_cuobj::complete(p.handle, IBV_WC_SUCCESS);
  CHECK(progress(b.e, out) == 1 && out[0].task == pull.get() && out[0].status == NVSTX_OK && out[0].quiesced);
  CHECK(fake_cuobj::live_buffers() == 0);

  // poll() is asked for at most 16 events (its documented cap), and never more than the caller's room.
  auto t3 = b.task(NVSTX_OP_CUOBJ_PUSH, {{0, 10}}, 3);
  CHECK(cb::submit(b.e, *t3) == NVSTX_OK);
  Done many[40];
  CHECK(progress(b.e, many, 40) == 0 && fake_cuobj::last_poll_max() == 16);
  CHECK(progress(b.e, many, 2) == 0 && fake_cuobj::last_poll_max() == 2);
  // An event whose handle is not one of this engine's submissions is ignored (never dereferenced).
  int stranger = 0;
  fake_cuobj::complete(&stranger, IBV_WC_SUCCESS);
  CHECK(progress(b.e, out) == 0);
  fake_cuobj::complete(fake_cuobj::calls()[2].handle, IBV_WC_SUCCESS);
  CHECK(progress(b.e, out) == 1 && out[0].task == t3.get() && out[0].status == NVSTX_OK);
  cb::engine_close(b.e);
  CHECK(fake_cuobj::live_servers() == 0 && fake_cuobj::live_buffers() == 0);
}

// ---------------------------------------------------------------- refusals before the vendor saw the task
void test_refused_before_submission() {
  fake_cuobj::reset();
  Bed b;
  CHECK(cb::engine_open(b.e) == NVSTX_OK);
  fake_cuobj::controls().register_fails = true;  // registration failed: no vendor call, nothing held
  auto t = b.task(NVSTX_OP_CUOBJ_PUSH, {{0, 64}});
  CHECK(cb::submit(b.e, *t) == NVSTX_E_DEVICE_ERROR && fake_cuobj::calls().empty() && fake_cuobj::live_buffers() == 0);
  fake_cuobj::controls().register_fails = false;
  fake_cuobj::controls().submit_rc = -EPROTO;  // the vendor refused the descriptor before submitting anything
  CHECK(cb::submit(b.e, *t) == NVSTX_E_REMOTE_ERROR && fake_cuobj::live_buffers() == 0);
  CHECK(progress(b.e, nullptr, 0) == 0);
  // Paired positive: the same task is accepted once the vendor takes it.
  fake_cuobj::controls().submit_rc = 0;
  CHECK(cb::submit(b.e, *t) == NVSTX_OK && fake_cuobj::live_buffers() == 1);
  fake_cuobj::complete(fake_cuobj::calls().back().handle, IBV_WC_SUCCESS);
  Done out[4];
  CHECK(progress(b.e, out, 4) == 1 && out[0].status == NVSTX_OK && out[0].quiesced);
  // A task of another engine kind's op is not this backend's.
  auto other = b.task(NVSTX_OP_DMA_COPY, {{0, 64}});
  CHECK(cb::submit(b.e, *other) == NVSTX_E_UNSUPPORTED);
  cb::engine_close(b.e);
  CHECK(fake_cuobj::live_servers() == 0 && fake_cuobj::live_buffers() == 0);
}

// ---------------------------------------------------------------- failures without proof (memory kept on purpose)
void test_error_completion_not_quiesced() {
  fake_cuobj::reset();
  Bed b;
  CHECK(cb::engine_open(b.e) == NVSTX_OK);
  Done out[16];
  // A remote-side error completion (a forged rkey reads as REM_ACCESS_ERR): REMOTE_ERROR, never QUIESCED while
  // fence_proof is qualify-in-M0 (SEAM-10 INV-FFI-08), and the buffer stays registered.
  auto t = b.task(NVSTX_OP_CUOBJ_PUSH, {{0, 64}});
  CHECK(cb::submit(b.e, *t) == NVSTX_OK);
  fake_cuobj::complete(fake_cuobj::calls().back().handle, IBV_WC_REM_ACCESS_ERR);
  CHECK(progress(b.e, out) == 1);
  CHECK(out[0].task == t.get() && out[0].status == NVSTX_E_REMOTE_ERROR && !out[0].quiesced);
  CHECK(out[0].vendor_code == static_cast<int64_t>(IBV_WC_REM_ACCESS_ERR) && fake_cuobj::live_buffers() == 1);
  // A local error completion is DEVICE_ERROR, also without QUIESCED.
  auto t2 = b.task(NVSTX_OP_CUOBJ_PULL, {{0, 64}}, 2);
  CHECK(cb::submit(b.e, *t2) == NVSTX_OK);
  fake_cuobj::complete(fake_cuobj::calls().back().handle, IBV_WC_LOC_PROT_ERR);
  CHECK(progress(b.e, out) == 1 && out[0].status == NVSTX_E_DEVICE_ERROR && !out[0].quiesced);
  // poll() returned -EIO: a success processed before the failure is still reported; a failure the vendor did not
  // fill stays in the device (a later fence quarantines it), it is never guessed.
  fake_cuobj::controls().eio_fills_failed = false;
  auto ok = b.task(NVSTX_OP_CUOBJ_PUSH, {{0, 32}}, 3);
  auto lost = b.task(NVSTX_OP_CUOBJ_PUSH, {{64, 32}}, 4);
  CHECK(cb::submit(b.e, *ok) == NVSTX_OK && cb::submit(b.e, *lost) == NVSTX_OK);
  const size_t k = fake_cuobj::calls().size();
  fake_cuobj::complete(fake_cuobj::calls()[k - 2].handle, IBV_WC_SUCCESS);
  fake_cuobj::complete(fake_cuobj::calls()[k - 1].handle, IBV_WC_REM_OP_ERR);
  CHECK(progress(b.e, out) == 1 && out[0].task == ok.get() && out[0].status == NVSTX_OK && out[0].quiesced);
  CHECK(progress(b.e, out) == 0);  // the unfilled failure is not invented
  // Submit -EIO: pre-submission and submission failures look alike, so the task is failed without QUIESCED and its
  // buffer kept; the vendor's later event for it reports nothing a second time.
  fake_cuobj::controls().submit_rc = -EIO;
  auto eio = b.task(NVSTX_OP_CUOBJ_PULL, {{0, 16}}, 5);
  CHECK(cb::submit(b.e, *eio) == NVSTX_OK);
  CHECK(progress(b.e, out) == 1 && out[0].task == eio.get() && out[0].status == NVSTX_E_DEVICE_ERROR);
  CHECK(!out[0].quiesced && out[0].vendor_code == -EIO);
  fake_cuobj::controls().submit_rc = 0;
  fake_cuobj::complete(fake_cuobj::calls().back().handle, IBV_WC_SUCCESS);
  CHECK(progress(b.e, out) == 0);  // exactly one completion per accepted task (INV-FFI-10)
  // A throwing submit is the same unproven failure.
  fake_cuobj::controls().submit_throws = true;
  auto thr = b.task(NVSTX_OP_CUOBJ_PUSH, {{0, 16}}, 6);
  CHECK(cb::submit(b.e, *thr) == NVSTX_OK);
  CHECK(progress(b.e, out) == 1 && out[0].task == thr.get() && !out[0].quiesced);
  fake_cuobj::controls().submit_throws = false;
  // -ENODEV from poll(): the device is gone; the engine fail-stops and nothing is reported.
  auto gone = b.task(NVSTX_OP_CUOBJ_PUSH, {{0, 16}}, 7);
  CHECK(cb::submit(b.e, *gone) == NVSTX_OK);
  fake_cuobj::controls().poll_rc = -ENODEV;
  CHECK(!b.e.failed.load() && progress(b.e, out) == 0 && b.e.failed.load());
  // With tasks the vendor never finished, close keeps the server and their buffers (never freed while in use).
  const int servers = fake_cuobj::live_servers();
  cb::engine_close(b.e);
  CHECK(servers == 1 && fake_cuobj::live_servers() == 1 && fake_cuobj::live_buffers() > 0);
}

}  // namespace

int main() {
  test_open_and_close();
  test_push_and_pull();
  test_refused_before_submission();
  // This case keeps memory on purpose (the contract: nothing the device may still use is freed), so LeakSanitizer
  // ignores allocations made inside it only; the cases above run with leak detection on.
#ifdef NVSTX_TEST_LSAN
  __lsan_disable();
#endif
  test_error_completion_not_quiesced();
#ifdef NVSTX_TEST_LSAN
  __lsan_enable();
#endif
  std::printf("cuobj_backend_tests cases=%d failures=%d (SIMULATED: fake cuObjServer)\n", g_cases, g_failures);
  if (g_cases == 0) return 2;
  return g_failures == 0 ? 0 : 1;
}
