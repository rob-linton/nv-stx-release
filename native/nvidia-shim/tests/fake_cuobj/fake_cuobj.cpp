// Test-only fake cuObject server (see fake_cuobj.hpp). Single-threaded, like the tests that drive it.
#include "fake_cuobj.hpp"

#include <cuobjserver.h>

#include <cerrno>
#include <deque>
#include <stdexcept>

// The library's opaque buffer handle (incomplete in cuobjserver.h): the fake's own definition.
struct rdma_buffer {
  size_t entries = 0;
  size_t bytes = 0;
};

struct cuObjServer::Impl {
  uint16_t channel = INVALID_CHANNEL_ID;
};

namespace fake_cuobj {
namespace {

struct Event {
  void *handle;
  ssize_t status;
};

Controls g_controls;
std::vector<Call> g_calls;
std::deque<Event> g_events;
int g_buffers = 0, g_servers = 0, g_channels = 0, g_polls = 0, g_last_max = 0;

}  // namespace

Controls &controls() noexcept { return g_controls; }
void reset() noexcept {
  g_controls = Controls{};
  g_calls.clear();
  g_events.clear();
  g_polls = 0;
  g_last_max = 0;
}
std::vector<Call> &calls() noexcept { return g_calls; }
void complete(void *handle, ssize_t status) { g_events.push_back(Event{handle, status}); }
int live_buffers() noexcept { return g_buffers; }
int live_servers() noexcept { return g_servers; }
int live_channels() noexcept { return g_channels; }
int polls() noexcept { return g_polls; }
int last_poll_max() noexcept { return g_last_max; }

}  // namespace fake_cuobj

using fake_cuobj::g_buffers;
using fake_cuobj::g_calls;
using fake_cuobj::g_channels;
using fake_cuobj::g_controls;
using fake_cuobj::g_events;
using fake_cuobj::g_last_max;
using fake_cuobj::g_polls;
using fake_cuobj::g_servers;

cuObjServer::cuObjServer(const char *, unsigned short, unsigned) : _impl(nullptr) {
  if (g_controls.throw_in_ctor) throw std::runtime_error("fake cuObjServer: constructor failure");
  _impl = new Impl;
  ++g_servers;
}

cuObjServer::~cuObjServer() {
  delete _impl;
  --g_servers;
}

bool cuObjServer::isConnected() { return g_controls.connected; }

uint16_t cuObjServer::allocateChannelId() {
  if (g_controls.channel == static_cast<uint16_t>(INVALID_CHANNEL_ID)) return g_controls.channel;
  _impl->channel = g_controls.channel;
  ++g_channels;
  return g_controls.channel;
}

void cuObjServer::freeChannelId(uint16_t) { --g_channels; }

struct rdma_buffer *cuObjServer::registerBuffer(void *, size_t size) {
  if (g_controls.register_fails) return nullptr;
  ++g_buffers;
  return new rdma_buffer{1, size};
}

struct rdma_buffer *cuObjServer::registerBuffer(std::vector<cuObjScatterGatherEntry_t> sglist) {
  if (g_controls.register_fails || sglist.empty() || sglist.size() > 10) return nullptr;  // "10 is the maximum"
  size_t bytes = 0;
  for (const cuObjScatterGatherEntry_t &e : sglist) bytes += e.size;
  ++g_buffers;
  return new rdma_buffer{sglist.size(), bytes};
}

void cuObjServer::deRegisterBuffer(struct rdma_buffer *b) {
  if (b == nullptr) return;
  delete b;
  --g_buffers;
}

namespace {
ssize_t record(bool get, struct rdma_buffer *b, uint64_t remote, size_t size, const std::string &descr,
               uint16_t channel, uint64_t local_offset, ibv_wc_status *status, void *handle) {
  if (g_controls.submit_throws) throw std::runtime_error("fake cuObjServer: submit failure");
  fake_cuobj::Call c;
  c.get = get;
  c.remote = remote;
  c.size = size;
  c.descr = descr;
  c.channel = channel;
  c.local_offset = local_offset;
  c.status_ptr = status != nullptr;
  c.handle = handle;
  c.entries = b != nullptr ? b->entries : 0;
  c.reg_bytes = b != nullptr ? b->bytes : 0;
  g_calls.push_back(c);
  return g_controls.submit_rc;
}
}  // namespace

ssize_t cuObjServer::handleGetObject(const std::string &, struct rdma_buffer *b, uint64_t remote, size_t size,
                                     const std::string &descr, uint16_t channel, uint64_t local_offset,
                                     ibv_wc_status *status, void *handle) {
  return record(true, b, remote, size, descr, channel, local_offset, status, handle);
}

ssize_t cuObjServer::handlePutObject(const std::string &, struct rdma_buffer *b, uint64_t remote, size_t size,
                                     const std::string &descr, uint16_t channel, uint64_t local_offset,
                                     ibv_wc_status *status, void *handle) {
  return record(false, b, remote, size, descr, channel, local_offset, status, handle);
}

// The documented poll(): up to min(max_events, 16) events; a failed completion makes it return -EIO with the
// entries processed before it filled (and, with eio_fills_failed, the failed entry too).
int cuObjServer::poll(cuObjAsyncEvent_t *events, int max_events, uint16_t channel) {
  ++g_polls;
  g_last_max = max_events;
  if (g_controls.poll_rc != 1) return g_controls.poll_rc;
  if (events == nullptr || channel != _impl->channel) return -EINVAL;
  const int cap = max_events > 16 ? 16 : max_events;
  int n = 0;
  while (n < cap && !g_events.empty()) {
    const fake_cuobj::Event e = g_events.front();
    g_events.pop_front();
    if (e.status != static_cast<ssize_t>(IBV_WC_SUCCESS)) {
      if (g_controls.eio_fills_failed) events[n] = cuObjAsyncEvent_t{e.handle, e.status};
      return -EIO;
    }
    events[n++] = cuObjAsyncEvent_t{e.handle, e.status};
  }
  return n;
}
