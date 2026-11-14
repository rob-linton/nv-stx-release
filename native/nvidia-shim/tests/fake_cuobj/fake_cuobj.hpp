// Test-only fake cuObject server (S0.9 task 3): defines the members of the pinned cuobjserver.h class cuObjServer that
// src/backend_cuobj.cpp calls, with controls for the tests. Never linked into the shim library (CMakeLists.txt builds
// it into nvstx_cuobj_backend_tests only). It models the documented API (cuObjServer API v2.0.0), not the vendor's
// behaviour: results from it are control-flow evidence, never vendor evidence.
#pragma once
#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace fake_cuobj {

struct Controls {
  bool connected = true;          // isConnected()
  bool throw_in_ctor = false;     // the constructor throws std::runtime_error
  uint16_t channel = 3;           // what allocateChannelId() returns (UINT16_MAX = none free)
  bool register_fails = false;    // registerBuffer returns nullptr
  ssize_t submit_rc = 0;          // what handleGetObject/handlePutObject return (0 = async submission accepted)
  bool submit_throws = false;     // handleGetObject/handlePutObject throw
  int poll_rc = 1;                // 1 = model the documented poll(); any other value is returned as is (no event)
  bool eio_fills_failed = true;   // on a failed completion, poll() fills its entry before returning -EIO
};

struct Call {
  bool get = false;  // handleGetObject (PUSH) or handlePutObject (PULL)
  uint64_t remote = 0;
  size_t size = 0;
  std::string descr;
  uint16_t channel = 0;
  uint64_t local_offset = 0;
  bool status_ptr = false;  // a non-null ibv_wc_status* was passed
  void *handle = nullptr;
  size_t entries = 0;   // entries of the registered buffer
  size_t reg_bytes = 0; // bytes of the registered buffer
};

Controls &controls() noexcept;
void reset() noexcept;
std::vector<Call> &calls() noexcept;
void complete(void *handle, ssize_t status);  // queues one completion event for poll()
int live_buffers() noexcept;     // registered and not deregistered
int live_servers() noexcept;     // constructed and not destroyed
int live_channels() noexcept;    // allocated and not freed
int polls() noexcept;            // poll() calls
int last_poll_max() noexcept;    // max_events of the last poll()

}  // namespace fake_cuobj
