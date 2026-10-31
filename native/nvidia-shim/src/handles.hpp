// Generational handle tables (SEAM-10 §3.4; OD-FFI-02).
//
// raw = kind(8) | slot(24) | generation(32); raw == 0 is NVSTX_HANDLE_NULL.
//
// SEAM-10 INV-FFI-04: a stale or forged handle yields a bounded status, never undefined behaviour.
// Generation exhaustion follows M0 §11 F48 (applied by operator decision, 31 October 2026 (D22)), which sequences
// this rule into WP-M0-09 task 1 and its record into SEAM-10 §3.4 before the task 7 freeze (pending SEAM-10 0.2):
//   - issued generations are 1..=0xFFFFFFFE; on free the generation increments; a slot that reaches 0xFFFFFFFF is
//     retired permanently and never reissued (no wrap, so no handle value is ever reused for another object);
//   - retired slots count against capacity; a full table with retired slots reports kHandleCapacityRetired;
//   - free lists are FIFO, so a freed slot is reused as late as possible;
//   - validation order: raw == 0 -> INVALID_ARGUMENT; kind mismatch -> WRONG_HANDLE_KIND; slot out of range, not
//     live, or generation mismatch (including a double destroy) -> STALE_HANDLE.
//
// Objects are held by std::shared_ptr (part B1, plan N2): lookup() returns a reference that keeps the object alive
// while the caller uses it, so a concurrent destroy() can never free an object under its user. destroy() removes the
// table's reference under the lock and lets the last reference go after the lock is released, so no object
// destructor ever runs while a table mutex is held.
#pragma once
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include "messages.hpp"
#include "nvstx_nvidia_shim.h"

namespace nvstx {

constexpr uint32_t kGenerationFirst = 1;
constexpr uint32_t kGenerationRetired = 0xFFFFFFFFu;
constexpr uint32_t kMaxSlots = (1u << 24) - 1;

struct HandleResult {
  nvstx_status_t status;
  uint32_t message_id;
};

inline uint64_t encode_handle(uint8_t kind, uint32_t slot, uint32_t generation) noexcept {
  return (uint64_t{kind} << 56) | (uint64_t{slot & 0xFFFFFFu} << 32) | uint64_t{generation};
}

template <class T>
class HandleTable {
 public:
  HandleTable(uint8_t kind, uint32_t capacity) : kind_(kind), capacity_(capacity > kMaxSlots ? kMaxSlots : capacity) {}

  // Takes a reference to `obj` and returns a new handle. Allocation failures surface as std::bad_alloc, which the
  // caller's guard maps to NVSTX_E_NO_MEMORY; on any failure the table is unchanged.
  HandleResult create(std::shared_ptr<T> obj, nvstx_handle_t *out) {
    std::lock_guard<std::mutex> lock(mu_);
    uint32_t slot;
    if (!free_.empty()) {
      slot = free_.front();
      free_.pop_front();
    } else if (slots_.size() < capacity_) {
      slot = static_cast<uint32_t>(slots_.size());
      slots_.push_back(Slot{kGenerationFirst, State::Free, nullptr});
    } else {
      return {NVSTX_E_RESOURCE_EXHAUSTED, retired_ > 0 ? msg::kHandleCapacityRetired : msg::kHandleTableFull};
    }
    Slot &s = slots_[slot];
    s.state = State::Live;
    s.obj = std::move(obj);
    ++live_;
    out->raw = encode_handle(kind_, slot, s.generation);
    return {NVSTX_OK, msg::kNone};
  }

  // Resolves a handle to a counted reference (valid however long the caller keeps it).
  HandleResult lookup(nvstx_handle_t h, std::shared_ptr<T> *out) const {
    std::lock_guard<std::mutex> lock(mu_);
    uint32_t slot;
    const HandleResult r = validate_locked(h, &slot);
    if (r.status != NVSTX_OK) return r;
    *out = slots_[slot].obj;
    return r;
  }

  // Frees the slot. The generation increments; a slot reaching 0xFFFFFFFF retires (F48) instead of re-entering the
  // free list. The removed reference is released after the lock (destructors never run under the table mutex).
  HandleResult destroy(nvstx_handle_t h) {
    std::shared_ptr<T> released;
    {
      std::lock_guard<std::mutex> lock(mu_);
      uint32_t slot;
      const HandleResult r = validate_locked(h, &slot);
      if (r.status != NVSTX_OK) return r;
      Slot &s = slots_[slot];
      released = std::move(s.obj);
      --live_;
      s.generation += 1;
      if (s.generation == kGenerationRetired) {
        s.state = State::Retired;
        ++retired_;
      } else {
        s.state = State::Free;
        free_.push_back(slot);  // FIFO: reused as late as possible
      }
    }
    return {NVSTX_OK, msg::kNone};
  }

  // Calls fn(handle, object) for every live object, holding the table lock (fn must not call back into this table).
  template <class F>
  void for_each(F &&fn) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (uint32_t i = 0; i < slots_.size(); ++i)
      if (slots_[i].state == State::Live) fn(nvstx_handle_t{encode_handle(kind_, i, slots_[i].generation)}, *slots_[i].obj);
  }

  uint32_t live() const {
    std::lock_guard<std::mutex> lock(mu_);
    return live_;
  }
  uint32_t retired() const {
    std::lock_guard<std::mutex> lock(mu_);
    return retired_;
  }
  uint32_t capacity() const { return capacity_; }
  uint8_t kind() const { return kind_; }

#ifdef NVSTX_SHIM_TESTING
  // Test hook (unit-test builds only, never in the shared library): sets the generation of a free or unused slot so
  // the 2^32 boundary can be reached without 4 billion frees (CT-FFI-06, F48).
  void test_seed_generation(uint32_t slot, uint32_t generation) {
    std::lock_guard<std::mutex> lock(mu_);
    while (slots_.size() <= slot && slots_.size() < capacity_) {
      free_.push_back(static_cast<uint32_t>(slots_.size()));
      slots_.push_back(Slot{kGenerationFirst, State::Free, nullptr});
    }
    if (slot < slots_.size() && slots_[slot].state == State::Free) slots_[slot].generation = generation;
  }
#endif

 private:
  enum class State : uint8_t { Free, Live, Retired };
  struct Slot {
    uint32_t generation;
    State state;
    std::shared_ptr<T> obj;
  };

  HandleResult validate_locked(nvstx_handle_t h, uint32_t *slot_out) const {
    if (h.raw == NVSTX_HANDLE_NULL_RAW) return {NVSTX_E_INVALID_ARGUMENT, msg::kNullHandle};
    const uint8_t kind = static_cast<uint8_t>(h.raw >> 56);
    if (kind != kind_) return {NVSTX_E_WRONG_HANDLE_KIND, msg::kWrongHandleKind};
    const uint32_t slot = static_cast<uint32_t>((h.raw >> 32) & 0xFFFFFFu);
    const uint32_t generation = static_cast<uint32_t>(h.raw & 0xFFFFFFFFu);
    if (slot >= slots_.size()) return {NVSTX_E_STALE_HANDLE, msg::kStaleHandle};
    const Slot &s = slots_[slot];
    if (s.state != State::Live || s.generation != generation) return {NVSTX_E_STALE_HANDLE, msg::kStaleHandle};
    *slot_out = slot;
    return {NVSTX_OK, msg::kNone};
  }

  const uint8_t kind_;
  const uint32_t capacity_;
  mutable std::mutex mu_;
  std::vector<Slot> slots_;
  std::deque<uint32_t> free_;
  uint32_t live_ = 0;
  uint32_t retired_ = 0;
};

}  // namespace nvstx
