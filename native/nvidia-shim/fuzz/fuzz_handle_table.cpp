// libFuzzer target (SEAM-10 §3.19 `fuzz_handle_table`; part B3a, plan E10): create/destroy/lookup sequences on a
// small table, including forged handles. A shadow model checks every answer: a live handle resolves to its object;
// a destroyed, forged or wrong-kind handle never does (generations are never reused, F48).
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

#include "handles.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  constexpr uint8_t kKind = 3;
  nvstx::HandleTable<int> t(kKind, 8);
  struct Live {
    nvstx_handle_t h;
    int v;
  };
  std::vector<Live> live;
  std::vector<nvstx_handle_t> dead;
  int next = 1;
  for (size_t i = 0; i + 1 < size; i += 2) {
    const uint8_t op = data[i] % 4, arg = data[i + 1];
    if (op == 0) {
      nvstx_handle_t h{};
      if (t.create(std::make_shared<int>(next), &h).status == NVSTX_OK) live.push_back({h, next++});
    } else if (op == 1 && !live.empty()) {
      const size_t j = arg % live.size();
      if (t.destroy(live[j].h).status != NVSTX_OK) std::abort();
      dead.push_back(live[j].h);
      live.erase(live.begin() + static_cast<long>(j));
    } else if (op == 2) {
      for (const Live &l : live) {
        std::shared_ptr<int> o;
        if (t.lookup(l.h, &o).status != NVSTX_OK || !o || *o != l.v) std::abort();
      }
      for (const nvstx_handle_t &h : dead) {
        std::shared_ptr<int> o;
        if (t.lookup(h, &o).status == NVSTX_OK) std::abort();  // a stale handle never resolves
      }
    } else {
      // A forged handle: arbitrary bits. It may only resolve if it equals a live handle exactly.
      nvstx_handle_t f;
      uint64_t raw = 0;
      std::memcpy(&raw, data + i, size - i >= 8 ? 8 : size - i);
      f.raw = raw;
      std::shared_ptr<int> o;
      if (t.lookup(f, &o).status == NVSTX_OK) {
        bool is_live = false;
        for (const Live &l : live) is_live = is_live || l.h.raw == f.raw;
        if (!is_live) std::abort();
      }
    }
  }
  return 0;
}
