// Fault injection plan (see fault.hpp).
#include "fault.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <stdexcept>

namespace nvstx::fault {
namespace {

struct Entry {
  Action action = Action::None;
  uint32_t nth = 0;   // 0: every hit
  uint32_t hits = 0;
};

std::mutex g_mu;
Entry g_plan[static_cast<size_t>(Point::kCount)];

[[maybe_unused]] bool match(const char *s, size_t n, const char *word) noexcept {
  return std::strlen(word) == n && std::strncmp(s, word, n) == 0;
}

[[maybe_unused]] bool parse_point(const char *s, size_t n, Point *p) noexcept {
  if (match(s, n, "dev_open")) *p = Point::DevOpen;
  else if (match(s, n, "engine_open")) *p = Point::EngineOpen;
  else if (match(s, n, "submit")) *p = Point::Submit;
  else if (match(s, n, "execute")) *p = Point::Execute;
  else if (match(s, n, "complete")) *p = Point::Complete;
  else return false;
  return true;
}

[[maybe_unused]] bool parse_action(const char *s, size_t n, Action *a) noexcept {
  if (match(s, n, "throw_runtime")) *a = Action::ThrowRuntime;
  else if (match(s, n, "throw_bad_alloc")) *a = Action::ThrowBadAlloc;
  else if (match(s, n, "throw_other")) *a = Action::ThrowOther;
  else if (match(s, n, "vendor_error")) *a = Action::VendorError;
  else if (match(s, n, "drop_completion")) *a = Action::DropCompletion;
  else if (match(s, n, "withhold_quiesced")) *a = Action::WithholdQuiesced;
  else if (match(s, n, "delay")) *a = Action::Delay;
  else return false;
  return true;
}

// Parses into a fresh table; installs it only if the whole plan is valid.
[[maybe_unused]] bool parse_and_install(const char *plan) noexcept {
  Entry fresh[static_cast<size_t>(Point::kCount)];
  const char *p = plan;
  while (p != nullptr && *p != '\0') {
    const char *end = std::strchr(p, ';');
    const size_t len = end ? static_cast<size_t>(end - p) : std::strlen(p);
    const char *eq = static_cast<const char *>(std::memchr(p, '=', len));
    if (eq == nullptr) return false;
    Point pt;
    if (!parse_point(p, static_cast<size_t>(eq - p), &pt)) return false;
    const char *act = eq + 1;
    const size_t rest = len - static_cast<size_t>(act - p);
    const char *at = static_cast<const char *>(std::memchr(act, '@', rest));
    const size_t act_len = at ? static_cast<size_t>(at - act) : rest;
    Action a;
    if (!parse_action(act, act_len, &a)) return false;
    uint32_t nth = 0;
    if (at != nullptr) {
      const size_t digits = rest - act_len - 1;
      if (digits == 0 || digits > 9) return false;
      for (size_t i = 0; i < digits; ++i) {
        const char c = at[1 + i];
        if (c < '0' || c > '9') return false;
        nth = nth * 10 + static_cast<uint32_t>(c - '0');
      }
      if (nth == 0) return false;
    }
    fresh[static_cast<size_t>(pt)] = Entry{a, nth, 0};
    p = end ? end + 1 : nullptr;
  }
  std::lock_guard<std::mutex> lock(g_mu);
  for (size_t i = 0; i < static_cast<size_t>(Point::kCount); ++i) g_plan[i] = fresh[i];
  return true;
}

}  // namespace

bool load_plan_from_environment() noexcept {
#ifdef NVSTX_FAULT_INJECTION
  const char *plan = std::getenv("NVSTX_FAULT_PLAN");
  clear_plan();
  return plan == nullptr || parse_and_install(plan);
#else
  return true;  // never reads the environment (asserted by a unit test)
#endif
}

void clear_plan() noexcept {
  std::lock_guard<std::mutex> lock(g_mu);
  for (auto &e : g_plan) e = Entry{};
}

Action hit(Point p) noexcept {
#ifdef NVSTX_FAULT_INJECTION
  std::lock_guard<std::mutex> lock(g_mu);
  Entry &e = g_plan[static_cast<size_t>(p)];
  if (e.action == Action::None) return Action::None;
  ++e.hits;
  if (e.nth != 0 && e.hits != e.nth) return Action::None;
  return e.action;
#else
  (void)p;
  return Action::None;
#endif
}

void throw_if_requested(Action a) {
  switch (a) {
    case Action::ThrowRuntime: throw std::runtime_error("injected fault (runtime_error)");
    case Action::ThrowBadAlloc: throw std::bad_alloc();
    case Action::ThrowOther: throw 7;  // a non-std exception type
    default: return;
  }
}

#ifdef NVSTX_FAULT_INJECTION
namespace {
struct PauseSlot {
  std::atomic<void (*)(void *) noexcept> hook{nullptr};
  std::atomic<void *> arg{nullptr};
};
PauseSlot g_pause[static_cast<size_t>(Pause::kCount)];
}  // namespace

void pause(Pause p) noexcept {
  PauseSlot &s = g_pause[static_cast<size_t>(p)];
  void *arg = s.arg.load(std::memory_order_acquire);
  auto *h = s.hook.exchange(nullptr, std::memory_order_acq_rel);  // one-shot
  if (h != nullptr) h(arg);
}
#endif

#ifdef NVSTX_SHIM_TESTING
bool test_set_plan(const char *plan) noexcept {
#ifdef NVSTX_FAULT_INJECTION
  clear_plan();
  return parse_and_install(plan);
#else
  (void)plan;
  return false;
#endif
}
#ifdef NVSTX_FAULT_INJECTION
void test_set_pause_hook(Pause p, PauseHook hook, void *arg) noexcept {
  PauseSlot &s = g_pause[static_cast<size_t>(p)];
  s.arg.store(arg, std::memory_order_release);
  s.hook.store(hook, std::memory_order_release);
}
#endif
#endif

}  // namespace nvstx::fault
