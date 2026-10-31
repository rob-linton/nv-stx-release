// Fault injection (SEAM-10 §3.19; shim design note §2.4 option (a), [PROPOSED here], recorded as S2 for SEAM-10 0.2).
//
// Compiled in only with NVSTX_FAULT_INJECTION. The plan is read once at ctx_create from the NVSTX_FAULT_PLAN
// environment variable; builds without FAULT_INJECTION never read it. Grammar:
//   plan   := entry (';' entry)*
//   entry  := point '=' action ('@' n)?        n >= 1: fire on the n-th hit only (default: every hit)
//   point  := dev_open | engine_open | submit | execute | complete
//   action := throw_runtime | throw_bad_alloc | throw_other | vendor_error | drop_completion | withhold_quiesced | delay
// Unknown points or actions make the whole plan invalid: ctx_create then returns INVALID_ARGUMENT (fail closed).
#pragma once
#include <cstdint>

namespace nvstx::fault {

enum class Point : uint8_t { DevOpen, EngineOpen, Submit, Execute, Complete, kCount };
enum class Action : uint8_t { None, ThrowRuntime, ThrowBadAlloc, ThrowOther, VendorError, DropCompletion,
                              WithholdQuiesced, Delay };

// Parses the plan for a new context (FAULT_INJECTION builds; a no-op returning true otherwise). False: invalid plan.
bool load_plan_from_environment() noexcept;
// Clears the plan (ctx_destroy and tests).
void clear_plan() noexcept;
// Records one hit of `p` and returns the action to apply now (always Action::None without FAULT_INJECTION).
Action hit(Point p) noexcept;
// Throws for the three throw_* actions; returns for every other action.
void throw_if_requested(Action a);
// True in FAULT_INJECTION builds.
constexpr bool compiled_in() noexcept {
#ifdef NVSTX_FAULT_INJECTION
  return true;
#else
  return false;
#endif
}

#ifdef NVSTX_SHIM_TESTING
// Unit tests set a plan directly (the same parser as the environment path).
bool test_set_plan(const char *plan) noexcept;
#endif

}  // namespace nvstx::fault
