// Fault injection (SEAM-10 §3.19; shim design note §2.4 option (a), [PROPOSED here], recorded as S2 for SEAM-10 0.2).
//
// Compiled in only with NVSTX_FAULT_INJECTION. The plan is read once at ctx_create from the NVSTX_FAULT_PLAN
// environment variable; builds without FAULT_INJECTION never read it. Grammar:
//   plan   := entry (';' entry)*
//   entry  := point '=' action ('@' n)?        n >= 1: fire on the n-th hit only (default: every hit)
//   point  := dev_open | engine_open | submit | execute | complete
//   action := throw_runtime | throw_bad_alloc | throw_other | vendor_error | drop_completion | withhold_quiesced | delay
// Unknown points or actions make the whole plan invalid: ctx_create then returns INVALID_ARGUMENT (fail closed).
// vendor_error at execute: the device refused the task before running it (DEVICE_ERROR, QUIESCED); at complete: an
// error completion for a task the device ran, without QUIESCED (no fence proof; S0.9 task 5, CT-FFI-10).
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

// Test-only pause points (part B3a, plan E7). `submit` calls pause(SubmitRefsTaken) after taking the region
// references and before the owner re-check, so a test can hold a task in that window and prove the relabel lock.
// Compiled to nothing without FAULT_INJECTION (§3.19 build separation).
// RelabelLocked: inside region_relabel, after the region is locked and before the new tag is stored and the lock
// released, so a test can submit against a locked region (the B1 residual: the relabel lock itself).
enum class Pause : uint8_t { SubmitRefsTaken, RelabelLocked, kCount };
#ifdef NVSTX_FAULT_INJECTION
void pause(Pause p) noexcept;
#else
inline void pause(Pause) noexcept {}
#endif

#ifdef NVSTX_SHIM_TESTING
// Unit tests set a plan directly (the same parser as the environment path).
bool test_set_plan(const char *plan) noexcept;
#ifdef NVSTX_FAULT_INJECTION
// One-shot hook: the next pause(p) calls hook(arg) once and clears it. The hook may block. It runs on the submitting
// thread with that engine's mutex held, so it must not call into the same engine; region calls (relabel, rekey,
// deregister) take no engine lock and are what the hook's test exercises.
using PauseHook = void (*)(void *arg) noexcept;
void test_set_pause_hook(Pause p, PauseHook hook, void *arg) noexcept;
#endif
#endif

}  // namespace nvstx::fault
