// Shim-internal message ids for nvstx_error_detail_t.message_id (SEAM-10 §3.5).
// They become the stable ids of schemas/errors/nvstx-shim-status.v1.json when that file is created (SEAM-10 §13,
// together with SEAM-20); until then they are append-only here and never renumbered.
#pragma once
#include <cstdint>

namespace nvstx::msg {
constexpr uint32_t kNone = 0;
constexpr uint32_t kNoMemory = 1;
constexpr uint32_t kException = 2;
constexpr uint32_t kUnknownException = 3;
constexpr uint32_t kNotImplemented = 4;       // "not implemented in this build" (WP-M0-09 task 1 part A)
constexpr uint32_t kBadStructSize = 5;
constexpr uint32_t kReservedNonZero = 6;
constexpr uint32_t kUnknownRequiredFlag = 7;
constexpr uint32_t kNullHandle = 8;
constexpr uint32_t kWrongHandleKind = 9;
constexpr uint32_t kStaleHandle = 10;
constexpr uint32_t kOneContextPerProcess = 11;
constexpr uint32_t kHandleCapacityRetired = 12;  // table full and retired slots lowered usable capacity (F48)
constexpr uint32_t kHandleTableFull = 13;
constexpr uint32_t kAbiVersion = 14;
constexpr uint32_t kNullArgument = 15;
constexpr uint32_t kConfigLimit = 16;
constexpr uint32_t kContextFailed = 17;  // context fail-stopped (§3.11); only ctx_destroy is accepted
// Part B1 (append-only):
constexpr uint32_t kEngineFailed = 18;       // engine fail-stopped; poll/cancel/fence/close still accepted
constexpr uint32_t kBusy = 19;               // destroy precondition not met (§3.4); nothing changed
constexpr uint32_t kNoSuchDevice = 20;
constexpr uint32_t kOwnerMismatch = 21;      // INV-FFI-18
constexpr uint32_t kOutOfBounds = 22;        // INV-FFI-05
constexpr uint32_t kAccessDenied = 23;       // range access rights do not allow the operation
constexpr uint32_t kQueueFull = 24;
constexpr uint32_t kNotCancellable = 25;
constexpr uint32_t kTaskTooLarge = 26;       // INV-FFI-20: never split
constexpr uint32_t kBufferTooSmall = 27;     // output capacity too small; required count/size returned
constexpr uint32_t kInjectedFault = 28;      // FAULT_INJECTION builds only
constexpr uint32_t kEngineNotImplemented = 29;
constexpr uint32_t kInvalidOp = 30;
constexpr uint32_t kFenceUnproven = 31;      // INV-FFI-08
constexpr uint32_t kSimulatedVendorError = 32;  // FAULT_INJECTION vendor_error on the null backend
// Part B3a (append-only):
constexpr uint32_t kDataIntegrity = 33;   // decoder format error, EC inconsistency or bytes_out != expected_out
constexpr uint32_t kUnsupportedAlgorithm = 34;  // codec, matrix kind or op the engine does not implement
constexpr uint32_t kDiscoveryFailed = 35;       // task 2a: vendor device enumeration failed (DEVICE_ERROR)
constexpr uint32_t kDeviceSkipped = 36;         // task 2a: a vendor device was skipped (name unreadable or too long)
constexpr uint32_t kRegionReleaseFailed = 37;   // task 2b-ii: the device mapping could not be torn down (quarantine)
constexpr uint32_t kBackendOpenFailed = 38;     // task 2b-ii: the backend could not set up the engine
// S0.9 task 3, cuObject server (append-only):
constexpr uint32_t kCuobjToken = 39;      // the token is not a P-5 cuObject descriptor, or the window is outside it
constexpr uint32_t kCuobjEndpoint = 40;   // CUOBJ_SERVER engine_open without a valid ABI 1.1 endpoint
constexpr uint32_t kCuobjTokenBusy = 41;  // INV-FFI-32: a task on the same token is still outstanding on the engine
// S0.9 task 4, UCX process-global pins (append-only):
constexpr uint32_t kProcessPins = 42;  // NOT_QUALIFIED: the process is not under vendor-pins.toml process_env (UCX/NIXL builds)
}  // namespace nvstx::msg
