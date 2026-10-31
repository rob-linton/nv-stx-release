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
}  // namespace nvstx::msg
