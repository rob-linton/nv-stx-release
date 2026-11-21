// DOCA EC task plan (WP-M0-09 task 2b-ii, plan E1). Pure: no DOCA include, so it builds and is unit-tested on every
// host (tests/doca_ec_plan_tests.cpp). backend_doca.cpp turns a validated EC task into the inputs DOCA's EC API takes.
//
// Vendor facts (plan §1, 2b-card): the byte order of the raw matrix that doca_ec_matrix_create_from_raw expects ("a
// coding matrix with size data_block_count * rdnc_block_count", doca_erasure_coding.h:1130) was observed on the card
// as ColumnMajorByData (card row 50s09-r2, 21 November 2026, DOCA 3.5.0098; backend_doca.cpp kMatrixLayout); the
// GF(2^8) polynomial DOCA uses is still to qualify beyond those cases. Both layouts are built here so a card run can
// pick the one whose output equals codec::ec_encode without a code change. Nothing else here claims DOCA's behaviour.
#pragma once
#include <cstddef>
#include <cstdint>

#include "nvstx_nvidia_shim.h"

namespace nvstx {
namespace doca_ec {

enum class MatrixLayout : uint8_t {
  RowMajorByRedundancy,  // out[r * k + c] = P[r][c]: one row per parity block (the assumption before card row 50s09-r2)
  ColumnMajorByData,     // out[c * m + r] = P[r][c]: the transpose (what DOCA 3.5.0098 reads, card row 50s09-r2)
};

// The cauchy-gf256-0x11d parity matrix (codec::ec_parity_coef) as raw bytes in `layout`. Writes k*m bytes and returns
// true; false (nothing written) if k or m is 0, above codec's limits, or `cap` is too small.
bool raw_parity_matrix(uint32_t k, uint32_t m, MatrixLayout layout, uint8_t *out, size_t cap) noexcept;

// What an EC_DECODE task asks of DOCA's recover: the k surviving blocks, ascending (they are the task's sources, in
// order), and the missing data blocks to rebuild, ascending (doca_ec_matrix_create_recover takes them in ascending
// order, doca_erasure_coding.h:1198).
struct RecoverPlan {
  uint32_t survivors[64];
  uint32_t n_survivors = 0;
  uint32_t missing_data[64];
  uint32_t n_missing_data = 0;
};

enum class PlanResult : uint8_t {
  Ok,
  BadMasks,         // present/target masks inconsistent with k and m (validation should have refused them already)
  ParityTarget,     // a target is a parity block: DOCA's recover rebuilds data blocks; the shim refuses (UNSUPPORTED)
  ParitySelection,  // the surviving parity blocks are not the lowest-numbered ones (k, k+1, ...). DOCA's recover
                    // matrix is built from the missing data indices alone, so which parity blocks it expects is
                    // not stated (doca_erasure_coding.h:1198); refused (UNSUPPORTED) until the card shows the rule
  PartialTargets,   // the targets are a strict subset of the missing data blocks. DOCA's recover writes one output per
                    // missing index, so the task's destinations would not match; refused (UNSUPPORTED) until the card
                    // run shows a recover matrix over a subset is valid
};

// Builds the recover plan from the decode parameters. The targets must be exactly the missing data blocks.
PlanResult recover_plan(const nvstx_params_ec_t &p, RecoverPlan *out) noexcept;

}  // namespace doca_ec
}  // namespace nvstx
