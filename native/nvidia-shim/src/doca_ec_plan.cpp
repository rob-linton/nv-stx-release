// DOCA EC task plan (WP-M0-09 task 2b-ii, plan E1). See doca_ec_plan.hpp.
#include "doca_ec_plan.hpp"

#include "codec.hpp"

namespace nvstx {
namespace doca_ec {

bool raw_parity_matrix(uint32_t k, uint32_t m, MatrixLayout layout, uint8_t *out, size_t cap) noexcept {
  if (k == 0 || m == 0 || k > codec::kEcMaxK || m > codec::kEcMaxM) return false;
  if (out == nullptr || cap < static_cast<size_t>(k) * m) return false;
  for (uint32_t r = 0; r < m; ++r)
    for (uint32_t c = 0; c < k; ++c) {
      const uint8_t v = codec::ec_parity_coef(k, r, c);
      const size_t at = layout == MatrixLayout::RowMajorByRedundancy ? static_cast<size_t>(r) * k + c
                                                                      : static_cast<size_t>(c) * m + r;
      out[at] = v;
    }
  return true;
}

PlanResult recover_plan(const nvstx_params_ec_t &p, RecoverPlan *out) noexcept {
  *out = RecoverPlan{};
  const uint32_t n = static_cast<uint32_t>(p.k) + p.m;
  if (p.k == 0 || p.m == 0 || n > 64) return PlanResult::BadMasks;
  const uint64_t all = n == 64 ? ~0ull : ((1ull << n) - 1);
  if ((p.present_mask & ~all) != 0 || (p.target_mask & ~all) != 0) return PlanResult::BadMasks;
  if ((p.present_mask & p.target_mask) != 0 || p.target_mask == 0) return PlanResult::BadMasks;
  for (uint32_t i = 0; i < n; ++i) {
    if ((p.present_mask >> i) & 1u) out->survivors[out->n_survivors++] = i;
    if (i < p.k && ((p.present_mask >> i) & 1u) == 0) out->missing_data[out->n_missing_data++] = i;
  }
  if (out->n_survivors != p.k) return PlanResult::BadMasks;  // exactly k blocks are needed to recover
  for (uint32_t i = p.k; i < n; ++i)
    if ((p.target_mask >> i) & 1u) return PlanResult::ParityTarget;
  // The targets are now data blocks that are not present, so a subset of the missing data blocks; DOCA rebuilds all.
  uint64_t missing = 0;
  for (uint32_t i = 0; i < out->n_missing_data; ++i) missing |= 1ull << out->missing_data[i];
  if (p.target_mask != missing) return PlanResult::PartialTargets;
  // The surviving parity blocks must be exactly k .. k + n_missing_data - 1 (assumption, plan §1).
  for (uint32_t i = 0; i < p.m; ++i) {
    const bool present = ((p.present_mask >> (p.k + i)) & 1u) != 0;
    if (present != (i < out->n_missing_data)) return PlanResult::ParitySelection;
  }
  return PlanResult::Ok;
}

}  // namespace doca_ec
}  // namespace nvstx
