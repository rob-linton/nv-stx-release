// WP-M0-09 task 2b-ii (plan E1, V1): the DOCA EC task plan on synthetic stripes. Oracle: codec:: (the B3a reference
// Reed-Solomon with its own known-answer tests). Zero cases exits 2 (NO DATA). These are mapping tests, not vendor
// evidence: whether DOCA uses this layout and polynomial is the 2b-card question.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "codec.hpp"
#include "doca_ec_plan.hpp"

namespace {

int g_cases = 0, g_failures = 0;
#define CHECK(cond)                                              \
  do {                                                           \
    ++g_cases;                                                   \
    if (!(cond)) {                                               \
      ++g_failures;                                              \
      std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                            \
  } while (0)

using nvstx::doca_ec::MatrixLayout;
using nvstx::doca_ec::PlanResult;
using nvstx::doca_ec::RecoverPlan;

void test_raw_matrix() {
  const uint32_t shapes[][2] = {{2, 1}, {4, 2}, {10, 4}, {32, 8}};
  for (const auto &s : shapes) {
    const uint32_t k = s[0], m = s[1];
    std::vector<uint8_t> row(k * m), col(k * m);
    CHECK(nvstx::doca_ec::raw_parity_matrix(k, m, MatrixLayout::RowMajorByRedundancy, row.data(), row.size()));
    CHECK(nvstx::doca_ec::raw_parity_matrix(k, m, MatrixLayout::ColumnMajorByData, col.data(), col.size()));
    bool row_ok = true, col_ok = true, transpose_ok = true;
    for (uint32_t r = 0; r < m; ++r)
      for (uint32_t c = 0; c < k; ++c) {
        const uint8_t want = nvstx::codec::ec_parity_coef(k, r, c);
        row_ok = row_ok && row[r * k + c] == want;
        col_ok = col_ok && col[c * m + r] == want;
        transpose_ok = transpose_ok && row[r * k + c] == col[c * m + r];
      }
    CHECK(row_ok && col_ok && transpose_ok);
  }
  // Refusals, each paired with the accepted call above.
  uint8_t buf[256];
  CHECK(!nvstx::doca_ec::raw_parity_matrix(0, 2, MatrixLayout::RowMajorByRedundancy, buf, sizeof buf));
  CHECK(!nvstx::doca_ec::raw_parity_matrix(4, 0, MatrixLayout::RowMajorByRedundancy, buf, sizeof buf));
  CHECK(!nvstx::doca_ec::raw_parity_matrix(33, 1, MatrixLayout::RowMajorByRedundancy, buf, sizeof buf));
  CHECK(!nvstx::doca_ec::raw_parity_matrix(4, 9, MatrixLayout::RowMajorByRedundancy, buf, sizeof buf));
  CHECK(!nvstx::doca_ec::raw_parity_matrix(4, 2, MatrixLayout::RowMajorByRedundancy, buf, 7));  // needs 8
  CHECK(nvstx::doca_ec::raw_parity_matrix(4, 2, MatrixLayout::RowMajorByRedundancy, buf, 8));
}

nvstx_params_ec_t params(uint16_t k, uint16_t m, uint64_t present, uint64_t target) {
  nvstx_params_ec_t p{};
  p.k = k;
  p.m = m;
  p.block_size = 64;
  p.matrix_kind = nvstx::codec::kEcMatrixCauchyGf256;
  p.present_mask = present;
  p.target_mask = target;
  return p;
}

// Every way to lose up to m blocks of a k=4, m=2 stripe where only data is lost: the plan's survivors, decoded with
// codec::ec_decode, give back the original data blocks (the survivor order is a valid decode input).
void test_recover_round_trip() {
  const uint32_t k = 4, m = 2, block = 64;
  std::vector<std::vector<uint8_t>> data(k, std::vector<uint8_t>(block)), parity(m, std::vector<uint8_t>(block));
  for (uint32_t i = 0; i < k; ++i)
    for (uint32_t b = 0; b < block; ++b) data[i][b] = static_cast<uint8_t>(i * 31 + b * 7 + 3);
  const uint8_t *din[4];
  uint8_t *pout[2];
  for (uint32_t i = 0; i < k; ++i) din[i] = data[i].data();
  for (uint32_t i = 0; i < m; ++i) pout[i] = parity[i].data();
  CHECK(nvstx::codec::ec_encode(k, m, block, din, pout) == nvstx::codec::Result::Ok);
  auto block_of = [&](uint32_t idx) -> const uint8_t * { return idx < k ? data[idx].data() : parity[idx - k].data(); };

  int plans = 0, refused = 0;
  for (uint64_t present = 0; present < (1u << (k + m)); ++present) {
    if (__builtin_popcountll(present) != static_cast<int>(k)) continue;
    const uint64_t missing_data = ~present & ((1u << k) - 1);
    if (missing_data == 0) continue;  // nothing to recover
    RecoverPlan rp;
    const uint32_t n_missing = static_cast<uint32_t>(__builtin_popcountll(missing_data));
    const uint64_t lowest_parity = ((1ull << n_missing) - 1) << k;
    const PlanResult got = nvstx::doca_ec::recover_plan(params(k, m, present, missing_data), &rp);
    if ((present >> k) != (lowest_parity >> k)) {
      // A survivor set using a higher parity block is refused on the DOCA path (plan §1), and only that.
      CHECK(got == PlanResult::ParitySelection);
      ++refused;
      continue;
    }
    CHECK(got == PlanResult::Ok);
    CHECK(rp.n_survivors == k && rp.n_missing_data == static_cast<uint32_t>(__builtin_popcountll(missing_data)));
    bool ascending = true;
    for (uint32_t i = 1; i < rp.n_survivors; ++i) ascending = ascending && rp.survivors[i - 1] < rp.survivors[i];
    for (uint32_t i = 1; i < rp.n_missing_data; ++i)
      ascending = ascending && rp.missing_data[i - 1] < rp.missing_data[i];
    CHECK(ascending);
    const uint8_t *in[4];
    for (uint32_t i = 0; i < k; ++i) in[i] = block_of(rp.survivors[i]);
    std::vector<std::vector<uint8_t>> out(rp.n_missing_data, std::vector<uint8_t>(block));
    uint8_t *outp[4];
    for (uint32_t i = 0; i < rp.n_missing_data; ++i) outp[i] = out[i].data();
    CHECK(nvstx::codec::ec_decode(k, m, block, rp.survivors, in, rp.n_missing_data, rp.missing_data, outp) ==
          nvstx::codec::Result::Ok);
    bool same = true;
    for (uint32_t i = 0; i < rp.n_missing_data; ++i)
      same = same && std::memcmp(out[i].data(), data[rp.missing_data[i]].data(), block) == 0;
    CHECK(same);
    ++plans;
  }
  // C(6,4) = 15 survivor sets, minus the one with all data present: 14. With one data block lost, the survivor
  // parity is block 4 (accepted, 4 sets) or block 5 (refused, 4 sets); with two lost, both parity blocks (6 sets).
  CHECK(plans == 10 && refused == 4);
}

void test_recover_refusals() {
  RecoverPlan rp;
  // Paired positive first: blocks 0 and 1 lost, rebuild both.
  CHECK(nvstx::doca_ec::recover_plan(params(4, 2, 0b111100, 0b000011), &rp) == PlanResult::Ok);
  // Partial targets: only block 0 of the two missing ones.
  CHECK(nvstx::doca_ec::recover_plan(params(4, 2, 0b111100, 0b000001), &rp) == PlanResult::PartialTargets);
  // A parity target (block 4), with exactly k = 4 survivors (blocks 1, 2, 3, 5).
  CHECK(nvstx::doca_ec::recover_plan(params(4, 2, 0b101110, 0b010000), &rp) == PlanResult::ParityTarget);
  // Five survivors for k = 4 is inconsistent, whatever the target.
  CHECK(nvstx::doca_ec::recover_plan(params(4, 2, 0b101111, 0b010000), &rp) == PlanResult::BadMasks);
  // Inconsistent masks: too few survivors, a target that is present, bits beyond k+m, no target, k or m zero.
  CHECK(nvstx::doca_ec::recover_plan(params(4, 2, 0b011100, 0b000011), &rp) == PlanResult::BadMasks);
  CHECK(nvstx::doca_ec::recover_plan(params(4, 2, 0b111100, 0b000111), &rp) == PlanResult::BadMasks);
  CHECK(nvstx::doca_ec::recover_plan(params(4, 2, 0b1111100, 0b0000011), &rp) == PlanResult::BadMasks);
  CHECK(nvstx::doca_ec::recover_plan(params(4, 2, 0b111100, 0), &rp) == PlanResult::BadMasks);
  CHECK(nvstx::doca_ec::recover_plan(params(0, 2, 0b11, 0b01), &rp) == PlanResult::BadMasks);
  CHECK(nvstx::doca_ec::recover_plan(params(4, 0, 0b1111, 0b01), &rp) == PlanResult::BadMasks);
}

}  // namespace

int main() {
  test_raw_matrix();
  test_recover_round_trip();
  test_recover_refusals();
  std::printf("doca_ec_plan_tests cases=%d failures=%d\n", g_cases, g_failures);
  if (g_cases == 0) return 2;
  return g_failures == 0 ? 0 : 1;
}
