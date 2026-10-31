// libFuzzer target (SEAM-10 §3.19; part B3a, plan E10): both reference decoders over arbitrary bytes. Byte 0 picks
// the codec and the output capacity; ASan/UBSan catch any out-of-bounds read or write, and the bound below catches a
// decoder that reports more than it was allowed to write.
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "codec.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  const bool lz4 = (data[0] & 1u) != 0;
  const uint64_t cap = (static_cast<uint64_t>(data[0] >> 1) + 1) * 256;  // 256 B .. 32 KiB
  std::vector<uint8_t> out(static_cast<size_t>(cap));
  uint64_t produced = 0;
  const nvstx::codec::Result r =
      lz4 ? nvstx::codec::lz4_block_decompress(data + 1, size - 1, out.data(), cap, &produced)
          : nvstx::codec::inflate_raw(data + 1, size - 1, out.data(), cap, &produced);
  if (produced > cap) std::abort();
  if (r != nvstx::codec::Result::Ok && produced != 0) std::abort();  // failure reports no bytes
  return 0;
}
