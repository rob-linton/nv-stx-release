// Raw DEFLATE decompressor (see codec.hpp), from RFC 1951: stored (§3.2.4), fixed Huffman (§3.2.6) and dynamic
// Huffman (§3.2.7) blocks. Canonical codes are decoded by per-length counts (§3.2.2); over-subscribed code sets are
// rejected, and incomplete ones are allowed only for a single code. Distances may not reach before the output start.
#include <cstring>

#include "codec.hpp"

namespace nvstx::codec {
namespace {

constexpr int kMaxBits = 15;
constexpr int kMaxLitLen = 288, kMaxDist = 32, kMaxCodes = kMaxLitLen + kMaxDist;

struct Huffman {
  uint16_t count[kMaxBits + 1];  // codes per length
  uint16_t symbol[kMaxLitLen];   // symbols ordered by code
};

struct State {
  const uint8_t *in;
  uint64_t n, ip = 0;
  uint32_t bitbuf = 0;
  int bitcnt = 0;
  uint8_t *out;
  uint64_t cap, op = 0;
  bool truncated = false;
};

// Reads `need` bits LSB first; sets `truncated` and returns 0 past the end of input.
uint32_t bits(State &s, int need) noexcept {
  uint32_t v = s.bitbuf;
  while (s.bitcnt < need) {
    if (s.ip >= s.n) {
      s.truncated = true;
      return 0;
    }
    v |= static_cast<uint32_t>(s.in[s.ip++]) << s.bitcnt;
    s.bitcnt += 8;
  }
  s.bitbuf = v >> need;
  s.bitcnt -= need;
  return v & ((1u << need) - 1u);
}

// Builds the decoding table. Returns <0 over-subscribed, 0 complete, >0 incomplete.
int construct(Huffman &h, const uint16_t *length, int n) noexcept {
  std::memset(h.count, 0, sizeof h.count);
  for (int i = 0; i < n; ++i) h.count[length[i]]++;
  if (h.count[0] == n) return 0;  // no codes: complete but useless (rejected by callers that need codes)
  int left = 1;
  for (int len = 1; len <= kMaxBits; ++len) {
    left <<= 1;
    left -= h.count[len];
    if (left < 0) return left;
  }
  uint16_t offs[kMaxBits + 1];
  offs[1] = 0;
  for (int len = 1; len < kMaxBits; ++len) offs[len + 1] = static_cast<uint16_t>(offs[len] + h.count[len]);
  for (int i = 0; i < n; ++i)
    if (length[i] != 0) h.symbol[offs[length[i]]++] = static_cast<uint16_t>(i);
  return left;
}

// Decodes one symbol; -1 on truncated input or a code not in the table.
int decode(State &s, const Huffman &h) noexcept {
  int code = 0, first = 0, index = 0;
  for (int len = 1; len <= kMaxBits; ++len) {
    code |= static_cast<int>(bits(s, 1));
    if (s.truncated) return -1;
    const int count = h.count[len];
    if (code - count < first) return h.symbol[index + (code - first)];
    index += count;
    first += count;
    first <<= 1;
    code <<= 1;
  }
  return -1;
}

constexpr uint16_t kLenBase[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                   31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr uint8_t kLenExtra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
constexpr uint16_t kDistBase[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,   33,   49,   65,    97,    129,
                                    193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
constexpr uint8_t kDistExtra[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

Result codes(State &s, const Huffman &lencode, const Huffman &distcode) noexcept {
  for (;;) {
    int sym = decode(s, lencode);
    if (sym < 0) return Result::Malformed;
    if (sym < 256) {
      if (s.op >= s.cap) return Result::OutputOverflow;
      s.out[s.op++] = static_cast<uint8_t>(sym);
      continue;
    }
    if (sym == 256) return Result::Ok;
    sym -= 257;
    if (sym >= 29) return Result::Malformed;  // 286, 287: invalid length codes
    const uint64_t len = kLenBase[sym] + bits(s, kLenExtra[sym]);
    const int dsym = decode(s, distcode);
    if (dsym < 0 || dsym >= 30) return Result::Malformed;  // 30, 31: invalid distance codes
    const uint64_t dist = kDistBase[dsym] + bits(s, kDistExtra[dsym]);
    if (s.truncated) return Result::Malformed;
    if (dist > s.op) return Result::Malformed;  // reaches before the output start
    if (len > s.cap - s.op) return Result::OutputOverflow;
    for (uint64_t i = 0; i < len; ++i) {
      s.out[s.op] = s.out[s.op - dist];
      ++s.op;
    }
  }
}

Result stored(State &s) noexcept {
  s.bitbuf = 0;  // discard the rest of the current byte
  s.bitcnt = 0;
  if (s.n - s.ip < 4) return Result::Malformed;
  const uint32_t len = s.in[s.ip] | (static_cast<uint32_t>(s.in[s.ip + 1]) << 8);
  const uint32_t nlen = s.in[s.ip + 2] | (static_cast<uint32_t>(s.in[s.ip + 3]) << 8);
  s.ip += 4;
  if (len != (~nlen & 0xFFFFu)) return Result::Malformed;
  if (len > s.n - s.ip) return Result::Malformed;
  if (len > s.cap - s.op) return Result::OutputOverflow;
  if (len != 0) std::memcpy(s.out + s.op, s.in + s.ip, len);
  s.ip += len;
  s.op += len;
  return Result::Ok;
}

Result fixed(State &s) noexcept {
  Huffman lencode, distcode;
  uint16_t lengths[kMaxLitLen];
  int sym = 0;
  for (; sym < 144; ++sym) lengths[sym] = 8;
  for (; sym < 256; ++sym) lengths[sym] = 9;
  for (; sym < 280; ++sym) lengths[sym] = 7;
  for (; sym < kMaxLitLen; ++sym) lengths[sym] = 8;
  construct(lencode, lengths, kMaxLitLen);
  for (sym = 0; sym < 30; ++sym) lengths[sym] = 5;
  construct(distcode, lengths, 30);
  return codes(s, lencode, distcode);
}

Result dynamic(State &s) noexcept {
  static constexpr uint8_t kOrder[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
  const int nlen = static_cast<int>(bits(s, 5)) + 257;
  const int ndist = static_cast<int>(bits(s, 5)) + 1;
  const int ncode = static_cast<int>(bits(s, 4)) + 4;
  if (s.truncated || nlen > 286 || ndist > 30) return Result::Malformed;
  uint16_t lengths[kMaxCodes];
  int index = 0;
  for (; index < ncode; ++index) lengths[kOrder[index]] = static_cast<uint16_t>(bits(s, 3));
  for (; index < 19; ++index) lengths[kOrder[index]] = 0;
  if (s.truncated) return Result::Malformed;
  Huffman lencode, distcode;
  if (construct(lencode, lengths, 19) != 0) return Result::Malformed;  // the code-length code must be complete
  index = 0;
  while (index < nlen + ndist) {
    int sym = decode(s, lencode);
    if (sym < 0) return Result::Malformed;
    if (sym < 16) {
      lengths[index++] = static_cast<uint16_t>(sym);
      continue;
    }
    uint16_t len = 0;
    int rep;
    if (sym == 16) {
      if (index == 0) return Result::Malformed;  // nothing to repeat
      len = lengths[index - 1];
      rep = 3 + static_cast<int>(bits(s, 2));
    } else if (sym == 17) {
      rep = 3 + static_cast<int>(bits(s, 3));
    } else {
      rep = 11 + static_cast<int>(bits(s, 7));
    }
    if (s.truncated || index + rep > nlen + ndist) return Result::Malformed;
    while (rep--) lengths[index++] = len;
  }
  if (lengths[256] == 0) return Result::Malformed;  // the end-of-block code must exist
  int err = construct(lencode, lengths, nlen);
  if (err < 0 || (err > 0 && nlen - lencode.count[0] != 1)) return Result::Malformed;
  err = construct(distcode, lengths + nlen, ndist);
  if (err < 0 || (err > 0 && ndist - distcode.count[0] != 1)) return Result::Malformed;
  return codes(s, lencode, distcode);
}

}  // namespace

Result inflate_raw(const uint8_t *src, uint64_t n, uint8_t *dst, uint64_t cap, uint64_t *produced) noexcept {
  State s;
  s.in = src;
  s.n = n;
  s.out = dst;
  s.cap = cap;
  *produced = 0;
  for (;;) {
    const uint32_t last = bits(s, 1);
    const uint32_t type = bits(s, 2);
    if (s.truncated) return Result::Malformed;
    Result r;
    if (type == 0) r = stored(s);
    else if (type == 1) r = fixed(s);
    else if (type == 2) r = dynamic(s);
    else return Result::Malformed;  // type 3 is reserved
    if (r != Result::Ok) return r;
    if (last) break;
  }
  *produced = s.op;
  return Result::Ok;
}

}  // namespace nvstx::codec
