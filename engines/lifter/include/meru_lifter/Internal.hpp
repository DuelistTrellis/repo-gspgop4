// Internal shared helpers for the lifter (not part of the public API).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace meru::lifter::internal {

// FNV-1a 64-bit hash — deterministic across platforms, used for the
// IR summary hash regression gate.
inline std::uint64_t fnv1a(const std::string &data) {
  std::uint64_t h = 1469598103934665603ull;
  for (unsigned char c : data) {
    h ^= static_cast<std::uint64_t>(c);
    h *= 1099511628211ull;
  }
  return h;
}

inline std::uint64_t fnv1a(const std::vector<std::uint8_t> &data) {
  std::uint64_t h = 1469598103934665603ull;
  for (unsigned char c : data) {
    h ^= static_cast<std::uint64_t>(c);
    h *= 1099511628211ull;
  }
  return h;
}

// A decoded pseudo-instruction from the front-end disassembler.
struct DecodedInsn {
  std::uint64_t va = 0;
  std::uint8_t length = 0;
  std::string mnemonic;        // normalized mnemonic
  bool is_branch = false;
  bool is_call = false;
  bool is_ret = false;
  std::uint64_t branch_target = 0;
};

// Minimal length-based x86_64 front-end decode used in stub mode.
// Returns a best-effort decode sufficient for block boundary detection.
std::vector<DecodedInsn> decode_stream(const std::vector<std::uint8_t> &code,
                                       std::uint64_t base_va,
                                       std::uint64_t max_instructions);

}  // namespace meru::lifter::internal
