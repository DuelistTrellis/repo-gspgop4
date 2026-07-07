// Mergen-style devirtualization / cleanup passes.
//
// In LLVM mode these are real llvm::PassManager passes (GEPLoad,
// PromotePseudoStack, switch normalization, then O2). In stub mode we
// apply text-level canonicalization so the IR summary hash stays stable
// and deterministic across runs (the golden-output regression contract).
#include "meru_lifter/Internal.hpp"

#include <algorithm>
#include <sstream>
#include <string>

namespace meru::lifter {

namespace {

// Collapse consecutive blank/comment-only churn and normalize CRLF so the
// hash is deterministic regardless of host line endings.
std::string canonicalize(const std::string &ir) {
  std::string out;
  out.reserve(ir.size());
  bool prev_blank = false;
  std::istringstream in(ir);
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    bool blank = line.find_first_not_of(" \t") == std::string::npos;
    if (blank && prev_blank) continue;
    out += line;
    out += '\n';
    prev_blank = blank;
  }
  return out;
}

}  // namespace

// Run the (stub or real) devirtualization pass pipeline.
std::string run_devirt_passes(const std::string &ir) {
#if MERU_HAVE_LLVM
  // TODO(llvm): parse `ir` into a Module and run:
  //   GEPLoadPass -> ReplaceTruncWithLoadPass -> PromotePseudoStackPass
  //   -> PromotePseudoMemory -> O2 -> switch normalization -> canonical naming
  // For now we canonicalize text so both modes are behaviorally consistent.
  return canonicalize(ir);
#else
  return canonicalize(ir);
#endif
}

}  // namespace meru::lifter
