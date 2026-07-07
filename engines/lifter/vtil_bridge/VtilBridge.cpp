// VTIL-Core bridge.
//
// When MERU_HAVE_VTIL is set, routes a lifted routine through VTIL's
// optimizing IR (dead-code elim, stack pinning, block merging) before
// handing back to the LLVM path. Otherwise this is a no-op pass-through
// so the lifter builds without the VTIL dependency.
#include "meru_lifter/Internal.hpp"

#include <string>

namespace meru::lifter {

// Returns true if the VTIL backend is compiled in.
bool has_vtil_backend() {
#if MERU_HAVE_VTIL
  return true;
#else
  return false;
#endif
}

// Optimize IR through VTIL. In stub mode returns the input unchanged.
std::string vtil_optimize(const std::string &ir) {
#if MERU_HAVE_VTIL
  // TODO(vtil): translate to vtil::routine, run vtil::optimizer::apply_all,
  // then translate back. Kept as pass-through until VTIL-Core is vendored.
  return ir;
#else
  return ir;
#endif
}

}  // namespace meru::lifter
