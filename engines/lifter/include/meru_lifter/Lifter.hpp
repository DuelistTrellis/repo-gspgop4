// MeruDevTools native IL lifter — public API.
//
// The lifter turns a native (possibly VM-protected) x86_64 function into
// LLVM IR, runs Mergen-style devirtualization passes, and emits either
// LLVM IR text or a deterministic IR summary hash. Designed to be driven
// headlessly by the Rust orchestrator (`engines/lifter/meru-lift`).
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace meru::lifter {

// Result of lifting one function.
struct LiftResult {
  bool ok = false;
  std::string error;

  // Emitted LLVM IR (text form). Empty in hash-only mode.
  std::string ir_text;

  // Deterministic 64-bit summary hash of the lifted IR shape.
  // Used as a golden-output regression gate (Mergen-style determinism).
  std::uint64_t ir_hash = 0;

  std::uint64_t instructions_lifted = 0;
  std::uint64_t basic_blocks = 0;
  bool devirtualized = false;
};

// Options controlling a lift run.
struct LiftOptions {
  std::uint64_t entry_va = 0;       // function entry virtual address
  std::uint64_t max_instructions = 1'000'000;
  bool run_devirt_passes = true;    // Mergen-style optimization/devirt
  bool emit_ir_text = true;         // false = hash-only (fast regression)
  bool use_vtil = false;            // route through VTIL-Core bridge
};

// Lift a raw code buffer (already mapped) into IR.
LiftResult lift_buffer(const std::vector<std::uint8_t> &code,
                       std::uint64_t base_va, const LiftOptions &opts);

// Lift a function from a PE file on disk.
LiftResult lift_pe(const std::string &pe_path, const LiftOptions &opts);

// Whether this build has real LLVM linked (vs. IR-text stub mode).
bool has_llvm_backend();

}  // namespace meru::lifter
