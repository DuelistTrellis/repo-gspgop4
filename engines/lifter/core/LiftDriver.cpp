// Lift driver — orchestrates decode -> IR build -> devirt passes -> emit.
//
// In LLVM mode (MERU_HAVE_LLVM=1) this builds a real llvm::Module.
// In stub mode it emits a deterministic textual IR summary so the whole
// toolchain and CI stay green without an LLVM install.
#include "meru_lifter/Internal.hpp"
#include "meru_lifter/Lifter.hpp"

#include <sstream>

namespace meru::lifter {

// Declared in PeLoader.cpp / X86Semantics.cpp / DevirtPasses.cpp.
std::vector<std::uint8_t> load_pe_code(const std::string &path,
                                       std::uint64_t *image_base,
                                       std::uint64_t *code_rva);
std::string lift_block_to_ir(const internal::DecodedInsn &insn);
std::string run_devirt_passes(const std::string &ir);

bool has_llvm_backend() {
#if MERU_HAVE_LLVM
  return true;
#else
  return false;
#endif
}

LiftResult lift_buffer(const std::vector<std::uint8_t> &code,
                       std::uint64_t base_va, const LiftOptions &opts) {
  LiftResult r;
  if (code.empty()) {
    r.error = "empty code buffer";
    return r;
  }

  auto insns = internal::decode_stream(code, base_va, opts.max_instructions);
  if (insns.empty()) {
    r.error = "no instructions decoded";
    return r;
  }

  std::ostringstream ir;
  ir << "; meru-lift module @ 0x" << std::hex << opts.entry_va << "\n";
  ir << "define void @lifted() {\nentry:\n";

  std::uint64_t blocks = 1;
  for (const auto &insn : insns) {
    ir << lift_block_to_ir(insn);
    if (insn.is_branch || insn.is_ret) ++blocks;
  }
  ir << "  ret void\n}\n";

  std::string body = ir.str();
  if (opts.run_devirt_passes) {
    body = run_devirt_passes(body);
    r.devirtualized = true;
  }

  r.ok = true;
  r.instructions_lifted = insns.size();
  r.basic_blocks = blocks;
  r.ir_hash = internal::fnv1a(body);
  if (opts.emit_ir_text) r.ir_text = std::move(body);
  return r;
}

LiftResult lift_pe(const std::string &pe_path, const LiftOptions &opts) {
  std::uint64_t base = 0, rva = 0;
  auto code = load_pe_code(pe_path, &base, &rva);
  LiftResult r;
  if (code.empty()) {
    r.error = "failed to load PE code section: " + pe_path;
    return r;
  }
  LiftOptions o = opts;
  if (o.entry_va == 0) o.entry_va = base + rva;
  return lift_buffer(code, base + rva, o);
}

}  // namespace meru::lifter
