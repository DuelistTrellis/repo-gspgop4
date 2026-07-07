// x86_64 front-end: length-based decode + per-instruction IR emission.
//
// This is the normalized-operand boundary: the decoder produces
// `DecodedInsn` records and the semantics layer turns each into IR text.
// The real backend (LLVM mode) plugs iced/Zydis here; stub mode uses a
// conservative length decoder good enough for block-boundary detection.
#include "meru_lifter/Internal.hpp"

#include <sstream>

namespace meru::lifter {

namespace {

// Very small subset opcode classifier for common one-byte opcodes.
struct Classified {
  bool is_branch = false;
  bool is_call = false;
  bool is_ret = false;
  std::uint8_t est_len = 1;
};

Classified classify(const std::vector<std::uint8_t> &code, std::size_t i) {
  Classified c;
  std::uint8_t op = code[i];

  // Skip common prefixes / REX.
  std::size_t p = i;
  while (p < code.size() &&
         (code[p] == 0x66 || code[p] == 0x67 || code[p] == 0xF2 ||
          code[p] == 0xF3 || (code[p] >= 0x40 && code[p] <= 0x4F))) {
    ++p;
    ++c.est_len;
  }
  if (p >= code.size()) return c;
  op = code[p];

  switch (op) {
    case 0xC3:  // ret
    case 0xC2:  // ret imm16
      c.is_ret = true;
      c.est_len = (op == 0xC2) ? 3 : 1;
      break;
    case 0xE8:  // call rel32
      c.is_call = true;
      c.is_branch = true;
      c.est_len += 5;
      break;
    case 0xE9:  // jmp rel32
      c.is_branch = true;
      c.est_len += 5;
      break;
    case 0xEB:  // jmp rel8
      c.is_branch = true;
      c.est_len += 2;
      break;
    default:
      if (op >= 0x70 && op <= 0x7F) {  // jcc rel8
        c.is_branch = true;
        c.est_len += 2;
      } else if (op == 0x0F && p + 1 < code.size() &&
                 code[p + 1] >= 0x80 && code[p + 1] <= 0x8F) {  // jcc rel32
        c.is_branch = true;
        c.est_len += 6;
      } else {
        c.est_len += 1;  // best-effort default
      }
      break;
  }
  return c;
}

}  // namespace

namespace internal {

std::vector<DecodedInsn> decode_stream(const std::vector<std::uint8_t> &code,
                                       std::uint64_t base_va,
                                       std::uint64_t max_instructions) {
  std::vector<DecodedInsn> out;
  std::size_t i = 0;
  while (i < code.size() && out.size() < max_instructions) {
    Classified c = classify(code, i);
    DecodedInsn d;
    d.va = base_va + i;
    d.length = c.est_len ? c.est_len : 1;
    d.is_branch = c.is_branch;
    d.is_call = c.is_call;
    d.is_ret = c.is_ret;
    d.mnemonic = c.is_ret ? "ret"
                 : c.is_call ? "call"
                 : c.is_branch ? "br"
                              : "op";
    out.push_back(d);
    if (d.is_ret) break;  // stop at first return (single-function lift)
    i += d.length;
  }
  return out;
}

}  // namespace internal

// Emit IR text for a single decoded instruction.
std::string lift_block_to_ir(const internal::DecodedInsn &insn) {
  std::ostringstream s;
  s << "  ; 0x" << std::hex << insn.va << " " << insn.mnemonic << "\n";
  if (insn.is_call) {
    s << "  call void @stub_call()\n";
  } else if (insn.is_branch) {
    s << "  ; branch to 0x" << std::hex << insn.branch_target << "\n";
  }
  return s.str();
}

}  // namespace meru::lifter
