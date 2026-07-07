// meru-lift — headless CLI driven by the Rust orchestrator.
//
// Usage:
//   meru-lift <input.exe> [--entry 0xVA] [--hash-only] [--no-devirt] [--vtil]
//
// Emits a single-line JSON result on stdout so the orchestrator can parse
// it without a JSON library on the C++ side.
#include "meru_lifter/Lifter.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace meru::lifter;

namespace {

std::uint64_t parse_u64(const char *s) {
  return static_cast<std::uint64_t>(std::strtoull(s, nullptr, 0));
}

void json_escape(const std::string &in, std::string &out) {
  for (char c : in) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default: out += c; break;
    }
  }
}

}  // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    std::fprintf(stderr,
                 "usage: meru-lift <input.exe> [--entry 0xVA] [--hash-only] "
                 "[--no-devirt] [--vtil]\n");
    return 2;
  }

  std::string path = argv[1];
  LiftOptions opts;
  for (int i = 2; i < argc; ++i) {
    if (std::strcmp(argv[i], "--entry") == 0 && i + 1 < argc) {
      opts.entry_va = parse_u64(argv[++i]);
    } else if (std::strcmp(argv[i], "--hash-only") == 0) {
      opts.emit_ir_text = false;
    } else if (std::strcmp(argv[i], "--no-devirt") == 0) {
      opts.run_devirt_passes = false;
    } else if (std::strcmp(argv[i], "--vtil") == 0) {
      opts.use_vtil = true;
    }
  }

  LiftResult r = lift_pe(path, opts);

  std::string err_esc, ir_esc;
  json_escape(r.error, err_esc);
  if (opts.emit_ir_text) json_escape(r.ir_text, ir_esc);

  std::printf(
      "{\"ok\":%s,\"error\":\"%s\",\"ir_hash\":%llu,\"instructions\":%llu,"
      "\"blocks\":%llu,\"devirt\":%s,\"llvm\":%s,\"ir\":\"%s\"}\n",
      r.ok ? "true" : "false", err_esc.c_str(),
      static_cast<unsigned long long>(r.ir_hash),
      static_cast<unsigned long long>(r.instructions_lifted),
      static_cast<unsigned long long>(r.basic_blocks),
      r.devirtualized ? "true" : "false",
      has_llvm_backend() ? "true" : "false", ir_esc.c_str());

  return r.ok ? 0 : 1;
}
